//! Stage C: IPv6-primary tunnel tests.
//!
//! Config/helper coverage lives in the `mirage` unit tests; here we verify the
//! on-disk fixtures and a full loopback relay of a real IPv6 packet through the
//! channel-backed `TestInterface`.

use crate::common::{
    abort_and_join, make_queue_pair, wait_for_server_ready, TestInterface, TestReceiver, TestSender,
};
use bytes::{BufMut, Bytes};
use etherparse::PacketBuilder;
use mirage::client::MirageClient;
use mirage::config::{ClientConfig, FromPath, ServerConfig};
use mirage::server::address_pool::AddressPool;
use mirage::server::MirageServer;
use mirage::Result;
use rstest::rstest;
use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::time::timeout;

mod common;

struct Client;
type ClientInterface = TestInterface<Client>;
struct Server;
type ServerInterface = TestInterface<Server>;

pub static TEST_QUEUE_CLIENT_SEND: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static TEST_QUEUE_CLIENT_RECV: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static TEST_QUEUE_SERVER_SEND: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static TEST_QUEUE_SERVER_RECV: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();

interface_impl_imports!();
interface_impl!(
    ClientInterface,
    TEST_QUEUE_CLIENT_SEND,
    TEST_QUEUE_CLIENT_RECV
);
interface_impl!(
    ServerInterface,
    TEST_QUEUE_SERVER_SEND,
    TEST_QUEUE_SERVER_RECV
);

/// Dedicated port so this test can run alongside other integration tests that
/// use the shared 55155 fixture or the 55161-55166 reserved ports.
const V6_PORT: u16 = 55167;

/// Builds a valid ICMPv6 echo-request packet with an IPv6 header.
fn ipv6_packet(src: Ipv6Addr, dest: Ipv6Addr) -> Bytes {
    let mut writer = BytesMut::new().writer();
    PacketBuilder::ipv6(src.octets(), dest.octets(), 64)
        .icmpv6_echo_request(0, 0)
        .write(&mut writer, &[1, 2, 3, 4, 5, 6, 7, 8])
        .unwrap();
    writer.into_inner().into()
}

#[test]
fn server_v6_fixture_parses_and_validates() {
    let config =
        ServerConfig::from_path(Path::new("tests/static/server_v6.toml"), "MIRAGE_").unwrap();
    assert_eq!(
        config.primary_network(),
        "fd00::1/64".parse::<IpNet>().unwrap()
    );
    assert_eq!(config.tunnel_network, config.primary_network());
    assert!(config.secondary_network().is_none());
    assert!(config.tunnel_network_v4.is_none());
    assert!(config.validate().is_ok());
}

#[test]
fn v6_primary_with_v4_secondary_config() {
    let mut config =
        ServerConfig::from_path(Path::new("tests/static/server_v6.toml"), "MIRAGE_").unwrap();
    config.tunnel_network_v4 = Some("10.11.12.1/24".parse().unwrap());
    assert_eq!(
        config.secondary_network(),
        Some("10.11.12.1/24".parse().unwrap())
    );
    assert!(config.validate().is_ok());
}

#[test]
fn v6_primary_rejects_both_secondary_spellings() {
    let mut config =
        ServerConfig::from_path(Path::new("tests/static/server_v6.toml"), "MIRAGE_").unwrap();
    config.tunnel_network_v4 = Some("10.11.12.1/24".parse().unwrap());
    config.tunnel_network_v6 = Some("10.11.13.1/24".parse().unwrap());
    assert!(config.validate().is_err());
}

#[test]
fn server_v4_fixture_parses_unchanged() {
    let config = ServerConfig::from_path(Path::new("tests/static/server.toml"), "MIRAGE_").unwrap();
    assert_eq!(
        config.tunnel_network,
        "10.0.0.1/24".parse::<IpNet>().unwrap()
    );
    assert_eq!(config.tunnel_network_v4, None);
    assert_eq!(config.tunnel_network_v6, None);
    assert_eq!(config.primary_network(), config.tunnel_network);
    assert_eq!(config.secondary_network(), None);
    assert!(config.validate().is_ok());
}

#[test]
fn address_pool_v6_primary_allocates_unique_addresses() {
    let pool = AddressPool::new("fd00::1/64".parse().unwrap(), None);
    let first = pool.allocate_dynamic_primary().unwrap();
    let second = pool.allocate_dynamic_primary().unwrap();
    assert!(first.addr().is_ipv6());
    assert_ne!(first, second);
    assert_eq!(first, "fd00::2/64".parse().unwrap());

    // try_reserve routes by family rather than by slot name.
    assert!(pool.try_reserve("fd00::10".parse().unwrap()).is_some());
    assert!(pool.try_reserve("10.0.0.10".parse().unwrap()).is_none());
    pool.release_address(&first.addr());
    assert_eq!(pool.allocate_dynamic_primary().unwrap(), first);
}

#[test]
fn address_pool_v6_primary_with_v4_secondary_allocates_both() {
    let pool = AddressPool::new(
        "fd00::1/64".parse().unwrap(),
        Some("10.11.12.1/24".parse().unwrap()),
    );
    let primary = pool.allocate_dynamic_primary().unwrap();
    let secondary = pool.allocate_dynamic_secondary().unwrap();
    assert!(primary.addr().is_ipv6());
    assert!(secondary.addr().is_ipv4());
    assert_eq!(primary, "fd00::2/64".parse().unwrap());
    assert_eq!(secondary, "10.11.12.2/24".parse().unwrap());
    assert!(pool.try_reserve("10.11.12.20".parse().unwrap()).is_some());
    assert!(pool.try_reserve("fd00::20".parse().unwrap()).is_some());
}

#[rstest]
#[tokio::test]
async fn ipv6_packet_loopback_relay() {
    let mut server_config =
        ServerConfig::from_path(Path::new("tests/static/server_v6.toml"), "MIRAGE_").unwrap();
    server_config.bind_port = V6_PORT;
    let mut client_config =
        ClientConfig::from_path(Path::new("tests/static/client.toml"), "MIRAGE_").unwrap();
    client_config.server.port = V6_PORT;

    let server = MirageServer::new(server_config).unwrap();
    let mut client = MirageClient::new(client_config);

    let ip_server: Ipv6Addr = "fd00::1".parse().unwrap();
    let ip_client: Ipv6Addr = "fd00::2".parse().unwrap();

    let server_task = tokio::spawn(async move { server.run::<ServerInterface>().await.unwrap() });
    wait_for_server_ready(V6_PORT).await;

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let client_task = tokio::spawn(async move {
        client
            .start::<ClientInterface, std::future::Pending<()>>(None, Some(ready_tx))
            .await
            .unwrap();
    });
    ready_rx.await.unwrap();

    // Client -> server: the packet is read from the client's TUN queue and
    // written to the server's TUN queue after crossing auth/framing/TLS.
    let packet = ipv6_packet(ip_client, ip_server);
    TEST_QUEUE_CLIENT_RECV
        .0
        .lock()
        .await
        .send(packet.clone())
        .unwrap();
    let received = timeout(Duration::from_secs(10), async {
        TEST_QUEUE_SERVER_SEND.1.lock().await.recv().await
    })
    .await
    .expect("timed out waiting for client->server IPv6 packet")
    .expect("server queue closed");
    assert_eq!(packet, received);

    // Server -> client.
    let packet = ipv6_packet(ip_server, ip_client);
    TEST_QUEUE_SERVER_RECV
        .0
        .lock()
        .await
        .send(packet.clone())
        .unwrap();
    let received = timeout(Duration::from_secs(10), async {
        TEST_QUEUE_CLIENT_SEND.1.lock().await.recv().await
    })
    .await
    .expect("timed out waiting for server->client IPv6 packet")
    .expect("client queue closed");
    assert_eq!(packet, received);

    abort_and_join(client_task).await;
    abort_and_join(server_task).await;
}

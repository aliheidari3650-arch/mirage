//! End-to-end test for the QUIC (UDP) transport.
//!
//! The client only offers `TransportProtocol::Udp` and therefore speaks QUIC to
//! the server's QUIC listener. Certificate verification stays enabled: the
//! client trusts `tests/static/server_cert.pem` (the same certificate the
//! server presents), so no `insecure` fallback is required.

use crate::common::{
    abort_and_join, client_config, dummy_packet, make_queue_pair, server_config,
    wait_for_server_ready, TestInterface, TestReceiver, TestSender,
};
use mirage::client::MirageClient;
use mirage::config::{ClientConfig, ServerConfig, TransportProtocol};
use mirage::server::MirageServer;
use mirage::Result;
use rstest::rstest;
use std::net::Ipv4Addr;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::time::timeout;

mod common;

/// TCP port bound by the server (unused by the QUIC-only client, but the
/// server always opens its TLS listener).
const QUIC_TCP_PORT: u16 = 55165;
/// UDP port of the QUIC listener, also used as the client's server port.
const QUIC_PORT: u16 = 55166;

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

/// Client speaks QUIC only, server enables its QUIC listener: packets must
/// roundtrip in both directions with certificate verification still on.
#[rstest]
#[tokio::test]
async fn test_quic_roundtrip(mut client_config: ClientConfig, mut server_config: ServerConfig) {
    client_config.transport.protocols = vec![TransportProtocol::Udp];
    client_config.server.port = QUIC_PORT;
    // Dial the IPv4 loopback that the server binds (the fixture keeps
    // host = "localhost", but "localhost" resolves to ::1 first on Linux and a
    // QUIC attempt against a closed port waits for the whole connect timeout
    // before the address list advances, which would add ~10 s to this test).
    // Verification is unaffected: `transport.sni` from the fixture still pins
    // the TLS/QUIC server name to "localhost", the certificate's SAN.
    client_config.server.host = "127.0.0.1".to_string();

    // The test certificate must be verified through the configured trust
    // anchors; disabling verification is not acceptable for this test.
    assert!(
        !client_config.transport.insecure,
        "certificate verification must stay enabled for the QUIC test"
    );

    server_config.bind_port = QUIC_TCP_PORT;
    server_config.quic_enabled = true;
    server_config.quic_bind_port = QUIC_PORT;

    client_config
        .validate()
        .expect("mutated client config must validate");
    server_config
        .validate()
        .expect("mutated server config must validate");

    let mut client = MirageClient::new(client_config);
    let server = MirageServer::new(server_config).unwrap();

    let ip_server = Ipv4Addr::new(10, 0, 0, 1);
    let ip_client = Ipv4Addr::new(10, 0, 0, 2);

    let server_task = tokio::spawn(async move { server.run::<ServerInterface>().await.unwrap() });
    // The TCP listener comes up in the same `run()` poll cycle that spawns the
    // QUIC listener, so a successful TCP connect proves the QUIC socket is bound.
    wait_for_server_ready(QUIC_TCP_PORT).await;

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let client_task = tokio::spawn(async move {
        client
            .start::<ClientInterface, std::future::Pending<()>>(None, Some(ready_tx))
            .await
            .unwrap();
    });
    ready_rx
        .await
        .expect("QUIC client failed to establish a verified connection");

    // Test client -> server
    let test_packet = dummy_packet(ip_client, ip_server);

    TEST_QUEUE_CLIENT_RECV
        .0
        .lock()
        .await
        .send(test_packet.clone())
        .unwrap();

    let recv_packet = timeout(Duration::from_secs(10), async {
        TEST_QUEUE_SERVER_SEND.1.lock().await.recv().await
    })
    .await
    .expect("timed out waiting for client->server packet")
    .expect("server queue closed");

    assert_eq!(test_packet, recv_packet);

    // Test server -> client
    let test_packet = dummy_packet(ip_server, ip_client);

    TEST_QUEUE_SERVER_RECV
        .0
        .lock()
        .await
        .send(test_packet.clone())
        .unwrap();

    let recv_packet = timeout(Duration::from_secs(10), async {
        TEST_QUEUE_CLIENT_SEND.1.lock().await.recv().await
    })
    .await
    .expect("timed out waiting for server->client packet")
    .expect("client queue closed");

    assert_eq!(test_packet, recv_packet);

    abort_and_join(client_task).await;
    abort_and_join(server_task).await;
}

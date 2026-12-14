//! End-to-end tests for the multiplexing transport (`parallel_connections > 1`).
//!
//! The client opens several parallel connections that all join one session;
//! uplink packets are distributed across them (and may therefore be reordered)
//! while downlink packets are round-robined by the server's session dispatcher.

use crate::common::{
    abort_and_join, client_config, dummy_packet, make_queue_pair, server_config,
    wait_for_server_ready, TestInterface, TestReceiver, TestSender,
};
use bytes::{BufMut, Bytes};
use mirage::client::MirageClient;
use mirage::config::{ClientConfig, ServerConfig};
use mirage::server::MirageServer;
use mirage::Result;
use rstest::rstest;
use std::net::Ipv4Addr;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::time::timeout;
use tracing_test::traced_test;

mod common;

/// TCP port used by the mux test.
const MUX_PORT: u16 = 55163;
/// Number of packets sent in the burst.
const BURST_COUNT: usize = 50;
/// Overall deadline for receiving the whole burst.
const BURST_TIMEOUT: Duration = Duration::from_secs(10);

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

/// Builds an IPv4 ICMP echo request whose ICMP identifier makes the packet
/// unique, so a burst can be compared as a multiset of distinct packets.
fn unique_dummy_packet(src: Ipv4Addr, dest: Ipv4Addr, icmp_id: u16) -> Bytes {
    let mut writer = bytes::BytesMut::new().writer();
    etherparse::PacketBuilder::ipv4(src.octets(), dest.octets(), 20)
        .icmpv4_echo_request(icmp_id, 0)
        .write(&mut writer, &[1, 2, 3, 4, 5, 6, 7, 8])
        .unwrap();

    writer.into_inner().into()
}

/// Two parallel connections on the client: bidirectional roundtrip plus a
/// 50-packet burst that must all arrive (order may differ across connections).
#[rstest]
#[tokio::test]
#[traced_test]
async fn test_mux_parallel_connections(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    client_config.server.port = MUX_PORT;
    server_config.bind_port = MUX_PORT;
    client_config.transport.parallel_connections = 2;
    let server_bind_port = server_config.bind_port;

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
    wait_for_server_ready(server_bind_port).await;

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let client_task = tokio::spawn(async move {
        client
            .start::<ClientInterface, std::future::Pending<()>>(None, Some(ready_tx))
            .await
            .unwrap();
    });
    ready_rx.await.unwrap();

    // The secondary connection must have joined the same session.
    assert!(
        logs_contain("joined session"),
        "mux secondary connection never joined the session"
    );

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

    // Burst: 50 distinct packets client -> server; the mux may reorder them, so
    // compare as multisets.
    let mut sent = Vec::with_capacity(BURST_COUNT);
    for i in 0..BURST_COUNT {
        let packet = unique_dummy_packet(ip_client, ip_server, i as u16);
        sent.push(packet.clone());
        TEST_QUEUE_CLIENT_RECV.0.lock().await.send(packet).unwrap();
    }

    let deadline = tokio::time::Instant::now() + BURST_TIMEOUT;
    let mut received = Vec::with_capacity(BURST_COUNT);
    {
        let mut recv_queue = TEST_QUEUE_SERVER_SEND.1.lock().await;
        for i in 0..BURST_COUNT {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out after {i}/{BURST_COUNT} packets"
            );
            let packet = timeout(remaining, recv_queue.recv())
                .await
                .unwrap_or_else(|_| panic!("timed out after {i}/{BURST_COUNT} packets"))
                .expect("server queue closed during burst");
            received.push(packet);
        }
    }

    sent.sort();
    received.sort();
    assert_eq!(
        sent, received,
        "the {BURST_COUNT} burst packets must all arrive exactly once"
    );

    abort_and_join(client_task).await;
    abort_and_join(server_task).await;
}

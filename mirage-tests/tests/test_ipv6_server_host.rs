//! Regression tests for IPv6-literal `server.host` values.
//!
//! `ServerEndpoint::to_connection_string` must bracket IPv6 literals so the
//! resulting `host:port` string stays parseable, and a client configured
//! with `server.host = "::1"` must be able to connect to a server bound on
//! `[::1]` over TCP.

use crate::common::{
    abort_and_join, dummy_packet, make_queue_pair, TestInterface, TestReceiver, TestSender,
};
use mirage::client::MirageClient;
use mirage::config::{ClientConfig, FromPath, ServerConfig, TransportProtocol};
use mirage::server::MirageServer;
use mirage::Result;
use std::net::{Ipv4Addr, Ipv6Addr};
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

/// Dedicated port outside the ranges used by the other integration tests
/// (55155 fixture, 55161-55167, 55170-55189).
const V6_HOST_PORT: u16 = 55190;

fn load_client_config() -> ClientConfig {
    ClientConfig::from_path(Path::new("tests/static/client.toml"), "MIRAGE_")
        .expect("fixture client config must parse")
}

fn load_server_config() -> ServerConfig {
    ServerConfig::from_path(Path::new("tests/static/server.toml"), "MIRAGE_")
        .expect("fixture server config must parse")
}

#[test]
fn ipv6_server_host_connection_strings() {
    let mut client = load_client_config();

    client.server.host = "::1".to_string();
    client.server.port = V6_HOST_PORT;
    assert_eq!(
        client.server.to_connection_string(),
        "[::1]:55190",
        "bare IPv6 loopback host must be bracketed"
    );

    client.server.host = "2001:db8::1".to_string();
    assert_eq!(
        client.server.to_connection_string(),
        "[2001:db8::1]:55190",
        "bare IPv6 host must be bracketed"
    );

    client.server.host = "[::1]".to_string();
    assert_eq!(
        client.server.to_connection_string(),
        "[::1]:55190",
        "already-bracketed IPv6 host must not be double-bracketed"
    );

    client.server.host = "127.0.0.1".to_string();
    assert_eq!(client.server.to_connection_string(), "127.0.0.1:55190");

    client.server.host = "localhost".to_string();
    assert_eq!(client.server.to_connection_string(), "localhost:55190");
}

/// Waits until a TCP listener accepts on `[::1]:port`.
async fn wait_for_server_ready_v6(port: u16) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match tokio::net::TcpStream::connect((Ipv6Addr::LOCALHOST, port)).await {
            Ok(_) => return,
            Err(e) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "test server never listened on [::1]:{port}: {e}"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

#[tokio::test]
async fn client_connects_to_ipv6_loopback_server_over_tcp() {
    // Skip gracefully where the host has no IPv6 loopback.
    match tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await {
        Ok(listener) => {
            drop(listener);
        }
        Err(e) => {
            eprintln!("skipping IPv6 loopback test: cannot bind [::1] on this host: {e}");
            return;
        }
    }

    let mut server_config = load_server_config();
    server_config.bind_address = std::net::IpAddr::V6(Ipv6Addr::LOCALHOST);
    server_config.bind_port = V6_HOST_PORT;
    server_config
        .validate()
        .expect("mutated server config must validate");

    let mut client_config = load_client_config();
    client_config.server.host = "::1".to_string();
    client_config.server.port = V6_HOST_PORT;
    client_config.transport.protocols = vec![TransportProtocol::Tcp];
    client_config
        .validate()
        .expect("mutated client config must validate");
    assert_eq!(client_config.server.to_connection_string(), "[::1]:55190");

    let server = MirageServer::new(server_config).expect("server config must be valid");
    let mut client = MirageClient::new(client_config);

    let server_task = tokio::spawn(async move { server.run::<ServerInterface>().await });
    wait_for_server_ready_v6(V6_HOST_PORT).await;

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (failed_tx, failed_rx) = tokio::sync::oneshot::channel();
    let client_task = tokio::spawn(async move {
        let result = client
            .start::<ClientInterface, std::future::Pending<()>>(None, Some(ready_tx))
            .await;
        if let Err(e) = &result {
            let _ = failed_tx.send(format!("{e}"));
        }
        result
    });

    // The client must become ready (authenticated) or report its error.
    tokio::select! {
        ready = ready_rx => {
            ready.expect("client never signalled that it was ready");
        }
        failed = failed_rx => {
            let detail = failed.unwrap_or_else(|_| "client task ended".to_string());
            abort_and_join(server_task).await;
            panic!("client with server.host = \"::1\" failed before becoming ready: {detail}");
        }
    }

    let ip_server = Ipv4Addr::new(10, 0, 0, 1);
    let ip_client = Ipv4Addr::new(10, 0, 0, 2);

    // Client -> server.
    let packet = dummy_packet(ip_client, ip_server);
    TEST_QUEUE_CLIENT_RECV
        .0
        .lock()
        .await
        .send(packet.clone())
        .expect("client relay queue closed on send");
    let received = timeout(Duration::from_secs(10), async {
        TEST_QUEUE_SERVER_SEND.1.lock().await.recv().await
    })
    .await
    .expect("timed out waiting for client->server packet over IPv6 loopback")
    .expect("server queue closed");
    assert_eq!(packet, received);

    // Server -> client.
    let packet = dummy_packet(ip_server, ip_client);
    TEST_QUEUE_SERVER_RECV
        .0
        .lock()
        .await
        .send(packet.clone())
        .expect("server relay queue closed on send");
    let received = timeout(Duration::from_secs(10), async {
        TEST_QUEUE_CLIENT_SEND.1.lock().await.recv().await
    })
    .await
    .expect("timed out waiting for server->client packet over IPv6 loopback")
    .expect("client queue closed");
    assert_eq!(packet, received);

    abort_and_join(client_task).await;
    abort_and_join(server_task).await;
}

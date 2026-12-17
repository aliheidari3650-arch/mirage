//! End-to-end tests for application-layer (inner) encryption.
//!
//! With `obfuscation.inner_encryption = true` and a shared
//! `camouflage.inner_key`, DATA frames are additionally protected with
//! ChaCha20-Poly1305 on top of the outer TLS layer. A client and a server
//! configured with different keys must not be able to exchange any packet.

use crate::common::{
    abort_and_join, client_config, dummy_packet, make_queue_pair, server_config,
    wait_for_server_ready, TestInterface, TestReceiver, TestSender,
};
use rstest::rstest;
use std::net::Ipv4Addr;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::time::timeout;
use turbo::client::TurboClient;
use turbo::config::{ClientConfig, ServerConfig};
use turbo::server::TurboServer;
use turbo::Result;

mod common;

/// TCP port used by the matching-key roundtrip test.
const MATCH_KEY_PORT: u16 = 55161;
/// TCP port used by the mismatched-key test.
const MISMATCH_KEY_PORT: u16 = 55162;

/// 64 hex characters (64 bytes), identical on client and server.
const SHARED_INNER_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// 64 hex characters configured on the client only.
const CLIENT_ONLY_INNER_KEY: &str =
    "aaaabbbbccccdddd0000111122223333444455556666777788889999eeeeffff";
/// 64 hex characters configured on the server only.
const SERVER_ONLY_INNER_KEY: &str =
    "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";

// ── Interfaces/queues for the matching-key test ─────────────────────────────
struct MatchClient;
type MatchClientInterface = TestInterface<MatchClient>;
struct MatchServer;
type MatchServerInterface = TestInterface<MatchServer>;

pub static MATCH_QUEUE_CLIENT_SEND: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static MATCH_QUEUE_CLIENT_RECV: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static MATCH_QUEUE_SERVER_SEND: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static MATCH_QUEUE_SERVER_RECV: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();

// ── Interfaces/queues for the mismatched-key test ───────────────────────────
struct MismatchClient;
type MismatchClientInterface = TestInterface<MismatchClient>;
struct MismatchServer;
type MismatchServerInterface = TestInterface<MismatchServer>;

pub static MISMATCH_QUEUE_CLIENT_SEND: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static MISMATCH_QUEUE_CLIENT_RECV: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static MISMATCH_QUEUE_SERVER_SEND: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static MISMATCH_QUEUE_SERVER_RECV: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();

interface_impl_imports!();
interface_impl!(
    MatchClientInterface,
    MATCH_QUEUE_CLIENT_SEND,
    MATCH_QUEUE_CLIENT_RECV
);
interface_impl!(
    MatchServerInterface,
    MATCH_QUEUE_SERVER_SEND,
    MATCH_QUEUE_SERVER_RECV
);
interface_impl!(
    MismatchClientInterface,
    MISMATCH_QUEUE_CLIENT_SEND,
    MISMATCH_QUEUE_CLIENT_RECV
);
interface_impl!(
    MismatchServerInterface,
    MISMATCH_QUEUE_SERVER_SEND,
    MISMATCH_QUEUE_SERVER_RECV
);

/// Client and server share the same 64-hex-character `inner_key`: packets must
/// roundtrip in both directions through the encrypted tunnel.
#[rstest]
#[tokio::test]
async fn test_inner_encryption_roundtrip(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    client_config.server.port = MATCH_KEY_PORT;
    server_config.bind_port = MATCH_KEY_PORT;

    client_config.obfuscation.inner_encryption = true;
    server_config.obfuscation.inner_encryption = true;
    client_config.camouflage.inner_key = Some(SHARED_INNER_KEY.to_string());
    server_config.camouflage.inner_key = Some(SHARED_INNER_KEY.to_string());
    let server_bind_port = server_config.bind_port;

    client_config
        .validate()
        .expect("mutated client config must validate");
    server_config
        .validate()
        .expect("mutated server config must validate");

    let mut client = TurboClient::new(client_config);
    let server = TurboServer::new(server_config).unwrap();

    let ip_server = Ipv4Addr::new(10, 0, 0, 1);
    let ip_client = Ipv4Addr::new(10, 0, 0, 2);

    let server_task =
        tokio::spawn(async move { server.run::<MatchServerInterface>().await.unwrap() });
    wait_for_server_ready(server_bind_port).await;

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let client_task = tokio::spawn(async move {
        client
            .start::<MatchClientInterface, std::future::Pending<()>>(None, Some(ready_tx))
            .await
            .unwrap();
    });
    ready_rx.await.unwrap();

    // Test client -> server
    let test_packet = dummy_packet(ip_client, ip_server);

    MATCH_QUEUE_CLIENT_RECV
        .0
        .lock()
        .await
        .send(test_packet.clone())
        .unwrap();

    let recv_packet = timeout(Duration::from_secs(10), async {
        MATCH_QUEUE_SERVER_SEND.1.lock().await.recv().await
    })
    .await
    .expect("timed out waiting for client->server packet")
    .expect("server queue closed");

    assert_eq!(test_packet, recv_packet);

    // Test server -> client
    let test_packet = dummy_packet(ip_server, ip_client);

    MATCH_QUEUE_SERVER_RECV
        .0
        .lock()
        .await
        .send(test_packet.clone())
        .unwrap();

    let recv_packet = timeout(Duration::from_secs(10), async {
        MATCH_QUEUE_CLIENT_SEND.1.lock().await.recv().await
    })
    .await
    .expect("timed out waiting for server->client packet")
    .expect("client queue closed");

    assert_eq!(test_packet, recv_packet);

    abort_and_join(client_task).await;
    abort_and_join(server_task).await;
}

/// Client and server use different 32+ byte keys: no packet may reach the
/// server, and neither side may panic while dropping undecryptable frames.
#[rstest]
#[tokio::test]
async fn test_inner_encryption_key_mismatch_delivers_nothing(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    client_config.server.port = MISMATCH_KEY_PORT;
    server_config.bind_port = MISMATCH_KEY_PORT;

    client_config.obfuscation.inner_encryption = true;
    server_config.obfuscation.inner_encryption = true;
    client_config.camouflage.inner_key = Some(CLIENT_ONLY_INNER_KEY.to_string());
    server_config.camouflage.inner_key = Some(SERVER_ONLY_INNER_KEY.to_string());
    let server_bind_port = server_config.bind_port;

    client_config
        .validate()
        .expect("mutated client config must validate");
    server_config
        .validate()
        .expect("mutated server config must validate");

    let mut client = TurboClient::new(client_config);
    let server = TurboServer::new(server_config).unwrap();

    let ip_server = Ipv4Addr::new(10, 0, 0, 1);
    let ip_client = Ipv4Addr::new(10, 0, 0, 2);

    let server_task =
        tokio::spawn(async move { server.run::<MismatchServerInterface>().await.unwrap() });
    wait_for_server_ready(server_bind_port).await;

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    // With encrypted AuthStream envelopes (CRIT-01), mismatched inner_key
    // fails closed during authentication itself — never establishing a tunnel.
    let client_task = tokio::spawn(async move {
        client
            .start::<MismatchClientInterface, std::future::Pending<()>>(None, Some(ready_tx))
            .await
    });

    let client_res = timeout(Duration::from_secs(10), client_task)
        .await
        .expect("client must fail promptly on inner_key mismatch")
        .expect("client task must not panic");
    assert!(
        client_res.is_err(),
        "client authentication must fail closed when inner keys differ"
    );
    assert!(
        ready_rx.await.is_err(),
        "ready_tx must never be signaled when inner keys differ"
    );

    // Push a packet into the client interface: it must never surface on the server.
    let test_packet = dummy_packet(ip_client, ip_server);
    MISMATCH_QUEUE_CLIENT_RECV
        .0
        .lock()
        .await
        .send(test_packet)
        .unwrap();

    let delivered = timeout(Duration::from_secs(1), async {
        MISMATCH_QUEUE_SERVER_SEND.1.lock().await.recv().await
    })
    .await;

    assert!(
        delivered.is_err(),
        "no packet may reach the server when the inner keys differ"
    );

    // Server must stay alive and never panic while rejecting mismatched keys.
    assert!(
        !server_task.is_finished(),
        "server task exited unexpectedly (panic or fatal error)"
    );

    abort_and_join(server_task).await;
}

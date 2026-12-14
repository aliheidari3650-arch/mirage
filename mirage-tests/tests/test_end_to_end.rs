use crate::common::{
    abort_and_join, client_config, dummy_packet, make_queue_pair, server_config,
    wait_for_server_ready, TestInterface, TestReceiver, TestSender,
};
use mirage::client::MirageClient;
use mirage::config::{ClientConfig, ServerConfig};
use mirage::server::MirageServer;
use mirage::Result;
use rstest::rstest;
use std::net::Ipv4Addr;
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

#[rstest]
#[tokio::test]
async fn test_end_to_end_communication(client_config: ClientConfig, server_config: ServerConfig) {
    let server_bind_port = server_config.bind_port;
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

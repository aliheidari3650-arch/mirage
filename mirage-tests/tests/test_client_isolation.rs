use crate::common::dummy_packet;
use common::{
    abort_and_join, client_config, make_queue_pair, server_config, wait_for_server_ready,
    TestInterface, TestReceiver, TestSender,
};
use mirage::client::MirageClient;
use mirage::config::{ClientConfig, ServerConfig};
use mirage::server::MirageServer;
use mirage::Result;
use rstest::rstest;
use std::sync::LazyLock;
use std::{net::Ipv4Addr, time::Duration};
use tokio::time::timeout;

mod common;

struct ClientA;
type ClientAInterface = TestInterface<ClientA>;
struct ClientB;
type ClientBInterface = TestInterface<ClientB>;
struct Server;
type ServerInterface = TestInterface<Server>;

pub static TEST_QUEUE_CLIENT_A_SEND: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static TEST_QUEUE_CLIENT_A_RECV: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static TEST_QUEUE_CLIENT_B_SEND: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static TEST_QUEUE_CLIENT_B_RECV: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static TEST_QUEUE_SERVER_SEND: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
pub static TEST_QUEUE_SERVER_RECV: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();

interface_impl_imports!();
interface_impl!(
    ClientAInterface,
    TEST_QUEUE_CLIENT_A_SEND,
    TEST_QUEUE_CLIENT_A_RECV
);
interface_impl!(
    ClientBInterface,
    TEST_QUEUE_CLIENT_B_SEND,
    TEST_QUEUE_CLIENT_B_RECV
);
interface_impl!(
    ServerInterface,
    TEST_QUEUE_SERVER_SEND,
    TEST_QUEUE_SERVER_RECV
);

#[rstest]
#[tokio::test]
async fn test_client_isolation(client_config: ClientConfig, server_config: ServerConfig) {
    let server_bind_port = server_config.bind_port;
    let mut client_a = MirageClient::new(client_config.clone());
    let mut client_b = MirageClient::new(client_config);
    let server = MirageServer::new(server_config).unwrap();

    let ip_server = Ipv4Addr::new(10, 0, 0, 1);
    let ip_client_a = Ipv4Addr::new(10, 0, 0, 2);
    let ip_client_b = Ipv4Addr::new(10, 0, 0, 3);

    let server_task = tokio::spawn(async move { server.run::<ServerInterface>().await.unwrap() });
    wait_for_server_ready(server_bind_port).await;

    let (ready_a_tx, ready_a_rx) = tokio::sync::oneshot::channel();
    let client_a_task = tokio::spawn(async move {
        client_a
            .start::<ClientAInterface, std::future::Pending<()>>(None, Some(ready_a_tx))
            .await
            .unwrap();
    });
    ready_a_rx.await.unwrap();

    let (ready_b_tx, ready_b_rx) = tokio::sync::oneshot::channel();
    let client_b_task = tokio::spawn(async move {
        client_b
            .start::<ClientBInterface, std::future::Pending<()>>(None, Some(ready_b_tx))
            .await
            .unwrap();
    });
    ready_b_rx.await.unwrap();

    // Test client A -> client B
    let test_packet = dummy_packet(ip_client_a, ip_client_b);

    TEST_QUEUE_CLIENT_A_RECV
        .0
        .lock()
        .await
        .send(test_packet.clone())
        .unwrap();

    let recv_result = {
        let mut recv_queue = TEST_QUEUE_CLIENT_B_SEND.1.lock().await;
        timeout(Duration::from_secs(1), recv_queue.recv()).await
    };
    assert!(recv_result.is_err());

    // Positive control: the same client sending to the server address is not
    // isolated and must be delivered. Without this, the assertion above would
    // also pass if the relay were broken and delivered nothing at all.
    let allowed_packet = dummy_packet(ip_client_a, ip_server);

    TEST_QUEUE_CLIENT_A_RECV
        .0
        .lock()
        .await
        .send(allowed_packet.clone())
        .unwrap();

    let recv_packet = timeout(Duration::from_secs(10), async {
        TEST_QUEUE_SERVER_SEND.1.lock().await.recv().await
    })
    .await
    .expect("timed out waiting for the allowed client A -> server packet")
    .expect("server queue closed");

    assert_eq!(recv_packet, allowed_packet);

    abort_and_join(client_a_task).await;
    abort_and_join(client_b_task).await;
    abort_and_join(server_task).await;
}

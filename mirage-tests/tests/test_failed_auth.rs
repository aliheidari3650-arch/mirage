use crate::common::{
    abort_and_join, client_config, make_queue_pair, server_config, wait_for_server_ready,
    TestInterface, TestReceiver, TestSender,
};
use mirage::client::MirageClient;
use mirage::config::{ClientConfig, ServerConfig};
use mirage::server::MirageServer;
use mirage::Result;
use rstest::rstest;
use std::sync::LazyLock;
use tracing_test::traced_test;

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
#[traced_test]
async fn test_failed_auth(mut client_config: ClientConfig, server_config: ServerConfig) {
    client_config.authentication.password = "wrong_password".to_string();
    let server_bind_port = server_config.bind_port;
    let mut client = MirageClient::new(client_config);
    let server = MirageServer::new(server_config).unwrap();

    let server_task = tokio::spawn(async move { server.run::<ServerInterface>().await });
    wait_for_server_ready(server_bind_port).await;

    assert!(client
        .start::<ClientInterface, std::future::Pending<()>>(None, None)
        .await
        .is_err());

    assert!(logs_contain("Authentication failed"));
    abort_and_join(server_task).await;
}

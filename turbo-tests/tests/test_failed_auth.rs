use crate::common::{
    abort_and_join, client_config, make_queue_pair, server_config, wait_for_server_ready,
    TestInterface, TestReceiver, TestSender,
};
use rstest::rstest;
use std::sync::LazyLock;
use tracing_test::traced_test;
use turbo::client::TurboClient;
use turbo::config::{ClientConfig, ServerConfig};
use turbo::server::TurboServer;
use turbo::Result;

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
async fn test_failed_auth(mut client_config: ClientConfig, mut server_config: ServerConfig) {
    const FAILED_AUTH_PORT: u16 = 55190;
    server_config.bind_port = FAILED_AUTH_PORT;
    client_config.server.port = FAILED_AUTH_PORT;
    client_config.authentication.password = "wrong_password".to_string();
    let server_bind_port = server_config.bind_port;
    let mut client = TurboClient::new(client_config);
    let server = TurboServer::new(server_config).unwrap();

    let server_task = tokio::spawn(async move { server.run::<ServerInterface>().await });
    wait_for_server_ready(server_bind_port).await;

    assert!(client
        .start::<ClientInterface, std::future::Pending<()>>(None, None)
        .await
        .is_err());

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while !logs_contain("Authentication failed") && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(logs_contain("Authentication failed"));
    abort_and_join(server_task).await;
}

//! End-to-end security regression tests (HIGH-39).
//!
//! Exercises real `TurboServer` and `TurboClient` stacks over loopback TLS to
//! lock in critical security invariants:
//! 1. `mode = "turbo"` HMAC ClientHello authentication + SPKI pin verification.
//! 2. Rejection of mismatched SPKI pins and mismatched camouflage secrets.
//! 3. Fail-closed refusal of asymmetric `inner_encryption` downgrade attempts.
//! 4. Server-side source-IP anti-spoofing enforcement (CRIT-02).
//! 5. Dual-stack IPv6 client isolation (`isolate_clients = true`, CRIT-02).

use crate::common::{
    abort_and_join, client_config, dummy_packet, make_queue_pair, server_config,
    wait_for_server_ready, TestInterface, TestReceiver, TestSender,
};
use bytes::{BufMut, Bytes, BytesMut};
use etherparse::PacketBuilder;
use rstest::rstest;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::timeout;
use turbo::client::TurboClient;
use turbo::config::{ClientConfig, ServerConfig};
use turbo::server::TurboServer;
use turbo::Result;

mod common;

const TEST_CERT_PIN: &str = "sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=";
const WRONG_CERT_PIN: &str = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const TEST_CAMOUFLAGE_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";
const WRONG_CAMOUFLAGE_SECRET: &str = "fedcba9876543210fedcba9876543210fedcba9876543210";
const TEST_INNER_KEY: &str = "abcdef0123456789abcdef0123456789abcdef0123456789";

const PORT_TURBO_OK: u16 = 55191;
const PORT_TURBO_BAD_PIN: u16 = 55192;
const PORT_TURBO_BAD_SECRET: u16 = 55193;
const PORT_INNER_ENC_SRV_ONLY: u16 = 55194;
const PORT_INNER_ENC_CLI_ONLY: u16 = 55195;
const PORT_SPOOF_DROP: u16 = 55196;
const PORT_IPV6_ISOLATION: u16 = 55197;

const RELAY_TIMEOUT: Duration = Duration::from_secs(10);

macro_rules! sec_test_interfaces {
    ($module:ident) => {
        mod $module {
            use super::*;

            pub struct Client;
            pub struct Server;
            pub type ClientInterface = TestInterface<Client>;
            pub type ServerInterface = TestInterface<Server>;

            pub static QUEUE_CLIENT_SEND: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
            pub static QUEUE_CLIENT_RECV: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
            pub static QUEUE_SERVER_SEND: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();
            pub static QUEUE_SERVER_RECV: LazyLock<(TestSender, TestReceiver)> = make_queue_pair();

            interface_impl_imports!();
            interface_impl!(ClientInterface, QUEUE_CLIENT_SEND, QUEUE_CLIENT_RECV);
            interface_impl!(ServerInterface, QUEUE_SERVER_SEND, QUEUE_SERVER_RECV);
        }
    };
}

sec_test_interfaces!(turbo_ok);
sec_test_interfaces!(turbo_bad_pin);
sec_test_interfaces!(turbo_bad_secret);
sec_test_interfaces!(inner_enc_srv_only);
sec_test_interfaces!(inner_enc_cli_only);
sec_test_interfaces!(spoof_drop);
sec_test_interfaces!(ipv6_isolation);

fn dummy_ipv6_packet(src: Ipv6Addr, dest: Ipv6Addr) -> Bytes {
    let mut writer = BytesMut::new().writer();
    PacketBuilder::ipv6(src.octets(), dest.octets(), 64)
        .icmpv6_echo_request(1, 1)
        .write(&mut writer, &[10, 20, 30, 40])
        .unwrap();
    writer.into_inner().into()
}

fn configure_loopback_port(client: &mut ClientConfig, server: &mut ServerConfig, port: u16) {
    server.bind_address = std::net::IpAddr::V4(Ipv4Addr::LOCALHOST);
    server.bind_port = port;
    server.connection.timeout_s = 5;
    client.server.host = "127.0.0.1".to_string();
    client.server.port = port;
    client.connection.timeout_s = 5;
}

/// 1. `mode = "turbo"` with matching HMAC secret and SPKI pin succeeds E2E.
#[rstest]
#[tokio::test]
async fn test_e2e_turbo_camouflage_with_spki_pin_succeeds(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    configure_loopback_port(&mut client_config, &mut server_config, PORT_TURBO_OK);

    server_config.camouflage.mode = "turbo".to_string();
    server_config.camouflage.target_sni = "camouflage.invalid".to_string();
    server_config.camouflage.secret = Some(TEST_CAMOUFLAGE_SECRET.to_string());

    client_config.camouflage.mode = "turbo".to_string();
    client_config.camouflage.target_sni = "camouflage.invalid".to_string();
    client_config.camouflage.secret = Some(TEST_CAMOUFLAGE_SECRET.to_string());
    client_config.camouflage.server_pins = vec![TEST_CERT_PIN.to_string()];
    client_config.transport.insecure = false;

    client_config
        .validate()
        .expect("turbo client config should validate");
    server_config
        .validate()
        .expect("turbo server config should validate");

    let server = TurboServer::new(server_config).unwrap();
    let server_task = tokio::spawn(async move { server.run::<turbo_ok::ServerInterface>().await });
    wait_for_server_ready(PORT_TURBO_OK).await;

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let mut client = TurboClient::new(client_config);
    let client_task = tokio::spawn(async move {
        client
            .start::<turbo_ok::ClientInterface, _>(
                Some(async move {
                    let _ = shutdown_rx.await;
                }),
                None,
            )
            .await
    });

    let pkt = dummy_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(1, 1, 1, 1));
    turbo_ok::QUEUE_CLIENT_RECV
        .0
        .lock()
        .await
        .send(pkt.clone())
        .unwrap();

    let received = timeout(
        RELAY_TIMEOUT,
        turbo_ok::QUEUE_SERVER_SEND.1.lock().await.recv(),
    )
    .await
    .expect("timed out waiting for packet over turbo-mode tunnel")
    .expect("server queue closed");
    assert_eq!(received, pkt);

    let _ = shutdown_tx.send(());
    let _ = timeout(Duration::from_secs(5), client_task).await;
    abort_and_join(server_task).await;
}

/// 2. `mode = "turbo"` with mismatched SPKI pin MUST fail closed.
#[rstest]
#[tokio::test]
async fn test_e2e_turbo_camouflage_wrong_pin_rejected(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    configure_loopback_port(&mut client_config, &mut server_config, PORT_TURBO_BAD_PIN);

    server_config.camouflage.mode = "turbo".to_string();
    server_config.camouflage.target_sni = "camouflage.invalid".to_string();
    server_config.camouflage.secret = Some(TEST_CAMOUFLAGE_SECRET.to_string());

    client_config.camouflage.mode = "turbo".to_string();
    client_config.camouflage.target_sni = "camouflage.invalid".to_string();
    client_config.camouflage.secret = Some(TEST_CAMOUFLAGE_SECRET.to_string());
    client_config.camouflage.server_pins = vec![WRONG_CERT_PIN.to_string()];
    client_config.transport.insecure = false;

    let server = TurboServer::new(server_config).unwrap();
    let server_task =
        tokio::spawn(async move { server.run::<turbo_bad_pin::ServerInterface>().await });
    wait_for_server_ready(PORT_TURBO_BAD_PIN).await;

    let mut client = TurboClient::new(client_config);
    let res = timeout(
        RELAY_TIMEOUT,
        client.start::<turbo_bad_pin::ClientInterface, std::future::Pending<()>>(None, None),
    )
    .await
    .expect("mismatched SPKI pin must fail promptly");
    assert!(res.is_err(), "client with wrong SPKI pin must be rejected");

    abort_and_join(server_task).await;
}

/// 3. `mode = "turbo"` with mismatched HMAC camouflage secret MUST be rejected.
#[rstest]
#[tokio::test]
async fn test_e2e_turbo_camouflage_wrong_secret_rejected(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    configure_loopback_port(
        &mut client_config,
        &mut server_config,
        PORT_TURBO_BAD_SECRET,
    );

    server_config.camouflage.mode = "turbo".to_string();
    server_config.camouflage.target_sni = "camouflage.invalid".to_string();
    server_config.camouflage.secret = Some(TEST_CAMOUFLAGE_SECRET.to_string());

    client_config.camouflage.mode = "turbo".to_string();
    client_config.camouflage.target_sni = "camouflage.invalid".to_string();
    client_config.camouflage.secret = Some(WRONG_CAMOUFLAGE_SECRET.to_string());
    client_config.camouflage.server_pins = vec![TEST_CERT_PIN.to_string()];
    client_config.transport.insecure = false;

    let server = TurboServer::new(server_config).unwrap();
    let server_task =
        tokio::spawn(async move { server.run::<turbo_bad_secret::ServerInterface>().await });
    wait_for_server_ready(PORT_TURBO_BAD_SECRET).await;

    let mut client = TurboClient::new(client_config);
    let res = timeout(
        RELAY_TIMEOUT,
        client.start::<turbo_bad_secret::ClientInterface, std::future::Pending<()>>(None, None),
    )
    .await
    .expect("mismatched camouflage secret must fail promptly");
    assert!(
        res.is_err(),
        "client with wrong camouflage secret must not authenticate"
    );

    abort_and_join(server_task).await;
}

/// 4a. Asymmetric `inner_encryption`: server enabled, client disabled -> fail closed.
#[rstest]
#[tokio::test]
async fn test_e2e_inner_encryption_server_only_fails_closed(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    configure_loopback_port(
        &mut client_config,
        &mut server_config,
        PORT_INNER_ENC_SRV_ONLY,
    );

    server_config.obfuscation.inner_encryption = true;
    server_config.camouflage.inner_key = Some(TEST_INNER_KEY.to_string());
    client_config.obfuscation.inner_encryption = false;
    client_config.camouflage.inner_key = None;

    let server = TurboServer::new(server_config).unwrap();
    let server_task =
        tokio::spawn(async move { server.run::<inner_enc_srv_only::ServerInterface>().await });
    wait_for_server_ready(PORT_INNER_ENC_SRV_ONLY).await;

    let mut client = TurboClient::new(client_config);
    let res = timeout(
        RELAY_TIMEOUT,
        client.start::<inner_enc_srv_only::ClientInterface, std::future::Pending<()>>(None, None),
    )
    .await
    .expect("asymmetric inner_encryption must fail promptly");
    assert!(
        res.is_err(),
        "plaintext client must be rejected by inner_encryption server"
    );

    abort_and_join(server_task).await;
}

/// 4b. Asymmetric `inner_encryption`: client enabled, server disabled -> fail closed.
#[rstest]
#[tokio::test]
async fn test_e2e_inner_encryption_client_only_fails_closed(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    configure_loopback_port(
        &mut client_config,
        &mut server_config,
        PORT_INNER_ENC_CLI_ONLY,
    );

    server_config.obfuscation.inner_encryption = false;
    server_config.camouflage.inner_key = None;
    client_config.obfuscation.inner_encryption = true;
    client_config.camouflage.inner_key = Some(TEST_INNER_KEY.to_string());

    let server = TurboServer::new(server_config).unwrap();
    let server_task =
        tokio::spawn(async move { server.run::<inner_enc_cli_only::ServerInterface>().await });
    wait_for_server_ready(PORT_INNER_ENC_CLI_ONLY).await;

    let mut client = TurboClient::new(client_config);
    let res = timeout(
        RELAY_TIMEOUT,
        client.start::<inner_enc_cli_only::ClientInterface, std::future::Pending<()>>(None, None),
    )
    .await
    .expect("asymmetric inner_encryption must fail promptly");
    assert!(
        res.is_err(),
        "inner_encryption client must refuse plaintext server"
    );

    abort_and_join(server_task).await;
}

/// 5. Source-IP spoofing packet is dropped by server while valid packet passes (CRIT-02).
#[rstest]
#[tokio::test]
async fn test_e2e_source_ip_spoofing_dropped(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    configure_loopback_port(&mut client_config, &mut server_config, PORT_SPOOF_DROP);

    let server = TurboServer::new(server_config).unwrap();
    let server_task =
        tokio::spawn(async move { server.run::<spoof_drop::ServerInterface>().await });
    wait_for_server_ready(PORT_SPOOF_DROP).await;

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let mut client = TurboClient::new(client_config);
    let client_task = tokio::spawn(async move {
        client
            .start::<spoof_drop::ClientInterface, _>(
                Some(async move {
                    let _ = shutdown_rx.await;
                }),
                None,
            )
            .await
    });

    // Inject a spoofed packet (source 10.0.0.99 != assigned 10.0.0.2), then a valid packet.
    let spoofed = dummy_packet(Ipv4Addr::new(10, 0, 0, 99), Ipv4Addr::new(1, 1, 1, 1));
    let valid = dummy_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(1, 1, 1, 1));
    {
        let tx = spoof_drop::QUEUE_CLIENT_RECV.0.lock().await;
        tx.send(spoofed).unwrap();
        tx.send(valid.clone()).unwrap();
    }

    let first_received = timeout(
        RELAY_TIMEOUT,
        spoof_drop::QUEUE_SERVER_SEND.1.lock().await.recv(),
    )
    .await
    .expect("timed out waiting for valid packet")
    .expect("server queue closed");
    assert_eq!(
        first_received, valid,
        "spoofed source-IP packet must be dropped before reaching server TUN"
    );

    let _ = shutdown_tx.send(());
    let _ = timeout(Duration::from_secs(5), client_task).await;
    abort_and_join(server_task).await;
}

/// 6. Dual-stack IPv6 client isolation drops peer-to-peer VPN traffic (CRIT-02).
#[rstest]
#[tokio::test]
async fn test_e2e_ipv6_client_isolation_drops_peer_traffic(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    configure_loopback_port(&mut client_config, &mut server_config, PORT_IPV6_ISOLATION);
    server_config.tunnel_network_v6 = Some("fd00::1/64".parse().unwrap());
    server_config.isolate_clients = true;

    let server = TurboServer::new(server_config).unwrap();
    let server_task =
        tokio::spawn(async move { server.run::<ipv6_isolation::ServerInterface>().await });
    wait_for_server_ready(PORT_IPV6_ISOLATION).await;

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let mut client = TurboClient::new(client_config);
    let client_task = tokio::spawn(async move {
        client
            .start::<ipv6_isolation::ClientInterface, _>(
                Some(async move {
                    let _ = shutdown_rx.await;
                }),
                None,
            )
            .await
    });

    // Assigned IPv6 address for first client is fd00::2.
    // Peer-to-peer IPv6 packet (fd00::2 -> fd00::3) must be dropped by isolate_clients.
    let peer_v6 = dummy_ipv6_packet("fd00::2".parse().unwrap(), "fd00::3".parse().unwrap());
    // External IPv6 packet (fd00::2 -> 2606:4700:4700::1111) must pass through.
    let external_v6 = dummy_ipv6_packet(
        "fd00::2".parse().unwrap(),
        "2606:4700:4700::1111".parse().unwrap(),
    );

    {
        let tx = ipv6_isolation::QUEUE_CLIENT_RECV.0.lock().await;
        tx.send(peer_v6).unwrap();
        tx.send(external_v6.clone()).unwrap();
    }

    let first_received = timeout(
        RELAY_TIMEOUT,
        ipv6_isolation::QUEUE_SERVER_SEND.1.lock().await.recv(),
    )
    .await
    .expect("timed out waiting for external IPv6 packet")
    .expect("server queue closed");
    assert_eq!(
        first_received, external_v6,
        "isolated IPv6 peer-to-peer packet must be dropped"
    );

    let _ = shutdown_tx.send(());
    let _ = timeout(Duration::from_secs(5), client_task).await;
    abort_and_join(server_task).await;
}

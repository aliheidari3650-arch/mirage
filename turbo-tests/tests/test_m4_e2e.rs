//! Stage D3: end-to-end tests for the WebSocket and gRPC transports and their
//! coexistence with plain TCP.
//!
//! Every test drives the real [`TurboServer`] and [`TurboClient`] over
//! loopback TLS with camouflage disabled (`mode = "none"`, loopback
//! certificate). Configs are mutated in memory from the shared
//! `tests/static/{client,server}.toml` fixtures. Each test owns its ports
//! (55170-55189, outside the 55155-55167 range used by the other integration
//! tests) and its own interface queues, so tests may run in parallel inside
//! this binary without packets or listeners leaking into each other.
//!
//! Every test body runs under a single [`TEST_TIMEOUT`]; servers and clients
//! are aborted and joined at the end.

use crate::common::{
    abort_and_join, client_config, dummy_packet, make_queue_pair, server_config,
    wait_for_server_ready, TestInterface, TestReceiver, TestSender,
};
use bytes::{BufMut, Bytes, BytesMut};
use rstest::rstest;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing_test::traced_test;
use turbo::client::TurboClient;
use turbo::config::{ClientConfig, ServerConfig, TransportProtocol};
use turbo::constants::MAX_FRAME_SIZE;
use turbo::network::interface::InterfaceIO;
use turbo::server::TurboServer;
use turbo::Result;

mod common;

// Ports reserved for this file (55170-55189). One per test, so parallel tests
// never race for a listener.
const WS_PORT: u16 = 55170;
const GRPC_PORT: u16 = 55171;
const WS_MUX_PORT: u16 = 55172;
const GRPC_MUX_PORT: u16 = 55173;
const COEXIST_PORT: u16 = 55174;
const FALLBACK_PORT: u16 = 55175;
const WRONG_PATH_PORT: u16 = 55176;
const WS_WRONG_PASSWORD_PORT: u16 = 55177;
const GRPC_WRONG_PASSWORD_PORT: u16 = 55178;
const WS_MAX_PACKET_PORT: u16 = 55179;
const GRPC_MAX_PACKET_PORT: u16 = 55180;

/// Overall bound for one test body (client start, relay assertions, probe).
const TEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Bound for a single relayed packet (and a whole burst).
const RELAY_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound for an expected log line to appear.
const LOG_TIMEOUT: Duration = Duration::from_secs(10);

/// Defines the per-test client/server interface types and packet queues.
///
/// The `InterfaceIO` implementations created by [`interface_impl!`] read their
/// queues from static paths, so every test gets its own module: sharing one
/// set of queues between concurrently running tests would cross-deliver
/// packets.
macro_rules! test_interfaces {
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

test_interfaces!(ws_happy);
test_interfaces!(grpc_happy);
test_interfaces!(ws_mux);
test_interfaces!(grpc_mux);
test_interfaces!(coexist);
test_interfaces!(fallback);
test_interfaces!(wrong_path);
test_interfaces!(ws_wrong_password);
test_interfaces!(grpc_wrong_password);
test_interfaces!(ws_max_packet);
test_interfaces!(grpc_max_packet);

/// Points both configs at a loopback-only server on `port`.
///
/// Camouflage is forced to `none` (the fixtures already ship it): these tests
/// use the loopback certificate, since camouflage needs a real target and is
/// covered by unit tests.
fn loopback(client: &mut ClientConfig, server: &mut ServerConfig, port: u16) {
    server.bind_address = std::net::IpAddr::V4(Ipv4Addr::LOCALHOST);
    server.bind_port = port;
    client.server.host = "127.0.0.1".to_string();
    client.server.port = port;
    client.camouflage.mode = "none".to_string();
    server.camouflage.mode = "none".to_string();
}

/// Validates both configs after the in-memory mutation.
fn validate(client: &ClientConfig, server: &ServerConfig) {
    client
        .validate()
        .expect("mutated client config must validate");
    server
        .validate()
        .expect("mutated server config must validate");
}

/// Ports reserved by this binary, in one place so the ephemeral-port guard
/// covers every test.
const RESERVED_PORTS: [u16; 11] = [
    WS_PORT,
    GRPC_PORT,
    WS_MUX_PORT,
    GRPC_MUX_PORT,
    COEXIST_PORT,
    FALLBACK_PORT,
    WRONG_PATH_PORT,
    WS_WRONG_PASSWORD_PORT,
    GRPC_WRONG_PASSWORD_PORT,
    WS_MAX_PACKET_PORT,
    GRPC_MAX_PACKET_PORT,
];

/// How long to wait for a guarded port to leave `TIME_WAIT`.
const PORT_GUARD_TIMEOUT: Duration = Duration::from_secs(70);

/// Listeners held on reserved ports while no test server owns them.
///
/// The reserved ports are inside `net.ipv4.ip_local_port_range` (32768-60999
/// on the test hosts), so a client belonging to another test can be assigned
/// one of them as its local port. When that connection closes first, the port
/// stays in `TIME_WAIT`, and binding it afterwards fails even with
/// `SO_REUSEADDR` (the time-wait socket did not set it). Holding a listener on
/// every reserved port from the moment the first server starts keeps the
/// kernel from handing those ports out; a test drops its own guard only for
/// the instant in which its server binds.
static PORT_GUARDS: LazyLock<std::sync::Mutex<HashMap<u16, std::net::TcpListener>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// Guards every reserved port exactly once, before any client connects.
static PORTS_GUARDED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// Takes the ephemeral-port guards for every reserved port.
async fn guard_all_ports() {
    PORTS_GUARDED
        .get_or_init(|| async {
            for port in RESERVED_PORTS {
                guard_port(port).await;
            }
        })
        .await;
}

/// Binds a guard listener on `port`, waiting out a stale `TIME_WAIT` if needed.
async fn guard_port(port: u16) {
    if PORT_GUARDS
        .lock()
        .expect("port guard lock")
        .contains_key(&port)
    {
        return;
    }

    let deadline = tokio::time::Instant::now() + PORT_GUARD_TIMEOUT;
    loop {
        match std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(listener) => {
                PORT_GUARDS
                    .lock()
                    .expect("port guard lock")
                    .insert(port, listener);
                return;
            }
            Err(error) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "test port {port} stayed unusable for {PORT_GUARD_TIMEOUT:?}: {error}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Drops the guard on `port` so the test's own server can bind it.
fn release_port_guard(port: u16) {
    PORT_GUARDS.lock().expect("port guard lock").remove(&port);
}

/// Spawns the server and waits until its TCP listener is accepting.
///
/// Retries if the bind loses a race against an ephemeral source port from
/// another test (see [`PORT_GUARDS`]).
async fn spawn_server<I: InterfaceIO>(config: ServerConfig, port: u16) -> JoinHandle<Result<()>> {
    guard_all_ports().await;

    for attempt in 1..=3 {
        let server = TurboServer::new(config.clone()).expect("server config must be valid");
        release_port_guard(port);
        let mut task = tokio::spawn(async move { server.run::<I>().await });

        // Fail fast if the server exits (for example because the bind lost a
        // race) instead of letting the shared probe wait out its timeout.
        let failure = tokio::select! {
            biased;
            finished = &mut task => Some(match finished {
                Ok(Ok(())) => "server exited before it started listening".to_string(),
                Ok(Err(error)) => format!("server failed: {error}"),
                Err(error) => format!("server task failed: {error}"),
            }),
            () = wait_for_server_ready(port) => None,
        };

        match failure {
            None => return task,
            Some(error) => {
                abort_and_join(task).await;
                assert!(
                    attempt < 3,
                    "server on 127.0.0.1:{port} never started: {error}"
                );
                eprintln!("retrying server start on 127.0.0.1:{port}: {error}");
                guard_port(port).await;
            }
        }
    }

    unreachable!("the retry loop either returns or panics")
}

/// A spawned client plus the channels that report its fate.
struct ClientHandle {
    task: JoinHandle<Result<()>>,
    ready: oneshot::Receiver<()>,
    failed: oneshot::Receiver<String>,
}

/// Spawns `client.start` and reports either its ready signal or its error.
fn spawn_client<I: InterfaceIO>(config: ClientConfig) -> ClientHandle {
    let mut client = TurboClient::new(config);
    let (ready_tx, ready) = oneshot::channel();
    let (failed_tx, failed) = oneshot::channel();
    let task = tokio::spawn(async move {
        let result = client
            .start::<I, std::future::Pending<()>>(None, Some(ready_tx))
            .await;
        if let Err(e) = &result {
            let _ = failed_tx.send(e.to_string());
        }
        result
    });
    ClientHandle {
        task,
        ready,
        failed,
    }
}

/// A running client task, handed out of the `timeout` future.
///
/// A bare [`JoinHandle`] would be an un-awaited future escaping an async block
/// (clippy's `async_yields_async`). Keeping it here is deliberate: the test
/// only aborts the client after its assertions, so it cannot be awaited inside
/// the timeout.
struct ClientTask(JoinHandle<Result<()>>);

impl ClientTask {
    /// Stops the client and surfaces a panic from its task, if any.
    async fn abort_and_join(self) {
        abort_and_join(self.0).await;
    }
}

impl ClientHandle {
    /// Waits until the client authenticated and started its relay.
    ///
    /// A client that fails first reports the actual error instead of leaving
    /// the test waiting for a readiness signal that will never come.
    async fn wait_ready(self) -> ClientTask {
        let Self {
            task,
            ready,
            failed,
        } = self;
        tokio::select! {
            biased;
            failure = failed => {
                let detail = failure.unwrap_or_else(|_| "client task ended".to_string());
                panic!("client failed before becoming ready: {detail}");
            }
            ready = ready => {
                ready.expect("client never signalled that it was ready");
            }
        }
        ClientTask(task)
    }
}

/// Polls `contains` until it holds or [`LOG_TIMEOUT`] expires.
///
/// Logs from the server connection task can be emitted slightly after the
/// client observes its own side of the exchange, so log assertions poll
/// instead of assuming the server has already run.
async fn wait_for_log(contains: impl Fn() -> bool, needle: &str) {
    let deadline = tokio::time::Instant::now() + LOG_TIMEOUT;
    while !contains() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected log line never appeared: {needle}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Sends one packet into the tunnel and returns the packet relayed out of it.
async fn send_and_receive(tx: &TestSender, rx: &TestReceiver, packet: Bytes, label: &str) -> Bytes {
    tx.lock()
        .await
        .send(packet)
        .unwrap_or_else(|_| panic!("{label}: relay queue closed on send"));
    timeout(RELAY_TIMEOUT, async { rx.lock().await.recv().await })
        .await
        .unwrap_or_else(|_| panic!("{label}: timed out waiting for a relayed packet"))
        .unwrap_or_else(|| panic!("{label}: relay queue closed on receive"))
}

/// Relays one packet in both directions and checks it arrives byte-identical.
async fn relay_roundtrip(
    client_uplink: &TestSender,
    server_downlink: &TestReceiver,
    server_uplink: &TestSender,
    client_downlink: &TestReceiver,
    label: &str,
) {
    let uplink = dummy_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
    let received = send_and_receive(client_uplink, server_downlink, uplink.clone(), label).await;
    assert_eq!(
        received, uplink,
        "{label}: client->server packet corrupted in flight"
    );

    let downlink = dummy_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
    let received = send_and_receive(server_uplink, client_downlink, downlink.clone(), label).await;
    assert_eq!(
        received, downlink,
        "{label}: server->client packet corrupted in flight"
    );
}

/// Relays a burst of distinct packets and returns them as a sorted multiset.
///
/// The MUX may reorder packets across parallel connections, so only the
/// multiset of received packets is compared.
async fn relay_burst(
    tx: &TestSender,
    rx: &TestReceiver,
    packets: &[Bytes],
    label: &str,
) -> Vec<Vec<u8>> {
    for packet in packets {
        tx.lock()
            .await
            .send(packet.clone())
            .unwrap_or_else(|_| panic!("{label}: relay queue closed on send"));
    }

    let expected = packets.len();
    let mut received = timeout(RELAY_TIMEOUT, async {
        let mut received = Vec::with_capacity(expected);
        while received.len() < expected {
            received.push(
                rx.lock()
                    .await
                    .recv()
                    .await
                    .unwrap_or_else(|| panic!("{label}: relay queue closed on receive")),
            );
        }
        received
    })
    .await
    .unwrap_or_else(|_| panic!("{label}: timed out receiving the burst"));

    received.sort();
    received.into_iter().map(|packet| packet.to_vec()).collect()
}

/// Builds a burst of distinct ICMP echo requests (unique identifier).
fn unique_packets(count: usize, src: Ipv4Addr, dest: Ipv4Addr) -> Vec<Bytes> {
    (0..count)
        .map(|id| {
            let mut writer = BytesMut::new().writer();
            etherparse::PacketBuilder::ipv4(src.octets(), dest.octets(), 20)
                .icmpv4_echo_request(id as u16, 0)
                .write(&mut writer, &[1, 2, 3, 4, 5, 6, 7, 8])
                .expect("build a distinct ICMP packet");
            writer.into_inner().into()
        })
        .collect()
}

/// Builds a maximum-size, header-valid IPv4 packet.
///
/// IPv4 total length is capped at 65535 — exactly [`MAX_FRAME_SIZE`] — so a
/// 20-byte IPv4 header, an 8-byte UDP header and 65507 payload bytes make the
/// largest packet the framing layer can carry.
fn max_frame_packet(src: Ipv4Addr, dest: Ipv4Addr) -> Bytes {
    let payload = vec![0x5A_u8; MAX_FRAME_SIZE - 28];
    let mut writer = BytesMut::new().writer();
    etherparse::PacketBuilder::ipv4(src.octets(), dest.octets(), 64)
        .udp(40000, 40001)
        .write(&mut writer, &payload)
        .expect("build a maximum-size IPv4 packet");
    let packet = writer.into_inner();
    assert_eq!(
        packet.len(),
        MAX_FRAME_SIZE,
        "the test packet must fill one frame exactly"
    );
    packet.into()
}

/// A complete WebSocket upgrade request for the *wrong* path.
const WRONG_PATH_PROBE: &[u8] = b"GET /wrong HTTP/1.1\r\n\
Host: localhost\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Version: 13\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";

/// Sends [`WRONG_PATH_PROBE`] over a real TLS connection and returns the
/// server's response bytes, up to the length of `expected`.
///
/// Uses the crate's own TLS connector (same trust configuration as the Turbo
/// client) on a blocking thread, because the test runtime is single-threaded
/// and the server must keep being polled while the probe runs. Reading stops
/// once the exact expected response is complete, so a missing TLS
/// `close_notify` from the closing server cannot turn a correct response into
/// a read error.
async fn raw_tls_probe(client_config: ClientConfig, port: u16, expected_len: usize) -> Vec<u8> {
    tokio::task::spawn_blocking(move || -> std::result::Result<Vec<u8>, String> {
        use std::io::{Read as _, Write as _};

        let tcp = std::net::TcpStream::connect(("127.0.0.1", port))
            .map_err(|e| format!("probe TCP connect failed: {e}"))?;
        tcp.set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| format!("probe read timeout: {e}"))?;
        tcp.set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| format!("probe write timeout: {e}"))?;

        let connector = turbo::protocol::tcp::build_connector(&client_config)
            .map_err(|e| format!("probe TLS connector failed: {e}"))?
            .build();
        let mut tls = connector
            .connect("localhost", tcp)
            .map_err(|e| format!("probe TLS handshake failed: {e}"))?;

        tls.write_all(WRONG_PATH_PROBE)
            .map_err(|e| format!("probe write failed: {e}"))?;
        tls.flush()
            .map_err(|e| format!("probe flush failed: {e}"))?;

        let mut response = Vec::with_capacity(expected_len);
        let mut chunk = [0u8; 4096];
        while response.len() < expected_len {
            match tls.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => response.extend_from_slice(&chunk[..read]),
                Err(e) => return Err(format!("probe read failed: {e}")),
            }
        }
        Ok(response)
    })
    .await
    .expect("probe blocking task panicked")
    .expect("raw TLS probe failed")
}

/// 1. WebSocket happy path: packets are relayed in both directions.
#[rstest]
#[tokio::test]
#[traced_test]
async fn ws_happy_path(mut client_config: ClientConfig, mut server_config: ServerConfig) {
    server_config.websocket.enabled = true;
    client_config.transport.protocols = vec![TransportProtocol::WebSocket];
    loopback(&mut client_config, &mut server_config, WS_PORT);
    validate(&client_config, &server_config);

    let server_task = spawn_server::<ws_happy::ServerInterface>(server_config, WS_PORT).await;
    let client = spawn_client::<ws_happy::ClientInterface>(client_config);

    let outcome = timeout(TEST_TIMEOUT, async {
        let client_task = client.wait_ready().await;
        wait_for_log(
            || logs_contain("WS connection established: user = test"),
            "WS connection established",
        )
        .await;
        relay_roundtrip(
            &ws_happy::QUEUE_CLIENT_RECV.0,
            &ws_happy::QUEUE_SERVER_SEND.1,
            &ws_happy::QUEUE_SERVER_RECV.0,
            &ws_happy::QUEUE_CLIENT_SEND.1,
            "websocket",
        )
        .await;
        client_task
    })
    .await;

    match outcome {
        Ok(client_task) => {
            client_task.abort_and_join().await;
            abort_and_join(server_task).await;
        }
        Err(_) => {
            abort_and_join(server_task).await;
            panic!("websocket happy path timed out after {TEST_TIMEOUT:?}");
        }
    }
}

/// 2. gRPC happy path: packets are relayed in both directions.
#[rstest]
#[tokio::test]
#[traced_test]
async fn grpc_happy_path(mut client_config: ClientConfig, mut server_config: ServerConfig) {
    server_config.grpc.enabled = true;
    client_config.transport.protocols = vec![TransportProtocol::Grpc];
    loopback(&mut client_config, &mut server_config, GRPC_PORT);
    validate(&client_config, &server_config);

    let server_task = spawn_server::<grpc_happy::ServerInterface>(server_config, GRPC_PORT).await;
    let client = spawn_client::<grpc_happy::ClientInterface>(client_config);

    let outcome = timeout(TEST_TIMEOUT, async {
        let client_task = client.wait_ready().await;
        wait_for_log(
            || logs_contain("GRPC connection established: user = test"),
            "GRPC connection established",
        )
        .await;
        relay_roundtrip(
            &grpc_happy::QUEUE_CLIENT_RECV.0,
            &grpc_happy::QUEUE_SERVER_SEND.1,
            &grpc_happy::QUEUE_SERVER_RECV.0,
            &grpc_happy::QUEUE_CLIENT_SEND.1,
            "grpc",
        )
        .await;
        client_task
    })
    .await;

    match outcome {
        Ok(client_task) => {
            client_task.abort_and_join().await;
            abort_and_join(server_task).await;
        }
        Err(_) => {
            abort_and_join(server_task).await;
            panic!("gRPC happy path timed out after {TEST_TIMEOUT:?}");
        }
    }
}

/// 3a. Three parallel connections (XMUX) over WebSocket.
#[rstest]
#[tokio::test]
#[traced_test]
async fn ws_parallel_connections(mut client_config: ClientConfig, mut server_config: ServerConfig) {
    server_config.websocket.enabled = true;
    client_config.transport.protocols = vec![TransportProtocol::WebSocket];
    client_config.transport.parallel_connections = 3;
    loopback(&mut client_config, &mut server_config, WS_MUX_PORT);
    validate(&client_config, &server_config);

    let server_task = spawn_server::<ws_mux::ServerInterface>(server_config, WS_MUX_PORT).await;
    let client = spawn_client::<ws_mux::ClientInterface>(client_config);

    let outcome = timeout(TEST_TIMEOUT, async {
        let client_task = client.wait_ready().await;
        wait_for_log(
            || logs_contain("Parallel connection 2 joined session"),
            "second WebSocket connection joined",
        )
        .await;
        wait_for_log(
            || logs_contain("Parallel connection 3 joined session"),
            "third WebSocket connection joined",
        )
        .await;

        relay_roundtrip(
            &ws_mux::QUEUE_CLIENT_RECV.0,
            &ws_mux::QUEUE_SERVER_SEND.1,
            &ws_mux::QUEUE_SERVER_RECV.0,
            &ws_mux::QUEUE_CLIENT_SEND.1,
            "websocket mux",
        )
        .await;

        // A burst must arrive completely even when spread across the three
        // connections (order may differ).
        let packets = unique_packets(9, Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut expected: Vec<Vec<u8>> = packets.iter().map(|p| p.to_vec()).collect();
        expected.sort();
        let received = relay_burst(
            &ws_mux::QUEUE_CLIENT_RECV.0,
            &ws_mux::QUEUE_SERVER_SEND.1,
            &packets,
            "websocket mux uplink burst",
        )
        .await;
        assert_eq!(received, expected, "websocket mux: uplink burst incomplete");

        let downlink = unique_packets(9, Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let mut expected: Vec<Vec<u8>> = downlink.iter().map(|p| p.to_vec()).collect();
        expected.sort();
        let received = relay_burst(
            &ws_mux::QUEUE_SERVER_RECV.0,
            &ws_mux::QUEUE_CLIENT_SEND.1,
            &downlink,
            "websocket mux downlink burst",
        )
        .await;
        assert_eq!(
            received, expected,
            "websocket mux: downlink burst incomplete"
        );
        client_task
    })
    .await;

    match outcome {
        Ok(client_task) => {
            client_task.abort_and_join().await;
            abort_and_join(server_task).await;
        }
        Err(_) => {
            abort_and_join(server_task).await;
            panic!("websocket mux test timed out after {TEST_TIMEOUT:?}");
        }
    }
}

/// 3b. Three parallel connections (XMUX) over gRPC.
#[rstest]
#[tokio::test]
#[traced_test]
async fn grpc_parallel_connections(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    server_config.grpc.enabled = true;
    client_config.transport.protocols = vec![TransportProtocol::Grpc];
    client_config.transport.parallel_connections = 3;
    loopback(&mut client_config, &mut server_config, GRPC_MUX_PORT);
    validate(&client_config, &server_config);

    let server_task = spawn_server::<grpc_mux::ServerInterface>(server_config, GRPC_MUX_PORT).await;
    let client = spawn_client::<grpc_mux::ClientInterface>(client_config);

    let outcome = timeout(TEST_TIMEOUT, async {
        let client_task = client.wait_ready().await;
        wait_for_log(
            || logs_contain("Parallel connection 2 joined session"),
            "second gRPC connection joined",
        )
        .await;
        wait_for_log(
            || logs_contain("Parallel connection 3 joined session"),
            "third gRPC connection joined",
        )
        .await;

        relay_roundtrip(
            &grpc_mux::QUEUE_CLIENT_RECV.0,
            &grpc_mux::QUEUE_SERVER_SEND.1,
            &grpc_mux::QUEUE_SERVER_RECV.0,
            &grpc_mux::QUEUE_CLIENT_SEND.1,
            "grpc mux",
        )
        .await;

        let packets = unique_packets(9, Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut expected: Vec<Vec<u8>> = packets.iter().map(|p| p.to_vec()).collect();
        expected.sort();
        let received = relay_burst(
            &grpc_mux::QUEUE_CLIENT_RECV.0,
            &grpc_mux::QUEUE_SERVER_SEND.1,
            &packets,
            "grpc mux uplink burst",
        )
        .await;
        assert_eq!(received, expected, "grpc mux: uplink burst incomplete");

        let downlink = unique_packets(9, Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let mut expected: Vec<Vec<u8>> = downlink.iter().map(|p| p.to_vec()).collect();
        expected.sort();
        let received = relay_burst(
            &grpc_mux::QUEUE_SERVER_RECV.0,
            &grpc_mux::QUEUE_CLIENT_SEND.1,
            &downlink,
            "grpc mux downlink burst",
        )
        .await;
        assert_eq!(received, expected, "grpc mux: downlink burst incomplete");
        client_task
    })
    .await;

    match outcome {
        Ok(client_task) => {
            client_task.abort_and_join().await;
            abort_and_join(server_task).await;
        }
        Err(_) => {
            abort_and_join(server_task).await;
            panic!("gRPC mux test timed out after {TEST_TIMEOUT:?}");
        }
    }
}

/// 4. Coexistence: with WebSocket and gRPC enabled, a plain TCP client still
/// authenticates and relays (the D1 first-bytes routing must not misroute it).
#[rstest]
#[tokio::test]
#[traced_test]
async fn plain_tcp_coexists_with_websocket_and_grpc(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    server_config.websocket.enabled = true;
    server_config.grpc.enabled = true;
    client_config.transport.protocols = vec![TransportProtocol::Tcp];
    loopback(&mut client_config, &mut server_config, COEXIST_PORT);
    validate(&client_config, &server_config);

    let server_task = spawn_server::<coexist::ServerInterface>(server_config, COEXIST_PORT).await;
    let client = spawn_client::<coexist::ClientInterface>(client_config);

    let outcome = timeout(TEST_TIMEOUT, async {
        let client_task = client.wait_ready().await;
        // The server label proves the connection was routed to the plain TCP
        // path even though both advanced transports were enabled.
        wait_for_log(
            || logs_contain("TLS connection established: user = test"),
            "plain TLS connection established",
        )
        .await;
        relay_roundtrip(
            &coexist::QUEUE_CLIENT_RECV.0,
            &coexist::QUEUE_SERVER_SEND.1,
            &coexist::QUEUE_SERVER_RECV.0,
            &coexist::QUEUE_CLIENT_SEND.1,
            "tcp with websocket+grpc enabled",
        )
        .await;
        client_task
    })
    .await;

    match outcome {
        Ok(client_task) => {
            client_task.abort_and_join().await;
            abort_and_join(server_task).await;
        }
        Err(_) => {
            abort_and_join(server_task).await;
            panic!("coexistence test timed out after {TEST_TIMEOUT:?}");
        }
    }
}

/// 5. Protocol fallback: a client trying WebSocket first falls back to TCP
/// when the server has WebSocket disabled.
#[rstest]
#[tokio::test]
#[traced_test]
async fn websocket_client_falls_back_to_tcp(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    // gRPC is enabled so the server's first-bytes routing is active: the
    // HTTP request from the WebSocket attempt must be answered with the
    // fallback page instead of being handed to the auth reader.
    server_config.websocket.enabled = false;
    server_config.grpc.enabled = true;
    client_config.transport.protocols = vec![TransportProtocol::WebSocket, TransportProtocol::Tcp];
    loopback(&mut client_config, &mut server_config, FALLBACK_PORT);
    validate(&client_config, &server_config);

    let server_task = spawn_server::<fallback::ServerInterface>(server_config, FALLBACK_PORT).await;
    let client = spawn_client::<fallback::ClientInterface>(client_config);

    let outcome = timeout(TEST_TIMEOUT, async {
        let client_task = client.wait_ready().await;
        wait_for_log(
            || logs_contain("but WebSocket is disabled; serving fallback"),
            "server served the fallback to the disabled WebSocket request",
        )
        .await;
        wait_for_log(
            || logs_contain("WebSocket handshake failed"),
            "client reported the failed WebSocket attempt",
        )
        .await;
        wait_for_log(
            || logs_contain("TLS connection established: user = test"),
            "TCP fallback connection established",
        )
        .await;
        relay_roundtrip(
            &fallback::QUEUE_CLIENT_RECV.0,
            &fallback::QUEUE_SERVER_SEND.1,
            &fallback::QUEUE_SERVER_RECV.0,
            &fallback::QUEUE_CLIENT_SEND.1,
            "tcp after websocket fallback",
        )
        .await;
        client_task
    })
    .await;

    match outcome {
        Ok(client_task) => {
            client_task.abort_and_join().await;
            abort_and_join(server_task).await;
        }
        Err(_) => {
            abort_and_join(server_task).await;
            panic!("protocol fallback test timed out after {TEST_TIMEOUT:?}");
        }
    }
}

/// 6. Wrong WebSocket path: the client cannot start, and the server answers a
/// WebSocket-shaped probe for that path with the exact configured fallback.
#[rstest]
#[tokio::test]
async fn wrong_websocket_path_serves_exact_fallback(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    server_config.websocket.enabled = true;
    server_config.fallback.status = 200;
    server_config.fallback.content_type = "text/html; charset=utf-8".to_string();
    server_config.fallback.body = "<html><body>stage-d3-fallback</body></html>".to_string();
    client_config.transport.protocols = vec![TransportProtocol::WebSocket];
    client_config.transport.websocket.path = "/wrong".to_string();
    loopback(&mut client_config, &mut server_config, WRONG_PATH_PORT);
    validate(&client_config, &server_config);

    let fallback = server_config.fallback.clone();
    let expected = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        fallback.content_type,
        fallback.body.len(),
        fallback.body
    )
    .into_bytes();

    let server_task =
        spawn_server::<wrong_path::ServerInterface>(server_config, WRONG_PATH_PORT).await;

    let mut client = TurboClient::new(client_config.clone());
    let start = timeout(
        TEST_TIMEOUT,
        client.start::<wrong_path::ClientInterface, std::future::Pending<()>>(None, None),
    )
    .await
    .expect("client start timed out");
    assert!(
        start.is_err(),
        "a client with the wrong WebSocket path must not connect"
    );

    let response = raw_tls_probe(client_config, WRONG_PATH_PORT, expected.len()).await;
    abort_and_join(server_task).await;

    let text = String::from_utf8(response).expect("fallback response must be UTF-8");
    assert_eq!(
        text.as_bytes(),
        expected.as_slice(),
        "server did not serve the exact configured fallback"
    );
    let lower = text.to_lowercase();
    assert!(
        !lower.contains("server:"),
        "fallback must not carry a Server header: {text}"
    );
    assert!(
        !lower.contains("turbo") && !lower.contains("mirage"),
        "fallback must not reveal product name: {text}"
    );
}

/// 7a. A wrong password is rejected over WebSocket.
#[rstest]
#[tokio::test]
#[traced_test]
async fn wrong_password_is_rejected_over_websocket(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    server_config.websocket.enabled = true;
    client_config.transport.protocols = vec![TransportProtocol::WebSocket];
    client_config.authentication.password = "wrong_password".to_string();
    loopback(
        &mut client_config,
        &mut server_config,
        WS_WRONG_PASSWORD_PORT,
    );
    validate(&client_config, &server_config);

    let server_task =
        spawn_server::<ws_wrong_password::ServerInterface>(server_config, WS_WRONG_PASSWORD_PORT)
            .await;

    let mut client = TurboClient::new(client_config);
    let start = timeout(
        TEST_TIMEOUT,
        client.start::<ws_wrong_password::ClientInterface, std::future::Pending<()>>(None, None),
    )
    .await
    .expect("client start timed out");
    assert!(
        start.is_err(),
        "a wrong password must be rejected over WebSocket"
    );

    wait_for_log(
        || logs_contain("Authentication failed for '127.0.0.1' (WS)"),
        "WebSocket authentication failure",
    )
    .await;
    abort_and_join(server_task).await;
}

/// 7b. A wrong password is rejected over gRPC.
#[rstest]
#[tokio::test]
#[traced_test]
async fn wrong_password_is_rejected_over_grpc(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    server_config.grpc.enabled = true;
    client_config.transport.protocols = vec![TransportProtocol::Grpc];
    client_config.authentication.password = "wrong_password".to_string();
    loopback(
        &mut client_config,
        &mut server_config,
        GRPC_WRONG_PASSWORD_PORT,
    );
    validate(&client_config, &server_config);

    let server_task = spawn_server::<grpc_wrong_password::ServerInterface>(
        server_config,
        GRPC_WRONG_PASSWORD_PORT,
    )
    .await;

    let mut client = TurboClient::new(client_config);
    let start = timeout(
        TEST_TIMEOUT,
        client.start::<grpc_wrong_password::ClientInterface, std::future::Pending<()>>(None, None),
    )
    .await
    .expect("client start timed out");
    assert!(
        start.is_err(),
        "a wrong password must be rejected over gRPC"
    );

    wait_for_log(
        || logs_contain("Authentication failed for '127.0.0.1' (GRPC)"),
        "gRPC authentication failure",
    )
    .await;
    abort_and_join(server_task).await;
}

/// 8a. A maximum-size (65535-byte) IPv4 packet survives WebSocket relay.
#[rstest]
#[tokio::test]
async fn max_size_packet_over_websocket(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    server_config.websocket.enabled = true;
    client_config.transport.protocols = vec![TransportProtocol::WebSocket];
    loopback(&mut client_config, &mut server_config, WS_MAX_PACKET_PORT);
    validate(&client_config, &server_config);

    let server_task =
        spawn_server::<ws_max_packet::ServerInterface>(server_config, WS_MAX_PACKET_PORT).await;
    let client = spawn_client::<ws_max_packet::ClientInterface>(client_config);

    let outcome = timeout(TEST_TIMEOUT, async {
        let client_task = client.wait_ready().await;
        let uplink = max_frame_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let received = send_and_receive(
            &ws_max_packet::QUEUE_CLIENT_RECV.0,
            &ws_max_packet::QUEUE_SERVER_SEND.1,
            uplink.clone(),
            "websocket max packet",
        )
        .await;
        assert_eq!(
            received, uplink,
            "websocket: max-size client->server packet corrupted"
        );

        let downlink = max_frame_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let received = send_and_receive(
            &ws_max_packet::QUEUE_SERVER_RECV.0,
            &ws_max_packet::QUEUE_CLIENT_SEND.1,
            downlink.clone(),
            "websocket max packet",
        )
        .await;
        assert_eq!(
            received, downlink,
            "websocket: max-size server->client packet corrupted"
        );
        client_task
    })
    .await;

    match outcome {
        Ok(client_task) => {
            client_task.abort_and_join().await;
            abort_and_join(server_task).await;
        }
        Err(_) => {
            abort_and_join(server_task).await;
            panic!("websocket max packet test timed out after {TEST_TIMEOUT:?}");
        }
    }
}

/// 8b. A maximum-size (65535-byte) IPv4 packet survives gRPC relay.
#[rstest]
#[tokio::test]
async fn max_size_packet_over_grpc(
    mut client_config: ClientConfig,
    mut server_config: ServerConfig,
) {
    server_config.grpc.enabled = true;
    client_config.transport.protocols = vec![TransportProtocol::Grpc];
    loopback(&mut client_config, &mut server_config, GRPC_MAX_PACKET_PORT);
    validate(&client_config, &server_config);

    let server_task =
        spawn_server::<grpc_max_packet::ServerInterface>(server_config, GRPC_MAX_PACKET_PORT).await;
    let client = spawn_client::<grpc_max_packet::ClientInterface>(client_config);

    let outcome = timeout(TEST_TIMEOUT, async {
        let client_task = client.wait_ready().await;
        let uplink = max_frame_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let received = send_and_receive(
            &grpc_max_packet::QUEUE_CLIENT_RECV.0,
            &grpc_max_packet::QUEUE_SERVER_SEND.1,
            uplink.clone(),
            "grpc max packet",
        )
        .await;
        assert_eq!(
            received, uplink,
            "gRPC: max-size client->server packet corrupted"
        );

        let downlink = max_frame_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let received = send_and_receive(
            &grpc_max_packet::QUEUE_SERVER_RECV.0,
            &grpc_max_packet::QUEUE_CLIENT_SEND.1,
            downlink.clone(),
            "grpc max packet",
        )
        .await;
        assert_eq!(
            received, downlink,
            "gRPC: max-size server->client packet corrupted"
        );
        client_task
    })
    .await;

    match outcome {
        Ok(client_task) => {
            client_task.abort_and_join().await;
            abort_and_join(server_task).await;
        }
        Err(_) => {
            abort_and_join(server_task).await;
            panic!("gRPC max packet test timed out after {TEST_TIMEOUT:?}");
        }
    }
}

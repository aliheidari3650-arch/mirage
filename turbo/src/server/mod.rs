//! Turbo VPN Server implementation.
//!
//! This module provides the main TurboServer that listens for TCP/TLS connections
//! and handles authenticated client connections with packet relay.

pub mod address_pool;
mod connection;
mod dispatcher;
mod handler;
mod hooks;
mod proxy_pool;
mod quic;
mod session;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;

use crate::auth::server_auth::AuthServer;
use crate::config::ObfuscationConfig;
use crate::config::{FallbackConfig, GrpcConfig, ServerConfig, WebSocketConfig};
use crate::constants::{PACKET_BUFFER_SIZE, PACKET_CHANNEL_SIZE, TLS_ALPN_PROTOCOLS};
use crate::network::interface::{Interface, InterfaceIO};
use crate::network::packet::Packet;
use crate::protocol::tls_detect::ClientHelloInfo;
use crate::transport::web_fallback::{FirstBytes, RequestHead};
use crate::transport::{grpc, web_fallback, ws};
use crate::users_file::UsersFileServerAuthenticator;
use crate::utils::tasks::abort_all;
use crate::{Result, TurboError};
use boring::ssl::{SslAcceptor, SslFiletype, SslMethod, SslVerifyMode};
use bytes::Bytes;
use dashmap::DashMap;
use futures::stream::FuturesUnordered;
use futures::StreamExt;
use std::net::IpAddr;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::signal;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info, warn};

use self::address_pool::AddressPool;
use self::dispatcher::{proxy_connection, DispatchResult, PrefixedStream, TlsDispatcher};
use self::hooks::LifecycleHooks;
use self::proxy_pool::ProxyPool;
use self::session::SessionContext;

type ConnectionQueues = Arc<DashMap<IpAddr, Sender<Bytes>>>;
/// Maps session_id to session context for connection pooling
type SessionQueues = Arc<DashMap<[u8; 8], SessionContext>>;

// The three possible server ALPN lists in wire format. Static slices are
// required by `select_next_proto`: the value it returns may borrow from the
// client's buffer, so the server list must live for `'static`.
const ALPN_WIRE_GRPC: &[u8] = b"\x02h2";
const ALPN_WIRE_WEBSOCKET: &[u8] = b"\x08http/1.1";
const ALPN_WIRE_BOTH: &[u8] = b"\x02h2\x08http/1.1";

/// Returns the server-side ALPN protocol list (wire format) for the enabled
/// advanced transports.
///
/// `h2` is offered only when gRPC is enabled; `http/1.1` only when WebSocket
/// is enabled. An empty list means the TLS endpoint answers no ALPN at all,
/// which is exactly today's plain-TCP behaviour.
fn server_alpn_wire(websocket_enabled: bool, grpc_enabled: bool) -> &'static [u8] {
    match (websocket_enabled, grpc_enabled) {
        (true, true) => ALPN_WIRE_BOTH,
        (true, false) => ALPN_WIRE_WEBSOCKET,
        (false, true) => ALPN_WIRE_GRPC,
        (false, false) => &[],
    }
}

/// Server-side configuration for the post-TLS transports and the fallback.
///
/// Present only when WebSocket and/or gRPC is enabled: without it the server
/// follows the original plain-TLS path unchanged (no ALPN answer, no request
/// head read).
#[derive(Clone)]
struct AdvancedTransports {
    websocket: WebSocketConfig,
    grpc: GrpcConfig,
    fallback: FallbackConfig,
    /// Bound for every server-side transport step (the first-bytes sniff,
    /// WS head read, WS upgrade, gRPC handshake); reused from
    /// `connection.timeout_s`.
    timeout: Duration,
}

/// Post-TLS route chosen from the bytes a client sends first.
///
/// ALPN is answered for fingerprint parity with real servers but is *not* used
/// for routing: the plain Turbo TCP client offers the same historical
/// `[h2, http/1.1]` list as a browser, so an ALPN-based decision would misroute
/// TCP whenever an operator enables WebSocket or gRPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FirstBytesRoute {
    /// HTTP/2 connection preface and gRPC enabled.
    Grpc,
    /// HTTP/1.x request line: WebSocket upgrade or the fallback page.
    Http1,
    /// Anything else: plain Turbo TCP.
    Tcp,
    /// CDN SNI connection whose first bytes are neither an HTTP/2 preface
    /// (with gRPC enabled) nor an HTTP/1.x request: serve the fallback
    /// page, never plain TCP auth.
    Fallback,
}

/// Maps the sniffed first bytes to the post-TLS route.
///
/// An undecided prefix (a read cut short by EOF or the deadline) and an HTTP/2
/// preface on a server with gRPC disabled both fall through to the plain TCP
/// path, which is exactly the pre-WS/gRPC behaviour — unless the connection
/// arrived via a CDN SNI (`via_cdn_sni`), where only WebSocket/gRPC are
/// served: every non-WS/gRPC first-bytes outcome (a Turbo auth frame, an
/// undecided prefix, an HTTP/2 preface with gRPC disabled) is the fallback
/// page. HTTP/1.x still routes to [`FirstBytesRoute::Http1`] on a CDN
/// connection, whose branch serves the fallback for anything that is not a
/// matching WebSocket upgrade.
fn first_bytes_route(kind: FirstBytes, grpc_enabled: bool, via_cdn_sni: bool) -> FirstBytesRoute {
    match kind {
        FirstBytes::Http2 if grpc_enabled => FirstBytesRoute::Grpc,
        FirstBytes::Http1 => FirstBytesRoute::Http1,
        _ if via_cdn_sni => FirstBytesRoute::Fallback,
        _ => FirstBytesRoute::Tcp,
    }
}

/// Returns true when the parsed request head is a WebSocket upgrade for the
/// configured path.
///
/// Only the checks needed to route the connection are performed here;
/// `Sec-WebSocket-Version` and the remaining upgrade requirements are
/// validated by the WebSocket adapter, which serves the fallback on mismatch.
fn is_websocket_upgrade(head: &RequestHead, expected_path: &str) -> bool {
    head.method == "GET"
        && head.path == expected_path
        && head
            .upgrade
            .as_deref()
            .is_some_and(|value| header_has_token(value, "websocket"))
        && head
            .connection
            .as_deref()
            .is_some_and(|value| header_has_token(value, "upgrade"))
}

/// Case-insensitive comma-separated header token test.
fn header_has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|candidate| candidate.trim().eq_ignore_ascii_case(token))
}

/// Maximum number of TCP connections in the pre-authentication phase at once
/// (F-01): ClientHello dispatch, TLS handshake, post-TLS transport sniff and
/// WebSocket/gRPC handshake, fallback page, and Turbo authentication.
///
/// Mirrors the concurrent-proxy cap ([`proxy_pool::MAX_CONCURRENT_PROXY`]).
/// A slot is taken (non-blocking) when the listener accepts a socket; once
/// the cap is reached the new socket is closed immediately — fail closed,
/// never queued, so an unauthenticated flood cannot exhaust file descriptors
/// or BoringSSL handshake state. The slot is released as soon as the
/// connection is handed to the proxy pool (which has its own cap),
/// authenticates, or closes; established VPN sessions never hold one. Each
/// pre-auth step is also time-bounded, so a stalled peer frees its slot
/// within a few seconds.
const MAX_CONCURRENT_PRE_AUTH: usize = proxy_pool::MAX_CONCURRENT_PROXY;

/// `connection.timeout_s` as a Duration, clamped by the shared config helper
/// (a no-op for configs loaded via `from_path`, which are already clamped).
fn clamped_connection_timeout(timeout_s: u64) -> Duration {
    Duration::from_secs(crate::config::clamp_connection_timeout_s(timeout_s))
}

/// Deadline for the server's pre-auth TLS handshake: `connection.timeout_s`
/// or 10 s, whichever is smaller (never 0) — the same bound as the
/// dispatcher's ClientHello deadline.
fn pre_auth_handshake_timeout(config: &ServerConfig) -> Duration {
    Duration::from_secs(config.connection.timeout_s.clamp(1, 10))
}

/// Returns the remaining duration until `deadline` (capped by `step_cap`),
/// or `None` once the overall pre-auth deadline has already elapsed.
fn remaining_pre_auth(deadline: tokio::time::Instant, step_cap: Duration) -> Option<Duration> {
    let rem = deadline.checked_duration_since(tokio::time::Instant::now())?;
    if rem.is_zero() {
        None
    } else {
        Some(rem.min(step_cap))
    }
}

/// Runs the server side of the TLS handshake under `handshake_timeout`.
///
/// Returns `None` (the stream is dropped, closing the socket) when the
/// handshake fails or does not complete in time: an unauthenticated peer
/// that stops after the server's first flight cannot pin the task (F-01).
async fn accept_tls_with_timeout<S>(
    acceptor: &SslAcceptor,
    stream: S,
    handshake_timeout: Duration,
    remote_addr: SocketAddr,
) -> Option<tokio_boring::SslStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match tokio::time::timeout(handshake_timeout, tokio_boring::accept(acceptor, stream)).await {
        Ok(Ok(stream)) => Some(stream),
        Ok(Err(e)) => {
            warn!("TLS handshake failed: {e}");
            None
        }
        Err(_) => {
            debug!(
                "TLS handshake from {} did not complete within {} ms; closing",
                remote_addr.ip(),
                handshake_timeout.as_millis()
            );
            None
        }
    }
}

/// Represents a Turbo server encapsulating connections and TUN interface IO.
pub struct TurboServer {
    config: ServerConfig,
    connection_queues: ConnectionQueues,
    session_queues: SessionQueues,
    address_pool: Arc<AddressPool>,
    /// Pre-auth connection cap; [`MAX_CONCURRENT_PRE_AUTH`] outside tests.
    max_pre_auth: usize,
}

/// Resolves on Ctrl-C or (unix) SIGTERM, so `docker stop` / systemd run the
/// same teardown path as an interactive interrupt.
struct ShutdownSignal {
    #[cfg(unix)]
    sigterm: signal::unix::Signal,
}

impl ShutdownSignal {
    fn install() -> Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            sigterm: signal::unix::signal(signal::unix::SignalKind::terminate()).map_err(|e| {
                TurboError::system(format!("failed to install SIGTERM handler: {e}"))
            })?,
        })
    }

    #[cfg(unix)]
    async fn wait(&mut self) {
        tokio::select! {
            _ = signal::ctrl_c() => {}
            _ = self.sigterm.recv() => {}
        }
    }

    #[cfg(not(unix))]
    async fn wait(&mut self) {
        let _ = signal::ctrl_c().await;
    }
}

impl TurboServer {
    /// Creates a new instance of the Turbo server.
    pub fn new(config: ServerConfig) -> Result<Self> {
        let address_pool = AddressPool::new(config.primary_network(), config.secondary_network());

        Ok(Self {
            config,
            connection_queues: Arc::new(DashMap::new()),
            session_queues: Arc::new(DashMap::new()),
            address_pool: Arc::new(address_pool),
            max_pre_auth: MAX_CONCURRENT_PRE_AUTH,
        })
    }

    /// Starts the server and listens for incoming connections.
    pub async fn run<I: InterfaceIO>(&self) -> Result<()> {
        // Either family may be primary (Stage C). The TUN device receives the
        // configured primary and the opposite-family secondary; gateways are
        // assigned by family inside `Interface::create`.
        let primary_network = self.config.primary_network();
        let secondary_network = self.config.secondary_network();
        let interface: Interface<I> = Interface::create(
            primary_network,
            secondary_network,
            self.config.connection.mtu,
            Some(primary_network.network()),
            secondary_network.map(|n| n.network()),
            self.config.interface_name.clone(),
            None,
            None,
        )?;
        let interface = Arc::new(interface);

        // Run PostUp hooks (WireGuard-style lifecycle scripts) on a blocking
        // thread so hook execution never stalls Tokio async workers. Fail closed
        // (empty name -> hooks skipped) if the interface name cannot be queried.
        let iface_name = interface.name().unwrap_or_default();
        if iface_name.is_empty()
            && (!self.config.post_up.is_empty() || !self.config.post_down.is_empty())
        {
            tracing::error!(
                "Could not determine TUN interface name; refusing to execute PostUp/PostDown hooks"
            );
        }
        let post_up = self.config.post_up.clone();
        let post_down = self.config.post_down.clone();
        #[allow(unused_variables)]
        let _hooks = tokio::task::spawn_blocking(move || {
            LifecycleHooks::run_post_up(iface_name, &post_up, post_down)
        })
        .await
        .map_err(|e| TurboError::system(format!("Lifecycle PostUp hook task failed: {e}")))?;

        let authenticator = Box::new(UsersFileServerAuthenticator::new(
            &self.config.authentication,
            self.address_pool.clone(),
        )?);
        let auth_server = Arc::new(AuthServer::new(
            authenticator,
            self.config.primary_network(),
            self.config.secondary_network(),
            clamped_connection_timeout(self.config.connection.timeout_s),
            // Encrypt & authenticate auth handshake + exchange fresh per-connection
            // nonces when inner encryption is enabled.
            self.config.obfuscation.inner_encryption,
            self.config.camouflage.inner_key.clone(),
        ));

        let (sender, receiver) = channel(PACKET_CHANNEL_SIZE);

        let mut tasks = FuturesUnordered::new();

        tasks.extend([
            tokio::spawn(Self::process_outbound_traffic(
                interface.clone(),
                self.connection_queues.clone(),
            )),
            tokio::spawn(Self::process_inbound_traffic(
                self.connection_queues.clone(),
                interface,
                receiver,
                self.config.isolate_clients,
                primary_network,
                secondary_network,
            )),
        ]);

        if self.config.quic_enabled {
            tasks.push(tokio::spawn(quic::run_quic_listener(
                self.config.clone(),
                auth_server.clone(),
                sender.clone(),
                self.connection_queues.clone(),
                self.session_queues.clone(),
                self.address_pool.clone(),
            )));
        }

        let handler_task = self.handle_connections(auth_server, sender);

        let result = tokio::select! {
            handler_task_result = handler_task => handler_task_result,
            Some(task_result) = tasks.next() => task_result?,
        };

        let _ = abort_all(tasks).await;

        result
    }

    /// Handles incoming TCP/TLS connections.
    async fn handle_connections(
        &self,
        auth_server: Arc<AuthServer>,
        ingress_queue: Sender<Packet>,
    ) -> Result<()> {
        // Create TLS acceptor with BoringSSL
        let acceptor = self.create_tls_acceptor()?;

        // Bind TCP listener honoring `reuse_socket`
        let bind_addr = SocketAddr::new(self.config.bind_address, self.config.bind_port);
        let domain = match bind_addr {
            SocketAddr::V4(_) => socket2::Domain::IPV4,
            SocketAddr::V6(_) => socket2::Domain::IPV6,
        };
        let sock =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        sock.set_reuse_address(self.config.reuse_socket)?;
        sock.set_nonblocking(true)?;
        sock.bind(&bind_addr.into())?;
        sock.listen(1024)?;
        let std_listener: std::net::TcpListener = sock.into();
        let listener = TcpListener::from_std(std_listener)?;

        info!("Starting TLS server on: {}", bind_addr);

        self.serve_tcp(listener, acceptor, auth_server, ingress_queue)
            .await
    }

    /// Runs the TCP/TLS accept loop on an already bound listener.
    async fn serve_tcp(
        &self,
        listener: TcpListener,
        acceptor: SslAcceptor,
        auth_server: Arc<AuthServer>,
        ingress_queue: Sender<Packet>,
    ) -> Result<()> {
        let acceptor = Arc::new(acceptor);

        // Dispatch traffic (Camouflage / Standard / Proxy).
        // Built ONCE before the accept loop so the camouflage replay cache
        // is shared across all connections.
        let dispatcher = Arc::new(TlsDispatcher::new(&self.config));

        // Shared proxy pool (DNS cache + warm connections to the
        // camouflage target), created ONCE for all probe connections.
        // In turbo mode the first probe never waits for DNS: the target
        // is resolved here, before the accept loop starts.
        let proxy_pool = if self.config.camouflage.is_turbo() {
            Some(ProxyPool::new(&self.config.camouflage.target_sni).await)
        } else {
            None
        };

        // Advanced transports are configured once; `None` keeps the original
        // plain-TLS path byte-for-byte (no ALPN answer, no head read).
        let advanced_transports = if self.config.websocket.enabled || self.config.grpc.enabled {
            Some(Arc::new(AdvancedTransports {
                websocket: self.config.websocket.clone(),
                grpc: self.config.grpc.clone(),
                fallback: self.config.fallback.clone(),
                timeout: clamped_connection_timeout(self.config.connection.timeout_s),
            }))
        } else {
            None
        };

        // Every pre-auth TLS handshake shares the dispatcher's deadline.
        let handshake_timeout = pre_auth_handshake_timeout(&self.config);

        // Global pre-auth slots (F-01), shared by every accepted socket.
        let pre_auth_slots = Arc::new(Semaphore::new(self.max_pre_auth));

        let mut connection_tasks = FuturesUnordered::new();

        let mut shutdown = ShutdownSignal::install()?;
        loop {
            tokio::select! {
                // New TCP connections
                accept_result = listener.accept() => {
                    let (tcp_stream, remote_addr) = match accept_result {
                        Ok(conn) => conn,
                        Err(e) => {
                            warn!("Failed to accept TCP connection: {e}");
                            continue;
                        }
                    };

                    debug!("Received incoming connection from '{}'", remote_addr.ip());

                    // Fail closed at the pre-auth cap: close the socket
                    // now instead of queueing it (F-01).
                    let Ok(pre_auth_permit) = pre_auth_slots.clone().try_acquire_owned() else {
                        debug!(
                            "Pre-auth connection cap of {} reached; closing connection from '{}'",
                            self.max_pre_auth,
                            remote_addr.ip()
                        );
                        drop(tcp_stream);
                        continue;
                    };

                    // Apply TCP optimizations (best-effort, logged on failure)
                    crate::transport::tcp::apply_all_optimizations(
                        &tcp_stream,
                        self.config.connection.tcp_nodelay,
                    );

                    // Dispatch logic needs to be robust against probing
                    // We dispatch in a separate spawn to not block the acceptor loop
                    // while waiting for peek bytes.
                    let dispatcher = dispatcher.clone();
                    let auth_server = auth_server.clone();
                    let ingress_queue = ingress_queue.clone();
                    let connection_queues = self.connection_queues.clone();
                    let session_queues = self.session_queues.clone();
                    let address_pool = self.address_pool.clone();
                    let acceptor = acceptor.clone();
                    let obfuscation = self.config.obfuscation.clone();
                    let inner_key = self.config.camouflage.inner_key.clone();
                    let proxy_pool = proxy_pool.clone();
                    let advanced_transports = advanced_transports.clone();
                    let fallback_config = self.config.fallback.clone();

                    connection_tasks.push(tokio::spawn(async move {
                        // Single overall pre-auth deadline from accept through TLS,
                        // optional WS/gRPC handshake, and fallback so chained steps
                        // cannot multiply timeouts (Slowloris protection).
                        let pre_auth_budget = handshake_timeout
                            .saturating_add(auth_server.authentication_deadline())
                            .min(Duration::from_secs(45));
                        let pre_auth_deadline = tokio::time::Instant::now() + pre_auth_budget;

                        match dispatcher.dispatch(tcp_stream).await {
                            Ok(DispatchResult::Accept(stream, hello, via_cdn_sni))
                            | Ok(DispatchResult::Fallback(stream, hello, via_cdn_sni)) => {
                                let Some(tls_timeout) =
                                    remaining_pre_auth(pre_auth_deadline, handshake_timeout)
                                else {
                                    debug!(
                                        "Pre-auth deadline expired before TLS handshake for {}",
                                        remote_addr.ip()
                                    );
                                    return Ok(());
                                };
                                // Proceed with VPN Handshake, bounded by
                                // the pre-auth deadline (F-01).
                                let Some(tls_stream) = accept_tls_with_timeout(
                                    &acceptor,
                                    stream,
                                    tls_timeout,
                                    remote_addr,
                                )
                                .await
                                else {
                                    return Ok(());
                                };

                                // The server answers ALPN (design 7.1) for parity
                                // with real servers; the negotiated value is
                                // passed along for diagnostics only, because
                                // the first bytes after TLS decide the
                                // transport (a plain TCP client offers the same
                                // historical ALPN list as a browser). The
                                // offered list from the ClientHello is kept for
                                // the same diagnostic purpose.
                                let selected_alpn = tls_stream
                                    .ssl()
                                    .selected_alpn_protocol()
                                    .map(|protocol| protocol.to_vec());

                                match advanced_transports {
                                    Some(transports) => Self::handle_transport_connection(
                                        tls_stream,
                                        selected_alpn,
                                        hello.as_ref(),
                                        via_cdn_sni,
                                        remote_addr,
                                        transports.as_ref(),
                                        auth_server,
                                        ingress_queue,
                                        connection_queues,
                                        session_queues,
                                        address_pool,
                                        obfuscation.clone(),
                                        inner_key,
                                        Some(pre_auth_permit),
                                        pre_auth_deadline,
                                    )
                                    .await,
                                    None => {
                                        if via_cdn_sni {
                                            // Defence in depth (the
                                            // dispatcher only flags CDN
                                            // connections when a transport
                                            // is enabled, so this is
                                            // unreachable today): a CDN SNI
                                            // must never reach plain TCP
                                            // auth without the sniff branch.
                                            if let Some(fb_timeout) = remaining_pre_auth(
                                                pre_auth_deadline,
                                                handshake_timeout,
                                            ) {
                                                let mut tls_stream = tls_stream;
                                                let _ = web_fallback::serve_fallback(
                                                    &mut tls_stream,
                                                    &fallback_config,
                                                    fb_timeout,
                                                )
                                                .await;
                                            }
                                            return Ok(());
                                        }
                                        Self::handle_client(
                                            tls_stream,
                                            remote_addr,
                                            "TLS",
                                            auth_server,
                                            ingress_queue,
                                            connection_queues,
                                            session_queues,
                                            address_pool,
                                            obfuscation.clone(),
                                            inner_key,
                                            Some(pre_auth_permit),
                                        )
                                        .await
                                    }
                                }
                            }
                            Ok(DispatchResult::Proxy(stream, target)) => {
                                // The proxy pool enforces its own cap and
                                // deadlines; free the pre-auth slot.
                                drop(pre_auth_permit);
                                // Proxy to real target via the shared pool
                                // (no DNS, no unbounded connect on the
                                // probe path).
                                debug!("Proxying connection from {} to {}", remote_addr, target);
                                match proxy_pool.as_ref() {
                                    Some(pool) => {
                                        if let Err(e) = proxy_connection(stream, pool).await {
                                            warn!("Proxy error: {}", e);
                                        }
                                    }
                                    None => {
                                        // Unreachable: Proxy is only
                                        // produced in turbo mode, where the
                                        // pool exists. Close to be safe.
                                        debug!(
                                            "Proxy result without a proxy pool; closing connection"
                                        );
                                    }
                                }
                                Ok(())
                            }
                            Err(e) => {
                                warn!("Dispatch error for {}: {}", remote_addr, e);
                                Ok(())
                            }
                        }
                    }));
                }

                // Connection tasks completion
                Some(result) = connection_tasks.next() => {
                    if let Err(e) = result {
                        warn!("Connection task failed: {e}");
                    }
                }

                // Shutdown signal
                _ = shutdown.wait() => {
                    info!("Received shutdown signal, shutting down");
                    let _ = abort_all(connection_tasks).await;
                    return Ok(());
                }
            }
        }
    }

    /// Routes a TLS-terminated connection by the first bytes the client sends
    /// after the TLS handshake.
    ///
    /// ALPN is still answered for fingerprint parity with real servers and
    /// logged here for diagnostics, but it is not used to reject connections:
    /// the plain Turbo TCP client offers the same historical `[h2, http/1.1]`
    /// list as a browser, so an ALPN-based decision would misroute TCP
    /// whenever an operator enables WebSocket or gRPC.
    ///
    /// The sniffed bytes are kept as a replay prefix, so no handshake or auth
    /// reader ever loses data:
    /// * complete HTTP/2 connection preface with gRPC enabled -> gRPC
    ///   handshake over a prefix-replaying stream;
    /// * start of an HTTP/1.x request line -> HTTP request head, then the
    ///   WebSocket handshake when it is a valid upgrade for the configured
    ///   path, otherwise the static fallback page (a server with WebSocket
    ///   disabled serves the fallback page for HTTP requests);
    /// * anything else (a Turbo auth frame, an unknown protocol, or a prefix
    ///   cut short by EOF/timeout) -> the plain TCP path with label `"TLS"`,
    ///   exactly as when neither advanced transport is enabled.
    ///
    /// Connections that arrived via a CDN SNI (`via_cdn_sni`, threaded from
    /// the dispatcher) are restricted further: only a matching WebSocket
    /// upgrade (WebSocket enabled) or a full HTTP/2 preface (gRPC enabled)
    /// proceeds; everything else — Turbo auth frames, EOF, timeouts and
    /// non-matching HTTP included — gets the fallback page and never
    /// reaches plain TCP auth.
    #[allow(clippy::too_many_arguments)]
    async fn handle_transport_connection<S>(
        mut tls_stream: S,
        selected_alpn: Option<Vec<u8>>,
        hello: Option<&ClientHelloInfo>,
        via_cdn_sni: bool,
        remote_addr: SocketAddr,
        transports: &AdvancedTransports,
        auth_server: Arc<AuthServer>,
        ingress_queue: Sender<Packet>,
        connection_queues: ConnectionQueues,
        session_queues: SessionQueues,
        address_pool: Arc<AddressPool>,
        obfuscation: ObfuscationConfig,
        inner_key: Option<String>,
        pre_auth_permit: Option<OwnedSemaphorePermit>,
        pre_auth_deadline: tokio::time::Instant,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if let Some(alpn) = selected_alpn.as_deref() {
            debug!(
                "ALPN {:?} negotiated with {} (first bytes decide the transport)",
                String::from_utf8_lossy(alpn),
                remote_addr.ip()
            );
        } else if let Some(offered) = hello.and_then(|info| info.alpn.as_ref()) {
            debug!(
                "No ALPN selected for {} (offered: {:?})",
                remote_addr.ip(),
                offered
            );
        }

        let Some(first_bytes_timeout) = remaining_pre_auth(pre_auth_deadline, transports.timeout)
        else {
            debug!(
                "Pre-auth deadline expired before reading first bytes from {}",
                remote_addr.ip()
            );
            return Ok(());
        };

        let prefix =
            match web_fallback::read_first_bytes(&mut tls_stream, first_bytes_timeout).await {
                Ok(prefix) => prefix,
                Err(e) => {
                    debug!("Reading first bytes from {} failed: {e}", remote_addr.ip());
                    if via_cdn_sni {
                        if let Some(fb_timeout) =
                            remaining_pre_auth(pre_auth_deadline, transports.timeout)
                        {
                            let _ = web_fallback::serve_fallback(
                                &mut tls_stream,
                                &transports.fallback,
                                fb_timeout,
                            )
                            .await;
                        }
                    }
                    return Ok(());
                }
            };

        match first_bytes_route(
            web_fallback::classify_first_bytes(&prefix),
            transports.grpc.enabled,
            via_cdn_sni,
        ) {
            FirstBytesRoute::Grpc => {
                let Some(grpc_timeout) = remaining_pre_auth(pre_auth_deadline, transports.timeout)
                else {
                    debug!(
                        "Pre-auth deadline expired before gRPC handshake for {}",
                        remote_addr.ip()
                    );
                    return Ok(());
                };
                let replay = PrefixedStream::new(prefix, tls_stream);
                match grpc::server_handshake_with_timeout(
                    replay,
                    &transports.grpc.path,
                    transports.fallback.status,
                    grpc_timeout,
                )
                .await
                {
                    Ok(stream) => {
                        Self::handle_client(
                            stream,
                            remote_addr,
                            "GRPC",
                            auth_server,
                            ingress_queue,
                            connection_queues,
                            session_queues,
                            address_pool,
                            obfuscation,
                            inner_key,
                            pre_auth_permit,
                        )
                        .await
                    }
                    Err(e) => {
                        // A non-matching h2 request already received its own
                        // (h2) error response; nothing else to send here.
                        debug!("gRPC handshake from {} rejected: {e}", remote_addr.ip());
                        Ok(())
                    }
                }
            }
            FirstBytesRoute::Http1 => {
                if !transports.websocket.enabled {
                    debug!(
                        "HTTP request from {} but WebSocket is disabled; serving fallback",
                        remote_addr.ip()
                    );
                    if let Some(fb_timeout) =
                        remaining_pre_auth(pre_auth_deadline, transports.timeout)
                    {
                        let mut replay = PrefixedStream::new(prefix, tls_stream);
                        let _ = web_fallback::serve_fallback(
                            &mut replay,
                            &transports.fallback,
                            fb_timeout,
                        )
                        .await;
                    }
                    return Ok(());
                }

                let Some(head_timeout) = remaining_pre_auth(pre_auth_deadline, transports.timeout)
                else {
                    debug!(
                        "Pre-auth deadline expired before HTTP head read for {}",
                        remote_addr.ip()
                    );
                    return Ok(());
                };

                let mut replay = PrefixedStream::new(prefix, tls_stream);
                let (mut request_prefix, head) =
                    match web_fallback::read_request_head(&mut replay, head_timeout).await {
                        Ok(parsed) => parsed,
                        Err(e) => {
                            debug!(
                                "HTTP request head from {} unavailable: {e}",
                                remote_addr.ip()
                            );
                            if let Some(fb_timeout) =
                                remaining_pre_auth(pre_auth_deadline, transports.timeout)
                            {
                                let _ = web_fallback::serve_fallback(
                                    &mut replay,
                                    &transports.fallback,
                                    fb_timeout,
                                )
                                .await;
                            }
                            return Ok(());
                        }
                    };

                if !is_websocket_upgrade(&head, &transports.websocket.path) {
                    debug!(
                        "Non-WebSocket HTTP/1.1 request ({:?} {:?}) from {}; serving fallback",
                        head.method,
                        head.path,
                        remote_addr.ip()
                    );
                    if let Some(fb_timeout) =
                        remaining_pre_auth(pre_auth_deadline, transports.timeout)
                    {
                        let _ = web_fallback::serve_fallback(
                            &mut replay,
                            &transports.fallback,
                            fb_timeout,
                        )
                        .await;
                    }
                    return Ok(());
                }

                let Some(ws_timeout) = remaining_pre_auth(pre_auth_deadline, transports.timeout)
                else {
                    debug!(
                        "Pre-auth deadline expired before WebSocket handshake for {}",
                        remote_addr.ip()
                    );
                    return Ok(());
                };

                // `read_request_head` consumed the replay prefix plus any
                // further bytes from the socket; the WebSocket handshake
                // replays the whole consumed prefix on the raw stream. It
                // stops as soon as the head terminator is seen, which can
                // leave the tail of an over-long sniff prefix (post-head,
                // e.g. pipelined frame bytes) still unread in the replay
                // cursor: append that remainder so no byte is lost when
                // the wrapper is unwrapped.
                request_prefix.extend_from_slice(replay.remaining_prefix());
                let tls_stream = replay.into_inner();
                match ws::server_handshake_with_timeout(
                    tls_stream,
                    &request_prefix,
                    &transports.websocket.path,
                    transports.websocket.host.as_deref(),
                    &transports.fallback,
                    ws_timeout,
                )
                .await
                {
                    Ok(stream) => {
                        Self::handle_client(
                            stream,
                            remote_addr,
                            "WS",
                            auth_server,
                            ingress_queue,
                            connection_queues,
                            session_queues,
                            address_pool,
                            obfuscation,
                            inner_key,
                            pre_auth_permit,
                        )
                        .await
                    }
                    Err(ws::WsServerError::FallbackSent) => {
                        debug!(
                            "WebSocket handshake from {} did not match; fallback served",
                            remote_addr.ip()
                        );
                        Ok(())
                    }
                    Err(ws::WsServerError::Rejected(reason)) => {
                        debug!(
                            "WebSocket handshake from {} rejected: {reason:?}",
                            remote_addr.ip()
                        );
                        Ok(())
                    }
                }
            }
            FirstBytesRoute::Fallback => {
                // CDN SNI connection whose first bytes are none of the
                // served transports (a Turbo auth frame, an undecided
                // prefix cut short by EOF/timeout, or an HTTP/2 preface
                // with gRPC disabled): the fallback page, and never plain
                // TCP auth — the whole point of the CDN flag.
                debug!(
                    "Non-WS/gRPC first bytes on CDN connection from {}; serving fallback",
                    remote_addr.ip()
                );
                if let Some(fb_timeout) = remaining_pre_auth(pre_auth_deadline, transports.timeout)
                {
                    let mut replay = PrefixedStream::new(prefix, tls_stream);
                    let _ =
                        web_fallback::serve_fallback(&mut replay, &transports.fallback, fb_timeout)
                            .await;
                }
                Ok(())
            }
            FirstBytesRoute::Tcp => {
                // Replay the sniffed bytes so Turbo auth sees exactly what
                // the client sent; an unauthenticated sender gets today's TCP
                // behaviour (auth failure, close).
                let replay = PrefixedStream::new(prefix, tls_stream);
                Self::handle_client(
                    replay,
                    remote_addr,
                    "TLS",
                    auth_server,
                    ingress_queue,
                    connection_queues,
                    session_queues,
                    address_pool,
                    obfuscation,
                    inner_key,
                    pre_auth_permit,
                )
                .await
            }
        }
    }

    /// Handles a single client connection: auth + packet relay.
    #[allow(clippy::too_many_arguments)]
    async fn handle_client<S>(
        stream: S,
        remote_addr: SocketAddr,
        protocol_label: &'static str,
        auth_server: Arc<AuthServer>,
        ingress_queue: Sender<Packet>,
        connection_queues: ConnectionQueues,
        session_queues: SessionQueues,
        address_pool: Arc<AddressPool>,
        obfuscation: ObfuscationConfig,
        inner_key: Option<String>,
        pre_auth_permit: Option<OwnedSemaphorePermit>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        handler::handle_authenticated_stream(
            stream,
            remote_addr,
            protocol_label,
            auth_server,
            ingress_queue,
            connection_queues,
            session_queues,
            address_pool,
            obfuscation,
            inner_key,
            pre_auth_permit.map(handler::PreAuthPermit::single),
            None,
        )
        .await
    }

    /// Creates a TLS acceptor with BoringSSL.
    fn create_tls_acceptor(&self) -> Result<SslAcceptor> {
        let mut acceptor_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
            .map_err(|e| TurboError::system(format!("Failed to create SSL acceptor: {e}")))?;

        // Load certificate chain (including intermediate certificates)
        // IMPORTANT: Use set_certificate_chain_file instead of set_certificate_file
        // to load the complete chain (server cert + intermediate certs)
        acceptor_builder
            .set_certificate_chain_file(&self.config.certificate_file)
            .map_err(|e| TurboError::system(format!("Failed to load certificate chain: {e}")))?;

        // Load private key
        acceptor_builder
            .set_private_key_file(&self.config.certificate_key_file, SslFiletype::PEM)
            .map_err(|e| TurboError::system(format!("Failed to load private key: {e}")))?;

        // Set ALPN protocols (Chrome order). On a server this only configures
        // the client-side offer list; answering ALPN is done by the select
        // callback in `apply_server_alpn`.
        let alpn_protocols: Vec<u8> = TLS_ALPN_PROTOCOLS
            .iter()
            .flat_map(|p| {
                let mut v = vec![p.len() as u8];
                v.extend_from_slice(p);
                v
            })
            .collect();
        acceptor_builder
            .set_alpn_protos(&alpn_protocols)
            .map_err(|e| TurboError::system(format!("Failed to set ALPN: {e}")))?;

        Self::apply_server_alpn(
            &mut acceptor_builder,
            self.config.websocket.enabled,
            self.config.grpc.enabled,
        );

        // Don't require client certificates
        acceptor_builder.set_verify(SslVerifyMode::NONE);

        Ok(acceptor_builder.build())
    }

    /// Installs the server-side ALPN selection callback (design 7.1).
    ///
    /// Real web servers answer the ALPN extension in EncryptedExtensions; a
    /// server that never answers makes a Turbo endpoint distinguishable from
    /// the site it impersonates. The callback is installed only when an
    /// advanced transport is enabled: with WebSocket and gRPC both disabled
    /// the handshake stays exactly as before (no ALPN answered), so plain
    /// Turbo TCP is unaffected.
    ///
    /// `select_next_proto` ignores unknown client entries, so a camouflage
    /// client offering `[<transport alpn>, <short_id>]` still negotiates the
    /// intended protocol and the dispatcher's token gate keeps working.
    fn apply_server_alpn(
        acceptor_builder: &mut boring::ssl::SslAcceptorBuilder,
        websocket_enabled: bool,
        grpc_enabled: bool,
    ) {
        let wire = server_alpn_wire(websocket_enabled, grpc_enabled);
        if wire.is_empty() {
            return;
        }
        acceptor_builder.set_alpn_select_callback(move |_ssl, client| {
            boring::ssl::select_next_proto(wire, client).ok_or(boring::ssl::AlpnError::NOACK)
        });
    }

    /// Reads from TUN interface and routes to appropriate client connections.
    async fn process_outbound_traffic(
        interface: Arc<Interface<impl InterfaceIO>>,
        connection_queues: ConnectionQueues,
    ) -> Result<()> {
        debug!("Started tunnel outbound traffic task (interface -> connection queue)");

        loop {
            // OPTIMIZATION: Batch read from TUN interface
            let packets = interface.read_packets().await?;

            for packet in packets {
                let dest_addr = match packet.destination() {
                    Ok(addr) => addr,
                    Err(e) => {
                        warn!("Received packet with malformed header structure: {e}");
                        continue;
                    }
                };

                debug!("Destination address for packet: {dest_addr}");

                let connection_queue = match connection_queues.get(&dest_addr) {
                    Some(connection_queue) => connection_queue,
                    None => continue,
                };

                // Non-blocking send: if one client's channel is full, drop the packet
                // rather than blocking the TUN reader for ALL clients.
                if let Err(e) = connection_queue.try_send(packet.into()) {
                    match e {
                        tokio::sync::mpsc::error::TrySendError::Full(_) => {
                            debug!("Channel full for client {dest_addr}, dropping packet");
                        }
                        tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                            debug!("Channel closed for client {dest_addr}, removing from queue");
                            drop(connection_queue);
                            connection_queues.remove_if(&dest_addr, |_, tx| tx.is_closed());
                        }
                    }
                }
            }
        }
    }

    /// Receives packets from client connections and writes to TUN interface.
    async fn process_inbound_traffic(
        connection_queues: ConnectionQueues,
        interface: Arc<Interface<impl InterfaceIO>>,
        ingress_queue: Receiver<Packet>,
        isolate_clients: bool,
        primary_network: IpNet,
        secondary_network: Option<IpNet>,
    ) -> Result<()> {
        debug!("Started tunnel inbound traffic task (tunnel queue -> interface)");

        if isolate_clients {
            relay_isolated(
                connection_queues,
                interface,
                ingress_queue,
                primary_network,
                secondary_network,
            )
            .await
        } else {
            relay_unisolated(connection_queues, interface, ingress_queue).await
        }
    }
}

#[inline]
fn is_isolated_destination(
    dest_addr: IpAddr,
    connection_queues: &ConnectionQueues,
    primary_network: IpNet,
    secondary_network: Option<IpNet>,
) -> bool {
    if dest_addr.is_multicast() {
        return true;
    }
    if let IpAddr::V4(v4) = dest_addr {
        if v4.is_broadcast() {
            return true;
        }
    }
    if connection_queues.contains_key(&dest_addr) {
        return true;
    }
    // Allow packets addressed directly to the VPN server's own tunnel gateway IP(s),
    // but block all other addresses inside the tunnel subnet(s) (active/inactive
    // client IPs, network ID, subnet broadcast).
    if primary_network.contains(&dest_addr) && dest_addr != primary_network.addr() {
        return true;
    }
    if let Some(sec) = secondary_network {
        if sec.contains(&dest_addr) && dest_addr != sec.addr() {
            return true;
        }
    }
    false
}

#[inline]
async fn relay_isolated(
    connection_queues: ConnectionQueues,
    interface: Arc<Interface<impl InterfaceIO>>,
    mut ingress_queue: Receiver<Packet>,
    primary_network: IpNet,
    secondary_network: Option<IpNet>,
) -> Result<()> {
    loop {
        let mut packets = Vec::with_capacity(PACKET_BUFFER_SIZE);
        let received = ingress_queue
            .recv_many(&mut packets, PACKET_BUFFER_SIZE)
            .await;
        if received == 0 {
            return Ok(());
        }

        let filtered_packets = packets
            .into_iter()
            .filter(|packet| {
                let dest_addr = match packet.destination() {
                    Ok(addr) => addr,
                    Err(e) => {
                        warn!("Received packet with malformed header structure: {e}");
                        return false;
                    }
                };
                !is_isolated_destination(
                    dest_addr,
                    &connection_queues,
                    primary_network,
                    secondary_network,
                )
            })
            .collect::<Vec<_>>();

        if !filtered_packets.is_empty() {
            interface.write_packets(filtered_packets).await?;
        }
    }
}

#[inline]
async fn relay_unisolated(
    connection_queues: ConnectionQueues,
    interface: Arc<Interface<impl InterfaceIO>>,
    mut ingress_queue: Receiver<Packet>,
) -> Result<()> {
    loop {
        let mut packets = Vec::with_capacity(PACKET_BUFFER_SIZE);

        let received = ingress_queue
            .recv_many(&mut packets, PACKET_BUFFER_SIZE)
            .await;
        if received == 0 {
            return Ok(());
        }

        for packet in packets {
            let dest_addr = match packet.destination() {
                Ok(addr) => addr,
                Err(e) => {
                    warn!("Received packet with malformed header structure: {e}");
                    continue;
                }
            };

            match connection_queues.get(&dest_addr) {
                // Send the packet to the appropriate TLS connection (non-blocking)
                Some(connection_queue) => {
                    if let Err(e) = connection_queue.try_send(packet.into()) {
                        match e {
                            tokio::sync::mpsc::error::TrySendError::Full(_) => {
                                debug!("Channel full for relay to {dest_addr}, dropping packet");
                            }
                            tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                                debug!("Channel closed for relay to {dest_addr}");
                                drop(connection_queue);
                                connection_queues.remove_if(&dest_addr, |_, tx| tx.is_closed());
                            }
                        }
                    }
                }
                // Send the packet to the TUN interface
                None => interface.write_packet(packet).await?,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_timeout_is_clamped() {
        assert_eq!(clamped_connection_timeout(0), Duration::from_secs(1));
        assert_eq!(clamped_connection_timeout(30), Duration::from_secs(30));
        assert_eq!(
            clamped_connection_timeout(u64::MAX),
            Duration::from_secs(crate::config::MAX_CONNECTION_TIMEOUT_S)
        );
    }
    use boring::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const CERT: &[u8] = include_bytes!("../../tests/fixtures/server_cert.pem");
    const KEY: &[u8] = include_bytes!("../../tests/fixtures/server_key.pem");

    fn test_acceptor(websocket_enabled: bool, grpc_enabled: bool) -> SslAcceptor {
        let cert = boring::x509::X509::from_pem(CERT).expect("test certificate");
        let key = boring::pkey::PKey::private_key_from_pem(KEY).expect("test key");
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
            .expect("acceptor builder");
        builder.set_certificate(&cert).expect("set certificate");
        builder.set_private_key(&key).expect("set private key");
        TurboServer::apply_server_alpn(&mut builder, websocket_enabled, grpc_enabled);
        builder.build()
    }

    fn alpn_wire(protocols: &[&[u8]]) -> Vec<u8> {
        let mut wire = Vec::new();
        for protocol in protocols {
            wire.push(protocol.len() as u8);
            wire.extend_from_slice(protocol);
        }
        wire
    }

    fn client_tls_config(offered: &[&[u8]]) -> boring::ssl::ConnectConfiguration {
        let mut connector =
            SslConnector::builder(SslMethod::tls_client()).expect("connector builder");
        connector.set_verify(SslVerifyMode::NONE);
        connector
            .set_alpn_protos(&alpn_wire(offered))
            .expect("client ALPN list");
        let mut config = connector.build().configure().expect("client config");
        config.set_verify_hostname(false);
        config
    }

    /// Runs a TLS handshake over an in-memory duplex stream and returns the
    /// ALPN selected by the client and by the server.
    async fn handshake_alpn(
        websocket_enabled: bool,
        grpc_enabled: bool,
        offered: &[&[u8]],
    ) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = test_acceptor(websocket_enabled, grpc_enabled);

        let server = tokio::spawn(async move {
            let mut stream = tokio_boring::accept(&acceptor, server_io)
                .await
                .expect("server TLS handshake");
            let selected = stream
                .ssl()
                .selected_alpn_protocol()
                .map(|protocol| protocol.to_vec());
            // Keep the connection open until the client closes so both sides
            // observe the same completed handshake.
            let mut buf = [0u8; 1];
            let _ = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf)).await;
            selected
        });

        let stream =
            tokio_boring::connect(client_tls_config(offered), "cdn.example.com", client_io)
                .await
                .expect("client TLS handshake");
        let selected = stream
            .ssl()
            .selected_alpn_protocol()
            .map(|protocol| protocol.to_vec());

        let server_selected = server.await.expect("server task");
        (selected, server_selected)
    }

    #[test]
    fn server_alpn_wire_only_lists_enabled_transports() {
        assert!(server_alpn_wire(false, false).is_empty());
        assert_eq!(server_alpn_wire(true, false), alpn_wire(&[b"http/1.1"]));
        assert_eq!(server_alpn_wire(false, true), alpn_wire(&[b"h2"]));
        assert_eq!(
            server_alpn_wire(true, true),
            alpn_wire(&[b"h2", b"http/1.1"])
        );
    }

    /// With WebSocket and gRPC both disabled the server installs no ALPN
    /// callback: the handshake is exactly today's plain-TCP handshake and no
    /// ALPN is answered even when the client offers one.
    #[tokio::test]
    async fn plain_tcp_handshake_answers_no_alpn_when_transports_disabled() {
        let (client, server) = handshake_alpn(false, false, &[b"h2", b"http/1.1"]).await;
        assert_eq!(client, None, "server must not negotiate ALPN when disabled");
        assert_eq!(server, None);
    }

    /// h2 is only offered/selected when gRPC is enabled; with WebSocket only,
    /// a browser-style offer falls back to http/1.1.
    #[tokio::test]
    async fn h2_is_selected_only_with_grpc_enabled() {
        let (client, server) = handshake_alpn(true, true, &[b"h2", b"http/1.1"]).await;
        assert_eq!(client.as_deref(), Some(&b"h2"[..]));
        assert_eq!(server.as_deref(), Some(&b"h2"[..]));

        let (client, server) = handshake_alpn(true, false, &[b"h2", b"http/1.1"]).await;
        assert_eq!(client.as_deref(), Some(&b"http/1.1"[..]));
        assert_eq!(server.as_deref(), Some(&b"http/1.1"[..]));

        // A gRPC-only server never negotiates http/1.1.
        let (client, server) = handshake_alpn(false, true, &[b"http/1.1"]).await;
        assert_eq!(client, None);
        assert_eq!(server, None);
    }

    /// A camouflage client appends its short-id token to the ALPN list. The
    /// select callback ignores unknown tokens and still negotiates the
    /// intended protocol (design 7.2).
    #[tokio::test]
    async fn camouflage_short_id_token_does_not_change_alpn_choice() {
        let token: &[u8] = b"0123456789abcdef0123456789abcdef";

        let (client, server) = handshake_alpn(true, true, &[b"h2", token]).await;
        assert_eq!(client.as_deref(), Some(&b"h2"[..]));
        assert_eq!(server.as_deref(), Some(&b"h2"[..]));

        let (client, server) = handshake_alpn(true, true, &[b"http/1.1", token]).await;
        assert_eq!(client.as_deref(), Some(&b"http/1.1"[..]));
        assert_eq!(server.as_deref(), Some(&b"http/1.1"[..]));
    }

    #[test]
    fn websocket_upgrade_detection_matches_path_and_tokens() {
        let head = RequestHead {
            method: "GET".to_string(),
            path: "/ws".to_string(),
            host: Some("cdn.example.com".to_string()),
            upgrade: Some("WebSocket".to_string()),
            connection: Some("keep-alive, Upgrade".to_string()),
        };
        assert!(is_websocket_upgrade(&head, "/ws"));
        assert!(!is_websocket_upgrade(&head, "/other"));

        let mut wrong_method = head.clone();
        wrong_method.method = "POST".to_string();
        assert!(!is_websocket_upgrade(&wrong_method, "/ws"));

        let mut no_upgrade = head.clone();
        no_upgrade.upgrade = Some("h2c".to_string());
        assert!(!is_websocket_upgrade(&no_upgrade, "/ws"));

        let mut no_connection = head;
        no_connection.connection = None;
        assert!(!is_websocket_upgrade(&no_connection, "/ws"));
    }

    #[test]
    fn first_bytes_route_never_rejects_tcp_clients() {
        assert_eq!(
            first_bytes_route(FirstBytes::Http2, true, false),
            FirstBytesRoute::Grpc
        );
        // With gRPC disabled an h2 preface is not routed to gRPC.
        assert_eq!(
            first_bytes_route(FirstBytes::Http2, false, false),
            FirstBytesRoute::Tcp
        );
        assert_eq!(
            first_bytes_route(FirstBytes::Http1, false, false),
            FirstBytesRoute::Http1
        );
        assert_eq!(
            first_bytes_route(FirstBytes::Http1, true, false),
            FirstBytesRoute::Http1
        );
        // An undecided prefix (EOF/timeout) and non-HTTP bytes go to TCP.
        assert_eq!(
            first_bytes_route(FirstBytes::NeedMore, true, false),
            FirstBytesRoute::Tcp
        );
        assert_eq!(
            first_bytes_route(FirstBytes::Other, true, false),
            FirstBytesRoute::Tcp
        );
    }

    #[test]
    fn first_bytes_route_on_cdn_sni_serves_only_ws_and_grpc() {
        // The served transports still route on a CDN connection.
        assert_eq!(
            first_bytes_route(FirstBytes::Http2, true, true),
            FirstBytesRoute::Grpc
        );
        assert_eq!(
            first_bytes_route(FirstBytes::Http1, true, true),
            FirstBytesRoute::Http1
        );
        // Everything else is the fallback page, never plain TCP: a Turbo
        // auth frame (Other), an undecided EOF/timeout prefix (NeedMore),
        // and an HTTP/2 preface with gRPC disabled.
        assert_eq!(
            first_bytes_route(FirstBytes::Other, true, true),
            FirstBytesRoute::Fallback
        );
        assert_eq!(
            first_bytes_route(FirstBytes::NeedMore, true, true),
            FirstBytesRoute::Fallback
        );
        assert_eq!(
            first_bytes_route(FirstBytes::Http2, false, true),
            FirstBytesRoute::Fallback
        );
    }

    struct AcceptAllServerAuthenticator;

    #[async_trait::async_trait]
    impl crate::auth::ServerAuthenticator for AcceptAllServerAuthenticator {
        async fn authenticate_user(
            &self,
            _payload: serde_json::Value,
            _skip_ip_allocation: bool,
            _allow_v6_primary: bool,
        ) -> crate::Result<(String, ipnet::IpNet, Option<ipnet::IpNet>)> {
            Ok(("tcp-user".to_string(), "10.0.0.2/32".parse().unwrap(), None))
        }
    }

    struct StaticClientAuthenticator;

    #[async_trait::async_trait]
    impl crate::auth::ClientAuthenticator for StaticClientAuthenticator {
        async fn generate_payload(&self) -> crate::Result<serde_json::Value> {
            Ok(serde_json::json!({"username": "tcp-user"}))
        }
    }

    /// A plain Turbo TCP client (historical `[h2, http/1.1]` ALPN offer)
    /// must still authenticate against a server with both WebSocket and gRPC
    /// enabled: ALPN selects h2, the sniff classifies the auth frame as plain
    /// TCP, and the replay prefix lets Turbo auth read it unchanged.
    #[tokio::test]
    async fn plain_tcp_client_authenticates_with_websocket_and_grpc_enabled() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let acceptor = test_acceptor(true, true);
        let auth_server = AuthServer::new(
            Box::new(AcceptAllServerAuthenticator),
            "10.0.0.1/32".parse().unwrap(),
            None,
            Duration::from_secs(5),
            false,
            None,
        );

        let server = tokio::spawn(async move {
            let mut tls = tokio_boring::accept(&acceptor, server_io)
                .await
                .expect("server TLS handshake");
            // The server still answers ALPN like a real server, but the
            // first bytes decide the transport.
            assert_eq!(
                tls.ssl().selected_alpn_protocol(),
                Some(&b"h2"[..]),
                "ALPN is still answered for real-server parity"
            );

            let prefix = web_fallback::read_first_bytes(&mut tls, Duration::from_secs(2))
                .await
                .expect("sniff reads the auth frame");
            let route = first_bytes_route(web_fallback::classify_first_bytes(&prefix), true, false);
            assert_eq!(route, FirstBytesRoute::Tcp);

            let replay = PrefixedStream::new(prefix, tls);
            let (read, write) = tokio::io::split(replay);
            let (username, client_address, _, _, _, _, _) = auth_server
                .handle_authentication(read, write)
                .await
                .expect("TCP auth succeeds over the replay prefix");
            (username, client_address)
        });

        let config = client_tls_config(&[b"h2", b"http/1.1"]);
        let tls = tokio_boring::connect(config, "www.microsoft.com", client_io)
            .await
            .expect("client TLS handshake");
        let (read, write) = tokio::io::split(tls);
        let client = crate::auth::client_auth::AuthClient::new(
            Box::new(StaticClientAuthenticator),
            Duration::from_secs(5),
            false,
            None,
        );
        let session = client
            .authenticate(read, write)
            .await
            .expect("plain TCP client must authenticate with WS/gRPC enabled");
        assert_eq!(
            session.client_address,
            "10.0.0.2/32".parse::<ipnet::IpNet>().unwrap()
        );

        let (username, client_address) = server.await.expect("server task");
        assert_eq!(username, "tcp-user");
        assert_eq!(
            client_address,
            "10.0.0.2/32".parse::<ipnet::IpNet>().unwrap()
        );
    }

    // ─── CDN SNI gating and WS prefix replay, through the real post-TLS
    // branch (`handle_transport_connection`) over in-memory duplex streams ───

    fn transport_test_fallback() -> FallbackConfig {
        FallbackConfig {
            status: 200,
            content_type: "text/html; charset=utf-8".to_string(),
            body: "cdn-fallback-body".to_string(),
        }
    }

    fn transport_test_transports(
        websocket_enabled: bool,
        grpc_enabled: bool,
        timeout: Duration,
    ) -> AdvancedTransports {
        let websocket = WebSocketConfig {
            enabled: websocket_enabled,
            ..Default::default()
        };
        let grpc = GrpcConfig {
            enabled: grpc_enabled,
            ..Default::default()
        };
        AdvancedTransports {
            websocket,
            grpc,
            fallback: transport_test_fallback(),
            timeout,
        }
    }

    fn expected_fallback_bytes() -> Vec<u8> {
        let cfg = transport_test_fallback();
        format!(
            "HTTP/1.1 {} OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            cfg.status,
            cfg.content_type,
            cfg.body.len(),
            cfg.body
        )
        .into_bytes()
    }

    /// Spawns the real post-TLS branch against `server_stream` (one end of a
    /// duplex pair), authenticating every connection as `tcp-user`.
    fn spawn_transport_server<S>(
        server_stream: S,
        via_cdn_sni: bool,
        transports: AdvancedTransports,
    ) -> tokio::task::JoinHandle<Result<()>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        spawn_transport_server_with_permit(server_stream, via_cdn_sni, transports, None)
    }

    /// [`spawn_transport_server`] with an explicit pre-auth slot.
    fn spawn_transport_server_with_permit<S>(
        server_stream: S,
        via_cdn_sni: bool,
        transports: AdvancedTransports,
        pre_auth_permit: Option<OwnedSemaphorePermit>,
    ) -> tokio::task::JoinHandle<Result<()>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        spawn_transport_server_with_auth_timeout(
            server_stream,
            via_cdn_sni,
            transports,
            pre_auth_permit,
            Duration::from_secs(5),
        )
    }

    /// [`spawn_transport_server_with_permit`] with an explicit Turbo auth
    /// timeout.
    fn spawn_transport_server_with_auth_timeout<S>(
        server_stream: S,
        via_cdn_sni: bool,
        transports: AdvancedTransports,
        pre_auth_permit: Option<OwnedSemaphorePermit>,
        auth_timeout: Duration,
    ) -> tokio::task::JoinHandle<Result<()>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let auth_server = Arc::new(AuthServer::new(
            Box::new(AcceptAllServerAuthenticator),
            "10.0.0.1/32".parse().unwrap(),
            None,
            auth_timeout,
            false,
            None,
        ));
        let (ingress_queue, _ingress_receiver) = tokio::sync::mpsc::channel(16);
        tokio::spawn(async move {
            let hello = ClientHelloInfo {
                sni: Some(
                    if via_cdn_sni {
                        "cdn.example.com"
                    } else {
                        "www.microsoft.com"
                    }
                    .to_string(),
                ),
                session_id: None,
                alpn: None,
            };
            TurboServer::handle_transport_connection(
                server_stream,
                None,
                Some(&hello),
                via_cdn_sni,
                "127.0.0.1:54321".parse().unwrap(),
                &transports,
                auth_server,
                ingress_queue,
                Arc::new(DashMap::new()),
                Arc::new(DashMap::new()),
                Arc::new(AddressPool::new("10.0.0.1/24".parse().unwrap(), None)),
                ObfuscationConfig::default(),
                None,
                pre_auth_permit,
                tokio::time::Instant::now() + Duration::from_secs(30),
            )
            .await
        })
    }

    /// A length-prefixed Turbo `Authenticate` frame (the bytes a plain TCP
    /// client sends first), with an optional inert padding field inside the
    /// payload JSON to make the frame arbitrarily large.
    fn turbo_auth_frame_bytes(padding_len: usize) -> Vec<u8> {
        let payload = serde_json::json!({
            "username": "tcp-user",
            "padding": "x".repeat(padding_len),
        });
        let message = crate::auth::stream::AuthMessage::Authenticate {
            payload,
            session_id: None,
            inner_nonce: None,
            capabilities: crate::auth::stream::CAPABILITY_IPV6_PRIMARY,
        };
        let json = serde_json::to_vec(&message).expect("auth frame serializes");
        let mut frame = (json.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&json);
        frame
    }

    /// Reads everything the (already written) client sent until the server
    /// closes its end, asserting the server task then completes cleanly.
    async fn read_fallback_response(
        client: &mut tokio::io::DuplexStream,
        server_task: tokio::task::JoinHandle<Result<()>>,
    ) {
        let response = tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = Vec::new();
            client.read_to_end(&mut buf).await.unwrap();
            buf
        })
        .await
        .expect("fallback response timed out");
        assert_eq!(response, expected_fallback_bytes());
        let result = tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server task timed out")
            .expect("server task panicked");
        assert!(result.is_ok(), "server task failed: {result:?}");
    }

    /// B1 regression: on a CDN SNI a Turbo auth frame must get the fallback
    /// page, never plain TCP auth (which would answer `Authenticated`).
    #[tokio::test]
    async fn cdn_sni_auth_frame_gets_fallback_never_tcp_auth() {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let server_task = spawn_transport_server(
            server,
            true,
            transport_test_transports(true, true, Duration::from_secs(5)),
        );
        client.write_all(&turbo_auth_frame_bytes(0)).await.unwrap();
        read_fallback_response(&mut client, server_task).await;
    }

    /// B1 regression: non-matching HTTP on a CDN SNI gets the fallback page.
    #[tokio::test]
    async fn cdn_sni_non_matching_http_gets_fallback() {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let server_task = spawn_transport_server(
            server,
            true,
            transport_test_transports(true, true, Duration::from_secs(5)),
        );
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n")
            .await
            .unwrap();
        read_fallback_response(&mut client, server_task).await;
    }

    /// B1 regression: an HTTP/2 preface with gRPC disabled on a CDN SNI gets
    /// the fallback page, not plain TCP auth.
    #[tokio::test]
    async fn cdn_sni_h2_preface_with_grpc_disabled_gets_fallback() {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let server_task = spawn_transport_server(
            server,
            true,
            transport_test_transports(true, false, Duration::from_secs(5)),
        );
        client
            .write_all(web_fallback::H2_CONNECTION_PREFACE)
            .await
            .unwrap();
        read_fallback_response(&mut client, server_task).await;
    }

    /// B1 regression: a CDN connection whose sniff times out mid-prefix
    /// (undecided first bytes) gets the fallback page, not plain TCP auth.
    #[tokio::test]
    async fn cdn_sni_sniff_timeout_gets_fallback() {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let server_task = spawn_transport_server(
            server,
            true,
            transport_test_transports(true, true, Duration::from_millis(300)),
        );
        client.write_all(b"GE").await.unwrap();
        read_fallback_response(&mut client, server_task).await;
    }

    /// B1 regression: a valid WebSocket upgrade on a CDN SNI still proceeds
    /// to the WebSocket transport and authenticates there.
    #[tokio::test]
    async fn cdn_sni_websocket_upgrade_proceeds_to_ws_auth() {
        let (client, server) = tokio::io::duplex(256 * 1024);
        let server_task = spawn_transport_server(
            server,
            true,
            transport_test_transports(true, true, Duration::from_secs(5)),
        );

        let exchange = async {
            let ws = ws::client_handshake_with_timeout(
                client,
                "cdn.example.com",
                "/ws",
                Duration::from_secs(5),
            )
            .await
            .expect("WebSocket handshake via CDN must succeed");
            let (read, write) = tokio::io::split(ws);
            let auth_client = crate::auth::client_auth::AuthClient::new(
                Box::new(StaticClientAuthenticator),
                Duration::from_secs(5),
                false,
                None,
            );
            auth_client
                .authenticate(read, write)
                .await
                .expect("auth over CDN WebSocket must succeed")
        };
        let session = tokio::time::timeout(Duration::from_secs(5), exchange)
            .await
            .expect("CDN WebSocket exchange timed out");
        assert_eq!(
            session.client_address,
            "10.0.0.2/32".parse::<ipnet::IpNet>().unwrap()
        );

        server_task.abort();
        let _ = server_task.await;
    }

    /// B1 regression: a full HTTP/2 preface (gRPC client handshake) on a CDN
    /// SNI still proceeds to the gRPC transport and authenticates there.
    #[tokio::test]
    async fn cdn_sni_h2_preface_proceeds_to_grpc_auth() {
        let (client, server) = tokio::io::duplex(256 * 1024);
        let server_task = spawn_transport_server(
            server,
            true,
            transport_test_transports(true, true, Duration::from_secs(5)),
        );

        let grpc_path = GrpcConfig::default().path;
        let exchange = async {
            let stream = grpc::client_handshake_with_timeout(
                client,
                "cdn.example.com",
                &grpc_path,
                Duration::from_secs(5),
            )
            .await
            .expect("gRPC handshake via CDN must succeed");
            let (read, write) = tokio::io::split(stream);
            let auth_client = crate::auth::client_auth::AuthClient::new(
                Box::new(StaticClientAuthenticator),
                Duration::from_secs(5),
                false,
                None,
            );
            auth_client
                .authenticate(read, write)
                .await
                .expect("auth over CDN gRPC must succeed")
        };
        let session = tokio::time::timeout(Duration::from_secs(5), exchange)
            .await
            .expect("CDN gRPC exchange timed out");
        assert_eq!(
            session.client_address,
            "10.0.0.2/32".parse::<ipnet::IpNet>().unwrap()
        );

        server_task.abort();
        let _ = server_task.await;
    }

    /// B1 regression (control): the same auth frame on a non-CDN connection
    /// still authenticates over plain TCP with both transports enabled.
    #[tokio::test]
    async fn non_cdn_auth_frame_still_uses_plain_tcp() {
        let (client, server) = tokio::io::duplex(256 * 1024);
        let server_task = spawn_transport_server(
            server,
            false,
            transport_test_transports(true, true, Duration::from_secs(5)),
        );

        let exchange = async {
            let (read, write) = tokio::io::split(client);
            let auth_client = crate::auth::client_auth::AuthClient::new(
                Box::new(StaticClientAuthenticator),
                Duration::from_secs(5),
                false,
                None,
            );
            auth_client
                .authenticate(read, write)
                .await
                .expect("plain TCP auth on a non-CDN connection must succeed")
        };
        let session = tokio::time::timeout(Duration::from_secs(5), exchange)
            .await
            .expect("non-CDN TCP exchange timed out");
        assert_eq!(
            session.client_address,
            "10.0.0.2/32".parse::<ipnet::IpNet>().unwrap()
        );

        server_task.abort();
        let _ = server_task.await;
    }

    /// Server-side stream wrapper whose first successful read returns at
    /// most 3 bytes, deterministically reproducing a dribbled first segment
    /// (`GET`) ahead of the decisive sniff read.
    struct DribbleFirstRead<S> {
        inner: S,
        dribbled: bool,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for DribbleFirstRead<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.dribbled {
                return std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            let mut small = [0u8; 3];
            let mut limited = tokio::io::ReadBuf::new(&mut small);
            match std::pin::Pin::new(&mut self.inner).poll_read(cx, &mut limited) {
                std::task::Poll::Ready(Ok(())) => {
                    let filled = limited.filled();
                    if !filled.is_empty() {
                        self.dribbled = true;
                    }
                    buf.put_slice(filled);
                    std::task::Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for DribbleFirstRead<S> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// Builds one masked client->server binary WebSocket frame.
    fn masked_binary_frame(payload: &[u8]) -> Vec<u8> {
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut frame = vec![0x82u8]; // FIN + binary
        if payload.len() < 126 {
            frame.push(0x80 | payload.len() as u8);
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        frame.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ mask[index % mask.len()]),
        );
        frame
    }

    /// Reads one unmasked server->client binary WebSocket frame and returns
    /// its payload.
    async fn read_raw_server_ws_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await.unwrap();
        assert_eq!(
            header[0] & 0x0f,
            0x02,
            "expected a binary frame: {header:02x?}"
        );
        assert_eq!(header[1] & 0x80, 0, "server frames must not be masked");
        let len = match header[1] & 0x7f {
            126 => {
                let mut ext = [0u8; 2];
                stream.read_exact(&mut ext).await.unwrap();
                u16::from_be_bytes(ext) as usize
            }
            127 => {
                let mut ext = [0u8; 8];
                stream.read_exact(&mut ext).await.unwrap();
                u64::from_be_bytes(ext) as usize
            }
            short => short as usize,
        };
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        payload
    }

    /// B2 regression: with a dribbled first segment the sniff prefix exceeds
    /// 1024 bytes while the request-head terminator sits inside the first
    /// 1024. The bytes after the head (a pipelined WebSocket frame carrying
    /// the Turbo auth exchange) must reach the WebSocket handshake intact:
    /// dropping the unread replay tail would desync the frame and auth
    /// would never complete.
    #[tokio::test]
    async fn dribbled_sniff_prefix_over_1024_preserves_pipelined_ws_frame() {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let server_task = spawn_transport_server(
            DribbleFirstRead {
                inner: server,
                dribbled: false,
            },
            false,
            transport_test_transports(true, true, Duration::from_secs(5)),
        );

        // One write: the full upgrade head (starting with the dribbled
        // `GET`) plus a masked binary frame whose payload is a large
        // Turbo auth frame, pipelined immediately after the head.
        let mut wire = b"GET /ws HTTP/1.1\r\nHost: cdn.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".to_vec();
        wire.extend(masked_binary_frame(&turbo_auth_frame_bytes(2048)));
        client.write_all(&wire).await.unwrap();

        let reply_payload = tokio::time::timeout(Duration::from_secs(5), async {
            // Read the 101 head byte-by-byte so no frame byte is over-read.
            let mut head = Vec::new();
            loop {
                let mut byte = [0u8; 1];
                client.read_exact(&mut byte).await.unwrap();
                head.extend_from_slice(&byte);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
                assert!(head.len() < 8192, "101 head never terminated");
            }
            let head_text = String::from_utf8(head).expect("101 head is UTF-8");
            assert!(
                head_text.starts_with("HTTP/1.1 101"),
                "expected 101 Switching Protocols, got: {head_text:?}"
            );
            read_raw_server_ws_frame(&mut client).await
        })
        .await
        .expect("pipelined-frame exchange timed out");

        // The reply is the length-prefixed `Authenticated` message for the
        // pipelined auth frame — proof every pipelined byte arrived once.
        let reply_len = u32::from_be_bytes(reply_payload[..4].try_into().unwrap()) as usize;
        assert_eq!(reply_len + 4, reply_payload.len());
        match serde_json::from_slice::<crate::auth::stream::AuthMessage>(&reply_payload[4..])
            .expect("auth reply parses")
        {
            crate::auth::stream::AuthMessage::Authenticated { client_address, .. } => {
                assert_eq!(
                    client_address,
                    "10.0.0.2/32".parse::<ipnet::IpNet>().unwrap()
                );
            }
            other => panic!("expected Authenticated, got {other:?}"),
        }

        server_task.abort();
        let _ = server_task.await;
    }

    // ─── F-01: pre-auth TLS deadline, pre-auth cap, permit lifetime ───

    /// The pre-auth slot is held through the transport sniff and Turbo
    /// authentication, and released as soon as authentication succeeds
    /// while the authenticated session keeps running.
    #[tokio::test]
    async fn pre_auth_slot_is_held_until_authentication_succeeds() {
        let slots = Arc::new(Semaphore::new(1));
        let permit = slots.clone().try_acquire_owned().expect("one free slot");
        let (client, server) = tokio::io::duplex(256 * 1024);
        let server_task = spawn_transport_server_with_permit(
            server,
            false,
            transport_test_transports(true, true, Duration::from_secs(5)),
            Some(permit),
        );

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            slots.available_permits(),
            0,
            "the slot must be held while the peer is unauthenticated"
        );

        let (read, write) = tokio::io::split(client);
        let auth_client = crate::auth::client_auth::AuthClient::new(
            Box::new(StaticClientAuthenticator),
            Duration::from_secs(5),
            false,
            None,
        );
        let _session = tokio::time::timeout(
            Duration::from_secs(5),
            auth_client.authenticate(read, write),
        )
        .await
        .expect("auth exchange timed out")
        .expect("plain TCP auth must succeed");

        tokio::time::timeout(Duration::from_secs(5), async {
            while slots.available_permits() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the slot must be released once authenticated");
        assert!(
            !server_task.is_finished(),
            "the authenticated session keeps running without the slot"
        );

        server_task.abort();
        let _ = server_task.await;
    }

    /// Starts a raw `h2` client on `io` that advertises a zero stream receive
    /// window (`SETTINGS_INITIAL_WINDOW_SIZE = 0`) and never reads or grows
    /// it, so the server can never send a byte of DATA. The connection task
    /// is driven in the background.
    async fn zero_window_h2_client<T>(io: T) -> h2::client::SendRequest<bytes::Bytes>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (send_request, connection) = h2::client::Builder::new()
            .initial_window_size(0)
            .handshake::<_, bytes::Bytes>(io)
            .await
            .expect("h2 client handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        send_request
    }

    /// Waits until `slots` has `expected` free permits, failing after `limit`.
    async fn wait_for_free_slots(slots: &Semaphore, expected: usize, limit: Duration) -> Duration {
        let start = std::time::Instant::now();
        tokio::time::timeout(limit, async {
            while slots.available_permits() != expected {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the pre-auth slot must be released in time");
        start.elapsed()
    }

    /// F-01 regression (round 2, A-01): a gRPC client that advertises a
    /// zero HTTP/2 window and never reads sends a bad auth message. The
    /// server's `Failed` reply can never be flushed; before the fix the
    /// untimed send waited on flow-control capacity forever while holding
    /// the pre-auth slot. Now the reply is bounded by the auth timeout and
    /// the slot is freed right after it.
    #[tokio::test]
    async fn grpc_zero_window_peer_does_not_hold_pre_auth_slot_past_auth_timeout() {
        let auth_timeout = Duration::from_millis(800);
        let slots = Arc::new(Semaphore::new(1));
        let permit = slots.clone().try_acquire_owned().expect("one free slot");
        let (client, server) = tokio::io::duplex(256 * 1024);
        let server_task = spawn_transport_server_with_auth_timeout(
            server,
            true,
            transport_test_transports(true, true, Duration::from_secs(5)),
            Some(permit),
            auth_timeout,
        );

        let mut send_request = zero_window_h2_client(client).await;
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!(
                "https://cdn.example.com{}",
                GrpcConfig::default().path
            ))
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .body(())
            .unwrap();
        let (response, mut body) = send_request
            .send_request(request, false)
            .expect("send gRPC request");
        let response = tokio::time::timeout(Duration::from_secs(5), response)
            .await
            .expect("gRPC response headers in time")
            .expect("gRPC response headers");
        assert_eq!(response.status(), http::StatusCode::OK);

        // One gRPC message carrying a length-prefixed `AuthMessage::Failed`:
        // anything but `Authenticate` makes the server reply `Failed`.
        let json = serde_json::to_vec(&crate::auth::stream::AuthMessage::Failed).unwrap();
        let mut auth_frame = (json.len() as u32).to_be_bytes().to_vec();
        auth_frame.extend_from_slice(&json);
        let mut message = vec![0u8];
        message.extend_from_slice(&(auth_frame.len() as u32).to_be_bytes());
        message.extend_from_slice(&auth_frame);
        body.send_data(message.into(), false)
            .expect("send the auth message");
        let sent_at = std::time::Instant::now();

        // The reply is stuck behind the zero window: the slot is still held.
        tokio::time::sleep(auth_timeout / 2).await;
        assert_eq!(
            slots.available_permits(),
            0,
            "the slot is held while the bounded reply is pending"
        );

        wait_for_free_slots(&slots, 1, Duration::from_secs(5)).await;
        let held = sent_at.elapsed();
        assert!(
            held < auth_timeout + Duration::from_millis(1500),
            "the slot must be freed right after the auth timeout, held {held:?}"
        );
        let result = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("the connection task must end with the slot")
            .expect("server task");
        assert!(result.is_err(), "the bad auth message must fail");
    }

    /// F-01 regression (round 2, A-02): an HTTP/2 request to a wrong path
    /// gets the fallback response, whose flush is bounded. The connection
    /// keeps its pre-auth slot until that flush has ended; before the fix
    /// the flush task was detached and the slot was released at once.
    #[tokio::test]
    async fn mismatched_h2_request_keeps_pre_auth_slot_until_fallback_flush_ends() {
        let handshake_timeout = Duration::from_millis(1500);
        let slots = Arc::new(Semaphore::new(1));
        let permit = slots.clone().try_acquire_owned().expect("one free slot");
        let (client, server) = tokio::io::duplex(256 * 1024);
        // 404 makes the gRPC fallback carry a body ("Not Found").
        let mut transports = transport_test_transports(true, true, handshake_timeout);
        transports.fallback.status = 404;
        let server_task =
            spawn_transport_server_with_permit(server, true, transports, Some(permit));

        // A zero window keeps the fallback body ("Not Found") unflushable,
        // and the open request stream keeps the connection alive.
        let mut send_request = zero_window_h2_client(client).await;
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://cdn.example.com/not-the-grpc-path")
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .body(())
            .unwrap();
        let (response, _body) = send_request
            .send_request(request, false)
            .expect("send HTTP/2 request");
        let response = tokio::time::timeout(Duration::from_secs(5), response)
            .await
            .expect("fallback response headers in time")
            .expect("fallback response headers");
        assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
        let rejected_at = std::time::Instant::now();

        // The fallback is still flushing: the slot and the task remain.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            slots.available_permits(),
            0,
            "the slot must be held while the fallback flush is pending"
        );
        assert!(
            !server_task.is_finished(),
            "the connection task must wait for the fallback flush"
        );

        wait_for_free_slots(&slots, 1, Duration::from_secs(5)).await;
        let held = rejected_at.elapsed();
        assert!(
            held >= Duration::from_millis(1000),
            "the slot must cover the bounded flush, held {held:?}"
        );
        assert!(
            held < handshake_timeout + Duration::from_millis(1500),
            "the flush must be bounded, held {held:?}"
        );
        let result = tokio::time::timeout(Duration::from_secs(1), server_task)
            .await
            .expect("the connection task ends with the slot")
            .expect("server task");
        assert!(result.is_ok(), "a rejected request is not an error");
    }

    /// Control for the A-02 fix: a well-behaved HTTP/2 client that reads the
    /// fallback response is released at once (the server sends GOAWAY after
    /// queuing the response) instead of waiting out the flush bound.
    #[tokio::test]
    async fn mismatched_h2_request_from_reading_client_releases_slot_promptly() {
        let slots = Arc::new(Semaphore::new(1));
        let permit = slots.clone().try_acquire_owned().expect("one free slot");
        let (client, server) = tokio::io::duplex(256 * 1024);
        let mut transports = transport_test_transports(true, true, Duration::from_secs(10));
        transports.fallback.status = 404;
        let server_task =
            spawn_transport_server_with_permit(server, true, transports, Some(permit));

        let (mut send_request, connection) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(client)
            .await
            .expect("h2 client handshake");
        let client_conn = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .method(http::Method::GET)
            .uri("https://cdn.example.com/index.html")
            .body(())
            .unwrap();
        let (response, _) = send_request
            .send_request(request, true)
            .expect("send HTTP/2 request");
        let response = tokio::time::timeout(Duration::from_secs(5), response)
            .await
            .expect("fallback response in time")
            .expect("fallback response");
        assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("fallback body");
            let _ = body.flow_control().release_capacity(chunk.len());
            received.extend_from_slice(&chunk);
        }
        assert_eq!(received, b"Not Found");
        drop(send_request);

        // Far below the 5 s flush bound: GOAWAY lets the connection close.
        let held = wait_for_free_slots(&slots, 1, Duration::from_secs(5)).await;
        assert!(
            held < Duration::from_secs(2),
            "a reading client must not wait out the flush bound, held {held:?}"
        );
        let _ = tokio::time::timeout(Duration::from_secs(1), server_task).await;
        client_conn.abort();
    }

    /// Builds a loopback server config with the repository test certificate.
    fn f01_server_config(
        mode: &str,
        timeout_s: u64,
        cdn_server_name: Option<&str>,
    ) -> ServerConfig {
        use figment::providers::{Format, Toml};

        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let cdn_names = match cdn_server_name {
            Some(name) => format!("[\"{name}\"]"),
            None => "[]".to_string(),
        };
        let toml = format!(
            r#"
            name = "f01"
            certificate_file = '{dir}/server_cert.pem'
            certificate_key_file = '{dir}/server_key.pem'
            tunnel_network = "10.0.0.1/24"
            bind_address = "127.0.0.1"
            bind_port = 0
            cdn_server_names = {cdn_names}

            [authentication]
            users_file = '{dir}/users'

            [connection]
            timeout_s = {timeout_s}

            [websocket]
            enabled = {websocket}

            [camouflage]
            mode = "{mode}"
            target_sni = "localhost"

            [log]
            level = "info"
            "#,
            websocket = cdn_server_name.is_some(),
        );
        figment::Figment::new()
            .merge(Toml::string(&toml))
            .extract()
            .expect("F-01 test server config")
    }

    /// Runs the real TCP accept loop (`serve_tcp`) on an ephemeral loopback
    /// port with the given pre-auth cap.
    async fn start_f01_server(
        config: ServerConfig,
        max_pre_auth: usize,
    ) -> (SocketAddr, tokio::task::JoinHandle<Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let mut server = TurboServer::new(config).expect("server");
        server.max_pre_auth = max_pre_auth;
        let acceptor = server.create_tls_acceptor().expect("TLS acceptor");
        let auth_server = Arc::new(AuthServer::new(
            Box::new(AcceptAllServerAuthenticator),
            "10.0.0.1/32".parse().unwrap(),
            None,
            Duration::from_secs(5),
            false,
            None,
        ));
        let (ingress_queue, ingress_receiver) = channel(16);
        let task = tokio::spawn(async move {
            let _ingress_receiver = ingress_receiver;
            server
                .serve_tcp(listener, acceptor, auth_server, ingress_queue)
                .await
        });
        (addr, task)
    }

    /// Produces the raw bytes of a real BoringSSL ClientHello for `sni`.
    async fn capture_client_hello(sni: &str) -> Vec<u8> {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let config = client_tls_config(&[b"h2", b"http/1.1"]);
        let connect = tokio_boring::connect(config, sni, client_io);
        let read_hello = async {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = server_io.read(&mut chunk).await.expect("read ClientHello");
                assert!(n > 0, "client closed before its ClientHello");
                buf.extend_from_slice(&chunk[..n]);
                if let Ok(Some(_)) = crate::protocol::tls_detect::parse_client_hello(&buf) {
                    return buf;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                _ = connect => panic!("handshake cannot complete without a server"),
                hello = read_hello => hello,
            }
        })
        .await
        .expect("ClientHello capture timed out")
    }

    /// Sends a full ClientHello, never answers the server's flight, and
    /// asserts the server closes the socket at the pre-auth TLS deadline
    /// (`timeout_s = 1`) instead of keeping it open forever.
    async fn assert_stalled_tls_handshake_is_dropped(addr: SocketAddr, sni: &str) {
        let hello = capture_client_hello(sni).await;
        let mut tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        tcp.write_all(&hello).await.expect("send ClientHello");
        let started = std::time::Instant::now();

        let mut received = Vec::new();
        let mut chunk = [0u8; 4096];
        let closed = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                match tcp.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received.extend_from_slice(&chunk[..n]),
                }
            }
        })
        .await;
        let elapsed = started.elapsed();

        assert!(
            closed.is_ok(),
            "a stalled pre-auth TLS handshake must be closed by the server"
        );
        assert_eq!(
            received.first(),
            Some(&0x16),
            "the server must have sent its handshake flight (TLS accept reached)"
        );
        assert!(
            elapsed >= Duration::from_millis(900),
            "closed before the handshake deadline: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "closed long after the 1 s handshake deadline: {elapsed:?}"
        );
    }

    /// F-01 regression, `camouflage.mode = "none"`: every ClientHello reaches
    /// the TLS acceptor; a peer that stalls after the server flight is
    /// dropped at the deadline.
    #[tokio::test]
    async fn stalled_tls_handshake_in_none_mode_is_dropped_after_timeout() {
        let (addr, server) = start_f01_server(f01_server_config("none", 1, None), 8).await;
        assert_stalled_tls_handshake_is_dropped(addr, "www.example.com").await;
        server.abort();
        let _ = server.await;
    }

    /// F-01 regression, `camouflage.mode = "turbo"` with a CDN server name:
    /// the public CDN SNI bypasses camouflage gating to the TLS acceptor; a
    /// peer that stalls after the server flight is dropped at the deadline.
    #[tokio::test]
    async fn stalled_tls_handshake_on_cdn_sni_is_dropped_after_timeout() {
        let (addr, server) =
            start_f01_server(f01_server_config("turbo", 1, Some("cdn.example.com")), 8).await;
        assert_stalled_tls_handshake_is_dropped(addr, "cdn.example.com").await;
        server.abort();
        let _ = server.await;
    }

    /// Returns how long the server took to close `tcp`, or `None` if it was
    /// still open after `wait`.
    async fn time_to_close(tcp: &mut tokio::net::TcpStream, wait: Duration) -> Option<Duration> {
        let started = std::time::Instant::now();
        let mut chunk = [0u8; 1024];
        tokio::time::timeout(wait, async {
            loop {
                match tcp.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        })
        .await
        .ok()
        .map(|_| started.elapsed())
    }

    /// F-01 regression: at the pre-auth cap a new connection is closed
    /// immediately (fail closed, not queued), and a slot freed by the
    /// pre-auth deadline admits new connections again.
    #[tokio::test]
    async fn pre_auth_cap_closes_excess_connections_and_recovers() {
        let (addr, server) = start_f01_server(f01_server_config("none", 2, None), 2).await;

        // Two silent peers occupy both slots (held for the 2 s ClientHello
        // deadline).
        let mut first = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect 1");
        let mut second = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect 2");
        tokio::time::sleep(Duration::from_millis(300)).await;

        // The third is refused at once.
        let mut excess = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect 3");
        let refused = time_to_close(&mut excess, Duration::from_secs(1)).await;
        assert!(
            refused.is_some(),
            "a connection beyond the pre-auth cap must be closed immediately"
        );

        // The held peers are released by the deadline...
        assert!(time_to_close(&mut first, Duration::from_secs(6))
            .await
            .is_some());
        assert!(time_to_close(&mut second, Duration::from_secs(6))
            .await
            .is_some());
        tokio::time::sleep(Duration::from_millis(300)).await;

        // ...after which a new connection is admitted (still open well
        // before its own deadline).
        let mut admitted = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect 4");
        assert!(
            time_to_close(&mut admitted, Duration::from_millis(700))
                .await
                .is_none(),
            "a freed slot must admit a new connection"
        );

        server.abort();
        let _ = server.await;
    }
}

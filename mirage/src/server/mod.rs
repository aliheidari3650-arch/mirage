//! Mirage VPN Server implementation.
//!
//! This module provides the main MirageServer that listens for TCP/TLS connections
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
use crate::{MirageError, Result};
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
/// for routing: the plain Mirage TCP client offers the same historical
/// `[h2, http/1.1]` list as a browser, so an ALPN-based decision would misroute
/// TCP whenever an operator enables WebSocket or gRPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FirstBytesRoute {
    /// HTTP/2 connection preface and gRPC enabled.
    Grpc,
    /// HTTP/1.x request line: WebSocket upgrade or the fallback page.
    Http1,
    /// Anything else: plain Mirage TCP.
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
/// served: every non-WS/gRPC first-bytes outcome (a Mirage auth frame, an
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

/// Represents a Mirage server encapsulating connections and TUN interface IO.
pub struct MirageServer {
    config: ServerConfig,
    connection_queues: ConnectionQueues,
    session_queues: SessionQueues,
    address_pool: Arc<AddressPool>,
}

impl MirageServer {
    /// Creates a new instance of the Mirage server.
    pub fn new(config: ServerConfig) -> Result<Self> {
        let address_pool = AddressPool::new(config.primary_network(), config.secondary_network());

        Ok(Self {
            config,
            connection_queues: Arc::new(DashMap::new()),
            session_queues: Arc::new(DashMap::new()),
            address_pool: Arc::new(address_pool),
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

        // Run PostUp hooks (WireGuard-style lifecycle scripts)
        // Variable is named _hooks to keep it alive until the end of the function (RAII cleanup)
        #[allow(unused_variables)]
        let _hooks = LifecycleHooks::run_post_up(
            interface.name().unwrap_or_else(|| "unknown".to_string()),
            &self.config.post_up,
            self.config.post_down.clone(),
        );

        let authenticator = Box::new(UsersFileServerAuthenticator::new(
            &self.config.authentication,
            self.address_pool.clone(),
        )?);
        let auth_server = Arc::new(AuthServer::new(
            authenticator,
            self.config.primary_network(),
            self.config.secondary_network(),
            Duration::from_secs(self.config.connection.timeout_s),
            // Exchange a fresh per-connection nonce when inner encryption is
            // enabled; every relay derives its connection's keys from it.
            self.config.obfuscation.inner_encryption,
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
        let acceptor = Arc::new(acceptor);

        // Bind TCP listener
        let bind_addr = SocketAddr::new(self.config.bind_address, self.config.bind_port);
        let listener = TcpListener::bind(bind_addr).await?;

        info!("Starting TLS server on: {}", bind_addr);

        // Dispatch traffic (Camouflage / Standard / Proxy).
        // Built ONCE before the accept loop so the camouflage replay cache
        // is shared across all connections.
        let dispatcher = Arc::new(TlsDispatcher::new(&self.config));

        // Shared proxy pool (DNS cache + warm connections to the
        // camouflage target), created ONCE for all probe connections.
        // In mirage mode the first probe never waits for DNS: the target
        // is resolved here, before the accept loop starts.
        let proxy_pool = if self.config.camouflage.is_mirage() {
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
                timeout: Duration::from_secs(self.config.connection.timeout_s.max(1)),
            }))
        } else {
            None
        };

        let mut connection_tasks = FuturesUnordered::new();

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
                        match dispatcher.dispatch(tcp_stream).await {
                            Ok(DispatchResult::Accept(stream, hello, via_cdn_sni))
                            | Ok(DispatchResult::Fallback(stream, hello, via_cdn_sni)) => {
                                // Proceed with VPN Handshake
                                let tls_stream = match tokio_boring::accept(&acceptor, stream).await {
                                    Ok(s) => s,
                                    Err(e) => {
                                        warn!("TLS handshake failed: {e}");
                                        return Ok(());
                                    }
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
                                            let mut tls_stream = tls_stream;
                                            let _ = web_fallback::serve_fallback(
                                                &mut tls_stream,
                                                &fallback_config,
                                            )
                                            .await;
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
                                        )
                                        .await
                                    }
                                }
                            }
                            Ok(DispatchResult::Proxy(stream, target)) => {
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
                                        // produced in mirage mode, where the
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
                _ = signal::ctrl_c() => {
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
    /// the plain Mirage TCP client offers the same historical `[h2, http/1.1]`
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
    /// * anything else (a Mirage auth frame, an unknown protocol, or a prefix
    ///   cut short by EOF/timeout) -> the plain TCP path with label `"TLS"`,
    ///   exactly as when neither advanced transport is enabled.
    ///
    /// Connections that arrived via a CDN SNI (`via_cdn_sni`, threaded from
    /// the dispatcher) are restricted further: only a matching WebSocket
    /// upgrade (WebSocket enabled) or a full HTTP/2 preface (gRPC enabled)
    /// proceeds; everything else — Mirage auth frames, EOF, timeouts and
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

        let prefix = match web_fallback::read_first_bytes(&mut tls_stream, transports.timeout).await
        {
            Ok(prefix) => prefix,
            Err(e) => {
                debug!("Reading first bytes from {} failed: {e}", remote_addr.ip());
                if via_cdn_sni {
                    // A CDN connection gets the fallback page, never a
                    // silent close into (or out of) plain TCP auth. The
                    // write itself will usually fail on a broken stream;
                    // that outcome is deliberately ignored.
                    let _ =
                        web_fallback::serve_fallback(&mut tls_stream, &transports.fallback).await;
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
                let replay = PrefixedStream::new(prefix, tls_stream);
                match grpc::server_handshake_with_timeout(
                    replay,
                    &transports.grpc.path,
                    transports.fallback.status,
                    transports.timeout,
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
                    let mut replay = PrefixedStream::new(prefix, tls_stream);
                    let _ = web_fallback::serve_fallback(&mut replay, &transports.fallback).await;
                    return Ok(());
                }

                let mut replay = PrefixedStream::new(prefix, tls_stream);
                let (mut request_prefix, head) =
                    match web_fallback::read_request_head(&mut replay, transports.timeout).await {
                        Ok(parsed) => parsed,
                        Err(e) => {
                            debug!(
                                "HTTP request head from {} unavailable: {e}",
                                remote_addr.ip()
                            );
                            let _ = web_fallback::serve_fallback(&mut replay, &transports.fallback)
                                .await;
                            return Ok(());
                        }
                    };

                if !is_websocket_upgrade(&head, &transports.websocket.path) {
                    debug!(
                        "Non-WebSocket HTTP/1.1 request ({} {}) from {}; serving fallback",
                        head.method,
                        head.path,
                        remote_addr.ip()
                    );
                    let _ = web_fallback::serve_fallback(&mut replay, &transports.fallback).await;
                    return Ok(());
                }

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
                    transports.timeout,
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
                            "WebSocket handshake from {} rejected: {reason}",
                            remote_addr.ip()
                        );
                        Ok(())
                    }
                }
            }
            FirstBytesRoute::Fallback => {
                // CDN SNI connection whose first bytes are none of the
                // served transports (a Mirage auth frame, an undecided
                // prefix cut short by EOF/timeout, or an HTTP/2 preface
                // with gRPC disabled): the fallback page, and never plain
                // TCP auth — the whole point of the CDN flag.
                debug!(
                    "Non-WS/gRPC first bytes on CDN connection from {}; serving fallback",
                    remote_addr.ip()
                );
                let mut replay = PrefixedStream::new(prefix, tls_stream);
                let _ = web_fallback::serve_fallback(&mut replay, &transports.fallback).await;
                Ok(())
            }
            FirstBytesRoute::Tcp => {
                // Replay the sniffed bytes so Mirage auth sees exactly what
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
        )
        .await
    }

    /// Creates a TLS acceptor with BoringSSL.
    fn create_tls_acceptor(&self) -> Result<SslAcceptor> {
        let mut acceptor_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
            .map_err(|e| MirageError::system(format!("Failed to create SSL acceptor: {e}")))?;

        // Load certificate chain (including intermediate certificates)
        // IMPORTANT: Use set_certificate_chain_file instead of set_certificate_file
        // to load the complete chain (server cert + intermediate certs)
        acceptor_builder
            .set_certificate_chain_file(&self.config.certificate_file)
            .map_err(|e| MirageError::system(format!("Failed to load certificate chain: {e}")))?;

        // Load private key
        acceptor_builder
            .set_private_key_file(&self.config.certificate_key_file, SslFiletype::PEM)
            .map_err(|e| MirageError::system(format!("Failed to load private key: {e}")))?;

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
            .map_err(|e| MirageError::system(format!("Failed to set ALPN: {e}")))?;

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
    /// server that never answers makes a Mirage endpoint distinguishable from
    /// the site it impersonates. The callback is installed only when an
    /// advanced transport is enabled: with WebSocket and gRPC both disabled
    /// the handshake stays exactly as before (no ALPN answered), so plain
    /// Mirage TCP is unaffected.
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
                            connection_queues.remove(&dest_addr);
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
    ) -> Result<()> {
        debug!("Started tunnel inbound traffic task (tunnel queue -> interface)");

        if isolate_clients {
            relay_isolated(connection_queues, interface, ingress_queue).await
        } else {
            relay_unisolated(connection_queues, interface, ingress_queue).await
        }
    }
}

#[inline]
async fn relay_isolated(
    connection_queues: ConnectionQueues,
    interface: Arc<Interface<impl InterfaceIO>>,
    mut ingress_queue: Receiver<Packet>,
) -> Result<()> {
    loop {
        let mut packets = Vec::with_capacity(PACKET_BUFFER_SIZE);
        ingress_queue
            .recv_many(&mut packets, PACKET_BUFFER_SIZE)
            .await;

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
                !connection_queues.contains_key(&dest_addr)
            })
            .collect::<Vec<_>>();

        interface.write_packets(filtered_packets).await?;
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

        ingress_queue
            .recv_many(&mut packets, PACKET_BUFFER_SIZE)
            .await;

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
                                connection_queues.remove(&dest_addr);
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
    use boring::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const CERT: &[u8] = include_bytes!("../../../mirage-tests/tests/static/server_cert.pem");
    const KEY: &[u8] = include_bytes!("../../../mirage-tests/tests/static/server_key.pem");

    fn test_acceptor(websocket_enabled: bool, grpc_enabled: bool) -> SslAcceptor {
        let cert = boring::x509::X509::from_pem(CERT).expect("test certificate");
        let key = boring::pkey::PKey::private_key_from_pem(KEY).expect("test key");
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
            .expect("acceptor builder");
        builder.set_certificate(&cert).expect("set certificate");
        builder.set_private_key(&key).expect("set private key");
        MirageServer::apply_server_alpn(&mut builder, websocket_enabled, grpc_enabled);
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
        // Everything else is the fallback page, never plain TCP: a Mirage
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

    /// A plain Mirage TCP client (historical `[h2, http/1.1]` ALPN offer)
    /// must still authenticate against a server with both WebSocket and gRPC
    /// enabled: ALPN selects h2, the sniff classifies the auth frame as plain
    /// TCP, and the replay prefix lets Mirage auth read it unchanged.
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
        let auth_server = Arc::new(AuthServer::new(
            Box::new(AcceptAllServerAuthenticator),
            "10.0.0.1/32".parse().unwrap(),
            None,
            Duration::from_secs(5),
            false,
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
            MirageServer::handle_transport_connection(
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
            )
            .await
        })
    }

    /// A length-prefixed Mirage `Authenticate` frame (the bytes a plain TCP
    /// client sends first), with an optional inert padding field inside the
    /// payload JSON to make the frame arbitrarily large.
    fn mirage_auth_frame_bytes(padding_len: usize) -> Vec<u8> {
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

    /// B1 regression: on a CDN SNI a Mirage auth frame must get the fallback
    /// page, never plain TCP auth (which would answer `Authenticated`).
    #[tokio::test]
    async fn cdn_sni_auth_frame_gets_fallback_never_tcp_auth() {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let server_task = spawn_transport_server(
            server,
            true,
            transport_test_transports(true, true, Duration::from_secs(5)),
        );
        client.write_all(&mirage_auth_frame_bytes(0)).await.unwrap();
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
    /// the Mirage auth exchange) must reach the WebSocket handshake intact:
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
        // Mirage auth frame, pipelined immediately after the head.
        let mut wire = b"GET /ws HTTP/1.1\r\nHost: cdn.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".to_vec();
        wire.extend(masked_binary_frame(&mirage_auth_frame_bytes(2048)));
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
}

//! Connection establishment for the Turbo VPN client.
//!
//! Handles TCP (with Happy Eyeballs RFC 8305), TLS, and QUIC connection
//! establishment, DNS resolution, and endpoint caching.

use crate::config::{ClientConfig, TransportProtocol};
#[cfg(not(target_os = "ios"))]
use crate::network::socket_protect;
use crate::transport::udp::QuicStream;
use crate::{Result, TurboError};
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_boring::SslStream;
use tracing::{debug, info, warn};

use super::{TransportStream, TurboClient};

// ─── Happy Eyeballs (RFC 8305) ──────────────────────────────────────────────

/// Raw TCP connect to a single address with optional socket protection.
/// Standalone — no `&mut self` needed, safe to call concurrently.
pub(super) async fn tcp_connect_raw(
    addr: SocketAddr,
    #[cfg_attr(target_os = "ios", allow(unused))] binding: &socket_protect::SocketBinding,
) -> Result<TcpStream> {
    let tcp_socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()
    } else {
        tokio::net::TcpSocket::new_v6()
    }
    .map_err(|e| TurboError::connection_failed(format!("Failed to create TCP socket: {e}")))?;

    // Protect the socket before connect (anti-loop). On Android this is the
    // VpnService.protect hook and a failure is fatal (fail closed); on desktop
    // it binds to the detected interface when there is one and stays
    // best-effort as before.
    #[cfg(not(target_os = "ios"))]
    {
        // Bind only when this socket's family is protected; the other family
        // is covered by a physical exclusion route.
        let physical_interface = binding.for_destination(addr);
        #[cfg(unix)]
        let raw_fd = {
            use std::os::fd::AsRawFd;
            tcp_socket.as_raw_fd()
        };
        #[cfg(windows)]
        let raw_fd = {
            use std::os::windows::io::AsRawSocket;
            tcp_socket.as_raw_socket()
        };
        match socket_protect::protect_outbound(raw_fd, physical_interface, addr.is_ipv6()) {
            Ok(_) => {}
            Err(e) => {
                if socket_protect::protect_failure_is_fatal(physical_interface) {
                    // Fail closed: an unprotected socket would re-enter the
                    // TUN once it is up (the "works sometimes" loop).
                    return Err(TurboError::system(format!(
                        "socket protect failed before connecting to {addr}: {e}"
                    )));
                }
                warn!(
                    "Socket protect failed ({:?}), continuing without binding: {}",
                    physical_interface, e
                );
            }
        }
    }

    tcp_socket
        .connect(addr)
        .await
        .map_err(|e| TurboError::connection_failed(format!("TCP connect to {addr}: {e}")))
}

/// Happy Eyeballs (RFC 8305): race TCP connections with staggered starts.
///
/// 1. Start connecting to `addrs[0]`
/// 2. After `attempt_delay` (250ms), if not done, *also* start `addrs[1]`
/// 3. Continue staggering until one succeeds or all fail
/// 4. First success cancels all others
pub(super) async fn happy_eyeballs_tcp(
    addrs: &[SocketAddr],
    binding: &socket_protect::SocketBinding,
    attempt_delay: Duration,
    overall_timeout: Duration,
) -> Result<(TcpStream, SocketAddr)> {
    use std::pin::Pin;
    use tokio::time::sleep;

    if addrs.is_empty() {
        return Err(TurboError::connection_failed("No addresses to connect to"));
    }

    // Single address — no racing needed
    if addrs.len() == 1 {
        let stream = tokio::time::timeout(overall_timeout, tcp_connect_raw(addrs[0], binding))
            .await
            .map_err(|_| {
                TurboError::connection_failed(format!(
                    "Connection to {} timed out after {}s",
                    addrs[0],
                    overall_timeout.as_secs()
                ))
            })??;
        return Ok((stream, addrs[0]));
    }

    // Multiple addresses — race with staggered starts (RFC 8305 §5)
    #[allow(unused_assignments)]
    let mut last_error: Option<crate::error::TurboError> = None;
    #[allow(clippy::type_complexity)]
    let mut pending_futures: Vec<
        Pin<Box<dyn Future<Output = (usize, Result<TcpStream>)> + Send>>,
    > = Vec::new();
    let mut next_addr_idx = 1; // First attempt started immediately below

    // Start the first connection attempt immediately
    let iface = binding.clone();
    let addr = addrs[0];
    let iface_clone = iface.clone();
    pending_futures.push(Box::pin(async move {
        let result = tcp_connect_raw(addr, &iface_clone).await;
        (0usize, result)
    }));
    info!("Happy Eyeballs: started attempt 0 → {}", addrs[0]);

    let deadline = tokio::time::Instant::now() + overall_timeout;

    loop {
        // Build the stagger delay (250ms until next attempt, or until deadline)
        let stagger = if next_addr_idx < addrs.len() {
            Some(sleep(attempt_delay))
        } else {
            None // No more addresses to start
        };

        tokio::select! {
            biased;

            // Check if any pending connections completed
            result = async {
                // Poll all pending futures, return the first to complete
                // We use a simple approach: select on the first few futures
                // Since we can't use FuturesUnordered without &mut, we use a custom approach
                poll_any(&mut pending_futures).await
            } => {
                let (idx, connect_result) = result;
                match connect_result {
                    Ok(stream) => {
                        info!(
                            "Happy Eyeballs: attempt {} succeeded → {} (first to connect)",
                            idx, addrs[idx]
                        );
                        // Drop all other pending futures (cancels them)
                        return Ok((stream, addrs[idx]));
                    }
                    Err(e) => {
                        warn!(
                            "Happy Eyeballs: attempt {} failed → {}: {}",
                            idx, addrs[idx], e
                        );
                        last_error = Some(e);

                        // If no more pending and no more to start, give up
                        if pending_futures.is_empty() && next_addr_idx >= addrs.len() {
                            break;
                        }

                        // If stagger timer already fired for this round, start next immediately
                        if next_addr_idx < addrs.len() && pending_futures.is_empty() {
                            let addr = addrs[next_addr_idx];
                            let idx = next_addr_idx;
                            let iface_clone = iface.clone();
                            pending_futures.push(Box::pin(async move {
                                let result = tcp_connect_raw(addr, &iface_clone).await;
                                (idx, result)
                            }));
                            info!("Happy Eyeballs: started attempt {} → {}", idx, addr);
                            next_addr_idx += 1;
                        }
                    }
                }
            }

            // Stagger timer: start the next connection attempt
            _ = async { stagger.unwrap().await }, if stagger.is_some() => {
                if next_addr_idx < addrs.len() {
                    let addr = addrs[next_addr_idx];
                    let idx = next_addr_idx;
                    let iface_clone = iface.clone();
                    pending_futures.push(Box::pin(async move {
                        let result = tcp_connect_raw(addr, &iface_clone).await;
                        (idx, result)
                    }));
                    info!("Happy Eyeballs: started attempt {} → {} (after {}ms stagger)", idx, addr, attempt_delay.as_millis());
                    next_addr_idx += 1;
                }
            }

            // Overall deadline
            _ = tokio::time::sleep_until(deadline) => {
                warn!("Happy Eyeballs: overall timeout ({}s) reached", overall_timeout.as_secs());
                return Err(TurboError::connection_failed(format!(
                    "All connection attempts timed out after {}s",
                    overall_timeout.as_secs()
                )));
            }
        }
    }

    Err(last_error.unwrap_or_else(|| {
        TurboError::connection_failed("All Happy Eyeballs connection attempts failed")
    }))
}

/// Poll a vec of boxed futures, returning the first to complete.
/// Removes the completed future from the vec.
async fn poll_any<T>(futures: &mut Vec<std::pin::Pin<Box<dyn Future<Output = T> + Send>>>) -> T {
    use std::task::Poll;
    use tokio::macros::support::poll_fn;

    assert!(!futures.is_empty(), "poll_any called with empty futures");

    poll_fn(|cx| {
        for i in 0..futures.len() {
            if let Poll::Ready(val) = futures[i].as_mut().poll(cx) {
                drop(futures.swap_remove(i));
                return Poll::Ready(val);
            }
        }
        Poll::Pending
    })
    .await
}

// ─── Shared TCP+TLS setup (TCP / WebSocket / gRPC) ──────────────────────────

/// Which TLS trust decision applies to a connection over a TCP-based transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TlsTrustMode {
    /// The Turbo server terminates TLS. Impersonate `camouflage.target_sni`,
    /// pin the server's SPKI and authenticate via the ClientHello session id.
    Camouflage,
    /// A real host (normally a CDN fronting the Turbo origin) terminates TLS.
    /// Verify it with WebPKI against the connection host and send no
    /// camouflage session id — neither the pin nor the session token could
    /// reach the Turbo server through a TLS-terminating CDN.
    WebPki,
}

/// Chooses the TLS trust mode. CDN/WebPKI is an explicit per-protocol opt-in
/// and is never inferred from a host/SNI mismatch: `transport.sni`,
/// `websocket.host` and `grpc.authority` only name a host, they never change
/// the trust anchor. Without the opt-in, trust follows `camouflage.mode`
/// exactly as plain TCP does — turbo means pin + session-id auth, `none`
/// means ordinary WebPKI.
pub(super) fn tls_trust_mode(config: &ClientConfig, cdn: bool) -> TlsTrustMode {
    if cdn {
        TlsTrustMode::WebPki
    } else if config.camouflage.is_turbo() {
        TlsTrustMode::Camouflage
    } else {
        TlsTrustMode::WebPki
    }
}

/// Wire-format ALPN list for a single transport attempt.
///
/// TCP keeps its historical `[h2, http/1.1]` offer; WebSocket and gRPC each
/// offer exactly one protocol so the server's ALPN selection cannot disagree
/// with the adapter the client runs on that connection. QUIC has its own ALPN
/// and never goes through this helper.
pub(super) fn alpn_for_protocol(protocol: &TransportProtocol) -> &'static [u8] {
    match protocol {
        TransportProtocol::Tcp => b"\x02h2\x08http/1.1",
        TransportProtocol::WebSocket => b"\x08http/1.1",
        TransportProtocol::Grpc => b"\x02h2",
        TransportProtocol::Udp => b"",
    }
}

/// Formats a host name as a URI authority: bare IPv6 literals are bracketed
/// (`[::1]`) because the WebSocket/gRPC client handshakes embed the name in
/// `wss://{name}{path}` / `https://{name}{path}` URIs, where an unbracketed
/// IPv6 literal is unparsable. Already-bracketed input is normalised (never
/// double-bracketed); hostnames and IPv4 literals pass through unchanged.
///
/// This is the opposite form from the TLS server name: [`crate::protocol::tcp::resolve_sni`]
/// returns the bare host (no brackets), suitable for BoringSSL.
pub(super) fn authority_name(name: &str) -> String {
    let bare = crate::config::ServerEndpoint::strip_brackets(name);
    if bare.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{bare}]")
    } else {
        bare.to_owned()
    }
}

/// Resolves the host/authority used in the WS `Host` header or the gRPC
/// `:authority` header: the per-protocol override, then `transport.sni`, then
/// the SNI derived from the server host. This is only the HTTP-layer name; it
/// never influences the TLS trust decision (that is the explicit `cdn` flag).
///
/// The result is URI-authority form (see [`authority_name`]): an IPv6 server
/// host without an override/SNI yields `[::1]`, not the bare `::1` that the
/// TLS layer needs.
pub(super) fn connection_name(
    config: &ClientConfig,
    conn_string: &str,
    override_name: Option<&str>,
) -> String {
    let name = override_name
        .map(str::to_owned)
        .or_else(|| config.transport.sni.clone())
        .unwrap_or_else(|| crate::protocol::tcp::resolve_sni(config, conn_string).to_owned());
    authority_name(&name)
}

/// Performs the TCP + BoringSSL TLS setup shared by the TCP, WebSocket and
/// gRPC transports.
///
/// `alpn` is the wire-format ALPN list for this attempt. `cdn_host` is `Some`
/// only for an explicitly opted-in CDN connection (the required `host` /
/// `authority`), and its presence is the opt-in — a derived server host or
/// `transport.sni` never switches trust. Without it, trust follows
/// `camouflage.mode` exactly like plain TCP. `handshake_timeout` bounds the
/// TLS handshake itself, so a peer that accepts TCP then stalls the ClientHello
/// cannot hang the connection task.
pub(super) async fn connect_tls_stream(
    config: &ClientConfig,
    tcp_stream: TcpStream,
    conn_string: &str,
    alpn: &[u8],
    cdn_host: Option<&str>,
    handshake_timeout: Duration,
) -> Result<SslStream<TcpStream>> {
    let trust = tls_trust_mode(config, cdn_host.is_some());
    let mut connector_builder = crate::protocol::tcp::build_connector(config)?;

    let sni = match trust {
        TlsTrustMode::Camouflage => {
            // Pinning + Chrome fingerprint + target SNI, exactly as TCP.
            let sni = crate::protocol::camouflage::configure(&mut connector_builder, config)?;
            // `configure` offers both h2 and http/1.1; this connection runs a
            // single adapter, so narrow the offer to this attempt's protocol.
            connector_builder.set_alpn_protos(alpn)?;
            sni
        }
        TlsTrustMode::WebPki => {
            // In CDN mode the verified host is the explicitly configured CDN
            // name; otherwise it is the historical `resolve_sni` (which may
            // read `transport.sni`, but only as a *name*, never as a trust
            // switch).
            // Strip brackets so the name handed to BoringSSL is bare: a
            // bracketed literal would be sent verbatim as SNI.
            let sni = cdn_host
                .map(|host| crate::config::ServerEndpoint::strip_brackets(host).to_owned())
                .unwrap_or_else(|| {
                    crate::protocol::tcp::resolve_sni(config, conn_string).to_owned()
                });
            connector_builder.set_alpn_protos(alpn)?;
            sni
        }
    };

    let connector = connector_builder.build();
    let mut ssl_config = connector
        .configure()
        .map_err(|e| TurboError::system(format!("Failed to configure SSL: {e}")))?;

    if trust == TlsTrustMode::Camouflage || config.transport.insecure {
        ssl_config.set_verify_hostname(false);
        debug!("Hostname verification replaced by pinning or disabled");
    }

    // Camouflage: load the HMAC authentication token into the ClientHello
    // legacy_session_id (after configure(), before connect()). A CDN/WebPKI
    // connection sends no token — TLS terminates before the Turbo server.
    if trust == TlsTrustMode::Camouflage {
        crate::protocol::camouflage::apply_session_auth(&mut ssl_config, config, &sni)?;
    }

    tokio::time::timeout(
        handshake_timeout,
        tokio_boring::connect(ssl_config, &sni, tcp_stream),
    )
    .await
    .map_err(|_| {
        TurboError::connection_failed(format!(
            "TLS handshake timed out after {}s",
            handshake_timeout.as_secs()
        ))
    })?
    .map_err(|e| TurboError::connection_failed(format!("TLS handshake failed: {e}")))
}

// ─── TurboClient Connection Methods ────────────────────────────────────────

impl TurboClient {
    /// Resolves the server address, potentially returning multiple IP addresses (IPv4 and IPv6)
    /// if Dual Stack is enabled.
    pub(super) async fn resolve_server_address(&self) -> Result<Vec<SocketAddr>> {
        let connection_string = self.config.server.to_connection_string();

        let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&connection_string)
            .await
            .map_err(|e| {
                TurboError::connection_failed(format!(
                    "Failed to resolve server address '{}': {}",
                    connection_string, e
                ))
            })?
            .collect();

        if addrs.is_empty() {
            return Err(TurboError::connection_failed(format!(
                "Could not resolve any address for '{}'",
                connection_string
            )));
        }

        // Happy Eyeballs (RFC 8305): interleave IPv6 and IPv4 addresses.
        // IPv6 gets first shot, but if it fails instantly (e.g. "Network unreachable"
        // on IPv4-only networks), we immediately try IPv4 without waiting.
        let v6: Vec<SocketAddr> = addrs.iter().filter(|a| a.is_ipv6()).cloned().collect();
        let v4: Vec<SocketAddr> = addrs.iter().filter(|a| a.is_ipv4()).cloned().collect();
        let mut addrs = Vec::with_capacity(v6.len() + v4.len());
        let max_len = std::cmp::max(v6.len(), v4.len());
        for i in 0..max_len {
            if i < v6.len() {
                addrs.push(v6[i]);
            }
            if i < v4.len() {
                addrs.push(v4[i]);
            }
        }

        info!(
            "Resolved addresses (Happy Eyeballs interleaved): {:?}",
            addrs
        );

        Ok(addrs)
    }

    /// Connects to the server using the configured protocols.
    /// For TCP: uses Happy Eyeballs (RFC 8305) to race connections concurrently.
    /// For QUIC: tries addresses sequentially (endpoint reuse constraint).
    pub(super) async fn connect_to_server(
        &mut self,
        resolved_addrs: &[SocketAddr],
    ) -> Result<(TransportStream, SocketAddr, String)> {
        let connection_string = self.config.server.to_connection_string();

        let protocols = self.config.transport.protocols.clone();
        if protocols.is_empty() {
            return Err(TurboError::config_error(
                "No transport protocols specified in configuration",
            ));
        }

        info!(
            "Connection Strategy: Resolved addresses: {:?}, Protocols: {:?}",
            resolved_addrs, protocols
        );

        let connect_timeout = Duration::from_secs(self.config.connection.timeout_s.min(10));
        let mut last_error = None;

        for protocol in &protocols {
            match protocol {
                TransportProtocol::Tcp => {
                    // ── TCP: Happy Eyeballs (RFC 8305) ──
                    info!(
                        "TCP Happy Eyeballs: racing {} addresses with 250ms stagger",
                        resolved_addrs.len()
                    );

                    match happy_eyeballs_tcp(
                        resolved_addrs,
                        &self.socket_binding,
                        Duration::from_millis(250), // RFC 8305 §5: 250ms stagger
                        connect_timeout,
                    )
                    .await
                    {
                        Ok((tcp_stream, winner_addr)) => {
                            // Apply TCP optimizations on the winning connection
                            crate::transport::tcp::apply_all_optimizations(
                                &tcp_stream,
                                self.config.transport.tcp_nodelay,
                            );

                            debug!("TCP connection established to {}", winner_addr);

                            // TLS handshake (shared with WebSocket / gRPC).
                            match connect_tls_stream(
                                &self.config,
                                tcp_stream,
                                &connection_string,
                                alpn_for_protocol(protocol),
                                None,
                                Duration::from_secs(self.config.connection.timeout_s),
                            )
                            .await
                            {
                                Ok(tls_stream) => {
                                    info!(
                                        "TLS connection established: {} (Protocol: TCP, Winner: {})",
                                        connection_string, winner_addr
                                    );

                                    return Ok((
                                        Box::new(tls_stream),
                                        winner_addr,
                                        protocol.to_string(),
                                    ));
                                }
                                Err(e) => {
                                    warn!("TCP TLS handshake failed to {}: {}", winner_addr, e);
                                    last_error = Some(e);
                                }
                            }
                        }
                        Err(e) => {
                            warn!("TCP Happy Eyeballs failed: {}", e);
                            last_error = Some(e);
                        }
                    }
                }
                TransportProtocol::Udp => {
                    // ── QUIC: sequential (endpoint reuse constraint) ──
                    for server_addr in resolved_addrs {
                        info!(
                            "Attempting QUIC connection to {} (timeout: {}s)",
                            server_addr,
                            connect_timeout.as_secs()
                        );

                        match tokio::time::timeout(
                            connect_timeout,
                            self.connect_quic(*server_addr, &connection_string),
                        )
                        .await
                        {
                            Ok(Ok(stream)) => {
                                info!(
                                    "QUIC connection established: {} (Winner: {})",
                                    connection_string, server_addr
                                );
                                return Ok((stream, *server_addr, protocol.to_string()));
                            }
                            Ok(Err(e)) => {
                                warn!("QUIC connect to {} failed: {}", server_addr, e);
                                last_error = Some(e);
                            }
                            Err(_) => {
                                warn!(
                                    "QUIC connect to {} timed out after {}s",
                                    server_addr,
                                    connect_timeout.as_secs()
                                );
                                last_error = Some(TurboError::connection_failed(format!(
                                    "QUIC connect to {} timed out",
                                    server_addr
                                )));
                            }
                        }
                    }
                }
                TransportProtocol::WebSocket | TransportProtocol::Grpc => {
                    // ── WebSocket / gRPC over TCP+TLS: Happy Eyeballs + single ALPN ──
                    info!(
                        "{}: racing {} addresses with 250ms stagger",
                        protocol,
                        resolved_addrs.len()
                    );

                    let override_name = match protocol {
                        TransportProtocol::WebSocket => {
                            self.config.transport.websocket.host.as_deref()
                        }
                        TransportProtocol::Grpc => self.config.transport.grpc.authority.as_deref(),
                        _ => None,
                    };

                    match happy_eyeballs_tcp(
                        resolved_addrs,
                        &self.socket_binding,
                        Duration::from_millis(250), // RFC 8305 §5: 250ms stagger
                        connect_timeout,
                    )
                    .await
                    {
                        Ok((tcp_stream, winner_addr)) => {
                            crate::transport::tcp::apply_all_optimizations(
                                &tcp_stream,
                                self.config.transport.tcp_nodelay,
                            );

                            // Only the explicit per-protocol `cdn` opt-in can
                            // select WebPKI; the override host is then both the
                            // verified CDN name and the HTTP Host/authority.
                            let cdn_host = match protocol {
                                TransportProtocol::WebSocket
                                    if self.config.transport.websocket.cdn =>
                                {
                                    override_name
                                }
                                TransportProtocol::Grpc if self.config.transport.grpc.cdn => {
                                    override_name
                                }
                                _ => None,
                            };
                            let name =
                                connection_name(&self.config, &connection_string, override_name);
                            let tls_stream = connect_tls_stream(
                                &self.config,
                                tcp_stream,
                                &connection_string,
                                alpn_for_protocol(protocol),
                                cdn_host,
                                Duration::from_secs(self.config.connection.timeout_s),
                            )
                            .await;

                            let tls_stream = match tls_stream {
                                Ok(tls) => tls,
                                Err(e) => {
                                    warn!("{} TLS handshake failed: {}", protocol, e);
                                    last_error = Some(e);
                                    continue;
                                }
                            };

                            let handshake_timeout =
                                Duration::from_secs(self.config.connection.timeout_s);
                            let adapter: TransportStream = match protocol {
                                TransportProtocol::WebSocket => {
                                    let path = self.config.transport.websocket.path.clone();
                                    match crate::transport::ws::client_handshake_with_timeout(
                                        tls_stream,
                                        &name,
                                        &path,
                                        handshake_timeout,
                                    )
                                    .await
                                    {
                                        Ok(ws) => Box::new(ws),
                                        Err(e) => {
                                            warn!("WebSocket handshake failed: {}", e);
                                            last_error = Some(e);
                                            continue;
                                        }
                                    }
                                }
                                TransportProtocol::Grpc => {
                                    let path = self.config.transport.grpc.path.clone();
                                    match crate::transport::grpc::client_handshake_with_timeout(
                                        tls_stream,
                                        &name,
                                        &path,
                                        handshake_timeout,
                                    )
                                    .await
                                    {
                                        Ok(grpc) => Box::new(grpc),
                                        Err(e) => {
                                            warn!("gRPC handshake failed: {}", e);
                                            last_error = Some(e);
                                            continue;
                                        }
                                    }
                                }
                                _ => unreachable!("only WebSocket and gRPC reach this arm"),
                            };

                            info!(
                                "TLS connection established: {} (Protocol: {}, Winner: {})",
                                connection_string, protocol, winner_addr
                            );

                            return Ok((adapter, winner_addr, protocol.to_string()));
                        }
                        Err(e) => {
                            warn!("{} Happy Eyeballs failed: {}", protocol, e);
                            last_error = Some(e);
                        }
                    }
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            TurboError::connection_failed(format!(
                "All connection attempts to {:?} failed",
                resolved_addrs
            ))
        }))
    }

    /// QUIC connection handler. Manages endpoint caching, port hopping, and connection reuse.
    pub(super) async fn connect_quic(
        &mut self,
        server_addr: SocketAddr,
        connection_string: &str,
    ) -> Result<TransportStream> {
        info!(
            "Connecting via QUIC: {} → {}",
            connection_string, server_addr
        );

        // Check for Port Hopping Rotation
        if let Some(last_refresh) = self.last_quic_refresh {
            if self.config.transport.port_hopping_interval_s > 0
                && last_refresh.elapsed()
                    > std::time::Duration::from_secs(self.config.transport.port_hopping_interval_s)
            {
                info!("Port Hopping: Rotating QUIC connection and endpoint to new port...");
                self.quic_connection = None;
                self.quic_endpoint = None;
                self.last_quic_refresh = None;
            }
        }

        // QUIC Connection - Attempt Reuse (only when target address still matches)
        if let Some(conn) = &self.quic_connection {
            if conn.close_reason().is_none() && conn.remote_address() == server_addr {
                match conn.open_bi().await {
                    Ok((send, recv)) => {
                        debug!("Reusing existing QUIC connection to {}", server_addr);
                        let stream = QuicStream::new(send, recv);
                        return Ok(Box::new(stream));
                    }
                    Err(e) => {
                        warn!(
                            "Failed to open stream on cached connection: {}, reconnecting...",
                            e
                        );
                        self.quic_connection = None;
                    }
                }
            } else {
                self.quic_connection = None;
            }
        }

        // Get or Create Endpoint (invalidate if address family changed)
        let endpoint =
            if let Some(endpoint) = &self.quic_endpoint {
                let cached_is_ipv6 = endpoint.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
                if cached_is_ipv6 != server_addr.is_ipv6() {
                    info!(
                    "QUIC endpoint address family mismatch (cached: {}, target: {}), recreating",
                    if cached_is_ipv6 { "IPv6" } else { "IPv4" },
                    if server_addr.is_ipv6() { "IPv6" } else { "IPv4" }
                );
                    self.quic_connection = None;
                    let endpoint = crate::protocol::udp::create_endpoint_with_protect(
                        &self.config,
                        server_addr,
                        &self.socket_binding,
                    )?;
                    self.quic_endpoint = Some(endpoint.clone());
                    endpoint
                } else {
                    endpoint.clone()
                }
            } else {
                let endpoint = crate::protocol::udp::create_endpoint_with_protect(
                    &self.config,
                    server_addr,
                    &self.socket_binding,
                )?;
                self.quic_endpoint = Some(endpoint.clone());
                endpoint
            };

        let host = crate::protocol::udp::resolve_sni(&self.config, connection_string);

        info!(
            "Connecting via QUIC to {} ({}, SNI: {}, JLS: {})",
            server_addr,
            if server_addr.is_ipv4() {
                "IPv4"
            } else {
                "IPv6"
            },
            host,
            if self.config.camouflage.is_jls() {
                "enabled"
            } else {
                "disabled"
            },
        );

        let connection = endpoint
            .connect(server_addr, host)
            .map_err(|e| {
                TurboError::connection_failed(format!(
                    "Failed to initiate QUIC connection to {} ({}): {}",
                    server_addr,
                    if server_addr.is_ipv4() {
                        "IPv4"
                    } else {
                        "IPv6"
                    },
                    e
                ))
            })?
            .await
            .map_err(|e| {
                TurboError::connection_failed(format!(
                    "QUIC handshake failed to {} ({}, JLS: {}): {:?}",
                    server_addr,
                    if server_addr.is_ipv4() {
                        "IPv4"
                    } else {
                        "IPv6"
                    },
                    if self.config.camouflage.is_jls() {
                        "enabled"
                    } else {
                        "disabled"
                    },
                    e
                ))
            })?;

        info!("QUIC connection established with {}", server_addr);

        // Cache the connection
        self.quic_connection = Some(connection.clone());
        if self.last_quic_refresh.is_none() {
            self.last_quic_refresh = Some(std::time::Instant::now());
        }

        let (send, recv) = connection.open_bi().await.map_err(|e| {
            TurboError::connection_failed(format!("Failed to open QUIC stream: {}", e))
        })?;

        let stream = QuicStream::new(send, recv);
        Ok(Box::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_config(mode: &str, sni: Option<&str>) -> ClientConfig {
        let mut config: ClientConfig = serde_json::from_str(
            r#"{
                "server": {"host": "127.0.0.1", "port": 9},
                "authentication": {"username": "u", "password": "p"},
                "log": {}
            }"#,
        )
        .expect("minimal client config must parse");
        config.camouflage.mode = mode.to_string();
        config.camouflage.target_sni = "www.microsoft.com".to_string();
        config.transport.sni = sni.map(str::to_owned);
        config
    }

    /// Decodes a wire-format ALPN list (`[len][name]…`) into its protocol names.
    fn alpn_names(wire: &[u8]) -> Vec<&str> {
        let mut names = Vec::new();
        let mut pos = 0;
        while pos < wire.len() {
            let len = wire[pos] as usize;
            pos += 1;
            assert!(pos + len <= wire.len(), "truncated ALPN entry");
            names.push(std::str::from_utf8(&wire[pos..pos + len]).expect("ASCII ALPN name"));
            pos += len;
        }
        names
    }

    #[test]
    fn alpn_offers_exactly_one_protocol_per_tls_transport() {
        assert_eq!(
            alpn_names(alpn_for_protocol(&TransportProtocol::WebSocket)),
            vec!["http/1.1"]
        );
        assert_eq!(
            alpn_names(alpn_for_protocol(&TransportProtocol::Grpc)),
            vec!["h2"]
        );
    }

    #[test]
    fn alpn_keeps_tcp_historical_offer() {
        assert_eq!(
            alpn_names(alpn_for_protocol(&TransportProtocol::Tcp)),
            vec!["h2", "http/1.1"]
        );
    }

    #[test]
    fn trust_mode_turbo_without_opt_in_is_pinned() {
        let config = client_config("turbo", None);
        assert_eq!(tls_trust_mode(&config, false), TlsTrustMode::Camouflage);
    }

    #[test]
    fn trust_mode_explicit_cdn_opt_in_is_webpki() {
        let config = client_config("turbo", None);
        assert_eq!(tls_trust_mode(&config, true), TlsTrustMode::WebPki);
        let config = client_config("none", None);
        assert_eq!(tls_trust_mode(&config, true), TlsTrustMode::WebPki);
    }

    #[test]
    fn trust_mode_uses_webpki_when_camouflage_is_disabled() {
        let config = client_config("none", None);
        assert_eq!(tls_trust_mode(&config, false), TlsTrustMode::WebPki);
    }

    #[test]
    fn transport_sni_does_not_disable_pin_or_session_auth() {
        // Security rule: a `transport.sni` carried over from a `mode = "none"`
        // setup must NOT silently downgrade turbo WS/gRPC to WebPKI. With no
        // explicit CDN opt-in the trust mode stays Camouflage, so the pin
        // callback and `apply_session_auth` still run; the SNI only names the
        // HTTP Host/authority.
        let config = client_config("turbo", Some("vpn.example.com"));
        assert_eq!(tls_trust_mode(&config, false), TlsTrustMode::Camouflage);
        assert_eq!(
            connection_name(&config, "127.0.0.1:443", None),
            "vpn.example.com"
        );
        // Even an explicit host override (the HTTP-layer field) is inert for
        // trust unless the caller passes the CDN opt-in.
        assert_eq!(tls_trust_mode(&config, false), TlsTrustMode::Camouflage);
    }

    #[test]
    fn authority_name_brackets_only_ipv6_literals() {
        assert_eq!(authority_name("example.com"), "example.com");
        assert_eq!(authority_name("192.0.2.1"), "192.0.2.1");
        assert_eq!(authority_name("::1"), "[::1]");
        assert_eq!(authority_name("2001:db8::1"), "[2001:db8::1]");
        // Already bracketed input is normalised, never double-bracketed.
        assert_eq!(authority_name("[::1]"), "[::1]");
        assert_eq!(authority_name("[2001:db8::1]"), "[2001:db8::1]");
    }

    #[test]
    fn connection_name_brackets_derived_ipv6_host() {
        // No override and no configured SNI: the derived IPv6 host must be
        // bracketed for the WS/gRPC URI authority (the TLS layer separately
        // receives the bare form via `resolve_sni`).
        let config = client_config("none", None);
        assert_eq!(connection_name(&config, "[::1]:443", None), "[::1]");
        assert_eq!(
            connection_name(&config, "[2001:db8::1]:443", None),
            "[2001:db8::1]"
        );
        assert_eq!(connection_name(&config, "192.0.2.1:443", None), "192.0.2.1");
        assert_eq!(
            connection_name(&config, "server.example:443", None),
            "server.example"
        );
        // An explicit hostname SNI/override still wins unbracketed.
        let config = client_config("none", Some("sni.example.com"));
        assert_eq!(
            connection_name(&config, "[::1]:443", None),
            "sni.example.com"
        );
    }

    #[test]
    fn connection_name_prefers_override_then_sni_then_server_host() {
        let config = client_config("none", Some("sni.example.com"));
        assert_eq!(
            connection_name(&config, "server.example:443", None),
            "sni.example.com"
        );
        assert_eq!(
            connection_name(&config, "server.example:443", Some("cdn.example.com")),
            "cdn.example.com"
        );
        let config = client_config("none", None);
        assert_eq!(
            connection_name(&config, "server.example:443", None),
            "server.example"
        );
    }

    #[tokio::test]
    async fn tls_handshake_times_out_when_peer_stalls() {
        // A TCP listener that accepts the connection but never answers the
        // ClientHello must not hang connect_tls_stream: the handshake timeout
        // closes the stream and surfaces a connection error.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("local address");
        let held_open = tokio::spawn(async move {
            let (_socket, _peer) = listener.accept().await.expect("accept TCP connection");
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let mut config = client_config("none", None);
        config.transport.insecure = true; // WebPKI still runs, no root loading needed.
        let tcp_stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect to the stalled listener");

        let result = connect_tls_stream(
            &config,
            tcp_stream,
            &addr.to_string(),
            alpn_for_protocol(&TransportProtocol::Tcp),
            None,
            Duration::from_millis(150),
        )
        .await;

        let err = result.expect_err("stalled TLS handshake must fail");
        assert!(
            err.to_string().contains("TLS handshake timed out"),
            "unexpected error: {err}"
        );
        held_open.abort();
    }
}

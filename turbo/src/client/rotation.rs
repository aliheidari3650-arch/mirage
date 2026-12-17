//! MUX relay setup and connection rotation for the Turbo VPN client.
//!
//! Handles parallel connection establishment, address pool building,
//! and TCP/QUIC stream factories for connection rotation.

use crate::auth::client_auth::AuthClient;
use crate::auth::users_file::UsersFileClientAuthenticator;
use crate::config::{ClientConfig, TransportConfig, TransportProtocol};
use crate::network::interface::{Interface, InterfaceIO};
use crate::transport::crypto::{require_connection_keys, ConnectionNonces, KeyPair};
use crate::transport::udp::QuicStream;
use crate::Result;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_boring::SslStream;
use tracing::{info, warn};

use super::connection::{alpn_for_protocol, connect_tls_stream, connection_name, tcp_connect_raw};
use super::relayer::ClientRelayer;
use super::{TransportStream, TurboClient};

/// Derives the directional keys for one MUX connection from the nonce pair
/// negotiated on THAT connection's own auth exchange.
///
/// `Ok(None)` when inner encryption is disabled; missing key or nonces fail
/// closed (never a silent plaintext connection).
fn connection_keys(
    inner_encryption: bool,
    inner_key: Option<&str>,
    nonces: Option<&ConnectionNonces>,
) -> Result<Option<KeyPair>> {
    if !inner_encryption {
        return Ok(None);
    }
    require_connection_keys(inner_key, nonces).map(Some)
}

impl TurboClient {
    /// Sets up the MUX relay with multiple parallel connections.
    ///
    /// Establishes additional connections, authenticates them as secondary
    /// sessions, configures the MuxController, and spawns the connection
    /// factory for rotation.
    ///
    /// Each connection (primary and secondary alike) derives its
    /// inner-encryption directional keys from ITS OWN authentication nonce
    /// exchange — no key pair is ever shared between connections.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn setup_mux_relay<I: InterfaceIO>(
        &mut self,
        interface: Interface<I>,
        primary_reader: tokio::io::ReadHalf<TransportStream>,
        primary_writer: tokio::io::WriteHalf<TransportStream>,
        session_id: [u8; 8],
        primary_nonces: Option<ConnectionNonces>,
        resolved_addrs: &[SocketAddr],
        remote_addr: SocketAddr,
        protocol: &str,
    ) -> Result<ClientRelayer> {
        use crate::transport::mux::{MuxConnection, MuxController, MuxMode, RotationConfig};

        let num_parallel = self.config.transport.parallel_connections as usize;

        // Inner-encryption prerequisites. Fail closed: when encryption is
        // requested but no key is available, refuse to start a MUX tunnel
        // that would silently run in plaintext (mirrors the single-connection
        // relayer and server behaviour).
        let inner_encryption = self.config.obfuscation.inner_encryption;
        let inner_key = self.config.camouflage.inner_key.clone();
        if inner_encryption && inner_key.is_none() {
            return Err(crate::TurboError::config_error(
                "inner_encryption is enabled but inner_key is not set",
            ));
        }
        if inner_encryption {
            info!(
                "Application-layer encryption enabled (ChaCha20-Poly1305, \
                 per-connection keys) for MUX connections"
            );
        }

        // Determine addresses to use for pool connections
        let pool_addrs = self.build_pool_addrs(resolved_addrs, remote_addr);

        // Establish all connections (primary + secondary)
        let mut connections: Vec<MuxConnection<TransportStream>> = Vec::new();

        // Primary connection: keys from the primary auth nonce exchange.
        connections.push(MuxConnection {
            reader: primary_reader,
            writer: primary_writer,
            cipher_keys: connection_keys(
                inner_encryption,
                inner_key.as_deref(),
                primary_nonces.as_ref(),
            )?,
        });

        for i in 1..num_parallel {
            let target_addr = pool_addrs[i % pool_addrs.len()];
            info!(
                "Establishing parallel connection {}/{} to {}",
                i + 1,
                num_parallel,
                target_addr
            );

            match self.connect_to_server(&[target_addr]).await {
                Ok((stream, _, _)) => {
                    let (r, w) = tokio::io::split(stream);
                    let secondary_auth = AuthClient::new(
                        Box::new(UsersFileClientAuthenticator::new(
                            &self.config.authentication,
                            self.config.static_client_ip,
                            self.config.static_client_ip_v6,
                        )),
                        Duration::from_secs(self.config.connection.timeout_s),
                        inner_encryption,
                        inner_key.clone(),
                    );

                    match secondary_auth
                        .authenticate_secondary(r, w, session_id)
                        .await
                    {
                        Ok((reader, writer, nonces)) => {
                            // Keys from THIS connection's own nonce exchange.
                            match connection_keys(
                                inner_encryption,
                                inner_key.as_deref(),
                                nonces.as_ref(),
                            ) {
                                Ok(cipher_keys) => {
                                    connections.push(MuxConnection {
                                        reader,
                                        writer,
                                        cipher_keys,
                                    });
                                    info!("Parallel connection {} joined session", i + 1);
                                }
                                Err(e) => {
                                    warn!(
                                        "Parallel connection {} key derivation failed: {}",
                                        i + 1,
                                        e
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            warn!(
                                "Failed to authenticate parallel connection {}: {}",
                                i + 1,
                                e
                            );
                        }
                    }
                }
                Err(e) => {
                    warn!("Failed to establish parallel connection {}: {}", i + 1, e);
                }
            }
        }

        let mode = MuxMode::parse(&self.config.connection.mux_mode);
        let rotation_config = RotationConfig {
            max_lifetime_s: self.config.connection.max_lifetime_s,
            lifetime_jitter_s: self.config.connection.lifetime_jitter_s,
        };

        // Connection factory channel for rotation
        let (conn_request_tx, mut conn_request_rx) = tokio::sync::mpsc::channel::<
            crate::transport::mux::ConnectionRequest<TransportStream>,
        >(4);

        // Slot → address mapping (each slot rotates to the same address)
        let mut slot_addrs = Vec::with_capacity(num_parallel);
        slot_addrs.push(remote_addr);
        for i in 1..num_parallel {
            slot_addrs.push(pool_addrs[i % pool_addrs.len()]);
        }

        // Spawn connection factory background task
        let auth_config = self.config.authentication.clone();
        let conn_config = self.config.connection.clone();
        let transport_config = self.config.transport.clone();
        let static_ip = self.config.static_client_ip;
        let static_ip_v6 = self.config.static_client_ip_v6;
        let conn_string = self.config.server.to_connection_string();
        let config_clone = self.config.clone();
        let binding = self.socket_binding.clone();
        let active_protocol = protocol.to_string();
        let factory_inner_encryption = inner_encryption;
        let factory_inner_key = inner_key;

        let factory_task = tokio::spawn(async move {
            while let Some((slot_idx, response_tx)) = conn_request_rx.recv().await {
                let target_addr = slot_addrs[slot_idx % slot_addrs.len()];

                info!(
                    "Connection factory: establishing rotation connection to {} ({}) for slot {}",
                    target_addr, active_protocol, slot_idx
                );

                let stream: Option<TransportStream> =
                    match tokio::time::timeout(std::time::Duration::from_secs(15), async {
                        match active_protocol.as_str() {
                            "udp" => {
                                Self::create_quic_rotation_stream(
                                    &config_clone,
                                    target_addr,
                                    &conn_string,
                                    &binding,
                                )
                                .await
                            }
                            "websocket" => {
                                Self::create_ws_rotation_stream(
                                    &config_clone,
                                    &transport_config,
                                    target_addr,
                                    &conn_string,
                                    &binding,
                                )
                                .await
                            }
                            "grpc" => {
                                Self::create_grpc_rotation_stream(
                                    &config_clone,
                                    &transport_config,
                                    target_addr,
                                    &conn_string,
                                    &binding,
                                )
                                .await
                            }
                            _ => {
                                Self::create_tcp_rotation_stream(
                                    &config_clone,
                                    &transport_config,
                                    target_addr,
                                    &conn_string,
                                    &binding,
                                )
                                .await
                            }
                        }
                    })
                    .await
                    {
                        Ok(s) => s,
                        Err(_) => {
                            warn!(
                                "Connection factory: timed out after 15s for slot {}",
                                slot_idx
                            );
                            None
                        }
                    };

                let result = if let Some(stream) = stream {
                    let (r, w) = tokio::io::split(stream);
                    let secondary_auth = AuthClient::new(
                        Box::new(UsersFileClientAuthenticator::new(
                            &auth_config,
                            static_ip,
                            static_ip_v6,
                        )),
                        Duration::from_secs(conn_config.timeout_s),
                        factory_inner_encryption,
                        factory_inner_key.clone(),
                    );
                    match secondary_auth
                        .authenticate_secondary(r, w, session_id)
                        .await
                    {
                        Ok((reader, writer, nonces)) => {
                            // Keys from THIS replacement connection's own
                            // nonce exchange — never a shared pair.
                            match connection_keys(
                                factory_inner_encryption,
                                factory_inner_key.as_deref(),
                                nonces.as_ref(),
                            ) {
                                Ok(cipher_keys) => {
                                    info!("Rotation: new connection authenticated successfully");
                                    Some(MuxConnection {
                                        reader,
                                        writer,
                                        cipher_keys,
                                    })
                                }
                                Err(e) => {
                                    warn!("Rotation key derivation failed: {}", e);
                                    None
                                }
                            }
                        }
                        Err(e) => {
                            warn!("Rotation authentication failed: {}", e);
                            None
                        }
                    }
                } else {
                    None
                };

                let _ = response_tx.send(result);
            }
        });

        let mux = MuxController::new(
            connections,
            mode,
            rotation_config,
            conn_request_tx,
            inner_encryption,
        )?;

        ClientRelayer::start_mux(
            interface,
            mux,
            self.config.obfuscation.clone(),
            Some(factory_task),
        )
    }

    /// Builds the pool of addresses for parallel connections.
    ///
    /// For dual-stack configurations, interleaves IPv4 and IPv6 addresses.
    /// Otherwise, uses the primary address for all connections.
    pub(super) fn build_pool_addrs(
        &self,
        resolved_addrs: &[SocketAddr],
        remote_addr: SocketAddr,
    ) -> Vec<SocketAddr> {
        if self.config.transport.dual_stack && resolved_addrs.len() > 1 {
            let v4_addrs: Vec<_> = resolved_addrs
                .iter()
                .filter(|a| a.is_ipv4())
                .cloned()
                .collect();
            let v6_addrs: Vec<_> = resolved_addrs
                .iter()
                .filter(|a| a.is_ipv6())
                .cloned()
                .collect();

            let max_len = std::cmp::max(v4_addrs.len(), v6_addrs.len());
            let mut pool_addrs = Vec::new();
            for i in 0..max_len {
                if i < v4_addrs.len() {
                    pool_addrs.push(v4_addrs[i]);
                }
                if i < v6_addrs.len() {
                    pool_addrs.push(v6_addrs[i]);
                }
            }

            info!("Dual Stack Enabled: Using pool addresses: {:?}", pool_addrs);
            pool_addrs
        } else {
            vec![remote_addr]
        }
    }

    /// Establishes the rotation TCP socket through the same physical-interface
    /// protection path as the primary connection.
    async fn create_rotation_tcp_stream(
        target_addr: SocketAddr,
        binding: &crate::network::socket_protect::SocketBinding,
    ) -> Option<TcpStream> {
        match tcp_connect_raw(target_addr, binding).await {
            Ok(stream) => Some(stream),
            Err(e) => {
                warn!("Rotation TCP connect failed: {}", e);
                None
            }
        }
    }

    /// Establishes a plain TCP connection and wraps it in TLS using the same
    /// setup as the primary connection path (see `connection::connect_tls_stream`).
    /// Self-contained — does not require &mut self.
    async fn create_tls_rotation_stream(
        config: &ClientConfig,
        transport_config: &TransportConfig,
        target_addr: SocketAddr,
        conn_string: &str,
        protocol: &TransportProtocol,
        binding: &crate::network::socket_protect::SocketBinding,
    ) -> Option<SslStream<TcpStream>> {
        let tcp_stream = Self::create_rotation_tcp_stream(target_addr, binding).await?;

        crate::transport::tcp::apply_all_optimizations(&tcp_stream, transport_config.tcp_nodelay);

        let override_name = match protocol {
            TransportProtocol::WebSocket => transport_config.websocket.host.as_deref(),
            TransportProtocol::Grpc => transport_config.grpc.authority.as_deref(),
            _ => None,
        };

        // CDN/WebPKI is an explicit per-protocol opt-in: only the `cdn` flag
        // together with its required host selects it. A derived server host or
        // `transport.sni` never changes trust. Plain TCP always passes `None`.
        let cdn_host = match protocol {
            TransportProtocol::WebSocket if transport_config.websocket.cdn => override_name,
            TransportProtocol::Grpc if transport_config.grpc.cdn => override_name,
            _ => None,
        };

        match connect_tls_stream(
            config,
            tcp_stream,
            conn_string,
            alpn_for_protocol(protocol),
            cdn_host,
            Duration::from_secs(config.connection.timeout_s),
        )
        .await
        {
            Ok(tls) => Some(tls),
            Err(e) => {
                warn!("Rotation TLS handshake failed: {}", e);
                None
            }
        }
    }

    /// Creates a TCP+TLS stream for connection rotation.
    /// Self-contained — does not require &mut self.
    pub(super) async fn create_tcp_rotation_stream(
        config: &ClientConfig,
        transport_config: &TransportConfig,
        target_addr: SocketAddr,
        conn_string: &str,
        binding: &crate::network::socket_protect::SocketBinding,
    ) -> Option<TransportStream> {
        Self::create_tls_rotation_stream(
            config,
            transport_config,
            target_addr,
            conn_string,
            &TransportProtocol::Tcp,
            binding,
        )
        .await
        .map(|tls| Box::new(tls) as TransportStream)
    }

    /// Creates a WebSocket stream for connection rotation: TCP+TLS with the
    /// single `http/1.1` ALPN, then the WebSocket opening handshake.
    pub(super) async fn create_ws_rotation_stream(
        config: &ClientConfig,
        transport_config: &TransportConfig,
        target_addr: SocketAddr,
        conn_string: &str,
        binding: &crate::network::socket_protect::SocketBinding,
    ) -> Option<TransportStream> {
        let tls = Self::create_tls_rotation_stream(
            config,
            transport_config,
            target_addr,
            conn_string,
            &TransportProtocol::WebSocket,
            binding,
        )
        .await?;
        let name = connection_name(
            config,
            conn_string,
            transport_config.websocket.host.as_deref(),
        );
        let timeout = Duration::from_secs(config.connection.timeout_s);
        match crate::transport::ws::client_handshake_with_timeout(
            tls,
            &name,
            &transport_config.websocket.path,
            timeout,
        )
        .await
        {
            Ok(ws) => Some(Box::new(ws) as TransportStream),
            Err(e) => {
                warn!("Rotation WebSocket handshake failed: {}", e);
                None
            }
        }
    }

    /// Creates a gRPC stream for connection rotation: TCP+TLS with the single
    /// `h2` ALPN, then the HTTP/2/gRPC handshake.
    pub(super) async fn create_grpc_rotation_stream(
        config: &ClientConfig,
        transport_config: &TransportConfig,
        target_addr: SocketAddr,
        conn_string: &str,
        binding: &crate::network::socket_protect::SocketBinding,
    ) -> Option<TransportStream> {
        let tls = Self::create_tls_rotation_stream(
            config,
            transport_config,
            target_addr,
            conn_string,
            &TransportProtocol::Grpc,
            binding,
        )
        .await?;
        let name = connection_name(
            config,
            conn_string,
            transport_config.grpc.authority.as_deref(),
        );
        let timeout = Duration::from_secs(config.connection.timeout_s);
        match crate::transport::grpc::client_handshake_with_timeout(
            tls,
            &name,
            &transport_config.grpc.path,
            timeout,
        )
        .await
        {
            Ok(grpc) => Some(Box::new(grpc) as TransportStream),
            Err(e) => {
                warn!("Rotation gRPC handshake failed: {}", e);
                None
            }
        }
    }

    /// Creates a QUIC bi-stream for connection rotation.
    /// Creates a fresh QUIC endpoint and connection each time to get a new source port
    /// (effectively port hopping on rotation).
    pub(super) async fn create_quic_rotation_stream(
        config: &ClientConfig,
        target_addr: SocketAddr,
        conn_string: &str,
        binding: &crate::network::socket_protect::SocketBinding,
    ) -> Option<TransportStream> {
        // Create a fresh endpoint (new source port each time = implicit port hop)
        let endpoint = match crate::protocol::udp::create_endpoint_with_protect(
            config,
            target_addr,
            binding,
        ) {
            Ok(e) => e,
            Err(e) => {
                warn!("Rotation QUIC endpoint creation failed: {}", e);
                return None;
            }
        };

        let host = crate::protocol::udp::resolve_sni(config, conn_string);

        info!(
            "Rotation: connecting via QUIC to {} (SNI: {})",
            target_addr, host
        );

        // Establish QUIC connection
        let connection = match endpoint.connect(target_addr, host) {
            Ok(connecting) => match connecting.await {
                Ok(conn) => conn,
                Err(e) => {
                    warn!("Rotation QUIC connection failed: {}", e);
                    return None;
                }
            },
            Err(e) => {
                warn!("Rotation QUIC connect initiation failed: {}", e);
                return None;
            }
        };

        // Open a bi-directional stream
        match connection.open_bi().await {
            Ok((send, recv)) => {
                info!("Rotation: QUIC stream opened to {}", target_addr);
                let stream = QuicStream::new(send, recv);
                Some(Box::new(stream) as TransportStream)
            }
            Err(e) => {
                warn!("Rotation QUIC open_bi failed: {}", e);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::packet::Packet;
    use crate::{Result, TurboError};

    /// No-op TUN mock. Never actually used: the fail-closed early return in
    /// `setup_mux_relay` fires before any interface or network activity.
    struct MockInterfaceIO;

    impl crate::network::interface::InterfaceIO for MockInterfaceIO {
        fn create_interface(
            _interface_address: ipnet::IpNet,
            _interface_address_v6: Option<ipnet::IpNet>,
            _mtu: u16,
            _tunnel_gateway: Option<std::net::IpAddr>,
            _interface_name: Option<&str>,
            _routes: Option<&[ipnet::IpNet]>,
            _dns_servers: Option<&[std::net::IpAddr]>,
        ) -> Result<Self>
        where
            Self: Sized,
        {
            Ok(Self)
        }

        fn configure_routes(
            &self,
            _routes: &[ipnet::IpNet],
            _gateway_v4: Option<std::net::IpAddr>,
            _gateway_v6: Option<std::net::IpAddr>,
        ) -> Result<()> {
            Ok(())
        }

        fn configure_dns(&self, _dns_servers: &[std::net::IpAddr]) -> Result<()> {
            Ok(())
        }

        fn cleanup_routes(&self, _routes: &[ipnet::IpNet]) -> Result<()> {
            Ok(())
        }

        fn cleanup_dns(&self, _dns_servers: &[std::net::IpAddr]) -> Result<()> {
            Ok(())
        }

        fn down(&self) -> Result<()> {
            Ok(())
        }

        fn mtu(&self) -> u16 {
            1400
        }

        fn name(&self) -> Option<String> {
            None
        }

        async fn read_packet(&self) -> Result<Packet> {
            Err(TurboError::system("mock interface has no packets"))
        }

        async fn write_packet(&self, _packet: Packet) -> Result<()> {
            Ok(())
        }
    }

    /// Minimal MUX client configuration (parallel connections enabled).
    fn mux_client_config() -> ClientConfig {
        let mut config: ClientConfig = serde_json::from_str(
            r#"{
                "server": {"host": "127.0.0.1", "port": 9},
                "authentication": {"username": "u", "password": "p"},
                "log": {},
                "static_client_ip": null,
                "static_client_ip_v6": null
            }"#,
        )
        .expect("minimal client config must parse");
        config.transport.parallel_connections = 2;
        config
    }

    /// B2 regression: `inner_encryption = true` with `inner_key = None` must
    /// refuse to start the MUX relay (fail closed) — never silently continue
    /// as a plaintext tunnel. The check fires before any connection attempt,
    /// so no server is needed.
    #[tokio::test]
    async fn mux_setup_fails_closed_when_inner_encryption_has_no_key() {
        let mut config = mux_client_config();
        config.obfuscation.inner_encryption = true;
        config.camouflage.inner_key = None;

        let mut client = TurboClient::new(config);
        let interface = crate::network::interface::Interface::<MockInterfaceIO>::create(
            "10.0.0.2/32".parse().unwrap(),
            None,
            1400,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("mock interface creation must succeed");

        // Primary stream halves over an in-memory duplex (never used: the
        // fail-closed check fires before any connection attempt).
        let stream: TransportStream = Box::new(tokio::io::duplex(64).0);
        let (reader, writer) = tokio::io::split(stream);

        let resolved: Vec<SocketAddr> = vec!["127.0.0.1:9".parse().unwrap()];
        let remote: SocketAddr = "127.0.0.1:9".parse().unwrap();

        let result = client
            .setup_mux_relay(
                interface, reader, writer, [0u8; 8], None, &resolved, remote, "tcp",
            )
            .await;

        let err = match result {
            Ok(_) => panic!("MUX setup must fail closed without an inner key"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("inner_key is not set"),
            "error must name the missing key: {err}"
        );
    }

    /// Regression for the Stage 6E rotation gap: an IPv6 server which would
    /// be captured by a v4-only plan must still be dialed through the physical
    /// interface. Loopback destinations are deliberately exempt from binding,
    /// so the test proves two halves: (1) the binding decision for a
    /// non-loopback v6 server is the bound interface, and (2) the real
    /// rotation dial of a loopback v6 server leaves SO_BINDTODEVICE empty and
    /// still connects.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn rotation_v6_loopback_dial_on_v4_only_plan_stays_unbound() {
        use crate::network::route::{ClientRoutePlan, IpFamily};
        use std::os::fd::AsRawFd;

        let plan = ClientRoutePlan::new(
            "10.0.0.2/32".parse().unwrap(),
            None,
            &["0.0.0.0/0".parse().unwrap()],
        );
        assert_eq!(plan.dropped_family(), Some(IpFamily::Ipv6));

        // (1) A non-loopback v6 server keeps the v6 binding on this plan.
        let binding =
            crate::network::socket_protect::SocketBinding::new(Some("lo".into()), true, true);
        assert_eq!(
            binding.for_destination("[2001:db8::1]:443".parse().unwrap()),
            Some("lo")
        );

        let listener = tokio::net::TcpListener::bind("[::1]:0")
            .await
            .expect("bind IPv6 loopback listener");
        let target_addr = listener.local_addr().expect("listener address");
        let accept_task = tokio::spawn(async move { listener.accept().await });

        let stream = TurboClient::create_rotation_tcp_stream(target_addr, &binding)
            .await
            .expect("rotation TCP stream to loopback must connect");
        let mut interface = [0u8; libc::IFNAMSIZ];
        let mut interface_len = interface.len() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                interface.as_mut_ptr() as *mut libc::c_void,
                &mut interface_len,
            )
        };
        assert_eq!(
            result,
            0,
            "SO_BINDTODEVICE query failed: {}",
            std::io::Error::last_os_error()
        );
        let used = interface
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(interface.len());
        // (2) Loopback dials are exempt: the socket must stay unbound.
        assert_eq!(&interface[..used], b"");

        drop(stream);
        accept_task
            .await
            .expect("accept task")
            .expect("accept rotation connection");
    }
}

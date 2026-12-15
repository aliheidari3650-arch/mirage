use crate::protocol::camouflage::auth::{
    unix_now_secs, CamouflageKey, ReplayCache, VerifyResult, NONCE_LEN,
};
use crate::protocol::tls_detect::{parse_client_hello, ClientHelloInfo};
use crate::Result;
use crate::{config::ServerConfig, MirageError};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use super::proxy_pool::{self, ProxyPool};

/// Cap on the number of bytes buffered while waiting for a ClientHello.
/// Beyond this the connection is routed as non-VPN traffic.
const MAX_PREFIX_BYTES: usize = 16 * 1024;

pub enum DispatchResult {
    /// Matched VPN traffic (authorized). Process as VPN.
    Accept(Box<dyn AsyncIo>),
    /// Traffic that did NOT authenticate as VPN. In mirage mode this is
    /// *everything* that is not [`DispatchResult::Accept`]: the raw bytes
    /// (including the buffered prefix) are forwarded to `target_sni:443`,
    /// exactly like the SNI-matching probe path, so a prober only ever sees
    /// the impersonated site — never the Mirage endpoint or its certificate.
    Proxy(Box<dyn AsyncIo>, String),
    /// Non-VPN traffic on a server with camouflage disabled (`mode = none`):
    /// handed to the standard VPN TLS acceptor. Never produced in mirage
    /// mode.
    Fallback(Box<dyn AsyncIo>),
}

pub struct TlsDispatcher {
    target_sni: String,
    /// True when camouflage mode is "mirage": every non-Accept connection is
    /// proxied to the impersonated site instead of reaching the Mirage
    /// TLS endpoint.
    mirage_mode: bool,
    /// Camouflage authentication key; `None` when no secret is configured
    /// (every target-SNI connection is then proxied).
    auth_key: Option<CamouflageKey>,
    /// Shared replay protection for verified session nonces.
    replay_cache: Arc<ReplayCache>,
    /// Overall deadline for collecting a parseable ClientHello. Bounds the
    /// whole read loop (not each read) so a silent or slow-drip connection
    /// cannot pin a dispatch task.
    read_timeout: Duration,
}

impl TlsDispatcher {
    pub fn new(config: &ServerConfig) -> Self {
        let auth_key = config
            .camouflage
            .secret
            .as_deref()
            .map(CamouflageKey::derive);

        // `connection.timeout_s` or 10 s, whichever is smaller. `clamp` guards
        // a degenerate `timeout_s = 0` from instantly killing every
        // connection at the front door.
        let read_timeout = Duration::from_secs(config.connection.timeout_s.clamp(1, 10));

        Self {
            target_sni: config.camouflage.target_sni.clone(),
            mirage_mode: config.camouflage.is_mirage(),
            auth_key,
            replay_cache: Arc::new(ReplayCache::new()),
            read_timeout,
        }
    }

    /// Routes a connection that did not authenticate as VPN traffic.
    ///
    /// In mirage mode *everything* that is not [`DispatchResult::Accept`] goes
    /// to the impersonated site — a real site also answers unknown SNIs,
    /// malformed and fragmented hellos, and the prober must never reach the
    /// Mirage endpoint or see its certificate. With camouflage disabled
    /// (`mode = none`) the connection falls back to the standard VPN TLS
    /// acceptor, as before.
    fn route_non_vpn(&self, stream: Box<dyn AsyncIo>) -> DispatchResult {
        if self.mirage_mode {
            debug!(
                "Routing non-VPN traffic (SNI/auth mismatch or unparsable) to proxy target {}",
                self.target_sni
            );
            DispatchResult::Proxy(stream, self.target_sni.clone())
        } else {
            debug!("Routing non-VPN traffic to the standard TLS acceptor");
            DispatchResult::Fallback(stream)
        }
    }

    /// Inspects the initial bytes of a TCP stream to decide how to route it.
    ///
    /// The ClientHello must arrive (in full) within [`Self::read_timeout`];
    /// on deadline the connection is closed so a silent peer cannot hold a
    /// task — and can never see the Mirage endpoint.
    pub async fn dispatch(&self, mut stream: TcpStream) -> Result<DispatchResult> {
        // [新增] 强制开启 TCP_NODELAY，这对降低延迟至关重要
        // 否则在 Buffer 模式下，小包（如 Ping）会被 OS 卡住等待合并
        if let Err(e) = stream.set_nodelay(true) {
            warn!("Failed to set TCP_NODELAY on incoming connection: {}", e);
        }

        let mut buf = Vec::with_capacity(4096);
        let mut temp_buf = [0u8; 1024];
        let deadline = tokio::time::Instant::now() + self.read_timeout;

        // Loop until we have enough data to decide or fail
        loop {
            // Check if we hit size limit to prevent DoS
            if buf.len() > MAX_PREFIX_BYTES {
                warn!(
                    "ClientHello buffer exceeded {} bytes; routing as non-VPN",
                    MAX_PREFIX_BYTES
                );
                return Ok(self.route_non_vpn(Box::new(PrefixedStream::new(buf, stream))));
            }

            let n = match tokio::time::timeout_at(deadline, stream.read(&mut temp_buf)).await {
                Ok(read) => read?,
                Err(_elapsed) => {
                    // No ClientHello within the deadline. Dropping `stream`
                    // closes the connection: a silent or slow-drip peer must
                    // not pin a task (and must never reach the Mirage
                    // endpoint, whose certificate a stalled handshake could
                    // still expose in none-routing).
                    debug!(
                        "ClientHello deadline of {} s exceeded; closing connection",
                        self.read_timeout.as_secs()
                    );
                    return Err(MirageError::system(format!(
                        "no ClientHello within {} s; closing connection",
                        self.read_timeout.as_secs()
                    )));
                }
            };
            if n == 0 {
                // EOF before a decision was possible.
                if buf.is_empty() {
                    // The peer never sent a byte: there is nothing to
                    // forward and nothing to answer (a closed socket cannot
                    // receive a certificate). Close instead of opening an
                    // upstream proxy connection that would just sit idle.
                    debug!("Connection closed before any byte was sent; dropping");
                    return Err(MirageError::system(
                        "connection closed before ClientHello; dropping",
                    ));
                }
                // Partial data then close: route what we have like any other
                // non-VPN traffic.
                return Ok(self.route_non_vpn(Box::new(PrefixedStream::new(buf, stream))));
            }

            buf.extend_from_slice(&temp_buf[..n]);

            match parse_client_hello(&buf) {
                Ok(Some(info)) => {
                    let prefixed_stream = Box::new(PrefixedStream::new(buf, stream));
                    return self.decide(prefixed_stream, info);
                }
                Ok(None) => {
                    // Incomplete, continue reading
                    debug!("ClientHello incomplete, buffered {} bytes", buf.len());
                    continue;
                }
                Err(e) => {
                    warn!(
                        "TLS Parse Failed: {}. Buffer size: {}. First 16 bytes: {:02x?}",
                        e,
                        buf.len(),
                        &buf[..std::cmp::min(16, buf.len())]
                    );
                    // Not a valid ClientHello (malformed or fragmented
                    // across TLS records): the safe answer is non-VPN
                    // routing — mirage mode proxies it to the real site.
                    let prefixed_stream = Box::new(PrefixedStream::new(buf, stream));
                    return Ok(self.route_non_vpn(prefixed_stream));
                }
            }
        }
    }

    fn decide(&self, stream: Box<dyn AsyncIo>, info: ClientHelloInfo) -> Result<DispatchResult> {
        if let Some(sni) = &info.sni {
            if sni == &self.target_sni {
                // SNI matches the disguised domain: authenticate via the
                // HMAC tag in the ClientHello legacy_session_id.
                if let (Some(key), Some(sid)) = (&self.auth_key, info.session_id.as_deref()) {
                    let now = unix_now_secs();
                    let (result, token_timestamp) = key.verify_with_timestamp(sid, sni, now);
                    if result == VerifyResult::Accepted {
                        // Replay check runs only AFTER MAC and timestamp
                        // verification, so unauthenticated probes can never
                        // evict entries from the shared cache.
                        // `verify_with_timestamp` only accepts 32-byte IDs, so
                        // the nonce slice is in range, and it returns the
                        // verified timestamp exactly on acceptance, so the
                        // replay entry expires at
                        // timestamp + window + slack (not a fixed TTL from
                        // first use, which could expire while the token is
                        // still valid).
                        let mut nonce = [0u8; NONCE_LEN];
                        nonce.copy_from_slice(&sid[..NONCE_LEN]);
                        if let Some(token_timestamp) = token_timestamp {
                            if self.replay_cache.check_and_insert_with_token_timestamp(
                                &nonce,
                                now as u64,
                                token_timestamp as u64,
                            ) {
                                debug!("Camouflage Match: SNI={} valid session auth -> VPN", sni);
                                return Ok(DispatchResult::Accept(stream));
                            }

                            info!("Camouflage Replay Detected: SNI={} duplicate nonce", sni);
                            return Ok(self.route_non_vpn(stream));
                        }
                    }
                }

                info!(
                    "Camouflage Probe Detected: SNI={} No Valid Session Auth",
                    sni
                );
                return Ok(self.route_non_vpn(stream));
            }
        }

        // SNI mismatch or no SNI: non-VPN traffic (mirage mode proxies it to
        // the impersonated site, exactly like any other probe).
        debug!("Non-VPN traffic: SNI={:?}", info.sni);
        Ok(self.route_non_vpn(stream))
    }
}

/// A wrapper that makes `TcpStream` compatible with `dyn AsyncIo`
/// Not strictly necessary if we use generics, but simplifies `DispatchResult` to use `Box<dyn AsyncIo>`
pub trait AsyncIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync> AsyncIo for T {}

/// A stream that reads from a prefix buffer first, then the underlying stream.
pub struct PrefixedStream<S> {
    prefix: std::io::Cursor<Vec<u8>>,
    stream: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, stream: S) -> Self {
        Self {
            prefix: std::io::Cursor::new(prefix),
            stream,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // First try to read from prefix
        if self.prefix.position() < self.prefix.get_ref().len() as u64 {
            let b = self.prefix.get_ref();
            let pos = self.prefix.position() as usize;
            let available = &b[pos..];

            let to_read = std::cmp::min(available.len(), buf.remaining());
            buf.put_slice(&available[..to_read]);
            self.prefix.set_position((pos + to_read) as u64);
            return std::task::Poll::Ready(Ok(()));
        }

        // If prefix exhausted, read from stream
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Proxies a TCP connection to the camouflage target via the shared
/// [`ProxyPool`].
///
/// A global concurrent-proxy slot ([`MAX_CONCURRENT_PROXY`]) is acquired
/// up front (non-blocking) and held for the whole relay; when the cap is
/// reached the probe is closed immediately — fail closed, never queued, so
/// an unauthenticated flood cannot park permits. The pool supplies either a
/// pre-warmed upstream connection or a direct connect against already
/// cached addresses — the probe path never performs a DNS lookup. With an
/// empty cache (target never resolved) the probe connection is simply
/// closed: forwarding nothing is the safest camouflage answer and avoids a
/// DNS leak and a timing oracle.
pub async fn proxy_connection(source: Box<dyn AsyncIo>, pool: &ProxyPool) -> Result<()> {
    let Some(_proxy_slot) = pool.try_acquire_proxy_slot() else {
        debug!(
            "Concurrent proxy cap of {} reached; closing probe connection immediately",
            proxy_pool::MAX_CONCURRENT_PROXY
        );
        return Ok(());
    };

    debug!("Proxying probe to target '{}'", pool.target_host());

    let target = match pool.acquire().await {
        Some(target) => target,
        None => {
            debug!(
                "No cached upstream address for '{}'; closing probe connection",
                pool.target_host()
            );
            return Ok(());
        }
    };

    proxy_pool::relay(source, target, pool.limits()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AuthType, CamouflageConfig, ClientAuthenticationConfig, ClientConfig, LogConfig,
        ServerAuthenticationConfig, ServerConfig,
    };
    use std::path::PathBuf;

    const SECRET: &str = "dispatcher-secret-0123456789abcdef012";
    const TARGET_SNI: &str = "www.microsoft.com";

    /// A no-op stream satisfying `AsyncIo` for `decide()` tests.
    struct DummyStream;

    impl tokio::io::AsyncRead for DummyStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for DummyStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Builds a camouflage config for the given mode. All fields are explicit
    /// because `CamouflageConfig` implements `Drop` (zeroize) and cannot use
    /// struct update syntax.
    fn test_camouflage_config(mode: &str, secret: Option<&str>) -> CamouflageConfig {
        CamouflageConfig {
            mode: mode.to_string(),
            target_sni: TARGET_SNI.to_string(),
            short_ids: Vec::new(),
            secret: secret.map(str::to_string),
            jls_password: None,
            jls_iv: None,
            inner_key: None,
            server_pins: Vec::new(),
        }
    }

    fn test_server_config(mode: &str, secret: Option<&str>) -> ServerConfig {
        ServerConfig {
            name: "test".to_string(),
            interface_name: None,
            certificate_file: PathBuf::from("/nonexistent/cert.pem"),
            certificate_key_file: PathBuf::from("/nonexistent/key.pem"),
            bind_address: "127.0.0.1".parse().unwrap(),
            bind_port: 0,
            reuse_socket: false,
            tunnel_network: "10.0.0.1/24".parse().unwrap(),
            tunnel_network_v4: None,
            tunnel_network_v6: None,
            isolate_clients: true,
            authentication: ServerAuthenticationConfig {
                auth_type: AuthType::UsersFile,
                users_file: PathBuf::from("/nonexistent/users"),
            },
            connection: Default::default(),
            obfuscation: Default::default(),
            camouflage: test_camouflage_config(mode, secret),
            log: LogConfig {
                level: "info".to_string(),
            },
            post_up: Vec::new(),
            post_down: Vec::new(),
            quic_enabled: false,
            quic_bind_port: 443,
            websocket: Default::default(),
            grpc: Default::default(),
            fallback: Default::default(),
            cdn_server_names: Vec::new(),
        }
    }

    fn hello(sni: Option<&str>, session_id: Option<Vec<u8>>) -> ClientHelloInfo {
        ClientHelloInfo {
            sni: sni.map(str::to_string),
            session_id,
            alpn: None,
        }
    }

    fn variant(result: &DispatchResult) -> &'static str {
        match result {
            DispatchResult::Accept(_) => "accept",
            DispatchResult::Proxy(_, _) => "proxy",
            DispatchResult::Fallback(_) => "fallback",
        }
    }

    #[test]
    fn valid_session_id_accepts() {
        let dispatcher = TlsDispatcher::new(&test_server_config("mirage", Some(SECRET)));
        let key = CamouflageKey::derive(SECRET);
        let sid = key.make_session_id(TARGET_SNI, unix_now_secs());

        let result = dispatcher
            .decide(
                Box::new(DummyStream),
                hello(Some(TARGET_SNI), Some(sid.to_vec())),
            )
            .unwrap();
        assert_eq!(variant(&result), "accept");
    }

    #[test]
    fn replayed_session_id_proxies() {
        let dispatcher = TlsDispatcher::new(&test_server_config("mirage", Some(SECRET)));
        let key = CamouflageKey::derive(SECRET);
        let sid = key.make_session_id(TARGET_SNI, unix_now_secs());

        let first = dispatcher
            .decide(
                Box::new(DummyStream),
                hello(Some(TARGET_SNI), Some(sid.to_vec())),
            )
            .unwrap();
        assert_eq!(variant(&first), "accept");

        // The same token again (within the TTL) is a replay -> Proxy.
        let second = dispatcher
            .decide(
                Box::new(DummyStream),
                hello(Some(TARGET_SNI), Some(sid.to_vec())),
            )
            .unwrap();
        assert_eq!(variant(&second), "proxy");
    }

    #[test]
    fn missing_or_invalid_session_id_proxies() {
        let dispatcher = TlsDispatcher::new(&test_server_config("mirage", Some(SECRET)));
        let attacker_key = CamouflageKey::derive("attacker-knows-not-the-secret-012345678");

        // No session ID at all.
        let result = dispatcher
            .decide(Box::new(DummyStream), hello(Some(TARGET_SNI), None))
            .unwrap();
        assert_eq!(variant(&result), "proxy");

        // Session ID signed with the wrong secret.
        let forged = attacker_key.make_session_id(TARGET_SNI, unix_now_secs());
        let result = dispatcher
            .decide(
                Box::new(DummyStream),
                hello(Some(TARGET_SNI), Some(forged.to_vec())),
            )
            .unwrap();
        assert_eq!(variant(&result), "proxy");

        // Attacker-controlled garbage lengths must never panic.
        for bad_len in [0usize, 1, 16, 20, 31, 33, 64] {
            let result = dispatcher
                .decide(
                    Box::new(DummyStream),
                    hello(Some(TARGET_SNI), Some(vec![0xA5; bad_len])),
                )
                .unwrap();
            assert_eq!(variant(&result), "proxy", "len {bad_len} must proxy");
        }

        // Valid MAC but stale timestamp is also a probe.
        let key = CamouflageKey::derive(SECRET);
        let stale = key.make_session_id(
            TARGET_SNI,
            unix_now_secs()
                .saturating_add(crate::protocol::camouflage::auth::TIMESTAMP_WINDOW_S + 10),
        );
        let result = dispatcher
            .decide(
                Box::new(DummyStream),
                hello(Some(TARGET_SNI), Some(stale.to_vec())),
            )
            .unwrap();
        assert_eq!(variant(&result), "proxy");
    }

    #[test]
    fn mirage_other_sni_and_no_sni_are_proxied() {
        // In mirage mode a prober with a random SNI (or no SNI) must be
        // proxied to the impersonated site, never reach the Mirage endpoint.
        let dispatcher = TlsDispatcher::new(&test_server_config("mirage", Some(SECRET)));
        let key = CamouflageKey::derive(SECRET);
        // Even a perfectly valid token does not match a different SNI.
        let sid = key.make_session_id(TARGET_SNI, unix_now_secs());

        let result = dispatcher
            .decide(
                Box::new(DummyStream),
                hello(Some("other.example.com"), Some(sid.to_vec())),
            )
            .unwrap();
        assert_eq!(variant(&result), "proxy");

        // No SNI -> Proxy too.
        let result = dispatcher
            .decide(Box::new(DummyStream), hello(None, Some(sid.to_vec())))
            .unwrap();
        assert_eq!(variant(&result), "proxy");
    }

    #[test]
    fn none_mode_other_sni_and_no_sni_fall_back() {
        // With camouflage disabled there is no site to impersonate: unknown
        // traffic goes to the standard VPN TLS acceptor as before.
        let dispatcher = TlsDispatcher::new(&test_server_config("none", None));

        let result = dispatcher
            .decide(
                Box::new(DummyStream),
                hello(Some("other.example.com"), None),
            )
            .unwrap();
        assert_eq!(variant(&result), "fallback");

        let result = dispatcher
            .decide(Box::new(DummyStream), hello(None, None))
            .unwrap();
        assert_eq!(variant(&result), "fallback");
    }

    #[test]
    fn none_mode_probe_falls_back() {
        // mode = none: even target-SNI traffic without valid auth goes to the
        // standard acceptor (no camouflage contract to uphold).
        let dispatcher = TlsDispatcher::new(&test_server_config("none", None));
        let result = dispatcher
            .decide(Box::new(DummyStream), hello(Some(TARGET_SNI), None))
            .unwrap();
        assert_eq!(variant(&result), "fallback");
    }

    #[test]
    fn no_secret_proxies_all_target_sni_traffic() {
        // Fail-safe: a mirage-mode server without a configured secret proxies
        // everything that claims its SNI instead of accepting it.
        let dispatcher = TlsDispatcher::new(&test_server_config("mirage", None));
        let key = CamouflageKey::derive(SECRET);
        let sid = key.make_session_id(TARGET_SNI, unix_now_secs());

        let result = dispatcher
            .decide(
                Box::new(DummyStream),
                hello(Some(TARGET_SNI), Some(sid.to_vec())),
            )
            .unwrap();
        assert_eq!(variant(&result), "proxy");
    }

    // ─── dispatch()-level routing over real loopback sockets ────────────────

    /// Binds an ephemeral loopback listener and returns the connected
    /// (server-side, client-side) stream pair.
    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    #[tokio::test]
    async fn mirage_parse_error_is_proxied() {
        use tokio::io::AsyncWriteExt;

        let (server, mut client) = socket_pair().await;
        // Plain HTTP garbage: not a TLS record at all.
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: probe\r\n\r\n")
            .await
            .unwrap();

        let dispatcher = TlsDispatcher::new(&test_server_config("mirage", Some(SECRET)));
        let result = dispatcher.dispatch(server).await.unwrap();
        match result {
            DispatchResult::Proxy(_, target) => assert_eq!(target, TARGET_SNI),
            other => panic!("expected Proxy, got {}", variant(&other)),
        }
    }

    #[tokio::test]
    async fn mirage_oversized_input_is_proxied() {
        use tokio::io::AsyncWriteExt;

        let (server, mut client) = socket_pair().await;
        // An incomplete TLS record claiming a huge length: the parser keeps
        // asking for more data until the size cap trips.
        let mut garbage = vec![0x16, 0x03, 0x01, 0xFF, 0xFF];
        garbage.extend_from_slice(&vec![0x41; MAX_PREFIX_BYTES + 1024]);

        // Write concurrently: 17 KiB may not fit in the socket buffers alone.
        let writer = tokio::spawn(async move {
            client.write_all(&garbage).await.unwrap();
        });

        let dispatcher = TlsDispatcher::new(&test_server_config("mirage", Some(SECRET)));
        let result = dispatcher.dispatch(server).await.unwrap();
        writer.await.unwrap();
        assert!(matches!(result, DispatchResult::Proxy(_, _)));
    }

    #[tokio::test]
    async fn mirage_split_hello_is_proxied() {
        use tokio::io::AsyncWriteExt;

        let (server, mut client) = socket_pair().await;
        // A ClientHello fragmented across two TLS records. Only the first
        // record is parsed; its truncated fields are a parse error, and the
        // safe answer is Proxy (reassembly is deliberately not implemented).
        let mut record1 = vec![0x16, 0x03, 0x01, 0x00, 0x27]; // record len 39
        record1.extend_from_slice(&[0x01, 0x00, 0x30, 0x2A]); // ClientHello header
        record1.extend_from_slice(&[0x03, 0x03]); // client_version
        record1.extend_from_slice(&[0xAB; 32]); // random (record cut inside)
        record1.push(0x20); // session_id len = 32, but no bytes follow here

        let mut record2 = vec![0x16, 0x03, 0x01, 0x00, 0x20];
        record2.extend_from_slice(&[0xCD; 32]); // "rest of the hello"

        client.write_all(&record1).await.unwrap();
        client.write_all(&record2).await.unwrap();

        let dispatcher = TlsDispatcher::new(&test_server_config("mirage", Some(SECRET)));
        let result = dispatcher.dispatch(server).await.unwrap();
        assert!(matches!(result, DispatchResult::Proxy(_, _)));
    }

    #[tokio::test]
    async fn none_mode_parse_error_falls_back() {
        use tokio::io::AsyncWriteExt;

        let (server, mut client) = socket_pair().await;
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: probe\r\n\r\n")
            .await
            .unwrap();

        let dispatcher = TlsDispatcher::new(&test_server_config("none", None));
        let result = dispatcher.dispatch(server).await.unwrap();
        assert!(matches!(result, DispatchResult::Fallback(_)));
    }

    #[tokio::test]
    async fn none_mode_oversized_falls_back() {
        use tokio::io::AsyncWriteExt;

        let (server, mut client) = socket_pair().await;
        let mut garbage = vec![0x16, 0x03, 0x01, 0xFF, 0xFF];
        garbage.extend_from_slice(&vec![0x41; MAX_PREFIX_BYTES + 1024]);

        let writer = tokio::spawn(async move {
            client.write_all(&garbage).await.unwrap();
        });

        let dispatcher = TlsDispatcher::new(&test_server_config("none", None));
        let result = dispatcher.dispatch(server).await.unwrap();
        writer.await.unwrap();
        assert!(matches!(result, DispatchResult::Fallback(_)));
    }

    #[tokio::test]
    async fn clienthello_deadline_closes_silent_connection() {
        // A silent connection must not pin a dispatch task: the read loop is
        // bounded by min(connection.timeout_s, 10 s) and closes on deadline.
        let (server, _client_stays_open) = socket_pair().await;

        let mut config = test_server_config("mirage", Some(SECRET));
        config.connection.timeout_s = 1; // deadline: min(1, 10) = 1 s
        let dispatcher = TlsDispatcher::new(&config);

        let started = std::time::Instant::now();
        let result = dispatcher.dispatch(server).await;
        let elapsed = started.elapsed();

        assert!(
            result.is_err(),
            "silent connection must be closed, not routed"
        );
        assert!(
            elapsed.as_secs() < 10,
            "deadline should fire after ~1 s, took {elapsed:?}"
        );
    }

    // ─── Real loopback: token in ClientHello, verified on the wire ──────────

    #[tokio::test]
    async fn loopback_client_hello_carries_verifying_session_id() {
        use crate::protocol::camouflage::{apply_session_auth, configure};
        use crate::protocol::tls_detect::parse_client_hello;
        use boring::ssl::{SslAcceptor, SslMethod};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const TEST_SECRET: &str = "loopback-secret-0123456789abcdef0123456";
        const CERT: &[u8] = include_bytes!("../../../mirage-tests/tests/static/server_cert.pem");
        const KEY: &[u8] = include_bytes!("../../../mirage-tests/tests/static/server_key.pem");

        let mut config = ClientConfig {
            server: crate::config::ServerEndpoint {
                host: "127.0.0.1".to_string(),
                port: 0,
            },
            authentication: ClientAuthenticationConfig {
                auth_type: AuthType::UsersFile,
                username: "test".to_string(),
                password: "test".to_string(),
                trusted_certificate_paths: Vec::new(),
                trusted_certificates: Vec::new(),
            },
            transport: Default::default(),
            connection: Default::default(),
            obfuscation: Default::default(),
            network: Default::default(),
            camouflage: test_camouflage_config("mirage", Some(TEST_SECRET)),
            log: LogConfig {
                level: "info".to_string(),
            },
            static_client_ip: None,
            static_client_ip_v6: None,
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        config.server.port = addr.port();

        // Stage 3D: the client now verifies the server certificate against
        // camouflage.server_pins, so pin the test certificate the server
        // below presents (mirage-tests/tests/static/server_cert.pem).
        config.camouflage.server_pins =
            vec!["sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=".to_string()];

        // Server side: read the raw ClientHello, authenticate the token,
        // then finish the TLS handshake over the buffered stream.
        let server = tokio::spawn(async move {
            let key = CamouflageKey::derive(TEST_SECRET);
            let replay_cache = ReplayCache::new();

            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = stream;
            let mut buf: Vec<u8> = Vec::with_capacity(4096);
            let mut chunk = [0u8; 4096];
            let info = loop {
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0, "client closed before sending a ClientHello");
                buf.extend_from_slice(&chunk[..n]);
                match parse_client_hello(&buf) {
                    Ok(Some(info)) => break info,
                    Ok(None) => continue,
                    Err(e) => panic!("ClientHello parse failed: {e}"),
                }
            };

            // The exact 32-byte session ID is on the wire and verifies.
            let sid = info
                .session_id
                .as_deref()
                .expect("session_id must be present");
            assert_eq!(sid.len(), 32);
            assert_eq!(info.sni.as_deref(), Some(TARGET_SNI));
            let now = unix_now_secs();
            let (result, token_timestamp) = key.verify_with_timestamp(sid, TARGET_SNI, now);
            assert_eq!(result, VerifyResult::Accepted);
            let token_timestamp = token_timestamp.expect("accepted token carries its timestamp");

            // Not a replay: the nonce is fresh.
            let nonce: [u8; NONCE_LEN] = sid[..NONCE_LEN].try_into().unwrap();
            assert!(replay_cache.check_and_insert_with_token_timestamp(
                &nonce,
                now as u64,
                token_timestamp as u64,
            ));

            // ALPN is exactly the standard browser list — no auth token.
            let alpn = info.alpn.as_deref().expect("ALPN must be present");
            assert_eq!(alpn, &["h2".to_string(), "http/1.1".to_string()]);

            // TLS acceptor over the raw bytes we already consumed.
            let cert = boring::x509::X509::from_pem(CERT).unwrap();
            let pkey = boring::pkey::PKey::private_key_from_pem(KEY).unwrap();
            let mut builder =
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
            builder.set_certificate(&cert).unwrap();
            builder.set_private_key(&pkey).unwrap();
            let acceptor = builder.build();

            let mut tls = tokio_boring::accept(&acceptor, PrefixedStream::new(buf, stream))
                .await
                .map_err(|_| "TLS accept failed")
                .unwrap();
            let mut echo = [0u8; 4];
            let n = tls.read(&mut echo).await.unwrap();
            assert_eq!(n, 4);
            assert_eq!(&echo, b"ping");
        });

        // Client side: the real production path (configure + apply_session_auth).
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut builder = crate::protocol::tcp::build_connector(&config).unwrap();
        let sni = configure(&mut builder, &config).unwrap();
        let connector = builder.build();
        let mut ssl_config = connector.configure().unwrap();
        ssl_config.set_verify_hostname(false);
        apply_session_auth(&mut ssl_config, &config, &sni).unwrap();
        let mut tls = tokio_boring::connect(ssl_config, &sni, tcp).await.unwrap();
        tls.write_all(b"ping").await.unwrap();
        tls.flush().await.unwrap();

        server.await.unwrap();
    }
}

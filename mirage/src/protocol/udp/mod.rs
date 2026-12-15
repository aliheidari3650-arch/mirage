//! UDP (QUIC) protocol support for Mirage.
//!
//! Provides functions to build QUIC client configurations including
//! rustls crypto setup, certificate loading, and endpoint creation.

use crate::config::{ClientConfig, ServerEndpoint};
use crate::crypto::no_verify::NoVerifier;
use crate::error::{MirageError, Result};
use crate::transport::udp::common_transport_config;

use tracing::{debug, info, warn};

/// True when the bundled Mozilla root store must replace the platform store.
///
/// Only Android ships the bundle, and only when the native store is empty
/// (an Android app sandbox has no OpenSSL-style CA path). Desktop and iOS
/// always keep their native store, even when it is empty.
fn select_bundled_roots(target_is_android: bool, native_root_count: usize) -> bool {
    target_is_android && native_root_count == 0
}

/// Builds a `rustls::ClientConfig` for QUIC connections.
///
/// This handles system root cert loading, user-specified cert loading,
/// ALPN configuration (h3), and optional insecure mode.
pub fn build_rustls_config(config: &ClientConfig) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();

    // Load system root certificates
    let native_certs = rustls_native_certs::load_native_certs();
    if !native_certs.errors.is_empty() {
        warn!(
            "Errors loading native certs for QUIC: {:?}",
            native_certs.errors
        );
    }

    // Android app sandboxes have no OpenSSL-style CA path (openssl-probe only
    // knows Termux), so an empty native store falls back to the bundled
    // Mozilla roots there. Desktop and iOS keep native-only loading (owner
    // decision Q12; recorded in reports/m7a_author.md).
    let use_bundled_roots =
        select_bundled_roots(cfg!(target_os = "android"), native_certs.certs.len());

    let mut loaded_count = 0;
    #[cfg(target_os = "android")]
    if use_bundled_roots {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        loaded_count = roots.roots.len();
        debug!(
            "Loaded {} bundled Mozilla root certificates for QUIC (native store empty on Android)",
            loaded_count
        );
    }
    #[cfg(not(target_os = "android"))]
    let _ = use_bundled_roots;

    if !use_bundled_roots {
        for cert in native_certs.certs {
            if roots.add(cert).is_ok() {
                loaded_count += 1;
            }
        }
        debug!("Loaded {} system root certificates for QUIC", loaded_count);
    }

    // Load user-specified certificates from files
    for path in &config.authentication.trusted_certificate_paths {
        let file = std::fs::File::open(path).map_err(|e| {
            MirageError::config_error(format!("Failed to open CA file {:?}: {}", path, e))
        })?;
        let mut reader = std::io::BufReader::new(file);
        for cert in rustls_pemfile::certs(&mut reader) {
            let cert = cert.map_err(|e| {
                MirageError::config_error(format!("Failed to parse CA cert: {}", e))
            })?;
            roots
                .add(cert)
                .map_err(|e| MirageError::config_error(format!("Failed to add CA cert: {}", e)))?;
        }
    }

    // Load user-specified certificates from PEM strings
    for pem in &config.authentication.trusted_certificates {
        let mut reader = std::io::Cursor::new(pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut reader) {
            let cert = cert.map_err(|e| {
                MirageError::config_error(format!("Failed to parse CA cert: {}", e))
            })?;
            roots
                .add(cert)
                .map_err(|e| MirageError::config_error(format!("Failed to add CA cert: {}", e)))?;
        }
    }

    let mut client_crypto = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();

    // ALPN — use h3 for better camouflage
    client_crypto.alpn_protocols = crate::constants::QUIC_ALPN_PROTOCOLS
        .iter()
        .map(|p| p.to_vec())
        .collect();

    // Insecure mode
    if config.transport.insecure {
        warn!("QUIC certificate verification DISABLED - this is unsafe!");
        client_crypto
            .dangerous()
            .set_certificate_verifier(std::sync::Arc::new(NoVerifier));
    }

    // JLS camouflage — makes QUIC look like legitimate traffic to target_sni
    if config.camouflage.is_jls() {
        let pwd = config
            .camouflage
            .jls_password
            .as_ref()
            .expect("JLS password required when is_jls()");
        let iv = config
            .camouflage
            .jls_iv
            .as_ref()
            .expect("JLS IV required when is_jls()");
        client_crypto.jls_config = rustls::jls::JlsClientConfig::new(pwd, iv).enable(true);
        info!(
            "JLS camouflage enabled (target: {})",
            config.camouflage.target_sni
        );
    }

    Ok(client_crypto)
}

/// Creates a quinn `Endpoint` configured for client use.
/// Binds to the correct address family based on `target_addr`.
///
/// If `protect_interface` is provided, the UDP socket will be bound to that
/// physical interface to prevent traffic from entering the TUN (anti-loop).
pub fn create_endpoint(
    config: &ClientConfig,
    target_addr: std::net::SocketAddr,
) -> Result<quinn::Endpoint> {
    create_endpoint_with_protect(config, target_addr, None)
}

/// Creates a QUIC endpoint with optional socket protection.
pub fn create_endpoint_with_protect(
    config: &ClientConfig,
    target_addr: std::net::SocketAddr,
    protect_interface: Option<&str>,
) -> Result<quinn::Endpoint> {
    let client_crypto = build_rustls_config(config)?;

    let client_crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto).map_err(|e| {
            MirageError::config_error(format!("Failed to create QUIC client crypto: {}", e))
        })?;

    let mut client_config = quinn::ClientConfig::new(std::sync::Arc::new(client_crypto));
    let transport_config = common_transport_config(
        config.connection.keep_alive_interval_s,
        config.connection.timeout_s,
        config.connection.outer_mtu,
        cfg!(target_os = "ios"),
    );
    client_config.transport_config(std::sync::Arc::new(transport_config));

    // Bind to the correct address family based on the target
    let bind_addr: std::net::SocketAddr = if target_addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };

    let mut endpoint =
        create_platform_endpoint(bind_addr, protect_interface, target_addr.is_ipv6())?;
    endpoint.set_default_client_config(client_config);

    info!(
        "Created new QUIC endpoint (bound to {} for target {}, protected: {})",
        bind_addr,
        target_addr,
        protect_interface.is_some()
    );
    Ok(endpoint)
}

/// Creates an endpoint with platform-specific socket configuration.
///
/// On Windows: Disables GSO/USO by wrapping the socket with `max_transmit_segments = 1`.
/// On other platforms: Uses Quinn's default `Endpoint::client()`.
/// If `protect_interface` is provided, binds the UDP socket to that physical interface.
fn create_platform_endpoint(
    bind_addr: std::net::SocketAddr,
    protect_interface: Option<&str>,
    is_ipv6: bool,
) -> Result<quinn::Endpoint> {
    #[cfg(target_os = "windows")]
    {
        use std::sync::Arc;

        // On Windows, we achieve socket protection by binding directly to the
        // physical interface's local IP instead of 0.0.0.0 (double-bind would fail).
        let effective_bind_addr = if let Some(_iface) = protect_interface {
            match crate::network::route::resolve_source_ip(if is_ipv6 {
                "2001:4860:4860::8888".parse().unwrap()
            } else {
                "8.8.8.8".parse().unwrap()
            }) {
                Ok(local_ip) => {
                    let addr: std::net::SocketAddr = (local_ip, 0).into();
                    debug!("QUIC UDP socket binding to physical IP: {}", addr);
                    addr
                }
                Err(e) => {
                    warn!(
                        "Could not resolve physical IP for QUIC protect: {}, falling back to {}",
                        e, bind_addr
                    );
                    bind_addr
                }
            }
        } else {
            bind_addr
        };

        let socket = std::net::UdpSocket::bind(effective_bind_addr).map_err(|e| {
            MirageError::connection_failed(format!("Failed to bind UDP socket: {}", e))
        })?;

        // Wrap it in our NoGso adapter that prevents GSO batching
        let runtime = Arc::new(quinn::TokioRuntime);
        let socket = Arc::new(NoGsoSocket::new(socket, runtime.clone())?);

        quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            runtime,
        )
        .map_err(|e| {
            MirageError::connection_failed(format!("Failed to create QUIC endpoint: {}", e))
        })
    }

    #[cfg(not(target_os = "windows"))]
    {
        let socket = std::net::UdpSocket::bind(bind_addr).map_err(|e| {
            MirageError::connection_failed(format!("Failed to bind UDP socket: {e}"))
        })?;

        // Protect before first use. Android goes through the VpnService hook
        // (fatal on failure, fail closed); desktop keeps binding to the
        // detected interface when there is one, and is a no-op otherwise.
        #[cfg(unix)]
        let raw_fd = {
            use std::os::fd::AsRawFd;
            socket.as_raw_fd()
        };
        match crate::network::socket_protect::protect_outbound(raw_fd, protect_interface, is_ipv6) {
            Ok(_) => {}
            Err(e) => {
                if cfg!(target_os = "android") {
                    // Fail closed on Android (see tcp_connect_raw).
                    return Err(MirageError::system(format!(
                        "android: QUIC socket protect failed: {e}"
                    )));
                }
                warn!(
                    "QUIC socket protect failed ({:?}): {}",
                    protect_interface, e
                );
            }
        }

        let runtime = std::sync::Arc::new(quinn::TokioRuntime);
        quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime).map_err(|e| {
            MirageError::connection_failed(format!("Failed to create QUIC endpoint: {e}"))
        })
    }
}

/// A UDP socket wrapper that disables GSO (Generic Segmentation Offload).
///
/// Windows does not reliably support USO (UDP Segmentation Offload), causing
/// `sendmsg` error 10040 (WSAEMSGSIZE) when quinn-udp tries to batch multiple
/// QUIC segments into a single syscall. This wrapper overrides `max_transmit_segments()`
/// to return 1, forcing quinn to send each QUIC packet individually.
#[cfg(target_os = "windows")]
#[derive(Debug)]
struct NoGsoSocket {
    inner: quinn::udp::UdpSocketState,
    io: std::sync::Arc<tokio::net::UdpSocket>,
}

#[cfg(target_os = "windows")]
impl NoGsoSocket {
    fn new(
        socket: std::net::UdpSocket,
        _runtime: std::sync::Arc<dyn quinn::Runtime>,
    ) -> Result<Self> {
        socket.set_nonblocking(true).map_err(|e| {
            MirageError::connection_failed(format!("Failed to set non-blocking: {}", e))
        })?;
        let state = quinn::udp::UdpSocketState::new(quinn::udp::UdpSockRef::from(&socket))
            .map_err(|e| {
                MirageError::connection_failed(format!("Failed to create socket state: {}", e))
            })?;
        let io = tokio::net::UdpSocket::from_std(socket).map_err(|e| {
            MirageError::connection_failed(format!("Failed to create tokio socket: {}", e))
        })?;
        Ok(Self {
            inner: state,
            io: std::sync::Arc::new(io),
        })
    }
}

#[cfg(target_os = "windows")]
impl quinn::AsyncUdpSocket for NoGsoSocket {
    fn create_io_poller(self: std::sync::Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(UdpPollHelper {
            io: self.io.clone(),
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        // Use plain send_to instead of UdpSocketState::send().
        // UdpSocketState::send uses WSASendMsg with ECN/IP_PKTINFO control messages
        // that some Windows network drivers reject with WSAEMSGSIZE (error 10040)
        // even for normal-sized packets. Plain send_to avoids this.
        match self
            .io
            .try_send_to(&transmit.contents, transmit.destination)
        {
            Ok(_) => Ok(()),
            // Catch WSAEMSGSIZE (10040): packet too large for the socket buffer.
            // This can happen transiently during connection rotation on Windows IPv4.
            // Convert to WouldBlock so quinn retries instead of logging an ERROR.
            Err(e) if e.raw_os_error() == Some(10040) => {
                debug!(
                    "Suppressed WSAEMSGSIZE for {} byte packet to {}",
                    transmit.contents.len(),
                    transmit.destination
                );
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
            }
            Err(e) => Err(e),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        loop {
            match self.io.try_io(tokio::io::Interest::READABLE, || {
                let io_ref = quinn::udp::UdpSockRef::from(self.io.as_ref());
                self.inner.recv(io_ref, bufs, meta)
            }) {
                Ok(count) => return std::task::Poll::Ready(Ok(count)),
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    match self.io.poll_recv_ready(cx) {
                        std::task::Poll::Ready(Ok(())) => continue,
                        std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                        std::task::Poll::Pending => return std::task::Poll::Pending,
                    }
                }
                Err(e) => return std::task::Poll::Ready(Err(e)),
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.io.local_addr()
    }

    /// **The key override**: return 1 to disable GSO batching.
    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Simple UDP poller for the NoGsoSocket
#[cfg(target_os = "windows")]
#[derive(Debug)]
struct UdpPollHelper {
    io: std::sync::Arc<tokio::net::UdpSocket>,
}

#[cfg(target_os = "windows")]
impl quinn::UdpPoller for UdpPollHelper {
    fn poll_writable(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.io.poll_send_ready(cx)
    }
}

/// Resolves the SNI host for QUIC connections.
/// When camouflage is enabled, uses `target_sni` so the connection
/// appears to be for the camouflage domain, not the real server.
///
/// The result is the bare host with no brackets and no port: it becomes the
/// QUIC/rustls server name, which is sent as SNI only for DNS names — an IP
/// literal is used solely for verification against an IP SAN. Brackets are
/// stripped so a bracketed `[::1]` can never reach the handshake.
pub fn resolve_sni<'a>(config: &'a ClientConfig, connection_string: &'a str) -> &'a str {
    // Camouflage: use the target_sni to disguise the connection
    if config.camouflage.is_mirage() {
        let target_sni = ServerEndpoint::strip_brackets(&config.camouflage.target_sni);
        debug!("Using camouflage target_sni for QUIC: {}", target_sni);
        return target_sni;
    }
    if let Some(sni) = &config.transport.sni {
        let sni = ServerEndpoint::strip_brackets(sni);
        debug!("Using configured SNI for QUIC: {}", sni);
        sni
    } else {
        ServerEndpoint::host_from_connection_string(connection_string)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use figment::providers::{Format, Toml};
    use figment::Figment;

    #[test]
    fn bundled_roots_only_replace_an_empty_store_on_android() {
        // Android app sandbox, native store empty: bundle is used.
        assert!(select_bundled_roots(true, 0));
        // Android with native roots: native wins.
        assert!(!select_bundled_roots(true, 3));
        // Desktop/iOS never use the Android bundle, even with an empty store.
        assert!(!select_bundled_roots(false, 0));
        assert!(!select_bundled_roots(false, 3));
    }

    /// Minimal client TOML containing only the fields `ClientConfig` requires.
    /// `[transport]` is omitted so `transport.insecure` takes its default.
    const MINIMAL_CLIENT_TOML: &str = r#"
        [server]
        host = "example.com"
        port = 443

        [authentication]
        username = "u"
        password = "p"

        [camouflage]
        mode = "none"

        [log]
        level = "info"
    "#;

    /// Throwaway self-signed certificate for `example.com` that is never in the
    /// system root store, so a verifying client must reject it. Test fixture only.
    const UNTRUSTED_SERVER_CERT: &str = r#"-----BEGIN CERTIFICATE-----
MIIDJTCCAg2gAwIBAgIUVgIq87TghZ9Vt/b59vS1UdZU2OIwDQYJKoZIhvcNAQEL
BQAwFjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wHhcNMjYxMjE0MjEzMDIxWhcNMzYx
MjExMjEzMDIxWjAWMRQwEgYDVQQDDAtleGFtcGxlLmNvbTCCASIwDQYJKoZIhvcN
AQEBBQADggEPADCCAQoCggEBALy9X9AJwirOwuLPT2vLywlDrsWccvWzQhB7iipL
si71RhxnaFpcDOb0kvVHjaTzW9igQDrIAQDr8FSVIgHyQ+rl9ynJEnjBGKIA0ZmM
8cLDE0qN9nHrKGKZJxiqNWyuQJrghWLI91K51z5H4+WSinrrtVnoSN29XV0ohyeX
w3eZBfqzklg79dUF9Fin2atH7KvX7ecBPf1rxNdK3sWCD2kZpXIX7vf8CWhrosTH
rT4oemEV+qISWTvEZQb9H3i55OoEvbKOITzNnTU0SLm7in6cBA3LQ5/Nn1/cPNUN
NYmVv9La/5nmh+tATeCZhTuUZ3qiHveKlGB0mYeRgngvhf8CAwEAAaNrMGkwHQYD
VR0OBBYEFPFiLWue/MjksmF/Nwp/Ki14cderMB8GA1UdIwQYMBaAFPFiLWue/Mjk
smF/Nwp/Ki14cderMA8GA1UdEwEB/wQFMAMBAf8wFgYDVR0RBA8wDYILZXhhbXBs
ZS5jb20wDQYJKoZIhvcNAQELBQADggEBAK/3AJkSErhrIT46E2b5erBwnyJNdQ9l
fF3+ttpQGry7tNYKnkhod9et2arMhx+Fw69bEjRdrzxhOZMz67fr7K5oklp2eAkM
kcp6CxiKkBg8v4TX00BnoPRDIlH9g/XDYU3KKUfU7a/GUFaB0INy1cdg+G81UWSC
90dt0faj5YyJ1vZ7iSZT7HNrnUZiCG2E3TtW5B11Gqr7HeM8u6Va5APP9VcGWf01
Frd+czgGDio9B8g/g0fmSJEeY9z7S4ubeo0v43kK28Dg22TLnLW4EvUR09i3EIGu
/ulF2OX1oXq/o+7ehOfpJgKN27DTZvPEG8Bao0TJtSk40E0pBjZp3VY=
-----END CERTIFICATE-----"#;

    /// Private key matching `UNTRUSTED_SERVER_CERT`. Test fixture only; the
    /// certificate is self-signed and trusted by nothing.
    const UNTRUSTED_SERVER_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC8vV/QCcIqzsLi
z09ry8sJQ67FnHL1s0IQe4oqS7Iu9UYcZ2haXAzm9JL1R42k81vYoEA6yAEA6/BU
lSIB8kPq5fcpyRJ4wRiiANGZjPHCwxNKjfZx6yhimScYqjVsrkCa4IViyPdSudc+
R+Plkop667VZ6EjdvV1dKIcnl8N3mQX6s5JYO/XVBfRYp9mrR+yr1+3nAT39a8TX
St7Fgg9pGaVyF+73/Aloa6LEx60+KHphFfqiElk7xGUG/R94ueTqBL2yjiE8zZ01
NEi5u4p+nAQNy0OfzZ9f3DzVDTWJlb/S2v+Z5ofrQE3gmYU7lGd6oh73ipRgdJmH
kYJ4L4X/AgMBAAECggEAGeHRpZ/uSlwv5IDaWtAdEohUthD7a3nUFETkuw0bV7jX
OaZCl1WVMrIVBGF2E/SIF/+jHzcgesW1dNvoncy2XJwsQJosGCF0D8897v522XxS
hRWiV0KQt14E5asoXV7TSYnYMNDvUvRc3H5o9alFUpBH6RbjWykQiGm6MwdATQI+
LrBmRSGac1fbmTfmMTeaMfJKP5LJD2nps0HqpVm+VJtW3DJEE6wYrRBYwlkDTdZN
3+0yv0cnEbxLqACSlcXpVK3rV4n2ZD+djL63B1qo8wba3y4QgliPUx6Oqpu9AryX
xtcjtcvBxkomRX1RU2fN8uQcfEF1dI3Djv18JWLCZQKBgQDnSLW8Q0c2fHQrKwrv
WBJnOB/FXD+FKeYF2W6fJAxx2U68bGcr+WxoGYFigNb8YHdbhl8HFIR/SKT+V0b6
Qdk+SRQkgJpkeXEB2sJ3sw/OtmVMJboUbgUj0pIN8aimr2O+Z9FIFqzYHJjOk/cr
Aaq5VDS3mCiAjSpVlapQg4dphQKBgQDQ6MVPDppM4CKl9rZ6fUch3yHYvYGz5vRr
6PypnbKjumzYEV7ZkNiNK2S96YaOU86NxfruR3XAquq4mJ9iIRsF+GfU311/504Q
8/7KcHV/snAPy9I9wLz6swpkaC7yG/biaMaZj/ks8g8CnvtiDaJCFOq1VwngfrKM
/0Qfr6smswKBgQCD/nEJYnQP2nMJ9+Sjt+W41sT7A6yUuNa32+FQHWikyNowmsU+
yXhe6L94kgMfwYYcy9EL31/GrJTNOs4dINt0uowuUN7MHKqr3kdBvQV2eY3SKW3L
Hwb77L7CCnqvtkT8c49yzs4SADANJVDYUHk4j6AOb14eD3JrqaCrloT/aQKBgFZl
HUwvjtJiExItsJOBgcxZOecnoB8lUUnbRbpjtEAP1fmZXW9+foALRRNhIztzH0X0
bWzjcqgmRwHmZGuxozpZ257mbQV7RAaw0VspHP6dbciqkxzku4K2ToLtrxSDShui
FxfkubjDtj9wPifz2XmYquQpxbTo0LCM1MCB5rcPAoGALtH03XbKJJ8xy7mj+xj5
uaOPcO1H55m3NYOgBG1HAcDsyveLr/QZteqLn0vxL2PtjZQubyN8OBrHiPNmwqRd
7ZUrfQMYIeD/6saN29mCZvjDTD+u1j3MFMu8SadlwfXk0A7aX2sJ6k5tno6CnR+E
2Za08bN7MIzkyMkXLSsths4=
-----END PRIVATE KEY-----"#;

    fn minimal_client_config() -> ClientConfig {
        Figment::new()
            .merge(Toml::string(MINIMAL_CLIENT_TOML))
            .extract()
            .expect("minimal client config should parse")
    }

    /// A rustls server presenting a certificate no client can trust.
    fn untrusted_server_config() -> rustls::ServerConfig {
        let mut cert_reader = std::io::Cursor::new(UNTRUSTED_SERVER_CERT.as_bytes());
        let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .expect("test certificate should parse");
        let mut key_reader = std::io::Cursor::new(UNTRUSTED_SERVER_KEY.as_bytes());
        let key = rustls_pemfile::private_key(&mut key_reader)
            .expect("test key should parse")
            .expect("test key should be present");
        let mut server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("test server config should build");
        server_config.alpn_protocols = crate::constants::QUIC_ALPN_PROTOCOLS.clone();
        server_config
    }

    fn flush_pending(conn: &mut rustls::Connection, out: &mut Vec<u8>) {
        while conn.wants_write() {
            match conn.write_tls(out) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }

    /// Feeds `bytes` into `conn`; returns `false` if processing fails, e.g.
    /// because certificate verification rejected the peer.
    fn feed(conn: &mut rustls::Connection, bytes: &[u8]) -> bool {
        let mut cursor = std::io::Cursor::new(bytes);
        let mut consumed = 0usize;
        while consumed < bytes.len() {
            match conn.read_tls(&mut cursor) {
                Ok(0) => break,
                Ok(n) => {
                    consumed += n;
                    if conn.process_new_packets().is_err() {
                        return false;
                    }
                }
                Err(_) => return false,
            }
        }
        true
    }

    /// Drives an in-memory handshake (no sockets, no network) between a client
    /// built from `client_crypto` and an untrusted test server.
    fn handshake_completes(client_crypto: rustls::ClientConfig) -> bool {
        let server_name = rustls::pki_types::ServerName::try_from("example.com")
            .expect("example.com is a valid server name");
        let client = rustls::ClientConnection::new(std::sync::Arc::new(client_crypto), server_name)
            .expect("client connection should build");
        let server = rustls::ServerConnection::new(std::sync::Arc::new(untrusted_server_config()))
            .expect("server connection should build");
        let mut client = rustls::Connection::Client(client);
        let mut server = rustls::Connection::Server(server);

        let mut client_to_server = Vec::new();
        let mut server_to_client = Vec::new();
        for _ in 0..64 {
            flush_pending(&mut client, &mut client_to_server);
            if !client_to_server.is_empty() && !feed(&mut server, &client_to_server) {
                return false;
            }
            client_to_server.clear();

            flush_pending(&mut server, &mut server_to_client);
            if !server_to_client.is_empty() && !feed(&mut client, &server_to_client) {
                return false;
            }
            server_to_client.clear();

            if !client.is_handshaking() && !server.is_handshaking() {
                return true;
            }
        }
        false
    }

    #[test]
    fn resolve_sni_derives_bare_host_from_connection_string() {
        let config = minimal_client_config();
        assert_eq!(resolve_sni(&config, "example.com:443"), "example.com");
        assert_eq!(resolve_sni(&config, "192.0.2.1:443"), "192.0.2.1");
        assert_eq!(resolve_sni(&config, "[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(resolve_sni(&config, "[::1]:8443"), "::1");
        assert_eq!(resolve_sni(&config, "::1"), "::1");
    }

    #[test]
    fn resolve_sni_prefers_configured_sni_without_brackets() {
        let mut config = minimal_client_config();
        config.transport.sni = Some("vpn.example.com".to_string());
        assert_eq!(resolve_sni(&config, "[::1]:443"), "vpn.example.com");

        config.transport.sni = Some("[::1]".to_string());
        assert_eq!(resolve_sni(&config, "example.com:443"), "::1");
    }

    #[test]
    fn resolve_sni_uses_camouflage_target_without_brackets() {
        let mut config = minimal_client_config();
        config.camouflage.mode = "mirage".to_string();
        config.camouflage.target_sni = "www.microsoft.com".to_string();
        assert_eq!(resolve_sni(&config, "[::1]:443"), "www.microsoft.com");
    }

    #[test]
    fn default_client_config_is_not_insecure() {
        let config = minimal_client_config();
        assert!(
            !config.transport.insecure,
            "transport.insecure must default to false for a minimal client config"
        );
    }

    #[test]
    fn default_config_rejects_untrusted_server_certificate() {
        let config = minimal_client_config();
        let client_crypto =
            build_rustls_config(&config).expect("default rustls config should build");
        assert!(
            !handshake_completes(client_crypto),
            "default config must not complete a handshake with an untrusted certificate"
        );
    }

    #[test]
    fn insecure_config_accepts_untrusted_server_certificate() {
        let mut config = minimal_client_config();
        config.transport.insecure = true;
        let client_crypto =
            build_rustls_config(&config).expect("insecure rustls config should build");
        assert!(
            handshake_completes(client_crypto),
            "control test: insecure config must accept an untrusted certificate"
        );
    }
}

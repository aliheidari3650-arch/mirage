//! TCP protocol support for Mirage.
//!
//! Provides functions to build BoringSSL-based TLS connections with
//! system root cert loading and user-specified cert loading.
//! Root certificates are cached per-process to avoid repeated disk I/O
//! and memory allocation (critical for iOS 50 MB jetsam limit).

use crate::config::{ClientConfig, ServerEndpoint};
use crate::error::{MirageError, Result};

use boring::ssl::{SslConnector, SslConnectorBuilder, SslMethod, SslVerifyMode};
use std::sync::OnceLock;
use tracing::{debug, info, warn};

/// Cached DER-encoded root certificates, loaded once per process lifetime.
/// Each entry is a DER-encoded X.509 certificate byte vector.
static CACHED_ROOT_CERTS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();

/// Loads and caches system root certificates. Returns a reference to the cached certs.
fn cached_root_certs() -> &'static Vec<Vec<u8>> {
    CACHED_ROOT_CERTS.get_or_init(|| {
        let native_certs = rustls_native_certs::load_native_certs();
        if !native_certs.errors.is_empty() {
            // Can't use warn! here on iOS (tracing disabled), but this is a one-time load
            eprintln!("Errors loading native certs: {:?}", native_certs.errors);
        }
        let certs: Vec<Vec<u8>> = native_certs.certs.into_iter().map(|c| c.to_vec()).collect();
        info!("Loaded and cached {} system root certificates", certs.len());
        certs
    })
}

/// Creates an `SslConnectorBuilder` with certificate stores configured.
///
/// This handles:
/// - System root certificate loading (cached via `OnceLock` — loaded once per process)
/// - User-specified certificate loading (from files and PEM strings)
/// - Insecure mode (disables verification entirely)
pub fn build_connector(config: &ClientConfig) -> Result<SslConnectorBuilder> {
    let mut connector_builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|e| MirageError::system(format!("Failed to create SSL connector: {e}")))?;

    debug!(
        "Certificate verification config: insecure={}",
        config.transport.insecure
    );

    if config.transport.insecure {
        warn!("TLS certificate verification DISABLED - this is unsafe!");
        connector_builder.set_verify(SslVerifyMode::NONE);
    } else {
        connector_builder.set_verify(SslVerifyMode::PEER);

        // Load cached root certificates (loaded from disk once, reused thereafter)
        let root_certs = cached_root_certs();
        let mut loaded_count = 0;
        for cert_der in root_certs {
            if let Ok(x509) = boring::x509::X509::from_der(cert_der) {
                if connector_builder.cert_store_mut().add_cert(x509).is_ok() {
                    loaded_count += 1;
                }
            }
        }
        debug!(
            "Added {} cached root certificates to connector",
            loaded_count
        );

        // Also load user-specified certificates
        for path in &config.authentication.trusted_certificate_paths {
            connector_builder.set_ca_file(path).map_err(|e| {
                MirageError::config_error(format!("Failed to load CA file {:?}: {}", path, e))
            })?;
        }
        for pem in &config.authentication.trusted_certificates {
            let cert = boring::x509::X509::from_pem(pem.as_bytes()).map_err(|e| {
                MirageError::config_error(format!("Failed to parse CA certificate: {}", e))
            })?;
            connector_builder
                .cert_store_mut()
                .add_cert(cert)
                .map_err(|e| {
                    MirageError::system(format!("Failed to add CA certificate to store: {}", e))
                })?;
        }
    }

    Ok(connector_builder)
}

/// Resolves the SNI host for standard TCP connections.
///
/// The result is the bare host with no brackets and no port: it is passed to
/// BoringSSL as the TLS server name, which sends it as the SNI extension only
/// for DNS names — an IP literal is never sent as SNI, it is used solely for
/// hostname verification against an IP SAN. A bracketed `[::1]` would instead
/// be sent verbatim as SNI and fail IP parsing, so brackets are stripped here
/// (including from a bracketed configured `transport.sni`).
pub fn resolve_sni<'a>(config: &'a ClientConfig, connection_string: &'a str) -> &'a str {
    if let Some(sni) = &config.transport.sni {
        let sni = ServerEndpoint::strip_brackets(sni);
        debug!("Using configured SNI: {}", sni);
        sni
    } else {
        let h = ServerEndpoint::host_from_connection_string(connection_string);
        debug!("Using SNI (derived from connection string): {}", h);
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_config(sni: Option<&str>) -> ClientConfig {
        let mut config: ClientConfig = serde_json::from_str(
            r#"{
                "server": {"host": "127.0.0.1", "port": 443},
                "authentication": {"username": "u", "password": "p"},
                "log": {}
            }"#,
        )
        .expect("minimal client config must parse");
        config.transport.sni = sni.map(str::to_owned);
        config
    }

    #[test]
    fn resolve_sni_derives_bare_host_from_connection_string() {
        let config = make_config(None);
        assert_eq!(resolve_sni(&config, "example.com:443"), "example.com");
        assert_eq!(resolve_sni(&config, "192.0.2.1:443"), "192.0.2.1");
        assert_eq!(resolve_sni(&config, "[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(resolve_sni(&config, "[::1]:8443"), "::1");
        assert_eq!(resolve_sni(&config, "[::1]"), "::1");
        assert_eq!(resolve_sni(&config, "::1"), "::1");
    }

    #[test]
    fn resolve_sni_prefers_configured_sni_without_brackets() {
        let config = make_config(Some("vpn.example.com"));
        assert_eq!(resolve_sni(&config, "[::1]:443"), "vpn.example.com");
        let config = make_config(Some("[::1]"));
        assert_eq!(resolve_sni(&config, "example.com:443"), "::1");
    }
}

//! Network, logging, and NAT configuration types.

use ipnet::IpNet;
use serde::Deserialize;
use std::fmt;
use std::net::IpAddr;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::defaults::*;

/// Network configuration
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct NetworkConfig {
    /// Routes/networks to be routed through the tunnel
    #[serde(default = "default_routes")]
    pub routes: Vec<IpNet>,
    /// Routes/networks to be explicitly excluded from the tunnel (routed via default gateway)
    /// Useful for bypassing local networks (e.g. 192.168.0.0/16) when using 0.0.0.0/0
    #[serde(default = "default_routes")]
    pub excluded_routes: Vec<IpNet>,
    /// DNS servers to use for the tunnel
    #[serde(default = "default_dns_servers")]
    pub dns_servers: Vec<IpAddr>,
    /// Optional interface name to request for the tunnel device
    pub interface_name: Option<String>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            routes: default_routes(),
            excluded_routes: default_routes(),
            dns_servers: default_dns_servers(),
            interface_name: None,
        }
    }
}

/// Logging configuration
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct LogConfig {
    /// The log level to use (default = info)
    #[serde(default = "default_log_level")]
    pub level: String,
}

/// Camouflage mode selection
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CamouflageMode {
    /// No camouflage, standard TLS
    None,
    /// Turbo camouflage (SNI impersonation, anti-active-probing)
    #[default]
    Turbo,
}

/// Camouflage configuration for SNI impersonation
///
/// `Debug` is implemented manually below so the secret-bearing fields are
/// never printed: `{:?}` / `tracing` dumps of a config must not leak them.
#[derive(Clone, PartialEq, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CamouflageConfig {
    /// Camouflage mode: "none", "turbo", or "jls" (deprecated alias: "mirage")
    #[zeroize(skip)]
    #[serde(default = "default_camouflage_mode")]
    pub mode: String,
    /// Target SNI to impersonate (e.g., "www.microsoft.com")
    /// Also used as JLS upstream SNI when mode = "jls"
    #[zeroize(skip)]
    #[serde(default = "default_camouflage_sni")]
    pub target_sni: String,
    /// Deprecated: short IDs were sent as a non-standard ALPN token, which is
    /// passively fingerprintable. They are ignored; use `secret` instead.
    #[zeroize(skip)]
    #[serde(default)]
    pub short_ids: Vec<String>,
    /// Shared camouflage secret (>= 32 bytes, identical on client and server).
    /// The client proves knowledge of it with an HMAC-SHA256 tag carried in the
    /// TLS ClientHello `legacy_session_id`; the server accepts the connection only
    /// when the tag verifies, otherwise it proxies the probe to `target_sni`.
    #[serde(default)]
    pub secret: Option<String>,
    /// JLS password for QUIC camouflage (must match on client and server)
    #[serde(default)]
    pub jls_password: Option<String>,
    /// JLS initialization vector (must match on client and server)
    #[serde(default)]
    pub jls_iv: Option<String>,
    /// Pre-shared key for application-layer encryption (ChaCha20-Poly1305).
    /// When set with inner_encryption = true, DATA payloads are encrypted
    /// independently of the outer TLS layer. (must match on client and server)
    #[serde(default)]
    pub inner_key: Option<String>,
    /// Public-key pins of the real Turbo server's certificate
    /// (`"sha256/<base64>"`, HPKP style: base64 of the SHA-256 of the leaf
    /// certificate's DER SubjectPublicKeyInfo). Required on the *client* for
    /// turbo mode over the tcp/websocket/grpc transport when
    /// `transport.insecure = false` — with the SNI claiming the impersonated
    /// site, chain/hostname verification cannot pass, so the server's public
    /// key is pinned instead. Several pins may be configured to cover key
    /// rotation. Ignored on the server (generate one with
    /// `turbo pin --cert <server_cert.pem>`).
    ///
    /// Pin strings are public key material, not secrets: they are safe to
    /// print and are shown unredacted in `Debug`.
    #[zeroize(skip)]
    #[serde(default)]
    pub server_pins: Vec<String>,
}

impl fmt::Debug for CamouflageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CamouflageConfig")
            .field("mode", &self.mode)
            .field("target_sni", &self.target_sni)
            .field("short_ids", &self.short_ids)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field(
                "jls_password",
                &self.jls_password.as_ref().map(|_| "<redacted>"),
            )
            .field("jls_iv", &self.jls_iv.as_ref().map(|_| "<redacted>"))
            .field("inner_key", &self.inner_key.as_ref().map(|_| "<redacted>"))
            // server_pins are public key hashes, not secrets.
            .field("server_pins", &self.server_pins)
            .finish()
    }
}

impl Default for CamouflageConfig {
    fn default() -> Self {
        Self {
            mode: default_camouflage_mode(),
            target_sni: default_camouflage_sni(),
            short_ids: Vec::new(),
            secret: None,
            jls_password: None,
            jls_iv: None,
            inner_key: None,
            server_pins: Vec::new(),
        }
    }
}

/// Minimum length in bytes for `camouflage.secret` and `camouflage.inner_key`.
pub const MIN_SECRET_LEN: usize = 32;

impl CamouflageConfig {
    /// Validates secrets and pins. Error messages never include secret
    /// values.
    ///
    /// * `inner_encryption`: whether `[obfuscation] inner_encryption` is enabled.
    /// * `uses_tcp_camouflage`: whether the TCP/TLS camouflage path can be used
    ///   (client: `tcp`/`websocket`/`grpc` in `transport.protocols`; server: always).
    /// * `pins_required`: whether at least one `server_pins` entry is
    ///   required. The client passes `!transport.insecure` (turbo over TLS
    ///   transports without it would accept any man-in-the-middle); the
    ///   server passes `false` (pins are a client-side concept).
    ///
    /// Pin *format* is validated whenever any pin is configured, on both
    /// sides, so a typo fails fast. Rejected entries are never echoed: a
    /// misconfigured entry could be any text, including a secret pasted in by
    /// mistake.
    pub fn validate(
        &self,
        inner_encryption: bool,
        uses_tcp_camouflage: bool,
        pins_required: bool,
    ) -> crate::error::Result<()> {
        use crate::error::TurboError;

        match self.mode.as_str() {
            "none" | "turbo" => {}
            "mirage" => {
                tracing::warn!(
                    "camouflage.mode = \"mirage\" is deprecated; change it to mode = \"turbo\". Support for \"mirage\" will be removed in Turbo 1.0.0."
                );
            }
            other => {
                return Err(TurboError::config_error(format!(
                    "invalid camouflage.mode {:?}; expected \"turbo\" or \"none\"",
                    other
                )));
            }
        }

        if let Some(pwd) = &self.jls_password {
            if pwd.is_empty() {
                return Err(TurboError::config_error(
                    "camouflage.jls_password must not be empty",
                ));
            }
        }
        if let Some(iv) = &self.jls_iv {
            if iv.is_empty() {
                return Err(TurboError::config_error(
                    "camouflage.jls_iv must not be empty",
                ));
            }
        }

        if let Some(key) = &self.inner_key {
            if key.len() < MIN_SECRET_LEN {
                return Err(TurboError::config_error(format!(
                    "camouflage.inner_key must be at least {MIN_SECRET_LEN} bytes long \
                     (generate one with `openssl rand -hex 32`)"
                )));
            }
        }
        if inner_encryption && self.inner_key.is_none() {
            return Err(TurboError::config_error(
                "obfuscation.inner_encryption is enabled but camouflage.inner_key is not set",
            ));
        }

        if let Some(secret) = &self.secret {
            if secret.len() < MIN_SECRET_LEN {
                return Err(TurboError::config_error(format!(
                    "camouflage.secret must be at least {MIN_SECRET_LEN} bytes long \
                     (generate one with `openssl rand -hex 32`)"
                )));
            }
        }
        if self.is_turbo() && uses_tcp_camouflage && self.secret.is_none() {
            return Err(TurboError::config_error(
                "camouflage.secret is required when camouflage mode is \"turbo\" and the \
                 tcp transport is used (generate one with `openssl rand -hex 32`; it must \
                 match on client and server)",
            ));
        }

        // Pin format is checked whenever pins are configured (mode and role do
        // not matter: a typo should fail fast everywhere). The error never
        // echoes the entry itself.
        for pin in &self.server_pins {
            crate::protocol::camouflage::pin::parse_pin(pin)?;
        }

        // With the SNI claiming the impersonated site, chain/hostname
        // verification cannot pass, so a turbo client using a TLS transport
        // must pin the server's public key — otherwise an active
        // man-in-the-middle could impersonate the server and capture the
        // credentials sent in the auth message. Fail closed.
        if self.is_turbo() && uses_tcp_camouflage && pins_required && self.server_pins.is_empty() {
            return Err(TurboError::config_error(
                "camouflage.server_pins is required when camouflage mode is \"turbo\", \
                 the tcp/websocket/grpc transport is used and transport.insecure is false: \
                 without a pin an active man-in-the-middle could impersonate the server \
                 (on the server run `turbo pin --cert <certificate_file>` and copy the \
                 printed pin into the client config)",
            ));
        }

        if !self.short_ids.is_empty() {
            tracing::warn!(
                "camouflage.short_ids is deprecated and ignored; client authentication now uses camouflage.secret"
            );
        }

        Ok(())
    }

    /// Returns the parsed camouflage mode
    pub fn camouflage_mode(&self) -> CamouflageMode {
        match self.mode.as_str() {
            "none" => CamouflageMode::None,
            _ => CamouflageMode::Turbo,
        }
    }

    /// Returns true if turbo camouflage is enabled
    pub fn is_turbo(&self) -> bool {
        matches!(self.camouflage_mode(), CamouflageMode::Turbo)
    }

    /// Returns true if JLS camouflage is enabled
    /// Requires turbo mode + jls_password + jls_iv all set
    pub fn is_jls(&self) -> bool {
        self.is_turbo() && self.jls_password.is_some() && self.jls_iv.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn capture_warnings<F: FnOnce()>(f: F) -> String {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer_buf = SharedBuf(buf.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer_buf.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let logs = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        logs
    }

    #[test]
    fn camouflage_config_debug_redacts_secrets() {
        let secrets = [
            "debug-secret-value-0123456789abcdef",
            "debug-jls-password-value-0123456789",
            "debug-jls-iv-value--0123456789abcdef",
            "debug-inner-key-value-0123456789abcde",
        ];
        let cfg = CamouflageConfig {
            mode: "turbo".to_string(),
            target_sni: "www.example.com".to_string(),
            short_ids: Vec::new(),
            secret: Some(secrets[0].to_string()),
            jls_password: Some(secrets[1].to_string()),
            jls_iv: Some(secrets[2].to_string()),
            inner_key: Some(secrets[3].to_string()),
            server_pins: vec!["sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=".to_string()],
        };

        let debug = format!("{:?}", cfg);
        for secret in secrets {
            assert!(
                !debug.contains(secret),
                "Debug output must not contain secret values"
            );
        }
        for field in ["secret", "jls_password", "jls_iv", "inner_key"] {
            assert!(
                debug.contains(&format!(r#"{field}: Some("<redacted>")"#)),
                "Debug output must show {field} as redacted"
            );
        }

        // Pins are public key material and are NOT redacted.
        assert!(
            debug.contains(
                r#"server_pins: ["sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA="]"#
            ),
            "Debug output must show server_pins (public data) unredacted"
        );

        let debug_none = format!("{:?}", CamouflageConfig::default());
        for field in ["secret", "jls_password", "jls_iv", "inner_key"] {
            assert!(
                debug_none.contains(&format!("{field}: None")),
                "Debug output must show unset {field} as None"
            );
        }
        assert!(
            debug_none.contains("server_pins: []"),
            "Debug output must show unset server_pins as empty"
        );
    }

    #[test]
    fn camouflage_mode_mirage_is_accepted_as_deprecated_alias_with_warning() {
        let mut legacy = CamouflageConfig::default();
        legacy.mode = "mirage".to_string();
        legacy.secret = Some("0123456789abcdef0123456789abcdef".to_string());
        assert_eq!(legacy.camouflage_mode(), CamouflageMode::Turbo);
        assert!(legacy.is_turbo());

        let logs = capture_warnings(|| {
            legacy
                .validate(false, true, false)
                .expect("legacy mode=\"mirage\" must be accepted");
        });
        assert!(
            logs.contains(
                "camouflage.mode = \"mirage\" is deprecated; change it to mode = \"turbo\". Support for \"mirage\" will be removed in Turbo 1.0.0."
            ),
            "unexpected warning output: {logs}"
        );

        let mut canonical = CamouflageConfig::default();
        canonical.mode = "turbo".to_string();
        canonical.secret = Some("0123456789abcdef0123456789abcdef".to_string());
        assert_eq!(canonical.camouflage_mode(), CamouflageMode::Turbo);
        assert!(canonical.is_turbo());
        let canonical_logs = capture_warnings(|| {
            canonical
                .validate(false, true, false)
                .expect("canonical mode=\"turbo\" must validate");
        });
        assert!(
            !canonical_logs.contains("deprecated"),
            "canonical mode=\"turbo\" must not warn: {canonical_logs}"
        );
    }
}

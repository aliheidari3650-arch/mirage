//! Network, logging, and NAT configuration types.

use ipnet::IpNet;
use serde::Deserialize;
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
    /// Mirage camouflage (SNI impersonation, anti-active-probing)
    #[default]
    Mirage,
}

/// Camouflage configuration for SNI impersonation
#[derive(Clone, Debug, PartialEq, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CamouflageConfig {
    /// Camouflage mode: "none", "mirage", or "jls"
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
        }
    }
}

/// Minimum length in bytes for `camouflage.secret` and `camouflage.inner_key`.
pub const MIN_SECRET_LEN: usize = 32;

impl CamouflageConfig {
    /// Validates secrets. Error messages never include secret values.
    ///
    /// * `inner_encryption`: whether `[obfuscation] inner_encryption` is enabled.
    /// * `uses_tcp_camouflage`: whether the TCP/TLS camouflage path can be used
    ///   (client: `tcp` is in `transport.protocols`; server: always).
    pub fn validate(
        &self,
        inner_encryption: bool,
        uses_tcp_camouflage: bool,
    ) -> crate::error::Result<()> {
        use crate::error::MirageError;

        if let Some(key) = &self.inner_key {
            if key.len() < MIN_SECRET_LEN {
                return Err(MirageError::config_error(format!(
                    "camouflage.inner_key must be at least {MIN_SECRET_LEN} bytes long \
                     (generate one with `openssl rand -hex 32`)"
                )));
            }
        }
        if inner_encryption && self.inner_key.is_none() {
            return Err(MirageError::config_error(
                "obfuscation.inner_encryption is enabled but camouflage.inner_key is not set",
            ));
        }

        if let Some(secret) = &self.secret {
            if secret.len() < MIN_SECRET_LEN {
                return Err(MirageError::config_error(format!(
                    "camouflage.secret must be at least {MIN_SECRET_LEN} bytes long \
                     (generate one with `openssl rand -hex 32`)"
                )));
            }
        }
        if self.is_mirage() && uses_tcp_camouflage && self.secret.is_none() {
            return Err(MirageError::config_error(
                "camouflage.secret is required when camouflage mode is \"mirage\" and the \
                 tcp transport is used (generate one with `openssl rand -hex 32`; it must \
                 match on client and server)",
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
            _ => CamouflageMode::Mirage,
        }
    }

    /// Returns true if mirage camouflage is enabled
    pub fn is_mirage(&self) -> bool {
        matches!(self.camouflage_mode(), CamouflageMode::Mirage)
    }

    /// Returns true if JLS camouflage is enabled
    /// Requires mirage mode + jls_password + jls_iv all set
    pub fn is_jls(&self) -> bool {
        self.is_mirage() && self.jls_password.is_some() && self.jls_iv.is_some()
    }
}

//! Server-side configuration types.

use ipnet::IpNet;
use serde::Deserialize;
use std::net::IpAddr;
use std::path::PathBuf;

use super::defaults::*;
use super::{
    AuthType, CamouflageConfig, ConnectionConfig, FallbackConfig, GrpcConfig, LogConfig,
    ObfuscationConfig, WebSocketConfig,
};

/// Mirage server configuration
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct ServerConfig {
    /// The name of the tunnel
    pub name: String,
    /// Optional interface name to request for the tunnel device
    pub interface_name: Option<String>,
    /// The certificate to use for the tunnel
    pub certificate_file: PathBuf,
    /// The certificate private key to use for the tunnel
    pub certificate_key_file: PathBuf,
    /// The address to bind the tunnel to (default = 0.0.0.0)
    #[serde(default = "default_bind_address")]
    pub bind_address: IpAddr,
    /// The port to bind the tunnel to (default = 443)
    #[serde(default = "default_bind_port")]
    pub bind_port: u16,
    /// Whether to reuse the socket (default = false)
    #[serde(default = "default_false_fn")]
    pub reuse_socket: bool,
    /// The network address of this tunnel (IPv4, address + mask)
    pub tunnel_network: IpNet,
    /// The network address of this tunnel (IPv6, address + mask)
    #[serde(default)]
    pub tunnel_network_v6: Option<IpNet>,
    /// Whether to isolate clients from each other (default = true)
    #[serde(default = "default_true_fn")]
    pub isolate_clients: bool,
    /// Authentication configuration
    pub authentication: ServerAuthenticationConfig,
    /// Connection management configuration
    #[serde(default)]
    pub connection: ConnectionConfig,
    /// Traffic obfuscation configuration
    #[serde(default)]
    pub obfuscation: ObfuscationConfig,
    /// Camouflage configuration (SNI impersonation)
    #[serde(default)]
    pub camouflage: CamouflageConfig,
    /// Logging configuration
    pub log: LogConfig,
    /// Shell commands to run after the tunnel interface is created (WireGuard-style).
    /// Use `%i` as a placeholder for the interface name (e.g. "mirage0").
    /// Example: ["sysctl -w net.ipv4.ip_forward=1", "iptables -A FORWARD -i %i -j ACCEPT"]
    #[serde(default)]
    pub post_up: Vec<String>,
    /// Shell commands to run before the tunnel interface is destroyed.
    /// Use `%i` as a placeholder for the interface name.
    /// Example: ["iptables -D FORWARD -i %i -j ACCEPT"]
    #[serde(default)]
    pub post_down: Vec<String>,
    /// Whether to enable QUIC listener (default = false)
    #[serde(default = "default_false_fn")]
    pub quic_enabled: bool,
    /// The port to bind the QUIC tunnel to (default = 443)
    #[serde(default = "default_bind_port")]
    pub quic_bind_port: u16,
    /// WebSocket transport configuration
    #[serde(default)]
    pub websocket: WebSocketConfig,
    /// gRPC transport configuration
    #[serde(default)]
    pub grpc: GrpcConfig,
    /// HTTP fallback response served inside TLS to non-matching probes
    #[serde(default)]
    pub fallback: FallbackConfig,
    /// SNIs that a CDN uses to reach this origin; ClientHellos with one of these SNIs skip camouflage gating and go to the TLS endpoint, which then serves only WebSocket/gRPC (or the fallback page). Requires websocket or grpc enabled.
    #[serde(default)]
    pub cdn_server_names: Vec<String>,
}

/// Mirage server-side authentication configuration
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct ServerAuthenticationConfig {
    /// The type of authenticator to use (default = users_file)
    #[serde(default = "default_auth_type")]
    pub auth_type: AuthType,
    /// The path to the file containing the list of users and their password hashes
    pub users_file: PathBuf,
}

impl ServerConfig {
    /// Validates configuration at startup, returning a descriptive error for any misconfiguration.
    pub fn validate(&self) -> crate::error::Result<()> {
        use crate::error::MirageError;

        // Certificate files must exist
        if !self.certificate_file.exists() {
            return Err(MirageError::config_error(format!(
                "Certificate file not found: {:?}",
                self.certificate_file
            )));
        }
        if !self.certificate_key_file.exists() {
            return Err(MirageError::config_error(format!(
                "Certificate key file not found: {:?}",
                self.certificate_key_file
            )));
        }

        // Users file must exist
        if !self.authentication.users_file.exists() {
            return Err(MirageError::config_error(format!(
                "Users file not found: {:?}",
                self.authentication.users_file
            )));
        }

        // QUIC port must be > 0 when enabled
        if self.quic_enabled && self.quic_bind_port == 0 {
            return Err(MirageError::config_error(
                "quic_bind_port must be > 0 when quic_enabled is true",
            ));
        }

        // JLS requires both password and IV
        let has_pwd = self.camouflage.jls_password.is_some();
        let has_iv = self.camouflage.jls_iv.is_some();
        if has_pwd != has_iv {
            return Err(MirageError::config_error(
                "JLS camouflage requires both jls_password and jls_iv to be set",
            ));
        }

        self.obfuscation.validate()?;

        // Pins are a client-side concept: the server never requires one (it
        // only checks the *format* of pins if any are configured).
        self.camouflage
            .validate(self.obfuscation.inner_encryption, true, false)?;

        if !self.cdn_server_names.is_empty() && !(self.websocket.enabled || self.grpc.enabled) {
            return Err(MirageError::config_error(
                "cdn_server_names requires websocket or grpc to be enabled",
            ));
        }
        if self
            .cdn_server_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&self.camouflage.target_sni))
        {
            return Err(MirageError::config_error(
                "cdn_server_names must not contain camouflage.target_sni",
            ));
        }

        Ok(())
    }
}

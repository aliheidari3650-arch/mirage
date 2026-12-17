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

/// Turbo server configuration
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
    /// The primary network address of this tunnel (address + mask).
    /// May be IPv4 or IPv6; existing IPv4 TOMLs parse unchanged.
    pub tunnel_network: IpNet,
    /// Optional IPv4 secondary network. Meaningful only when `tunnel_network`
    /// is IPv6; used as the V4 side of a V6-primary dual-stack tunnel.
    #[serde(default)]
    pub tunnel_network_v4: Option<IpNet>,
    /// The secondary network address of this tunnel (address + mask).
    /// Historically this held an IPv6 side for a V4-primary tunnel; when the
    /// primary is V6 it is also honoured as a V4 secondary (legacy spelling).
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
    /// Use `%i` as a placeholder for the interface name (e.g. "turbo0").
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

/// Turbo server-side authentication configuration
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct ServerAuthenticationConfig {
    /// The type of authenticator to use (default = users_file)
    #[serde(default = "default_auth_type")]
    pub auth_type: AuthType,
    /// The path to the file containing the list of users and their password hashes
    pub users_file: PathBuf,
}

impl ServerConfig {
    /// Returns the primary tunnel network (either family).
    pub fn primary_network(&self) -> IpNet {
        self.tunnel_network
    }

    /// Returns the secondary network of the opposite family, if configured.
    ///
    /// - V4 primary: the V6 side comes from `tunnel_network_v6`.
    /// - V6 primary: the V4 side comes from `tunnel_network_v4`, or from a
    ///   V4-valued `tunnel_network_v6` (legacy spelling of the same field).
    pub fn secondary_network(&self) -> Option<IpNet> {
        match self.tunnel_network {
            IpNet::V4(_) => self
                .tunnel_network_v6
                .filter(|net| matches!(net, IpNet::V6(_))),
            IpNet::V6(_) => self.tunnel_network_v4.or_else(|| {
                self.tunnel_network_v6
                    .filter(|net| matches!(net, IpNet::V4(_)))
            }),
        }
    }

    /// Validates configuration at startup, returning a descriptive error for any misconfiguration.
    pub fn validate(&self) -> crate::error::Result<()> {
        use crate::error::TurboError;

        // Certificate files must exist
        if !self.certificate_file.exists() {
            return Err(TurboError::config_error(format!(
                "Certificate file not found: {:?}",
                self.certificate_file
            )));
        }
        if !self.certificate_key_file.exists() {
            return Err(TurboError::config_error(format!(
                "Certificate key file not found: {:?}",
                self.certificate_key_file
            )));
        }

        // Users file must exist
        if !self.authentication.users_file.exists() {
            return Err(TurboError::config_error(format!(
                "Users file not found: {:?}",
                self.authentication.users_file
            )));
        }

        if !(576..=65500).contains(&self.connection.mtu) {
            return Err(TurboError::config_error(format!(
                "connection.mtu ({}) must be between 576 and 65500",
                self.connection.mtu
            )));
        }

        if tracing_subscriber::EnvFilter::try_new(&self.log.level).is_err() {
            return Err(TurboError::config_error(format!(
                "invalid log.level {:?}",
                self.log.level
            )));
        }

        // QUIC port must be > 0 when enabled
        if self.quic_enabled && self.quic_bind_port == 0 {
            return Err(TurboError::config_error(
                "quic_bind_port must be > 0 when quic_enabled is true",
            ));
        }

        // IPv6-primary / secondary network consistency. The primary field
        // keeps its name and either family, so old TOMLs validate unchanged.
        let primary_is_v4 = matches!(self.tunnel_network, IpNet::V4(_));

        // tunnel_network_v4 is only meaningful with a V6 primary: with a V4
        // primary it would conflict with tunnel_network itself.
        if primary_is_v4 && self.tunnel_network_v4.is_some() {
            return Err(TurboError::config_error(
                "tunnel_network_v4 is only valid when tunnel_network is IPv6 \
                 (use tunnel_network_v6 for the IPv6 side)",
            ));
        }

        // Any explicitly configured secondary must be of the opposite family
        // to the primary. A V4 value in tunnel_network_v6 is allowed when the
        // primary is V6 (legacy spelling), but rejected when the primary is V4.
        for (field, net) in [
            ("tunnel_network_v4", self.tunnel_network_v4),
            ("tunnel_network_v6", self.tunnel_network_v6),
        ] {
            if let Some(net) = net {
                if matches!(net, IpNet::V4(_)) == primary_is_v4 {
                    return Err(TurboError::config_error(format!(
                        "{field} must be a different IP family than the primary tunnel_network"
                    )));
                }
            }
        }
        // Both spellings of the V4 secondary (with a V6 primary) must not be
        // set at once: secondary_network() could only silently pick one.
        if matches!(self.tunnel_network, IpNet::V6(_))
            && self.tunnel_network_v4.is_some()
            && self
                .tunnel_network_v6
                .is_some_and(|net| matches!(net, IpNet::V4(_)))
        {
            return Err(TurboError::config_error(
                "tunnel_network_v4 and tunnel_network_v6 must not both specify an IPv4 secondary",
            ));
        }

        // At least one network is always present: tunnel_network is required.
        // A V6-only config (no secondary) is intentionally valid.

        // JLS requires both password and IV
        let has_pwd = self.camouflage.jls_password.is_some();
        let has_iv = self.camouflage.jls_iv.is_some();
        if has_pwd != has_iv {
            return Err(TurboError::config_error(
                "JLS camouflage requires both jls_password and jls_iv to be set",
            ));
        }

        self.obfuscation.validate()?;

        // Pins are a client-side concept: the server never requires one (it
        // only checks the *format* of pins if any are configured).
        self.camouflage
            .validate(self.obfuscation.inner_encryption, true, false)?;

        if !self.cdn_server_names.is_empty() && !(self.websocket.enabled || self.grpc.enabled) {
            return Err(TurboError::config_error(
                "cdn_server_names requires websocket or grpc to be enabled",
            ));
        }
        if self
            .cdn_server_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&self.camouflage.target_sni))
        {
            return Err(TurboError::config_error(
                "cdn_server_names must not contain camouflage.target_sni",
            ));
        }

        Ok(())
    }
}

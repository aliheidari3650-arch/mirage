//! Client-side configuration types.

use serde::Deserialize;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

use super::defaults::*;
use super::{
    AuthType, CamouflageConfig, ConnectionConfig, LogConfig, NetworkConfig, ObfuscationConfig,
    TransportConfig,
};

/// Server endpoint configuration
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct ServerEndpoint {
    /// Server hostname or IP address
    pub host: String,
    /// Server port (default = 443)
    #[serde(default = "default_server_port")]
    pub port: u16,
}

impl ServerEndpoint {
    /// Returns the connection string in "host:port" format
    pub fn to_connection_string(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Mirage client configuration
///
/// `Debug` is implemented manually below so `{:?}` dumps (e.g. in logs)
/// never print secret material: the nested authentication password is
/// redacted by [`ClientAuthenticationConfig`]'s `Debug`, and the nested
/// camouflage secrets by `CamouflageConfig`'s `Debug` in `config::network`.
#[derive(Clone, PartialEq, Deserialize)]
pub struct ClientConfig {
    /// Server endpoint (host + port)
    pub server: ServerEndpoint,
    /// Authentication configuration
    pub authentication: ClientAuthenticationConfig,
    /// Transport layer configuration (protocol, parallel connections, etc.)
    #[serde(default)]
    pub transport: TransportConfig,
    /// Connection management configuration
    #[serde(default)]
    pub connection: ConnectionConfig,
    /// Traffic obfuscation configuration
    #[serde(default)]
    pub obfuscation: ObfuscationConfig,
    /// Network configuration
    #[serde(default)]
    pub network: NetworkConfig,
    /// Camouflage configuration (SNI impersonation)
    #[serde(default)]
    pub camouflage: CamouflageConfig,
    /// Logging configuration
    pub log: LogConfig,
    /// Static IPv4 address to request (optional)
    pub static_client_ip: Option<IpAddr>,
    /// Static IPv6 address to request (optional)
    pub static_client_ip_v6: Option<IpAddr>,
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("server", &self.server)
            .field("authentication", &self.authentication)
            .field("transport", &self.transport)
            .field("connection", &self.connection)
            .field("obfuscation", &self.obfuscation)
            .field("network", &self.network)
            .field("camouflage", &self.camouflage)
            .field("log", &self.log)
            .field("static_client_ip", &self.static_client_ip)
            .field("static_client_ip_v6", &self.static_client_ip_v6)
            .finish()
    }
}

/// Mirage client-side authentication configuration
///
/// `Debug` is implemented manually below so the password is never printed.
#[derive(Clone, PartialEq, Deserialize)]
pub struct ClientAuthenticationConfig {
    /// The type of authenticator to use (default = users_file)
    #[serde(default = "default_auth_type")]
    pub auth_type: AuthType,
    /// The username to use for authentication
    pub username: String,
    /// The password to use for authentication
    pub password: String,
    /// A list of trusted certificate file paths
    #[serde(default = "default_trusted_certificate_paths")]
    pub trusted_certificate_paths: Vec<PathBuf>,
    /// A list of trusted certificates as PEM strings
    #[serde(default = "default_trusted_certificates")]
    pub trusted_certificates: Vec<String>,
}

impl fmt::Debug for ClientAuthenticationConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientAuthenticationConfig")
            .field("auth_type", &self.auth_type)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("trusted_certificate_paths", &self.trusted_certificate_paths)
            .field("trusted_certificates", &self.trusted_certificates)
            .finish()
    }
}

impl ClientConfig {
    /// Validates configuration at startup, returning a descriptive error for any misconfiguration.
    pub fn validate(&self) -> crate::error::Result<()> {
        use crate::error::MirageError;

        if self.transport.protocols.is_empty() {
            return Err(MirageError::config_error(
                "No transport protocols specified",
            ));
        }

        if self.transport.parallel_connections == 0 {
            return Err(MirageError::config_error(
                "parallel_connections must be at least 1",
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

        // CDN/WebPKI is an explicit per-protocol opt-in. A host/SNI override
        // never changes trust: only `camouflage.mode` and `*.cdn` decide it.
        if self.transport.websocket.cdn && self.transport.websocket.host.is_none() {
            return Err(MirageError::config_error(
                "transport.websocket.cdn = true requires transport.websocket.host to be set \
                 (the CDN name whose WebPKI certificate is verified)",
            ));
        }
        if self.transport.grpc.cdn && self.transport.grpc.authority.is_none() {
            return Err(MirageError::config_error(
                "transport.grpc.cdn = true requires transport.grpc.authority to be set \
                 (the CDN name whose WebPKI certificate is verified)",
            ));
        }

        // Pins and the camouflage secret are required for every mirage-mode
        // stream that stays pinned: plain TCP and websocket/grpc with the CDN
        // opt-in off. A deployment where every such stream is explicitly CDN
        // needs neither (WebPKI verifies the CDN host instead).
        let uses_pinned_camouflage =
            self.transport
                .protocols
                .iter()
                .any(|protocol| match protocol {
                    super::TransportProtocol::Tcp => true,
                    super::TransportProtocol::WebSocket => !self.transport.websocket.cdn,
                    super::TransportProtocol::Grpc => !self.transport.grpc.cdn,
                    super::TransportProtocol::Udp => false,
                });
        self.obfuscation.validate()?;

        // A mirage client over TLS transports must pin the server's public
        // key unless verification is explicitly disabled (insecure).
        self.camouflage.validate(
            self.obfuscation.inner_encryption,
            uses_pinned_camouflage,
            !self.transport.insecure,
        )?;

        // Outer MTU must accommodate inner MTU + protocol overhead
        if self.connection.outer_mtu < self.connection.mtu.saturating_add(80) {
            tracing::warn!(
                "outer_mtu ({}) is close to mtu ({}) — may cause fragmentation. Recommend outer_mtu >= mtu + 80",
                self.connection.outer_mtu, self.connection.mtu
            );
        }

        // Rotation requires more than 1 connection for meaningful failover
        if self.connection.max_lifetime_s > 0 && self.transport.parallel_connections < 2 {
            tracing::warn!(
                "Connection rotation (max_lifetime_s={}) works best with parallel_connections >= 2",
                self.connection.max_lifetime_s,
            );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_config_debug_never_contains_secrets() {
        let password = "client-password-sentinel-0123456789ab";
        let secret = "camouflage-secret-sentinel-0123456789";
        let inner_key = "inner-key-sentinel-value-0123456789ab";
        let jls_password = "jls-password-sentinel-0123456789ab";
        let jls_iv = "jls-iv-sentinel-value-0123456789abcd";

        let mut camouflage = CamouflageConfig::default();
        camouflage.secret = Some(secret.to_string());
        camouflage.inner_key = Some(inner_key.to_string());
        camouflage.jls_password = Some(jls_password.to_string());
        camouflage.jls_iv = Some(jls_iv.to_string());

        let cfg = ClientConfig {
            server: ServerEndpoint {
                host: "example.com".to_string(),
                port: 443,
            },
            authentication: ClientAuthenticationConfig {
                auth_type: AuthType::UsersFile,
                username: "alice".to_string(),
                password: password.to_string(),
                trusted_certificate_paths: Vec::new(),
                trusted_certificates: Vec::new(),
            },
            transport: Default::default(),
            connection: Default::default(),
            obfuscation: Default::default(),
            network: Default::default(),
            camouflage,
            log: LogConfig {
                level: "info".to_string(),
            },
            static_client_ip: None,
            static_client_ip_v6: None,
        };

        let debug = format!("{:?}", cfg);
        for value in [password, secret, inner_key, jls_password, jls_iv] {
            assert!(
                !debug.contains(value),
                "Debug output must not contain secret values"
            );
        }
        assert!(
            debug.contains(r#"password: "<redacted>""#),
            "Debug output must show the password as redacted"
        );
        assert!(
            debug.contains(r#"secret: Some("<redacted>")"#),
            "Debug output must show the camouflage secret as redacted"
        );
        assert!(
            debug.contains(r#"inner_key: Some("<redacted>")"#),
            "Debug output must show the inner key as redacted"
        );

        // The nested authentication config redacts on its own as well.
        let auth_debug = format!("{:?}", cfg.authentication);
        assert!(
            !auth_debug.contains(password),
            "Debug output must not contain the password"
        );
        assert!(auth_debug.contains(r#"password: "<redacted>""#));
    }
}

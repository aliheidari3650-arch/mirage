//! Configuration types for the Mirage VPN system.
//!
//! This module provides configuration structures for both client and server
//! components, using Figment for flexible configuration loading from files
//! and environment variables.

mod client;
mod connection;
pub(crate) mod defaults;
mod network;
mod server;
mod transport;

pub use client::{ClientAuthenticationConfig, ClientConfig, ServerEndpoint};
pub use connection::{ConnectionConfig, ObfuscationConfig};
pub use network::{CamouflageConfig, CamouflageMode, LogConfig, NetworkConfig};
pub use server::{ServerAuthenticationConfig, ServerConfig};
pub use transport::{
    FallbackConfig, GrpcConfig, TransportConfig, TransportProtocol, WebSocketConfig,
};

use crate::error::{ConfigError, Result};
use figment::{
    providers::{Env, Format, Toml},
    Figment,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub enum AuthType {
    /// File-based user authentication with username/password
    #[serde(alias = "users_file")]
    UsersFile,
}

pub trait ConfigInit<T: DeserializeOwned> {
    /// Initializes the configuration object from the given Figment
    fn init(figment: Figment, _env_prefix: &str) -> Result<T> {
        Ok(figment.extract()?)
    }
}

pub trait FromPath<T: DeserializeOwned + ConfigInit<T>> {
    /// Creates a configuration object from the given path and ENV prefix
    fn from_path(path: &Path, env_prefix: &str) -> Result<T> {
        if !path.exists() {
            return Err(ConfigError::FileNotFound {
                path: path.to_path_buf(),
            }
            .into());
        }

        let figment = Figment::new()
            .merge(Toml::file(path))
            .merge(Env::prefixed(env_prefix).split("__"));

        T::init(figment, env_prefix)
    }
}

impl ConfigInit<ServerConfig> for ServerConfig {}
impl ConfigInit<ClientConfig> for ClientConfig {}

impl FromPath<ServerConfig> for ServerConfig {}
impl FromPath<ClientConfig> for ClientConfig {}

#[cfg(test)]
mod tests {
    use super::*;
    use figment::providers::{Format, Toml};

    #[test]
    fn parse_server_config_full() {
        let toml = r#"
            name = "mirage-server"
            certificate_file = "/path/to/cert.pem"
            certificate_key_file = "/path/to/key.pem"
            bind_address = "192.168.1.1"
            bind_port = 443
            reuse_socket = true
            tunnel_network = "10.0.0.1/24"
            isolate_clients = false

            [authentication]
            auth_type = "UsersFile"
            users_file = "/path/to/users"

            [connection]
            mtu = 1500
            timeout_s = 45
            keep_alive_interval_s = 20
            send_buffer_size = 4194304
            recv_buffer_size = 4194304
            tcp_nodelay = true

            [obfuscation]
            enabled = true
            padding_probability = 0.1

            [camouflage]
            mode = "mirage"
            target_sni = "www.google.com"
            short_ids = ["abcd1234"]

            [log]
            level = "debug"
        "#;

        let config: ServerConfig = Figment::new()
            .merge(Toml::string(toml))
            .extract()
            .expect("Failed to parse server config");

        assert_eq!(config.name, "mirage-server");
        assert_eq!(config.bind_port, 443);
        assert_eq!(config.camouflage.target_sni, "www.google.com");
        assert_eq!(config.camouflage.mode, "mirage");
        assert_eq!(config.obfuscation.padding_probability, 0.1);
    }

    #[test]
    fn parse_client_config_full() {
        let toml = r#"
            [server]
            host = "example.com"
            port = 443

            [authentication]
            auth_type = "UsersFile"
            username = "testuser"
            password = "testpass"
            trusted_certificate_paths = ["/path/to/cert1.pem"]

            [transport]
            protocols = ["tcp"]
            parallel_connections = 2
            dual_stack = true

            [connection]
            mtu = 1500
            timeout_s = 45
            keep_alive_interval_s = 20

            [obfuscation]
            enabled = true

            [network]
            routes = ["10.0.1.0/24", "192.168.0.0/16"]
            dns_servers = ["8.8.8.8", "8.8.4.4"]

            [camouflage]
            mode = "mirage"
            target_sni = "www.google.com"
            short_ids = ["abcd1234"]

            [log]
            level = "trace"
        "#;

        let config: ClientConfig = Figment::new()
            .merge(Toml::string(toml))
            .extract()
            .expect("Failed to parse client config");

        assert_eq!(config.server.host, "example.com");
        assert_eq!(config.server.port, 443);
        assert_eq!(config.server.to_connection_string(), "example.com:443");
        assert_eq!(config.camouflage.target_sni, "www.google.com");
        assert_eq!(config.camouflage.short_ids, vec!["abcd1234"]);
        assert_eq!(config.transport.parallel_connections, 2);
        assert!(config.transport.dual_stack);
        assert_eq!(config.static_client_ip, None);
        assert_eq!(config.static_client_ip_v6, None);
    }

    fn camo(mode: &str, secret: Option<&str>, inner_key: Option<&str>) -> CamouflageConfig {
        let mut c = CamouflageConfig::default();
        c.mode = mode.to_string();
        c.secret = secret.map(str::to_string);
        c.inner_key = inner_key.map(str::to_string);
        c
    }

    const GOOD: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn camouflage_validate_requires_secret_for_tcp_mirage() {
        assert!(camo("mirage", None, None).validate(false, true).is_err());
        // UDP-only clients do not use the TCP camouflage path.
        assert!(camo("mirage", None, None).validate(false, false).is_ok());
        assert!(camo("none", None, None).validate(false, true).is_ok());
        assert!(camo("mirage", Some(GOOD), None)
            .validate(false, true)
            .is_ok());
    }

    #[test]
    fn camouflage_validate_rejects_short_secrets_without_echoing() {
        let short = "hunter2-short-secret";
        let err = camo("mirage", Some(short), None)
            .validate(false, true)
            .unwrap_err()
            .to_string();
        assert!(!err.contains(short));
        let err = camo("none", None, Some(short))
            .validate(false, true)
            .unwrap_err()
            .to_string();
        assert!(!err.contains(short));
        // 31 bytes is too short, 32 is fine.
        assert!(camo("none", None, Some(&GOOD[..31]))
            .validate(true, true)
            .is_err());
        assert!(camo("none", None, Some(GOOD)).validate(true, true).is_ok());
    }

    #[test]
    fn camouflage_validate_inner_encryption_requires_key() {
        assert!(camo("none", None, None).validate(true, true).is_err());
        assert!(camo("none", None, None).validate(false, true).is_ok());
    }

    #[test]
    fn parse_old_tcp_client_toml_unchanged() {
        let toml = r#"
            [server]
            host = "example.com"
            port = 443

            [authentication]
            username = "user"
            password = "pass"

            [transport]
            protocols = ["tcp"]

            [log]
            level = "info"
        "#;
        let config: ClientConfig = Figment::new()
            .merge(Toml::string(toml))
            .extract()
            .expect("old TCP client config should parse");
        assert_eq!(config.transport.protocols, vec![TransportProtocol::Tcp]);
        assert!(!config.transport.websocket.enabled);
        assert_eq!(config.transport.websocket.path, "/ws");
        assert_eq!(config.transport.websocket.host, None);
        assert!(!config.transport.grpc.enabled);
        assert_eq!(config.transport.grpc.path, "/mirage.MirageTunnel/Stream");
        assert_eq!(config.transport.grpc.authority, None);
    }

    #[test]
    fn parse_websocket_and_grpc_protocols() {
        for (name, expected) in [
            ("websocket", TransportProtocol::WebSocket),
            ("grpc", TransportProtocol::Grpc),
        ] {
            let toml = format!(
                r#"
                [server]
                host = "example.com"

                [authentication]
                username = "user"
                password = "pass"

                [transport]
                protocols = ["{name}"]

                [log]
                level = "info"
                "#
            );
            let config: ClientConfig = Figment::new()
                .merge(Toml::string(&toml))
                .extract()
                .expect("websocket/grpc protocol should parse");
            assert_eq!(config.transport.protocols, vec![expected.clone()]);
            assert_eq!(expected.to_string(), name);
        }
    }

    #[test]
    fn parse_server_toml_without_new_sections_defaults_disabled() {
        let toml = r#"
            name = "mirage-server"
            certificate_file = "/path/to/cert.pem"
            certificate_key_file = "/path/to/key.pem"
            bind_address = "192.168.1.1"
            bind_port = 443
            tunnel_network = "10.0.0.1/24"

            [authentication]
            users_file = "/path/to/users"

            [camouflage]
            mode = "mirage"
            target_sni = "www.google.com"

            [log]
            level = "info"
        "#;
        let config: ServerConfig = Figment::new()
            .merge(Toml::string(toml))
            .extract()
            .expect("server config without new sections should parse");

        assert!(!config.websocket.enabled);
        assert_eq!(config.websocket.path, "/ws");
        assert_eq!(config.websocket.host, None);
        assert!(!config.grpc.enabled);
        assert_eq!(config.grpc.path, "/mirage.MirageTunnel/Stream");
        assert_eq!(config.grpc.authority, None);
        assert_eq!(config.fallback, FallbackConfig::default());
        assert_eq!(config.fallback.status, 200);
        assert_eq!(config.fallback.content_type, "text/html; charset=utf-8");
        assert_eq!(
            config.fallback.body,
            "<html><head><title>Welcome</title></head><body>OK</body></html>"
        );
        assert!(config.cdn_server_names.is_empty());
        assert_eq!(config.websocket, WebSocketConfig::default());
        assert_eq!(config.grpc, GrpcConfig::default());
    }

    fn server_config_for_validation(
        top_level_extra: &str,
        section_extra: &str,
    ) -> (tempfile::TempDir, ServerConfig) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        let users = dir.path().join("users");
        std::fs::write(&cert, b"cert").unwrap();
        std::fs::write(&key, b"key").unwrap();
        std::fs::write(&users, b"user:hash\n").unwrap();
        let toml = format!(
            r#"
            name = "mirage-server"
            certificate_file = {cert:?}
            certificate_key_file = {key:?}
            bind_address = "192.168.1.1"
            bind_port = 443
            tunnel_network = "10.0.0.1/24"
            {top_level_extra}

            [authentication]
            users_file = {users:?}

            [camouflage]
            mode = "mirage"
            target_sni = "www.google.com"
            secret = "{GOOD}"

            [log]
            level = "info"
            {section_extra}
            "#
        );
        let config: ServerConfig = Figment::new()
            .merge(Toml::string(&toml))
            .extract()
            .expect("server config should parse");
        (dir, config)
    }

    #[test]
    fn cdn_server_names_requires_websocket_or_grpc() {
        let (_dir, config) =
            server_config_for_validation(r#"cdn_server_names = ["cdn.example.com"]"#, "");
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("cdn_server_names"), "{err}");

        let (_dir, config) = server_config_for_validation(
            r#"cdn_server_names = ["cdn.example.com"]"#,
            "[websocket]\nenabled = true",
        );
        assert!(config.validate().is_ok());

        let (_dir, config) = server_config_for_validation(
            r#"cdn_server_names = ["cdn.example.com"]"#,
            "[grpc]\nenabled = true",
        );
        assert!(config.validate().is_ok());
    }

    #[test]
    fn cdn_server_names_must_not_equal_target_sni() {
        let (_dir, config) = server_config_for_validation(
            r#"cdn_server_names = ["www.google.com"]"#,
            "[websocket]\nenabled = true",
        );
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("cdn_server_names"), "{err}");

        let (_dir, config) = server_config_for_validation(
            r#"cdn_server_names = ["WWW.GOOGLE.COM"]"#,
            "[grpc]\nenabled = true",
        );
        assert!(config.validate().is_err());
    }

    fn mirage_client_with_protocol(protocol: &str, secret: Option<&str>) -> ClientConfig {
        let secret_line = secret
            .map(|value| format!("secret = \"{value}\""))
            .unwrap_or_default();
        let toml = format!(
            r#"
            [server]
            host = "example.com"

            [authentication]
            username = "user"
            password = "pass"

            [transport]
            protocols = ["{protocol}"]

            [camouflage]
            mode = "mirage"
            target_sni = "www.google.com"
            {secret_line}

            [log]
            level = "info"
            "#
        );
        Figment::new()
            .merge(Toml::string(&toml))
            .extract()
            .expect("client config should parse")
    }

    #[test]
    fn client_validate_requires_secret_for_websocket_only_mirage() {
        let config = mirage_client_with_protocol("websocket", None);
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("camouflage.secret"), "{err}");

        assert!(mirage_client_with_protocol("websocket", Some(GOOD))
            .validate()
            .is_ok());
        assert!(mirage_client_with_protocol("grpc", None)
            .validate()
            .is_err());
        assert!(mirage_client_with_protocol("grpc", Some(GOOD))
            .validate()
            .is_ok());
    }
}

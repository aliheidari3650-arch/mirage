//! Configuration types for the Mirage VPN system.
//!
//! This module provides configuration structures for both client and server
//! components, using Figment for flexible configuration loading from files
//! and environment variables.

mod client;
mod connection;
pub(crate) mod defaults;
/// Secret-safe rendering of configuration errors for UIs and logs
/// ([`user_safe_config_error`]).
pub mod error_display;
mod network;
mod server;
mod transport;

pub use error_display::user_safe_config_error;
pub use error_display::ConfigErrorOrigin;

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
    use ipnet::IpNet;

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

    #[test]
    fn parse_client_config_ipv6_server_host_connection_string() {
        for (host, expected) in [
            ("2001:db8::1", "[2001:db8::1]:8443"),
            ("::1", "[::1]:8443"),
            // Already bracketed in the file: normalised, not double-bracketed.
            ("[2001:db8::1]", "[2001:db8::1]:8443"),
            ("[::1]", "[::1]:8443"),
            ("192.0.2.1", "192.0.2.1:8443"),
            ("example.com", "example.com:8443"),
        ] {
            let toml = format!(
                r#"
                [server]
                host = "{host}"
                port = 8443

                [authentication]
                username = "u"
                password = "p"

                [camouflage]
                mode = "none"

                [log]
                level = "info"
                "#
            );
            let config: ClientConfig = Figment::new()
                .merge(Toml::string(&toml))
                .extract()
                .unwrap_or_else(|e| panic!("client config with host {host:?} must parse: {e}"));
            assert_eq!(config.server.host, host);
            assert_eq!(
                config.server.to_connection_string(),
                expected,
                "host {host:?}"
            );
            let bare_expected = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host);
            assert_eq!(config.server.bare_host(), bare_expected);
        }
    }

    fn camo(mode: &str, secret: Option<&str>, inner_key: Option<&str>) -> CamouflageConfig {
        camo_pins(mode, secret, inner_key, &[])
    }

    fn camo_pins(
        mode: &str,
        secret: Option<&str>,
        inner_key: Option<&str>,
        pins: &[&str],
    ) -> CamouflageConfig {
        let mut c = CamouflageConfig::default();
        c.mode = mode.to_string();
        c.secret = secret.map(str::to_string);
        c.inner_key = inner_key.map(str::to_string);
        c.server_pins = pins.iter().map(|p| p.to_string()).collect();
        c
    }

    const GOOD: &str = "0123456789abcdef0123456789abcdef";
    /// A well-formed pin (of `mirage-tests/tests/static/server_cert.pem`).
    const GOOD_PIN: &str = "sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=";
    /// A second well-formed pin (key-rotation entry; matches nothing here).
    const OTHER_PIN: &str = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn camouflage_validate_requires_secret_for_tcp_mirage() {
        assert!(camo("mirage", None, None)
            .validate(false, true, false)
            .is_err());
        // UDP-only clients do not use the TCP camouflage path.
        assert!(camo("mirage", None, None)
            .validate(false, false, false)
            .is_ok());
        assert!(camo("none", None, None)
            .validate(false, true, false)
            .is_ok());
        assert!(camo("mirage", Some(GOOD), None)
            .validate(false, true, false)
            .is_ok());
    }

    #[test]
    fn camouflage_validate_rejects_short_secrets_without_echoing() {
        let short = "hunter2-short-secret";
        let err = camo("mirage", Some(short), None)
            .validate(false, true, false)
            .unwrap_err()
            .to_string();
        assert!(!err.contains(short));
        let err = camo("none", None, Some(short))
            .validate(false, true, false)
            .unwrap_err()
            .to_string();
        assert!(!err.contains(short));
        // 31 bytes is too short, 32 is fine.
        assert!(camo("none", None, Some(&GOOD[..31]))
            .validate(true, true, false)
            .is_err());
        assert!(camo("none", None, Some(GOOD))
            .validate(true, true, false)
            .is_ok());
    }

    #[test]
    fn camouflage_validate_inner_encryption_requires_key() {
        assert!(camo("none", None, None)
            .validate(true, true, false)
            .is_err());
        assert!(camo("none", None, None)
            .validate(false, true, false)
            .is_ok());
    }

    #[test]
    fn camouflage_validate_requires_pins_for_secure_tcp_mirage() {
        // mirage + TLS transport + insecure=false: at least one pin is
        // required, and the error explains how to get one.
        let err = camo_pins("mirage", Some(GOOD), None, &[])
            .validate(false, true, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("camouflage.server_pins"), "{err}");
        assert!(err.contains("mirage pin --cert"), "{err}");

        // insecure=true (the client passes pins_required=false): today's
        // no-verification behaviour is kept and no pin is needed.
        assert!(camo_pins("mirage", Some(GOOD), None, &[])
            .validate(false, true, false)
            .is_ok());
        // A configured pin satisfies the requirement; several are fine.
        assert!(camo_pins("mirage", Some(GOOD), None, &[GOOD_PIN])
            .validate(false, true, true)
            .is_ok());
        assert!(
            camo_pins("mirage", Some(GOOD), None, &[GOOD_PIN, OTHER_PIN])
                .validate(false, true, true)
                .is_ok()
        );
        // UDP-only clients never use the TLS camouflage path.
        assert!(camo_pins("mirage", Some(GOOD), None, &[])
            .validate(false, false, true)
            .is_ok());
        // mode = "none" ignores pins: none required.
        assert!(camo_pins("none", None, None, &[])
            .validate(false, true, true)
            .is_ok());
    }

    #[test]
    fn camouflage_validate_rejects_malformed_pins_without_echoing() {
        let sentinel = "pin-field-holds-a-secret-by-mistake";
        for bad in [
            "",
            "no-prefix",
            "sha256/",
            "sha256/too-short",
            // Missing the trailing '='.
            "sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA",
            // One character too long.
            "sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA==",
            sentinel,
        ] {
            // Format is validated wherever pins are configured, even when no
            // pin is required (insecure / server side).
            let err = camo_pins("mirage", Some(GOOD), None, &[bad])
                .validate(false, true, false)
                .unwrap_err()
                .to_string();
            assert!(err.contains("camouflage.server_pins"), "{err}");
            // "" is trivially contained in any string, and the fixed error
            // template itself mentions the "sha256/" prefix, so those two
            // entries are excluded from the echo check.
            if !bad.is_empty() && bad != "sha256/" {
                assert!(!err.contains(bad), "error must not echo the entry: {err}");
            }
        }
        // The security property that matters: a secret-looking value pasted
        // into the pins field is never echoed back.
        let err = camo_pins("mirage", Some(GOOD), None, &[sentinel])
            .validate(false, true, false)
            .unwrap_err()
            .to_string();
        assert!(
            !err.contains(sentinel),
            "error must not echo the entry: {err}"
        );
        // Also rejected in mode = "none".
        assert!(camo_pins("none", None, None, &[sentinel])
            .validate(false, true, true)
            .is_err());
        // A well-formed pin passes in every mode.
        assert!(camo_pins("none", None, None, &[GOOD_PIN])
            .validate(false, true, true)
            .is_ok());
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
        assert!(!config.transport.websocket.cdn);
        assert!(!config.transport.grpc.enabled);
        assert_eq!(config.transport.grpc.path, "/mirage.MirageTunnel/Stream");
        assert_eq!(config.transport.grpc.authority, None);
        assert!(!config.transport.grpc.cdn);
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
        server_config_for_validation_camo(top_level_extra, section_extra, "")
    }

    /// Like [`server_config_for_validation`] with extra lines appended to the
    /// `[camouflage]` section (used for `server_pins` tests).
    fn server_config_for_validation_camo(
        top_level_extra: &str,
        section_extra: &str,
        camo_extra: &str,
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
            {camo_extra}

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

    /// Builds a client config over TOML with knobs for the camouflage pin
    /// tests (mode, secret, pins, transport.insecure).
    fn mirage_client(
        protocol: &str,
        mode: &str,
        secret: Option<&str>,
        pins: &[&str],
        insecure: bool,
    ) -> ClientConfig {
        let secret_line = secret
            .map(|value| format!("secret = \"{value}\""))
            .unwrap_or_default();
        let pins_line = if pins.is_empty() {
            String::new()
        } else {
            let entries = pins
                .iter()
                .map(|p| format!("\"{p}\""))
                .collect::<Vec<_>>()
                .join(", ");
            format!("server_pins = [{entries}]")
        };
        let toml = format!(
            r#"
            [server]
            host = "example.com"

            [authentication]
            username = "user"
            password = "pass"

            [transport]
            protocols = ["{protocol}"]
            insecure = {insecure}

            [camouflage]
            mode = "{mode}"
            target_sni = "www.google.com"
            {secret_line}
            {pins_line}

            [log]
            level = "info"
            "#
        );
        Figment::new()
            .merge(Toml::string(&toml))
            .extract()
            .expect("client config should parse")
    }

    fn mirage_client_with_protocol(protocol: &str, secret: Option<&str>) -> ClientConfig {
        mirage_client(protocol, "mirage", secret, &[GOOD_PIN], false)
    }

    /// Mirage client config with knobs for the explicit CDN opt-in. Empty
    /// `cdn` sections are omitted so the TOML stays minimal.
    fn client_with_cdn(
        protocols: &str,
        ws_cdn: bool,
        ws_host: Option<&str>,
        grpc_cdn: bool,
        grpc_authority: Option<&str>,
        secret: Option<&str>,
        pins: &[&str],
    ) -> ClientConfig {
        let mut transport_extra = String::new();
        if ws_cdn || ws_host.is_some() {
            transport_extra.push_str("\n[transport.websocket]\n");
            if let Some(host) = ws_host {
                transport_extra.push_str(&format!("host = \"{host}\"\n"));
            }
            if ws_cdn {
                transport_extra.push_str("cdn = true\n");
            }
        }
        if grpc_cdn || grpc_authority.is_some() {
            transport_extra.push_str("\n[transport.grpc]\n");
            if let Some(authority) = grpc_authority {
                transport_extra.push_str(&format!("authority = \"{authority}\"\n"));
            }
            if grpc_cdn {
                transport_extra.push_str("cdn = true\n");
            }
        }
        let secret_line = secret
            .map(|value| format!("secret = \"{value}\""))
            .unwrap_or_default();
        let pins_line = if pins.is_empty() {
            String::new()
        } else {
            format!(
                "server_pins = [{}]",
                pins.iter()
                    .map(|p| format!("\"{p}\""))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        let toml = format!(
            r#"
            [server]
            host = "example.com"

            [authentication]
            username = "user"
            password = "pass"

            [transport]
            protocols = {protocols}
            {transport_extra}
            [camouflage]
            mode = "mirage"
            target_sni = "www.google.com"
            {secret_line}
            {pins_line}

            [log]
            level = "info"
            "#
        );
        Figment::new()
            .merge(Toml::string(&toml))
            .extract()
            .expect("client config with CDN opt-in should parse")
    }

    #[test]
    fn cdn_opt_in_requires_the_protocol_host() {
        // `cdn = true` without a host is a config error, not a silent trust
        // downgrade: WebPKI needs the CDN name for SNI + hostname checking.
        let cfg = client_with_cdn(
            r#"["websocket"]"#,
            true,
            None,
            false,
            None,
            Some(GOOD),
            &[GOOD_PIN],
        );
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("transport.websocket.host"), "{err}");

        let cfg = client_with_cdn(
            r#"["grpc"]"#,
            false,
            None,
            true,
            None,
            Some(GOOD),
            &[GOOD_PIN],
        );
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("transport.grpc.authority"), "{err}");

        // With the CDN name present both are valid, and no pins/secret are
        // needed when every stream protocol opts in (see next test).
        assert!(client_with_cdn(
            r#"["websocket", "grpc"]"#,
            true,
            Some("cdn.example.com"),
            true,
            Some("cdn.example.com"),
            None,
            &[]
        )
        .validate()
        .is_ok());
    }

    #[test]
    fn mirage_all_cdn_protocols_require_no_pins_or_secret() {
        // Every mirage-mode stream is explicitly CDN, so WebPKI verifies the
        // CDN host and neither server_pins nor the secret are required.
        let cfg = client_with_cdn(
            r#"["websocket", "grpc"]"#,
            true,
            Some("cdn.example.com"),
            true,
            Some("cdn.example.com"),
            None,
            &[],
        );
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn mirage_non_cdn_stream_protocol_still_requires_pins_and_secret() {
        // websocket with the default `cdn = false` is pinned like TCP.
        let cfg = client_with_cdn(
            r#"["websocket"]"#,
            false,
            None,
            false,
            None,
            Some(GOOD),
            &[],
        );
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("camouflage.server_pins"), "{err}");
        assert!(client_with_cdn(
            r#"["websocket"]"#,
            false,
            None,
            false,
            None,
            Some(GOOD),
            &[GOOD_PIN]
        )
        .validate()
        .is_ok());

        // One non-CDN protocol among CDN ones is enough to require pins.
        let cfg = client_with_cdn(
            r#"["websocket", "grpc"]"#,
            true,
            Some("cdn.example.com"),
            false,
            None,
            Some(GOOD),
            &[],
        );
        assert!(cfg.validate().is_err());
        assert!(client_with_cdn(
            r#"["websocket", "grpc"]"#,
            true,
            Some("cdn.example.com"),
            false,
            None,
            Some(GOOD),
            &[GOOD_PIN]
        )
        .validate()
        .is_ok());

        // Plain TCP always requires pins, independent of the CDN opt-ins.
        let cfg = client_with_cdn(
            r#"["tcp", "websocket", "grpc"]"#,
            true,
            Some("cdn.example.com"),
            true,
            Some("cdn.example.com"),
            Some(GOOD),
            &[],
        );
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn cdn_opt_in_does_not_require_pins_in_mode_none() {
        // `mode = "none"` is WebPKI regardless of the flag; a CDN host is
        // still required when the opt-in is set.
        let mut cfg = client_with_cdn(
            r#"["websocket"]"#,
            true,
            Some("cdn.example.com"),
            false,
            None,
            None,
            &[],
        );
        assert!(cfg.transport.websocket.cdn);
        assert_eq!(
            cfg.transport.websocket.host.as_deref(),
            Some("cdn.example.com")
        );
        cfg.camouflage.mode = "none".to_string();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn client_validate_requires_secret_for_websocket_only_mirage() {
        // No secret: the error names camouflage.secret (checked before pins).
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

    #[test]
    fn client_validate_requires_pins_for_secure_mirage_tls_transports() {
        // mirage + tcp + insecure=false without pins: fail closed, with
        // instructions for generating the pin.
        let err = mirage_client("tcp", "mirage", Some(GOOD), &[], false)
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains("camouflage.server_pins"), "{err}");
        assert!(err.contains("mirage pin --cert"), "{err}");

        // The websocket and grpc transports are gated too.
        assert!(mirage_client("websocket", "mirage", Some(GOOD), &[], false)
            .validate()
            .is_err());
        assert!(mirage_client("grpc", "mirage", Some(GOOD), &[], false)
            .validate()
            .is_err());

        // A pin satisfies the requirement; two (key rotation) are fine.
        assert!(
            mirage_client("tcp", "mirage", Some(GOOD), &[GOOD_PIN], false)
                .validate()
                .is_ok()
        );
        assert!(
            mirage_client("tcp", "mirage", Some(GOOD), &[OTHER_PIN, GOOD_PIN], false)
                .validate()
                .is_ok()
        );

        // insecure=true keeps today's no-verification behaviour: no pin
        // required.
        assert!(mirage_client("tcp", "mirage", Some(GOOD), &[], true)
            .validate()
            .is_ok());

        // UDP-only clients never use the TLS camouflage path.
        assert!(mirage_client("udp", "mirage", Some(GOOD), &[], false)
            .validate()
            .is_ok());

        // mode = "none" ignores pins: none required.
        assert!(mirage_client("tcp", "none", None, &[], false)
            .validate()
            .is_ok());
    }

    #[test]
    fn server_validate_never_requires_pins_but_checks_their_format() {
        // Pins are a client-side concept: a server without any is valid.
        let (_dir, config) = server_config_for_validation("", "");
        assert!(config.validate().is_ok());

        // A well-formed pin is accepted (and still not required).
        let (_dir, config) =
            server_config_for_validation_camo("", "", &format!("server_pins = [\"{GOOD_PIN}\"]"));
        assert!(config.validate().is_ok());

        // A malformed pin fails fast even on the server, without echoing it.
        let sentinel = "server-side-mistaken-pin-value";
        let (_dir, config) =
            server_config_for_validation_camo("", "", &format!("server_pins = [\"{sentinel}\"]"));
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("camouflage.server_pins"), "{err}");
        assert!(
            !err.contains(sentinel),
            "error must not echo the entry: {err}"
        );
    }

    /// Builds a server config with caller-supplied tunnel network lines so
    /// Stage C's family validation can be exercised independently of the
    /// fixture's V4-only default.
    fn server_config_for_network(network_lines: &str) -> (tempfile::TempDir, ServerConfig) {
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
            bind_address = "127.0.0.1"
            bind_port = 443
            {network_lines}

            [authentication]
            users_file = {users:?}

            [camouflage]
            mode = "none"

            [log]
            level = "info"
            "#
        );
        let config: ServerConfig = Figment::new()
            .merge(Toml::string(&toml))
            .extract()
            .expect("server config should parse");
        (dir, config)
    }

    #[test]
    fn parse_v6_primary_server_config() {
        let toml = r#"
            name = "mirage-server"
            certificate_file = "/path/to/cert.pem"
            certificate_key_file = "/path/to/key.pem"
            tunnel_network = "fd00::1/64"

            [authentication]
            users_file = "/path/to/users"

            [log]
            level = "info"
        "#;
        let config: ServerConfig = Figment::new()
            .merge(Toml::string(toml))
            .extract()
            .expect("V6-primary config should parse");
        assert_eq!(
            config.primary_network(),
            "fd00::1/64".parse::<IpNet>().unwrap()
        );
        assert_eq!(config.tunnel_network, config.primary_network());
        assert!(config.secondary_network().is_none());
        assert!(config.tunnel_network_v4.is_none());
    }

    #[test]
    fn parse_v4_primary_toml_unchanged() {
        let toml = r#"
            name = "mirage-server"
            certificate_file = "/path/to/cert.pem"
            certificate_key_file = "/path/to/key.pem"
            tunnel_network = "10.0.0.1/24"
            tunnel_network_v6 = "fd00::1/64"

            [authentication]
            users_file = "/path/to/users"

            [log]
            level = "info"
        "#;
        let config: ServerConfig = Figment::new()
            .merge(Toml::string(toml))
            .extract()
            .expect("legacy V4-primary config should parse unchanged");
        assert_eq!(
            config.tunnel_network,
            "10.0.0.1/24".parse::<IpNet>().unwrap()
        );
        assert_eq!(
            config.tunnel_network_v6,
            Some("fd00::1/64".parse::<IpNet>().unwrap())
        );
        assert_eq!(config.tunnel_network_v4, None);
        assert_eq!(config.primary_network(), config.tunnel_network);
        assert_eq!(config.secondary_network(), config.tunnel_network_v6);
    }

    #[test]
    fn parse_v6_primary_with_v4_secondary_variants() {
        // New explicit field.
        let (_dir, config) = server_config_for_network(
            "tunnel_network = \"fd00::1/64\"\ntunnel_network_v4 = \"10.11.12.1/24\"",
        );
        assert_eq!(
            config.secondary_network(),
            Some("10.11.12.1/24".parse().unwrap())
        );
        assert!(config.validate().is_ok());

        // Legacy spelling: a V4-valued tunnel_network_v6 with a V6 primary.
        let (_dir, config) = server_config_for_network(
            "tunnel_network = \"fd00::1/64\"\ntunnel_network_v6 = \"10.11.12.1/24\"",
        );
        assert_eq!(
            config.secondary_network(),
            Some("10.11.12.1/24".parse().unwrap())
        );
        assert!(config.validate().is_ok());
    }

    #[test]
    fn server_validate_accepts_v6_only_and_rejects_same_family_secondary() {
        // No secondary at all is valid (V6-only).
        let (_dir, config) = server_config_for_network("tunnel_network = \"fd00::1/64\"");
        assert!(config.validate().is_ok());

        // Same family as primary is rejected in every spelling.
        for lines in [
            "tunnel_network = \"10.0.0.1/24\"\ntunnel_network_v6 = \"10.1.0.1/24\"",
            "tunnel_network = \"fd00::1/64\"\ntunnel_network_v4 = \"fd01::1/64\"",
            "tunnel_network = \"fd00::1/64\"\ntunnel_network_v6 = \"fd01::1/64\"",
        ] {
            let (_dir, config) = server_config_for_network(lines);
            let err = config.validate().unwrap_err().to_string();
            assert!(err.contains("different IP family"), "{err}");
        }

        // tunnel_network_v4 is forbidden with a V4 primary.
        let (_dir, config) = server_config_for_network(
            "tunnel_network = \"10.0.0.1/24\"\ntunnel_network_v4 = \"10.1.0.1/24\"",
        );
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("tunnel_network_v4"), "{err}");
    }

    #[test]
    fn server_rejects_both_v4_secondary_spellings() {
        // V6 primary with both a new-style V4 secondary and a legacy V4 value
        // in tunnel_network_v6 is ambiguous and must be rejected.
        let (_dir, config) = server_config_for_network(
            "tunnel_network = \"fd00::1/64\"\n\
             tunnel_network_v4 = \"10.11.12.1/24\"\n\
             tunnel_network_v6 = \"10.11.13.1/24\"",
        );
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("tunnel_network_v4"), "{err}");
        assert!(err.contains("tunnel_network_v6"), "{err}");

        // A V6-valued tunnel_network_v6 alongside tunnel_network_v4 is still
        // caught by the same-family rule, not by the both-spellings rule.
        let (_dir, config) = server_config_for_network(
            "tunnel_network = \"fd00::1/64\"\n\
             tunnel_network_v4 = \"10.11.12.1/24\"\n\
             tunnel_network_v6 = \"fd01::1/64\"",
        );
        assert!(config.validate().is_err());
    }
}

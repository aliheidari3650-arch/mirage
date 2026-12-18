//! Configuration types for the Turbo VPN system.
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
use std::path::{Path, PathBuf};

const CANONICAL_ENV_PREFIX: &str = "TURBO_";
const LEGACY_ENV_PREFIX: &str = "MIRAGE_";

/// Maps a canonical Turbo config path to its legacy Mirage location.
///
/// Only absolute `/etc/turbo/<rel>` and `$HOME/.config/turbo/<rel>` are mapped,
/// and only when `<rel>` consists solely of normal components (no `..`, `.`,
/// or root), so the legacy candidate can never escape `/etc/mirage` or
/// `$HOME/.config/mirage`. A literal, unexpanded `~/...` path is never mapped:
/// the canonical path is not tilde-expanded either, so expanding only the
/// legacy candidate could load a stale legacy file while the canonical one
/// exists.
fn legacy_config_fallback_path(requested: &Path, home_dir: Option<&Path>) -> Option<PathBuf> {
    fn plain_relative(rel: &Path) -> bool {
        let mut components = rel.components().peekable();
        components.peek().is_some()
            && components.all(|c| matches!(c, std::path::Component::Normal(_)))
    }

    if let Ok(rel) = requested.strip_prefix("/etc/turbo") {
        return plain_relative(rel).then(|| Path::new("/etc/mirage").join(rel));
    }

    if let Some(home) = home_dir {
        let user_turbo_dir = home.join(".config").join("turbo");
        if let Ok(rel) = requested.strip_prefix(&user_turbo_dir) {
            return plain_relative(rel).then(|| home.join(".config").join("mirage").join(rel));
        }
    }

    None
}

/// Returns the path to load and, when the legacy location is used, the exact
/// deprecation warning. The legacy candidate is used only when the requested
/// path does not exist and the candidate is a regular file.
fn resolve_config_path_with_fallback(
    requested: &Path,
    home_dir: Option<&Path>,
    exists: impl Fn(&Path) -> bool,
    is_file: impl Fn(&Path) -> bool,
) -> (PathBuf, Option<String>) {
    if exists(requested) {
        return (requested.to_path_buf(), None);
    }

    if let Some(legacy) = legacy_config_fallback_path(requested, home_dir) {
        if is_file(&legacy) {
            let warning = format!(
                "Config file '{}' not found; falling back to legacy path '{}'. Move your configuration to '{}' (legacy /etc/mirage and ~/.config/mirage fallback will be removed in Turbo 1.0.0).",
                requested.display(),
                legacy.display(),
                requested.display(),
            );
            return (legacy, Some(warning));
        }
    }

    (requested.to_path_buf(), None)
}

/// Collects `MIRAGE_*` environment variable names (never values) when the
/// canonical `TURBO_` prefix is active, returning the deprecation warning text.
fn legacy_env_warning(
    env_prefix: &str,
    env_keys: impl IntoIterator<Item = String>,
) -> Option<String> {
    if env_prefix != CANONICAL_ENV_PREFIX {
        return None;
    }

    let mut keys: Vec<String> = env_keys
        .into_iter()
        .filter(|key| {
            key.as_bytes()
                .get(..LEGACY_ENV_PREFIX.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(LEGACY_ENV_PREFIX.as_bytes()))
        })
        .collect();
    if keys.is_empty() {
        return None;
    }

    keys.sort();
    keys.dedup();
    Some(format!(
        "Deprecated environment variable(s) with MIRAGE_ prefix detected ({}); rename them to TURBO_* (e.g. MIRAGE_LOG__LEVEL -> TURBO_LOG__LEVEL). Support for MIRAGE_* will be removed in Turbo 1.0.0.",
        keys.join(", ")
    ))
}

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
        let home_dir = std::env::var_os("HOME").map(PathBuf::from);
        let (resolved_path, legacy_path_warning) = resolve_config_path_with_fallback(
            path,
            home_dir.as_deref(),
            |p| p.exists(),
            |p| p.is_file(),
        );
        if !resolved_path.exists() {
            return Err(ConfigError::FileNotFound {
                path: path.to_path_buf(),
            }
            .into());
        }
        if let Some(warning) = legacy_path_warning {
            tracing::warn!("{warning}");
        }

        let mut figment = Figment::new().merge(Toml::file(&resolved_path));
        if env_prefix == CANONICAL_ENV_PREFIX {
            if let Some(warning) =
                legacy_env_warning(env_prefix, std::env::vars().map(|(key, _)| key))
            {
                tracing::warn!("{warning}");
            }
            figment = figment.merge(Env::prefixed(LEGACY_ENV_PREFIX).split("__"));
        }
        figment = figment.merge(Env::prefixed(env_prefix).split("__"));

        T::init(figment, env_prefix)
    }

    /// Creates a configuration object from an already-read TOML string and ENV
    /// prefix (used by privileged daemons after reading from an `O_NOFOLLOW` fd).
    fn from_toml_str(toml_str: &str, env_prefix: &str) -> Result<T> {
        let mut figment = Figment::new().merge(Toml::string(toml_str));
        if env_prefix == CANONICAL_ENV_PREFIX {
            if let Some(warning) =
                legacy_env_warning(env_prefix, std::env::vars().map(|(key, _)| key))
            {
                tracing::warn!("{warning}");
            }
            figment = figment.merge(Env::prefixed(LEGACY_ENV_PREFIX).split("__"));
        }
        figment = figment.merge(Env::prefixed(env_prefix).split("__"));

        T::init(figment, env_prefix)
    }
}

/// Sane bounds for `connection.timeout_s` (seconds).
pub const MIN_CONNECTION_TIMEOUT_S: u64 = 1;
pub const MAX_CONNECTION_TIMEOUT_S: u64 = 300;

/// Clamps `connection.timeout_s` to `1..=300`, warning when it changes the
/// value (0 would time every read out instantly; an absurd value would let a
/// peer pin resources). Applied at config load for client and server, and by
/// the server for programmatically built configs.
pub fn clamp_connection_timeout_s(timeout_s: u64) -> u64 {
    let clamped = timeout_s.clamp(MIN_CONNECTION_TIMEOUT_S, MAX_CONNECTION_TIMEOUT_S);
    if clamped != timeout_s {
        tracing::warn!(
            "connection.timeout_s = {timeout_s} is outside {MIN_CONNECTION_TIMEOUT_S}..={MAX_CONNECTION_TIMEOUT_S}; using {clamped}"
        );
    }
    clamped
}

impl ConfigInit<ServerConfig> for ServerConfig {
    fn init(figment: Figment, _env_prefix: &str) -> Result<ServerConfig> {
        let mut config: ServerConfig = figment.extract()?;
        config.connection.timeout_s = clamp_connection_timeout_s(config.connection.timeout_s);
        Ok(config)
    }
}
impl ConfigInit<ClientConfig> for ClientConfig {
    fn init(figment: Figment, _env_prefix: &str) -> Result<ClientConfig> {
        let mut config: ClientConfig = figment.extract()?;
        config.connection.timeout_s = clamp_connection_timeout_s(config.connection.timeout_s);
        Ok(config)
    }
}

impl FromPath<ServerConfig> for ServerConfig {}
impl FromPath<ClientConfig> for ClientConfig {}

#[cfg(test)]
mod tests {
    use super::*;
    use figment::providers::{Format, Toml};
    use ipnet::IpNet;

    #[test]
    fn timeout_is_clamped_at_config_load_for_client_and_server() {
        assert_eq!(clamp_connection_timeout_s(0), 1);
        assert_eq!(clamp_connection_timeout_s(30), 30);
        assert_eq!(clamp_connection_timeout_s(u64::MAX), 300);

        let fig = |t: u64| {
            Figment::new().merge(Toml::string(&format!("[connection]\ntimeout_s = {t}\n")))
        };
        let base_client = |t: u64| {
            fig(t).merge(Toml::string(
                "[server]\nhost = \"localhost\"\nport = 443\n[authentication]\nusername = \"u\"\npassword = \"p\"\n[log]\nlevel = \"info\"\n",
            ))
        };
        let base_server = |t: u64| {
            fig(t).merge(Toml::string(
                "name = \"s\"\ncertificate_file = \"c\"\ncertificate_key_file = \"k\"\ntunnel_network = \"10.0.0.1/24\"\n[authentication]\nusers_file = \"u\"\n[log]\nlevel = \"info\"\n",
            ))
        };
        for (input, want) in [(0u64, 1u64), (99999, 300), (45, 45)] {
            let c = <ServerConfig as ConfigInit<ServerConfig>>::init(base_server(input), "X")
                .expect("server config");
            assert_eq!(c.connection.timeout_s, want);
            let c = <ClientConfig as ConfigInit<ClientConfig>>::init(base_client(input), "X")
                .expect("client config");
            assert_eq!(c.connection.timeout_s, want);
        }
    }

    #[test]
    fn parse_server_config_full() {
        let toml = r#"
            name = "turbo-server"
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
            mode = "turbo"
            target_sni = "www.google.com"
            short_ids = ["abcd1234"]

            [log]
            level = "debug"
        "#;

        let config: ServerConfig = Figment::new()
            .merge(Toml::string(toml))
            .extract()
            .expect("Failed to parse server config");

        assert_eq!(config.name, "turbo-server");
        assert_eq!(config.bind_port, 443);
        assert_eq!(config.camouflage.target_sni, "www.google.com");
        assert_eq!(config.camouflage.mode, "turbo");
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
            mode = "turbo"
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
    /// A well-formed pin (of `turbo/tests/fixtures/server_cert.pem`).
    const GOOD_PIN: &str = "sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=";
    /// A second well-formed pin (key-rotation entry; matches nothing here).
    const OTHER_PIN: &str = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn camouflage_validate_requires_secret_for_tcp_turbo() {
        assert!(camo("turbo", None, None)
            .validate(false, true, false)
            .is_err());
        // UDP-only clients do not use the TCP camouflage path.
        assert!(camo("turbo", None, None)
            .validate(false, false, false)
            .is_ok());
        assert!(camo("none", None, None)
            .validate(false, true, false)
            .is_ok());
        assert!(camo("turbo", Some(GOOD), None)
            .validate(false, true, false)
            .is_ok());
    }

    #[test]
    fn camouflage_validate_rejects_short_secrets_without_echoing() {
        let short = "hunter2-short-secret";
        let err = camo("turbo", Some(short), None)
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
    fn camouflage_validate_requires_pins_for_secure_tcp_turbo() {
        // turbo + TLS transport + insecure=false: at least one pin is
        // required, and the error explains how to get one.
        let err = camo_pins("turbo", Some(GOOD), None, &[])
            .validate(false, true, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("camouflage.server_pins"), "{err}");
        assert!(err.contains("turbo pin --cert"), "{err}");

        // insecure=true (the client passes pins_required=false): today's
        // no-verification behaviour is kept and no pin is needed.
        assert!(camo_pins("turbo", Some(GOOD), None, &[])
            .validate(false, true, false)
            .is_ok());
        // A configured pin satisfies the requirement; several are fine.
        assert!(camo_pins("turbo", Some(GOOD), None, &[GOOD_PIN])
            .validate(false, true, true)
            .is_ok());
        assert!(camo_pins("turbo", Some(GOOD), None, &[GOOD_PIN, OTHER_PIN])
            .validate(false, true, true)
            .is_ok());
        // UDP-only clients never use the TLS camouflage path.
        assert!(camo_pins("turbo", Some(GOOD), None, &[])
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
            let err = camo_pins("turbo", Some(GOOD), None, &[bad])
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
        let err = camo_pins("turbo", Some(GOOD), None, &[sentinel])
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
            name = "turbo-server"
            certificate_file = "/path/to/cert.pem"
            certificate_key_file = "/path/to/key.pem"
            bind_address = "192.168.1.1"
            bind_port = 443
            tunnel_network = "10.0.0.1/24"

            [authentication]
            users_file = "/path/to/users"

            [camouflage]
            mode = "turbo"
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
            name = "turbo-server"
            certificate_file = {cert:?}
            certificate_key_file = {key:?}
            bind_address = "192.168.1.1"
            bind_port = 443
            tunnel_network = "10.0.0.1/24"
            {top_level_extra}

            [authentication]
            users_file = {users:?}

            [camouflage]
            mode = "turbo"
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
    fn turbo_client(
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

    fn turbo_client_with_protocol(protocol: &str, secret: Option<&str>) -> ClientConfig {
        turbo_client(protocol, "turbo", secret, &[GOOD_PIN], false)
    }

    /// Turbo client config with knobs for the explicit CDN opt-in. Empty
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
            mode = "turbo"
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
    fn turbo_all_cdn_protocols_require_no_pins_or_secret() {
        // Every turbo-mode stream is explicitly CDN, so WebPKI verifies the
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
    fn turbo_non_cdn_stream_protocol_still_requires_pins_and_secret() {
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
    fn client_validate_requires_secret_for_websocket_only_turbo() {
        // No secret: the error names camouflage.secret (checked before pins).
        let config = turbo_client_with_protocol("websocket", None);
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("camouflage.secret"), "{err}");

        assert!(turbo_client_with_protocol("websocket", Some(GOOD))
            .validate()
            .is_ok());
        assert!(turbo_client_with_protocol("grpc", None).validate().is_err());
        assert!(turbo_client_with_protocol("grpc", Some(GOOD))
            .validate()
            .is_ok());
    }

    #[test]
    fn client_validate_requires_pins_for_secure_turbo_tls_transports() {
        // turbo + tcp + insecure=false without pins: fail closed, with
        // instructions for generating the pin.
        let err = turbo_client("tcp", "turbo", Some(GOOD), &[], false)
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains("camouflage.server_pins"), "{err}");
        assert!(err.contains("turbo pin --cert"), "{err}");

        // The websocket and grpc transports are gated too.
        assert!(turbo_client("websocket", "turbo", Some(GOOD), &[], false)
            .validate()
            .is_err());
        assert!(turbo_client("grpc", "turbo", Some(GOOD), &[], false)
            .validate()
            .is_err());

        // A pin satisfies the requirement; two (key rotation) are fine.
        assert!(turbo_client("tcp", "turbo", Some(GOOD), &[GOOD_PIN], false)
            .validate()
            .is_ok());
        assert!(
            turbo_client("tcp", "turbo", Some(GOOD), &[OTHER_PIN, GOOD_PIN], false)
                .validate()
                .is_ok()
        );

        // insecure=true keeps today's no-verification behaviour: no pin
        // required.
        assert!(turbo_client("tcp", "turbo", Some(GOOD), &[], true)
            .validate()
            .is_ok());

        // UDP-only clients never use the TLS camouflage path.
        assert!(turbo_client("udp", "turbo", Some(GOOD), &[], false)
            .validate()
            .is_ok());

        // mode = "none" ignores pins: none required.
        assert!(turbo_client("tcp", "none", None, &[], false)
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
            name = "turbo-server"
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
            name = "turbo-server"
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
            name = "turbo-server"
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

    // ─── Back-compat shims (MIRAGE_* env, /etc/mirage & ~/.config/mirage) ───

    #[derive(Clone)]
    struct SharedLogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for SharedLogBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn capture_warnings<F: FnOnce() -> R, R>(f: F) -> (R, String) {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_buf = SharedLogBuf(buf.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer_buf.clone())
            .finish();
        let result = tracing::subscriber::with_default(subscriber, f);
        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        (result, text)
    }

    struct EnvVarGuard {
        saved: Vec<(String, Option<std::ffi::OsString>)>,
    }

    impl EnvVarGuard {
        fn new(keys: &[&str]) -> Self {
            let saved = keys
                .iter()
                .map(|&k| (k.to_string(), std::env::var_os(k)))
                .collect();
            Self { saved }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    #[test]
    fn legacy_config_path_helper_maps_only_canonical_locations() {
        let home = Path::new("/home/alice");

        assert_eq!(
            legacy_config_fallback_path(Path::new("/etc/turbo/server.toml"), Some(home)),
            Some(PathBuf::from("/etc/mirage/server.toml"))
        );
        assert_eq!(
            legacy_config_fallback_path(
                Path::new("/home/alice/.config/turbo/client.toml"),
                Some(home)
            ),
            Some(PathBuf::from("/home/alice/.config/mirage/client.toml"))
        );
        // A literal, unexpanded `~` is never mapped (B-1): the canonical path
        // is not tilde-expanded, so neither is the legacy candidate.
        assert_eq!(
            legacy_config_fallback_path(Path::new("~/.config/turbo/client.toml"), Some(home)),
            None
        );
        assert_eq!(
            legacy_config_fallback_path(Path::new("~/.config/turbo/client.toml"), None),
            None
        );
        // Nested plain components are still mapped.
        assert_eq!(
            legacy_config_fallback_path(Path::new("/etc/turbo/sub/server.toml"), Some(home)),
            Some(PathBuf::from("/etc/mirage/sub/server.toml"))
        );
        // `..` anywhere in the relative part is refused (B-2).
        assert_eq!(
            legacy_config_fallback_path(Path::new("/etc/turbo/../shadow"), Some(home)),
            None
        );
        assert_eq!(
            legacy_config_fallback_path(Path::new("/etc/turbo/sub/../../x.toml"), Some(home)),
            None
        );
        assert_eq!(
            legacy_config_fallback_path(
                Path::new("/home/alice/.config/turbo/../../.ssh/id_ed25519"),
                Some(home)
            ),
            None
        );

        // Custom paths elsewhere and bare directories are never rewritten.
        assert_eq!(
            legacy_config_fallback_path(Path::new("/opt/custom/turbo/client.toml"), Some(home)),
            None
        );
        assert_eq!(
            legacy_config_fallback_path(Path::new("/etc/turbo2/server.toml"), Some(home)),
            None
        );
        assert_eq!(
            legacy_config_fallback_path(Path::new("/etc/turbo"), Some(home)),
            None
        );
    }

    #[test]
    fn resolve_config_path_falls_back_from_etc_turbo_to_etc_mirage_with_exact_warning() {
        let requested = Path::new("/etc/turbo/server.toml");
        let legacy = Path::new("/etc/mirage/server.toml");

        let (resolved, warning) =
            resolve_config_path_with_fallback(requested, None, |p| p == legacy, |p| p == legacy);
        assert_eq!(resolved, legacy);
        // The legacy path is built with `Path::join`, so on Windows it renders
        // as `/etc/mirage\server.toml`; the exact literal is checked on unix.
        #[cfg(unix)]
        let expected = "Config file '/etc/turbo/server.toml' not found; falling back to legacy path '/etc/mirage/server.toml'. Move your configuration to '/etc/turbo/server.toml' (legacy /etc/mirage and ~/.config/mirage fallback will be removed in Turbo 1.0.0).".to_string();
        #[cfg(not(unix))]
        let expected = format!(
            "Config file '{}' not found; falling back to legacy path '{}'. Move your configuration to '{}' (legacy /etc/mirage and ~/.config/mirage fallback will be removed in Turbo 1.0.0).",
            requested.display(),
            Path::new("/etc/mirage").join("server.toml").display(),
            requested.display(),
        );
        assert_eq!(warning.as_deref(), Some(expected.as_str()));

        // When the canonical path exists, it wins with no warning.
        let (resolved, warning) = resolve_config_path_with_fallback(
            requested,
            None,
            |p| p == requested || p == legacy,
            |p| p == requested || p == legacy,
        );
        assert_eq!(resolved, requested);
        assert_eq!(warning, None);
    }

    fn resolve_on_disk(requested: &Path, home: &Path) -> (PathBuf, Option<String>) {
        resolve_config_path_with_fallback(requested, Some(home), |p| p.exists(), |p| p.is_file())
    }

    #[test]
    fn resolve_config_path_on_disk_falls_back_to_legacy_user_file_with_exact_warning() {
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path();
        let legacy_dir = home.join(".config").join("mirage");
        std::fs::create_dir_all(&legacy_dir).unwrap();
        let legacy = legacy_dir.join("client.toml");
        std::fs::write(&legacy, "[log]\nlevel = \"info\"\n").unwrap();
        let requested = home.join(".config").join("turbo").join("client.toml");

        let (resolved, warning) = resolve_on_disk(&requested, home);
        assert_eq!(resolved, legacy);
        assert_eq!(
            warning,
            Some(format!(
                "Config file '{}' not found; falling back to legacy path '{}'. Move your configuration to '{}' (legacy /etc/mirage and ~/.config/mirage fallback will be removed in Turbo 1.0.0).",
                requested.display(),
                legacy.display(),
                requested.display(),
            ))
        );

        // Once the canonical file exists it wins, with no warning.
        std::fs::create_dir_all(requested.parent().unwrap()).unwrap();
        std::fs::write(&requested, "[log]\nlevel = \"warn\"\n").unwrap();
        let (resolved, warning) = resolve_on_disk(&requested, home);
        assert_eq!(resolved, requested);
        assert_eq!(warning, None);
    }

    #[test]
    fn resolve_config_path_never_expands_tilde_only_for_the_legacy_candidate() {
        // B-1: both the canonical and the stale legacy file exist under HOME.
        // An unexpanded "~/.config/turbo/client.toml" must not resolve to the
        // legacy file through a HOME expansion the canonical path never got.
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path();
        for dir in ["turbo", "mirage"] {
            let d = home.join(".config").join(dir);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("client.toml"), "[log]\nlevel = \"info\"\n").unwrap();
        }
        let requested = Path::new("~/.config/turbo/client.toml");
        assert!(!requested.exists(), "test needs no literal '~' dir in cwd");

        let (resolved, warning) = resolve_on_disk(requested, home);
        assert_eq!(resolved, requested);
        assert_eq!(warning, None);

        // Same when only the legacy file exists: no asymmetric expansion.
        std::fs::remove_file(home.join(".config").join("turbo").join("client.toml")).unwrap();
        let (resolved, warning) = resolve_on_disk(requested, home);
        assert_eq!(resolved, requested);
        assert_eq!(warning, None);
    }

    #[test]
    fn resolve_config_path_rejects_traversal_and_non_file_legacy_candidates() {
        // B-2: a `..` suffix must not let the legacy candidate escape
        // ~/.config/mirage, even when the escaped target is a real file.
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path();
        std::fs::create_dir_all(home.join(".config").join("mirage")).unwrap();
        std::fs::write(home.join("outside.toml"), "[log]\nlevel = \"info\"\n").unwrap();
        let requested = home
            .join(".config")
            .join("turbo")
            .join("..")
            .join("..")
            .join("outside.toml");
        // Without the component check the candidate would be
        // <home>/.config/mirage/../../outside.toml, an existing file.
        assert!(home
            .join(".config")
            .join("mirage")
            .join("..")
            .join("..")
            .join("outside.toml")
            .is_file());
        let (resolved, warning) = resolve_on_disk(&requested, home);
        assert_eq!(resolved, requested);
        assert_eq!(warning, None);

        // B-2: a legacy candidate that exists but is a directory is not used.
        let legacy_dir_candidate = home.join(".config").join("mirage").join("client.toml");
        std::fs::create_dir_all(&legacy_dir_candidate).unwrap();
        let requested = home.join(".config").join("turbo").join("client.toml");
        let (resolved, warning) = resolve_on_disk(&requested, home);
        assert_eq!(resolved, requested);
        assert_eq!(warning, None);
    }

    #[test]
    fn legacy_env_warning_lists_names_only_and_never_values() {
        let warning = legacy_env_warning(
            "TURBO_",
            [
                "PATH".to_string(),
                "TURBO_LOG__LEVEL".to_string(),
                "MIRAGE_LOG__LEVEL".to_string(),
                "MIRAGE_AUTHENTICATION__PASSWORD".to_string(),
            ],
        )
        .expect("MIRAGE_* vars should trigger warning under TURBO_ prefix");

        assert_eq!(
            warning,
            "Deprecated environment variable(s) with MIRAGE_ prefix detected (MIRAGE_AUTHENTICATION__PASSWORD, MIRAGE_LOG__LEVEL); rename them to TURBO_* (e.g. MIRAGE_LOG__LEVEL -> TURBO_LOG__LEVEL). Support for MIRAGE_* will be removed in Turbo 1.0.0."
        );

        // Custom env prefixes do not trigger legacy MIRAGE_ handling.
        assert_eq!(
            legacy_env_warning("CUSTOM_", ["MIRAGE_LOG__LEVEL".to_string()]),
            None
        );
        // No MIRAGE_* vars -> no warning.
        assert_eq!(
            legacy_env_warning("TURBO_", ["TURBO_LOG__LEVEL".to_string()]),
            None
        );
    }

    #[test]
    fn from_path_shims_support_mirage_env_precedence_secret_safety_and_home_fallback() {
        let _guard = EnvVarGuard::new(&[
            "MIRAGE_AUTHENTICATION__PASSWORD",
            "MIRAGE_LOG__LEVEL",
            "TURBO_LOG__LEVEL",
            "HOME",
        ]);

        let temp = tempfile::tempdir().expect("tempdir");
        let legacy_dir = temp.path().join(".config").join("mirage");
        std::fs::create_dir_all(&legacy_dir).unwrap();
        let legacy_path = legacy_dir.join("client.toml");
        let requested_path = temp
            .path()
            .join(".config")
            .join("turbo")
            .join("client.toml");

        std::fs::write(
            &legacy_path,
            r#"
            [server]
            host = "example.com"

            [authentication]
            username = "alice"
            password = "file-password"

            [camouflage]
            mode = "none"

            [log]
            level = "info"
            "#,
        )
        .unwrap();

        let secret_sentinel = "super-secret-mirage-password-sentinel-987654";
        std::env::set_var("HOME", temp.path());
        std::env::set_var("MIRAGE_AUTHENTICATION__PASSWORD", secret_sentinel);
        std::env::set_var("MIRAGE_LOG__LEVEL", "debug");
        std::env::set_var("TURBO_LOG__LEVEL", "warn");

        let (loaded, logs) =
            capture_warnings(|| ClientConfig::from_path(&requested_path, "TURBO_"));
        let config = loaded.expect("fallback from ~/.config/mirage and MIRAGE_* env must succeed");

        // TURBO_* wins over MIRAGE_* on conflict; MIRAGE_* still overrides file.
        assert_eq!(config.log.level, "warn");
        assert_eq!(config.authentication.password, secret_sentinel);

        // Exact path fallback warning and env warning emitted, never leaking secret values.
        let expected_path_warning = format!(
            "Config file '{}' not found; falling back to legacy path '{}'. Move your configuration to '{}' (legacy /etc/mirage and ~/.config/mirage fallback will be removed in Turbo 1.0.0).",
            requested_path.display(),
            legacy_path.display(),
            requested_path.display(),
        );
        assert!(
            logs.contains(&expected_path_warning),
            "missing path fallback warning in: {logs}"
        );
        assert!(
            logs.contains(
                "Deprecated environment variable(s) with MIRAGE_ prefix detected (MIRAGE_AUTHENTICATION__PASSWORD, MIRAGE_LOG__LEVEL); rename them to TURBO_* (e.g. MIRAGE_LOG__LEVEL -> TURBO_LOG__LEVEL). Support for MIRAGE_* will be removed in Turbo 1.0.0."
            ),
            "missing env fallback warning in: {logs}"
        );
        assert!(
            !logs.contains(secret_sentinel),
            "warning logs must NEVER contain secret env values: {logs}"
        );
    }
}

//! Transport layer configuration types.

use serde::Deserialize;

use super::defaults::*;

/// Transport protocol selection
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportProtocol {
    /// TCP + TLS transport
    #[default]
    Tcp,
    /// QUIC (UDP) transport
    Udp,
    /// WebSocket over TLS transport
    WebSocket,
    /// gRPC over HTTP/2 transport
    Grpc,
}

impl std::fmt::Display for TransportProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp => write!(f, "tcp"),
            Self::Udp => write!(f, "udp"),
            Self::WebSocket => write!(f, "websocket"),
            Self::Grpc => write!(f, "grpc"),
        }
    }
}

/// WebSocket transport configuration
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct WebSocketConfig {
    /// Whether the WebSocket transport is enabled (default = false)
    #[serde(default = "default_false_fn")]
    pub enabled: bool,
    /// WebSocket request path (default = "/ws")
    #[serde(default = "default_websocket_path")]
    pub path: String,
    /// Optional Host override; defaults to the SNI / server host
    #[serde(default)]
    pub host: Option<String>,
    /// Explicit opt-in for CDN termination: when true, TLS is verified with
    /// WebPKI against `host` (no server pin, no camouflage session id).
    /// Requires `host` to be set. Default false, where trust follows
    /// `camouflage.mode` exactly like plain TCP.
    #[serde(default)]
    pub cdn: bool,
}

impl Default for WebSocketConfig {
    fn default() -> Self {
        Self {
            enabled: default_false_fn(),
            path: default_websocket_path(),
            host: None,
            cdn: false,
        }
    }
}

/// gRPC transport configuration
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct GrpcConfig {
    /// Whether the gRPC transport is enabled (default = false)
    #[serde(default = "default_false_fn")]
    pub enabled: bool,
    /// gRPC method path (default = "/mirage.MirageTunnel/Stream", kept for wire compatibility)
    #[serde(default = "default_grpc_path")]
    pub path: String,
    /// Optional authority override; defaults to the SNI / server host
    #[serde(default)]
    pub authority: Option<String>,
    /// Explicit opt-in for CDN termination: when true, TLS is verified with
    /// WebPKI against `authority` (no server pin, no camouflage session id).
    /// Requires `authority` to be set. Default false, where trust follows
    /// `camouflage.mode` exactly like plain TCP.
    #[serde(default)]
    pub cdn: bool,
}

impl Default for GrpcConfig {
    fn default() -> Self {
        Self {
            enabled: default_false_fn(),
            path: default_grpc_path(),
            authority: None,
            cdn: false,
        }
    }
}

/// HTTP fallback response served inside TLS to non-matching probes
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct FallbackConfig {
    /// HTTP status code (default = 200)
    #[serde(default = "default_fallback_status")]
    pub status: u16,
    /// Content-Type header value (default = "text/html; charset=utf-8")
    #[serde(default = "default_fallback_content_type")]
    pub content_type: String,
    /// Response body (default = a minimal HTML page)
    #[serde(default = "default_fallback_body")]
    pub body: String,
}

impl Default for FallbackConfig {
    fn default() -> Self {
        Self {
            status: default_fallback_status(),
            content_type: default_fallback_content_type(),
            body: default_fallback_body(),
        }
    }
}

/// Transport layer configuration (client-only)
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct TransportConfig {
    /// Transport protocols in priority order: ["tcp", "udp"] or ["udp", "tcp"]
    /// First protocol is attempted first; falls back to next on failure
    #[serde(default = "default_protocols")]
    pub protocols: Vec<TransportProtocol>,
    /// Number of parallel connections (1-4, default = 1)
    #[serde(default = "default_parallel_connections")]
    pub parallel_connections: u8,
    /// Enable IPv4/IPv6 dual stack aggregation (default = false)
    #[serde(default = "default_false_fn")]
    pub dual_stack: bool,
    /// Custom SNI to use for TLS/QUIC connections
    /// Overrides host from server config when connecting to an IP directly
    pub sni: Option<String>,
    /// Whether to disable TLS certificate verification (default = false)
    /// WARNING: Only use this for testing!
    #[serde(default = "default_false_fn")]
    pub insecure: bool,
    /// Enable TCP_NODELAY for lower latency (default = true)
    #[serde(default = "default_true_fn")]
    pub tcp_nodelay: bool,
    /// Interval to rotate source port for QUIC connections in seconds (0 to disable)
    /// Helps avoid UDP blocking or throttling by refreshing the 5-tuple
    #[serde(default = "default_zero_fn")]
    pub port_hopping_interval_s: u64,
    /// WebSocket transport configuration
    #[serde(default)]
    pub websocket: WebSocketConfig,
    /// gRPC transport configuration
    #[serde(default)]
    pub grpc: GrpcConfig,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            protocols: default_protocols(),
            parallel_connections: default_parallel_connections(),
            dual_stack: default_false_fn(),
            sni: None,
            insecure: default_false_fn(),
            tcp_nodelay: default_true_fn(),
            port_hopping_interval_s: default_zero_fn(),
            websocket: WebSocketConfig::default(),
            grpc: GrpcConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use figment::providers::{Format, Toml};
    use figment::Figment;

    #[test]
    fn insecure_defaults_to_false() {
        assert!(!TransportConfig::default().insecure);
    }

    #[test]
    fn insecure_defaults_to_false_when_omitted_in_toml() {
        let config: TransportConfig = Figment::new()
            .merge(Toml::string("protocols = [\"tcp\"]"))
            .extract()
            .expect("minimal transport config should extract");
        assert!(
            !config.insecure,
            "insecure must default to false when omitted from TOML"
        );
    }
}

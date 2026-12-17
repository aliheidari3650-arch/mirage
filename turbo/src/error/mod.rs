//! Comprehensive error handling for the Turbo VPN system.
//!
//! This module provides a hierarchical error system using `thiserror` that covers
//! all aspects of the Turbo VPN, including authentication, networking, configuration,
//! and cryptographic operations. Error messages are designed to be informative for
//! debugging while avoiding exposure of sensitive information.

mod auth;
mod certificate;
mod config;
mod interface;
mod network;
mod quic;

pub use auth::AuthError;
pub use certificate::CertificateError;
pub use config::ConfigError;
pub use interface::InterfaceError;
pub use network::{DnsError, NetworkError, RouteError, SocketError};
pub use quic::QuicError;

use std::path::PathBuf;
use thiserror::Error;

/// Main error type for the Turbo VPN system.
///
/// This enum represents all possible errors that can occur within the Turbo ecosystem,
/// organized by functional domains. Each variant maps to specific module errors while
/// maintaining a consistent interface for error handling throughout the application.
#[derive(Error, Debug)]
pub enum TurboError {
    /// Authentication-related errors
    #[error("Authentication failed: {0}")]
    Auth(#[from] AuthError),

    /// Configuration-related errors
    #[error("Configuration error: {0}")]
    Config(#[from] ConfigError),

    /// Network-related errors
    #[error("Network error: {0}")]
    Network(#[from] NetworkError),

    /// Certificate and TLS-related errors
    #[error("Certificate error: {0}")]
    Certificate(#[from] CertificateError),

    /// QUIC protocol errors
    #[error("QUIC protocol error: {0}")]
    Quic(#[from] QuicError),

    /// Interface/TUN device errors
    #[error("Interface error: {0}")]
    Interface(#[from] InterfaceError),

    /// DNS configuration errors
    #[error("DNS error: {0}")]
    Dns(#[from] DnsError),

    /// Routing configuration errors
    #[error("Routing error: {0}")]
    Route(#[from] RouteError),

    /// Socket and low-level networking errors
    #[error("Socket error: {0}")]
    Socket(#[from] SocketError),

    /// I/O operations errors
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Generic system errors for unrecoverable conditions
    #[error("System error: {message}")]
    System { message: String },
}

// BoringSSL error conversion — preserve error context for debugging
impl From<boring::ssl::Error> for TurboError {
    fn from(err: boring::ssl::Error) -> Self {
        TurboError::Certificate(CertificateError::TlsError {
            message: format!("{}", err),
        })
    }
}

impl From<boring::error::ErrorStack> for TurboError {
    fn from(err: boring::error::ErrorStack) -> Self {
        TurboError::Certificate(CertificateError::TlsError {
            message: format!("{}", err),
        })
    }
}

impl<T> From<tokio::sync::mpsc::error::SendError<T>> for TurboError {
    fn from(_err: tokio::sync::mpsc::error::SendError<T>) -> Self {
        TurboError::system("Channel send failed: receiver dropped")
    }
}

impl From<tokio::task::JoinError> for TurboError {
    fn from(err: tokio::task::JoinError) -> Self {
        if err.is_cancelled() {
            TurboError::system("Task was cancelled")
        } else if err.is_panic() {
            TurboError::system("Task panicked")
        } else {
            TurboError::system(format!("Task failed: {err}"))
        }
    }
}

impl From<serde_json::Error> for TurboError {
    fn from(err: serde_json::Error) -> Self {
        TurboError::system(format!("JSON serialization/deserialization failed: {err}"))
    }
}

impl From<tracing::subscriber::SetGlobalDefaultError> for TurboError {
    fn from(err: tracing::subscriber::SetGlobalDefaultError) -> Self {
        TurboError::system(format!("Failed to set global tracing subscriber: {err}"))
    }
}

impl From<figment::Error> for TurboError {
    fn from(err: figment::Error) -> Self {
        let config_error = if err.path.is_empty() {
            let reason = match &err.kind {
                figment::error::Kind::MissingField(field) => {
                    format!("missing required field '{field}'")
                }
                figment::error::Kind::DuplicateField(field) => {
                    format!("duplicate field '{field}'")
                }
                figment::error::Kind::UnknownField(field, _) => {
                    format!("unknown field '{field}'")
                }
                _ => "failed to parse configuration file (check TOML syntax and field types)"
                    .to_string(),
            };
            ConfigError::ParseError { message: reason }
        } else {
            let path = PathBuf::from(err.path.join("."));
            match err.kind {
                figment::error::Kind::MissingField(field) => ConfigError::MissingField {
                    field: field.to_string(),
                },
                figment::error::Kind::InvalidType(_, _) => ConfigError::InvalidValue {
                    field: path.to_string_lossy().to_string(),
                    reason: "invalid type".to_string(),
                },
                figment::error::Kind::InvalidLength(_, _) => ConfigError::InvalidValue {
                    field: path.to_string_lossy().to_string(),
                    reason: "invalid length".to_string(),
                },
                figment::error::Kind::UnknownVariant(_, _) => ConfigError::InvalidValue {
                    field: path.to_string_lossy().to_string(),
                    reason: "unknown variant".to_string(),
                },
                figment::error::Kind::UnknownField(..) => ConfigError::InvalidValue {
                    field: path.to_string_lossy().to_string(),
                    reason: "unknown field".to_string(),
                },
                figment::error::Kind::UnsupportedKey(..) => ConfigError::InvalidValue {
                    field: path.to_string_lossy().to_string(),
                    reason: "unsupported key".to_string(),
                },
                figment::error::Kind::ISizeOutOfRange(_) => ConfigError::InvalidValue {
                    field: path.to_string_lossy().to_string(),
                    reason: "integer out of range".to_string(),
                },
                figment::error::Kind::Unsupported(_) => ConfigError::InvalidValue {
                    field: path.to_string_lossy().to_string(),
                    reason: "unsupported value".to_string(),
                },
                figment::error::Kind::Message(_) => ConfigError::InvalidValue {
                    field: path.to_string_lossy().to_string(),
                    reason: "invalid configuration value".to_string(),
                },
                figment::error::Kind::InvalidValue(_, _) => ConfigError::InvalidValue {
                    field: path.to_string_lossy().to_string(),
                    reason: "invalid value".to_string(),
                },
                figment::error::Kind::DuplicateField(_) => ConfigError::InvalidValue {
                    field: path.to_string_lossy().to_string(),
                    reason: "duplicate field".to_string(),
                },
                figment::error::Kind::USizeOutOfRange(_) => ConfigError::InvalidValue {
                    field: path.to_string_lossy().to_string(),
                    reason: "integer out of range".to_string(),
                },
            }
        };
        TurboError::Config(config_error)
    }
}

impl TurboError {
    /// Creates a new TurboError with a system message.
    pub fn system(message: impl Into<String>) -> Self {
        TurboError::System {
            message: message.into(),
        }
    }

    /// Creates a TurboError for invalid credentials.
    pub fn invalid_credentials() -> Self {
        TurboError::Auth(AuthError::InvalidCredentials)
    }

    /// Creates a TurboError for a failed network connection.
    pub fn connection_failed(address: impl Into<String>) -> Self {
        TurboError::Network(NetworkError::ConnectionFailed {
            address: address.into(),
        })
    }

    /// Creates a TurboError for a configuration file not found.
    pub fn config_file_not_found(path: impl Into<PathBuf>) -> Self {
        TurboError::Config(ConfigError::FileNotFound { path: path.into() })
    }

    /// Creates a TurboError for a general configuration error.
    pub fn config_error(message: impl Into<String>) -> Self {
        let message = message.into();
        // Callers often pass the Display of an existing config error; drop
        // its prefix so the final text carries "Configuration error:" once.
        let message = message
            .strip_prefix("Configuration error: ")
            .map(str::to_owned)
            .unwrap_or(message);
        TurboError::Config(ConfigError::ParseError { message })
    }
}

/// Result type alias for Turbo operations.
pub type Result<T> = std::result::Result<T, TurboError>;

#[cfg(test)]
mod display_tests {
    use super::*;

    #[test]
    fn config_error_prefix_appears_once() {
        let inner = TurboError::config_error("camouflage.secret is required");
        assert_eq!(
            inner.to_string(),
            "Configuration error: camouflage.secret is required"
        );
        let wrapped = TurboError::config_error(inner.to_string());
        assert_eq!(wrapped.to_string(), inner.to_string());
    }
}

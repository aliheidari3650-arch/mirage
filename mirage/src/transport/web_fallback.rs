//! HTTP fallback served inside TLS to non-matching probes (Stage D stub).

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::FallbackConfig;
use crate::error::{MirageError, Result};

/// Maximum size of an HTTP request head read by the server (8 KiB).
pub const MAX_REQUEST_HEAD_SIZE: usize = 8192;

/// Parsed HTTP/1.1 request head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestHead {
    /// Request method (for example, `GET` or `POST`).
    pub method: String,
    /// Request target path (without query string).
    pub path: String,
    /// Value of the `Host` header, if present.
    pub host: Option<String>,
    /// Value of the `Upgrade` header, if present.
    pub upgrade: Option<String>,
    /// Value of the `Connection` header, if present.
    pub connection: Option<String>,
}

/// Reads an HTTP request head (up to [`MAX_REQUEST_HEAD_SIZE`] bytes) from a stream.
pub async fn read_request_head<S: AsyncRead + Unpin>(
    _stream: &mut S,
    _timeout: Duration,
) -> Result<(Vec<u8>, RequestHead)> {
    Err(MirageError::system(
        "HTTP request-head parsing is not yet implemented",
    ))
}

/// Writes the configured HTTP fallback response to a stream.
pub async fn serve_fallback<S: AsyncRead + AsyncWrite + Unpin>(
    _stream: &mut S,
    _cfg: &FallbackConfig,
) -> Result<()> {
    Err(MirageError::system(
        "HTTP fallback serving is not yet implemented",
    ))
}

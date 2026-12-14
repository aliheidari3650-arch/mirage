//! WebSocket transport adapter (Stage A stub).

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::WebSocketStream;

use crate::config::FallbackConfig;
use crate::error::{MirageError, Result};

/// Byte-stream adapter over a WebSocket connection.
#[allow(dead_code)]
pub struct WsStream<S> {
    inner: WebSocketStream<S>,
    rbuf: BytesMut,
    rpos: usize,
    wbuf: BytesMut,
    closed: bool,
}

/// Error returned by the server-side WebSocket handshake.
#[derive(Debug)]
pub enum WsServerError {
    /// The request did not match; the fallback HTTP response was written.
    FallbackSent,
    /// The request was rejected with a descriptive message.
    Rejected(String),
}

impl fmt::Display for WsServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FallbackSent => write!(f, "fallback HTTP response sent"),
            Self::Rejected(reason) => write!(f, "WebSocket request rejected: {reason}"),
        }
    }
}

impl std::error::Error for WsServerError {}

/// Performs the client side of the WebSocket handshake over an established stream.
pub async fn client_handshake<S>(_stream: S, _host: &str, _path: &str) -> Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    Err(MirageError::system(
        "WebSocket transport is not yet implemented",
    ))
}

/// Performs the server side of the WebSocket handshake over an established stream.
pub async fn server_handshake<S>(
    _stream: S,
    _prefix: &[u8],
    _expected_path: &str,
    _expected_host: Option<&str>,
    _fb: &FallbackConfig,
) -> std::result::Result<WsStream<S>, WsServerError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    Err(WsServerError::Rejected(
        "WebSocket transport is not yet implemented".to_string(),
    ))
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other(
            "WebSocket transport is not yet implemented",
        )))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::other(
            "WebSocket transport is not yet implemented",
        )))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other(
            "WebSocket transport is not yet implemented",
        )))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other(
            "WebSocket transport is not yet implemented",
        )))
    }
}

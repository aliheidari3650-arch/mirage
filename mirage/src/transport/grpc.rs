//! gRPC over HTTP/2 transport adapter (Stage B stub).

use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::error::{MirageError, Result};

/// Byte-stream adapter over an HTTP/2 gRPC stream.
#[allow(dead_code)]
pub struct GrpcStream<S> {
    send: SendStream<Bytes>,
    recv: RecvStream,
    _conn: tokio::task::JoinHandle<std::result::Result<(), h2::Error>>,
    state: GrpcReadState,
    wbuf: BytesMut,
    _marker: PhantomData<S>,
}

/// Private read state machine for reassembling gRPC messages.
#[allow(dead_code)]
enum GrpcReadState {
    Header { buf: BytesMut, n: usize },
    Payload { remaining: usize },
}

/// Error returned by the server-side gRPC handshake.
#[derive(Debug)]
pub enum GrpcServerError {
    /// The request was rejected (for example, an HTTP/2 404 fallback response was sent).
    Rejected(String),
}

impl fmt::Display for GrpcServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(reason) => write!(f, "gRPC request rejected: {reason}"),
        }
    }
}

impl std::error::Error for GrpcServerError {}

/// Performs the client side of the gRPC handshake over an established stream.
pub async fn client_handshake<S>(_stream: S, _authority: &str, _path: &str) -> Result<GrpcStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    Err(MirageError::system("gRPC transport is not yet implemented"))
}

/// Performs the server side of the gRPC handshake over an established stream.
pub async fn server_handshake<S>(
    _stream: S,
    _expected_path: &str,
    _fb_status: u16,
) -> std::result::Result<GrpcStream<S>, GrpcServerError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    Err(GrpcServerError::Rejected(
        "gRPC transport is not yet implemented".to_string(),
    ))
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for GrpcStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other(
            "gRPC transport is not yet implemented",
        )))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for GrpcStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::other(
            "gRPC transport is not yet implemented",
        )))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other(
            "gRPC transport is not yet implemented",
        )))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other(
            "gRPC transport is not yet implemented",
        )))
    }
}

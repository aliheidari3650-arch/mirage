//! gRPC over HTTP/2 (`h2`) transport adapter.
//!
//! The adapter exposes an HTTP/2 POST stream carrying manually framed gRPC
//! length-prefixed messages as a plain byte stream:
//!
//! ```text
//! [compressed: 1 byte = 0][message length: 4 bytes big-endian][payload]
//! ```
//!
//! There is no `tonic`/`prost` dependency: HTTP/2 framing, flow control and the
//! gRPC envelope are handled directly on top of `h2` and `http` types.

use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::error::{Result, TurboError};

/// Length of the gRPC message prefix: compressed flag + u32 big-endian length.
const GRPC_HEADER_LEN: usize = 5;
/// Maximum accepted gRPC message payload (1 MiB).
const MAX_MESSAGE_LEN: usize = 1024 * 1024;
/// Maximum payload placed in a single outbound gRPC message (32 KiB).
const MAX_OUTGOING_MESSAGE_PAYLOAD: usize = 32 * 1024;
/// Upper bound for raw bytes buffered awaiting framing/flow-control capacity.
const MAX_WBUF: usize = 64 * 1024;
/// Initial HTTP/2 stream receive window: large enough for one maximum-size
/// message plus framing headroom.
const INITIAL_WINDOW_SIZE: u32 = (MAX_MESSAGE_LEN + 64 * 1024) as u32;
/// Initial HTTP/2 connection receive window.
///
/// Each connection carries only one stream (`max_concurrent_streams(1)` on the
/// server, push disabled on the client), so the connection window does not
/// need to exceed one stream's window. Keeping it equal to the stream window
/// avoids the previous 4 MiB pre-auth receive-window amplification.
const INITIAL_CONNECTION_WINDOW_SIZE: u32 = INITIAL_WINDOW_SIZE;
/// HTTP/2 max frame size (the protocol minimum, 16 KiB).
const H2_MAX_FRAME_SIZE: u32 = 16 * 1024;
/// Maximum accepted HTTP/2 header list size.
const H2_MAX_HEADER_LIST_SIZE: u32 = 16 * 1024;
/// Default bound for completing the HTTP/2/gRPC handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound for flushing the fallback response of a rejected (non-gRPC)
/// HTTP/2 request before the connection is closed.
const FALLBACK_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// Aborts the spawned HTTP/2 connection task when dropped.
struct AbortOnDrop {
    handle: Option<tokio::task::JoinHandle<std::result::Result<(), h2::Error>>>,
}

impl AbortOnDrop {
    fn new(handle: tokio::task::JoinHandle<std::result::Result<(), h2::Error>>) -> Self {
        Self {
            handle: Some(handle),
        }
    }

    fn abort(&self) {
        if let Some(handle) = &self.handle {
            handle.abort();
        }
    }

    /// Waits up to `limit` for the task to finish, then aborts it if it is
    /// still running. The caller stays inside this await for the whole
    /// cleanup, so anything it holds (for example the server's pre-auth
    /// slot, F-01) is held until the connection task has ended. Dropping
    /// this future part-way still aborts the task (via `Drop`).
    async fn finish_within(mut self, limit: Duration) {
        if let Some(handle) = self.handle.as_mut() {
            let _ = tokio::time::timeout(limit, handle).await;
        }
        self.abort();
        self.handle = None;
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Result reported by the spawned server handshake task.
enum ServerHandshakeOutcome {
    Accepted(SendStream<Bytes>, RecvStream),
    Rejected {
        reason: String,
        /// Whether the task still needs a bounded window to flush a fallback
        /// HTTP response before it exits.
        flush_fallback: bool,
    },
}

/// Byte-stream adapter over an HTTP/2 gRPC stream.
pub struct GrpcStream<S> {
    send: SendStream<Bytes>,
    recv: RecvStream,
    _conn: AbortOnDrop,
    state: GrpcReadState,
    wbuf: BytesMut,
    outbuf: Bytes,
    pending: Bytes,
    read_eof: bool,
    write_closed: bool,
    failed: Option<io::ErrorKind>,
    _marker: PhantomData<S>,
}

/// Private read state machine for reassembling gRPC messages.
enum GrpcReadState {
    Header { buf: BytesMut, n: usize },
    Payload { remaining: usize },
}

impl GrpcReadState {
    fn header() -> Self {
        Self::Header {
            buf: BytesMut::with_capacity(GRPC_HEADER_LEN),
            n: 0,
        }
    }
}

impl<S> Drop for GrpcStream<S> {
    fn drop(&mut self) {
        // Abort the task driving the HTTP/2 connection so it does not outlive
        // the adapter (and so the underlying transport is released).
        self._conn.abort();
    }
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

/// Parses a gRPC message prefix, rejecting compressed messages and messages
/// larger than [`MAX_MESSAGE_LEN`] before any payload buffer is allocated.
fn parse_grpc_header(header: &[u8; GRPC_HEADER_LEN]) -> io::Result<usize> {
    if header[0] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "compressed gRPC messages are not supported",
        ));
    }
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_MESSAGE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("gRPC message too large: {len} bytes (max {MAX_MESSAGE_LEN})"),
        ));
    }
    Ok(len)
}

impl<S> GrpcStream<S> {
    fn new(send: SendStream<Bytes>, recv: RecvStream, conn: AbortOnDrop) -> Self {
        Self {
            send,
            recv,
            _conn: conn,
            state: GrpcReadState::header(),
            wbuf: BytesMut::new(),
            outbuf: Bytes::new(),
            pending: Bytes::new(),
            read_eof: false,
            write_closed: false,
            failed: None,
            _marker: PhantomData,
        }
    }

    /// Marks the stream as terminally failed so all later I/O fails closed.
    fn record_error(&mut self, err: io::Error) -> io::Error {
        if self.failed.is_none() {
            self.failed = Some(err.kind());
        }
        err
    }

    fn failed_error(&self) -> Option<io::Error> {
        self.failed
            .map(|kind| io::Error::new(kind, "gRPC stream is in a failed state"))
    }

    /// Drives buffered application bytes into framed HTTP/2 DATA frames while
    /// respecting the stream's send flow-control window.
    fn poll_flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.outbuf.is_empty() {
                if self.wbuf.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let payload_len = self.wbuf.len().min(MAX_OUTGOING_MESSAGE_PAYLOAD);
                let len_be = (payload_len as u32).to_be_bytes();
                let mut framed = BytesMut::with_capacity(GRPC_HEADER_LEN + payload_len);
                framed.extend_from_slice(&[0, len_be[0], len_be[1], len_be[2], len_be[3]]);
                framed.extend_from_slice(&self.wbuf[..payload_len]);
                self.outbuf = framed.freeze();
                let _ = self.wbuf.split_to(payload_len);
            }

            let remaining = self.outbuf.len();
            if remaining == 0 {
                continue;
            }

            self.send.reserve_capacity(remaining);
            match self.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    let err = self.record_error(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "gRPC send stream is closed",
                    ));
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Some(Err(e))) => {
                    let err = self.record_error(io::Error::other(e));
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Some(Ok(capacity))) => {
                    let n = capacity.min(remaining);
                    if n == 0 {
                        continue;
                    }
                    let chunk = self.outbuf.split_to(n);
                    if let Err(e) = self.send.send_data(chunk, false) {
                        let err = self.record_error(io::Error::other(e));
                        return Poll::Ready(Err(err));
                    }
                }
            }
        }
    }
}

/// Validates a gRPC Content-Type header value per the gRPC over HTTP/2 spec:
/// exact `"application/grpc"`, or prefixed with `"application/grpc+"` or
/// `"application/grpc;"` (case-insensitive, surrounding OWS trimmed).
fn is_valid_grpc_content_type(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() < "application/grpc".len() {
        return false;
    }
    let (prefix, rest) = trimmed.split_at("application/grpc".len());
    if !prefix.eq_ignore_ascii_case("application/grpc") {
        return false;
    }
    rest.is_empty() || rest.starts_with('+') || rest.starts_with(';')
}

/// Formats a host/authority for an HTTP URI, bracketing bare IPv6 literals.
fn format_uri_authority(authority: &str) -> std::borrow::Cow<'_, str> {
    if !authority.starts_with('[') && authority.parse::<std::net::Ipv6Addr>().is_ok() {
        std::borrow::Cow::Owned(format!("[{authority}]"))
    } else {
        std::borrow::Cow::Borrowed(authority)
    }
}

/// Performs the client side of the gRPC handshake over an established stream.
///
/// Uses [`DEFAULT_HANDSHAKE_TIMEOUT`]; use [`client_handshake_with_timeout`] to
/// supply the connection's configured timeout.
pub async fn client_handshake<S>(stream: S, authority: &str, path: &str) -> Result<GrpcStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    client_handshake_with_timeout(stream, authority, path, DEFAULT_HANDSHAKE_TIMEOUT).await
}

/// Performs the client side of the gRPC handshake with an explicit bound.
pub async fn client_handshake_with_timeout<S>(
    stream: S,
    authority: &str,
    path: &str,
    handshake_timeout: Duration,
) -> Result<GrpcStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(INITIAL_WINDOW_SIZE)
        .initial_connection_window_size(INITIAL_CONNECTION_WINDOW_SIZE)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .max_concurrent_streams(0)
        .enable_push(false);

    let (send_request, conn) =
        tokio::time::timeout(handshake_timeout, builder.handshake::<S, Bytes>(stream))
            .await
            .map_err(|_| TurboError::system("gRPC client HTTP/2 handshake timed out"))?
            .map_err(|e| TurboError::system(format!("gRPC client handshake failed: {e}")))?;
    let conn_guard = AbortOnDrop::new(tokio::spawn(conn));

    let setup = async {
        let mut ready = send_request
            .ready()
            .await
            .map_err(|e| TurboError::system(format!("gRPC send request not ready: {e}")))?;

        let formatted_authority = format_uri_authority(authority);
        let uri = format!("https://{formatted_authority}{path}");
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .header(http::header::TE, "trailers")
            .body(())
            .map_err(|e| TurboError::system(format!("invalid gRPC request: {e}")))?;

        let (response_future, mut send) = ready
            .send_request(request, false)
            .map_err(|e| TurboError::system(format!("failed to send gRPC request: {e}")))?;
        let response = response_future
            .await
            .map_err(|e| TurboError::system(format!("gRPC response failed: {e}")))?;

        let status = response.status();
        let content_type = response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        if status != http::StatusCode::OK || !is_valid_grpc_content_type(content_type) {
            send.send_reset(h2::Reason::CANCEL);
            return Err(TurboError::system(format!(
                "unexpected gRPC response: status {status}, content-type {content_type}"
            )));
        }

        let (_parts, recv) = response.into_parts();
        Ok::<_, TurboError>((send, recv))
    };

    match tokio::time::timeout(handshake_timeout, setup).await {
        Ok(Ok((send, recv))) => Ok(GrpcStream::new(send, recv, conn_guard)),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(TurboError::system("gRPC client handshake timed out")),
    }
}

/// Extra time the handshake waits for the fallback task beyond its own flush
/// bound before aborting it.
const FLUSH_JOIN_MARGIN: Duration = Duration::from_millis(250);

/// Fallback flush bound: [`FALLBACK_FLUSH_TIMEOUT`], or the (shorter)
/// handshake timeout.
fn fallback_flush_timeout(handshake_timeout: Duration) -> Duration {
    FALLBACK_FLUSH_TIMEOUT.min(handshake_timeout)
}

/// Drives an HTTP/2 server connection until it closes.
///
/// `h2::server::Connection` does not implement `Future`; polling `poll_accept`
/// advances the connection (and all its stream handles) until the peer closes.
/// Only the first stream is ever served; any additional stream that reaches
/// the accept queue (for example after the first stream has finished) is
/// refused with `REFUSED_STREAM`. While the first stream is active, h2 already
/// refuses excess streams automatically via `max_concurrent_streams(1)`.
async fn drive_server_connection<T>(
    mut conn: h2::server::Connection<T, Bytes>,
) -> std::result::Result<(), h2::Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        match std::future::poll_fn(|cx| conn.poll_accept(cx)).await {
            None => return Ok(()),
            Some(Err(e)) => return Err(e),
            Some(Ok((_request, mut respond))) => {
                respond.send_reset(h2::Reason::REFUSED_STREAM);
            }
        }
    }
}

/// Performs the server side of the gRPC handshake over an established stream.
///
/// The first HTTP/2 stream must be a POST to `expected_path` with an
/// `application/grpc` content type. Non-matching requests receive a generic
/// `fb_status` (404 if invalid) `text/plain` response without any identifying
/// server headers, and are reported as [`GrpcServerError::Rejected`].
///
/// Uses [`DEFAULT_HANDSHAKE_TIMEOUT`]; use [`server_handshake_with_timeout`] to
/// supply the connection's configured timeout.
pub async fn server_handshake<S>(
    stream: S,
    expected_path: &str,
    fb_status: u16,
) -> std::result::Result<GrpcStream<S>, GrpcServerError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    server_handshake_with_timeout(stream, expected_path, fb_status, DEFAULT_HANDSHAKE_TIMEOUT).await
}

/// Performs the server side of the gRPC handshake with an explicit bound.
pub async fn server_handshake_with_timeout<S>(
    stream: S,
    expected_path: &str,
    fb_status: u16,
    handshake_timeout: Duration,
) -> std::result::Result<GrpcStream<S>, GrpcServerError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(INITIAL_WINDOW_SIZE)
        .initial_connection_window_size(INITIAL_CONNECTION_WINDOW_SIZE)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .max_concurrent_streams(1);

    let mut conn = tokio::time::timeout(handshake_timeout, builder.handshake::<S, Bytes>(stream))
        .await
        .map_err(|_| GrpcServerError::Rejected("gRPC HTTP/2 handshake timed out".to_string()))?
        .map_err(|e| GrpcServerError::Rejected(format!("HTTP/2 handshake failed: {e}")))?;

    let expected_path = expected_path.to_string();
    let (tx, rx) = tokio::sync::oneshot::channel::<ServerHandshakeOutcome>();

    let conn_handle = tokio::spawn(async move {
        let accept_result = tokio::time::timeout(handshake_timeout, conn.accept()).await;
        let accepted = match accept_result {
            Ok(Some(Ok(stream))) => stream,
            Ok(Some(Err(e))) => {
                let _ = tx.send(ServerHandshakeOutcome::Rejected {
                    reason: format!("HTTP/2 connection error: {e}"),
                    flush_fallback: false,
                });
                return Err(e);
            }
            Ok(None) => {
                let _ = tx.send(ServerHandshakeOutcome::Rejected {
                    reason: "connection closed before gRPC stream".to_string(),
                    flush_fallback: false,
                });
                return Ok(());
            }
            Err(_) => {
                let _ = tx.send(ServerHandshakeOutcome::Rejected {
                    reason: "gRPC request accept timed out".to_string(),
                    flush_fallback: false,
                });
                return Ok(());
            }
        };
        let (request, mut respond) = accepted;

        let method_ok = request.method() == http::Method::POST;
        let path_ok = request.uri().path() == expected_path;
        let content_type_ok = request
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(is_valid_grpc_content_type)
            .unwrap_or(false);

        if method_ok && path_ok && content_type_ok {
            let response = http::Response::builder()
                .status(http::StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/grpc")
                .body(());
            match response {
                Ok(response) => match respond.send_response(response, false) {
                    Ok(send) => {
                        let recv = request.into_body();
                        if tx
                            .send(ServerHandshakeOutcome::Accepted(send, recv))
                            .is_err()
                        {
                            return Ok(());
                        }
                        drive_server_connection(conn).await
                    }
                    Err(e) => {
                        let _ = tx.send(ServerHandshakeOutcome::Rejected {
                            reason: format!("failed to send gRPC response headers: {e}"),
                            flush_fallback: false,
                        });
                        Err(e)
                    }
                },
                Err(e) => {
                    let _ = tx.send(ServerHandshakeOutcome::Rejected {
                        reason: format!("invalid gRPC response: {e}"),
                        flush_fallback: false,
                    });
                    Ok(())
                }
            }
        } else {
            let status =
                http::StatusCode::from_u16(fb_status).unwrap_or(http::StatusCode::NOT_FOUND);
            let body: Bytes = if status == http::StatusCode::NOT_FOUND {
                Bytes::from_static(b"Not Found")
            } else {
                Bytes::new()
            };
            let response = http::Response::builder()
                .status(status)
                .header(http::header::CONTENT_TYPE, "text/plain")
                .header(http::header::CONTENT_LENGTH, body.len().to_string())
                .body(());
            let send_result = match response {
                Ok(response) => respond.send_response(response, body.is_empty()),
                Err(_) => {
                    let _ = tx.send(ServerHandshakeOutcome::Rejected {
                        reason: "invalid fallback response".to_string(),
                        flush_fallback: false,
                    });
                    return Ok(());
                }
            };
            match send_result {
                Ok(mut send) => {
                    if !body.is_empty() {
                        let _ = send.send_data(body, true);
                    }
                }
                Err(_) => {
                    let _ = tx.send(ServerHandshakeOutcome::Rejected {
                        reason: "failed to send fallback response".to_string(),
                        flush_fallback: false,
                    });
                    return Ok(());
                }
            }
            let reason = if !path_ok {
                "unexpected gRPC path"
            } else {
                "unexpected content-type"
            };
            if tx
                .send(ServerHandshakeOutcome::Rejected {
                    reason: reason.to_string(),
                    flush_fallback: true,
                })
                .is_err()
            {
                return Ok(());
            }
            // Ask the peer to go away (GOAWAY) so a well-behaved client
            // closes as soon as it has read the response, then give the
            // connection a bounded window to flush it. The handshake caller
            // awaits this task (see `finish_within` below), so the window
            // is spent while the caller still holds its pre-auth slot.
            conn.graceful_shutdown();
            let _ = tokio::time::timeout(
                fallback_flush_timeout(handshake_timeout),
                drive_server_connection(conn),
            )
            .await;
            Ok(())
        }
    });
    let conn_guard = AbortOnDrop::new(conn_handle);

    match tokio::time::timeout(handshake_timeout, rx).await {
        Ok(Ok(ServerHandshakeOutcome::Accepted(send, recv))) => {
            Ok(GrpcStream::new(send, recv, conn_guard))
        }
        Ok(Ok(ServerHandshakeOutcome::Rejected {
            reason,
            flush_fallback,
        })) => {
            if flush_fallback {
                // Intentional fallback rejection: let the task flush its
                // bounded response instead of aborting it mid-write, but
                // wait for it here instead of detaching it. Returning early
                // would let the caller release its pre-auth slot while the
                // socket and h2 task linger (F-01): the slot must cover the
                // whole life of the pre-auth connection. A small margin over
                // the task's own bound lets it end by itself first.
                conn_guard
                    .finish_within(fallback_flush_timeout(handshake_timeout) + FLUSH_JOIN_MARGIN)
                    .await;
            }
            Err(GrpcServerError::Rejected(reason))
        }
        Ok(Err(_)) => Err(GrpcServerError::Rejected(
            "gRPC connection task terminated before accepting a stream".to_string(),
        )),
        Err(_) => Err(GrpcServerError::Rejected(
            "gRPC handshake timed out".to_string(),
        )),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for GrpcStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(err) = this.failed_error() {
            return Poll::Ready(Err(err));
        }
        if this.read_eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let initial_filled = buf.filled().len();
        let mut non_data_iters = 0usize;
        const MAX_NON_DATA_ITERS_PER_POLL: usize = 32;

        loop {
            if !this.pending.is_empty() {
                let state = std::mem::replace(&mut this.state, GrpcReadState::header());
                let mut error: Option<io::Error> = None;
                let next_state = match state {
                    GrpcReadState::Header { buf: mut hbuf, n } => {
                        let take = (GRPC_HEADER_LEN - n).min(this.pending.len());
                        let part = this.pending.split_to(take);
                        hbuf.extend_from_slice(&part);
                        let new_n = n + take;
                        let _ = this.recv.flow_control().release_capacity(take);
                        if new_n == GRPC_HEADER_LEN {
                            let header = [hbuf[0], hbuf[1], hbuf[2], hbuf[3], hbuf[4]];
                            match parse_grpc_header(&header) {
                                Err(e) => {
                                    error = Some(e);
                                    GrpcReadState::header()
                                }
                                Ok(0) => {
                                    non_data_iters += 1;
                                    GrpcReadState::header()
                                }
                                Ok(len) => GrpcReadState::Payload { remaining: len },
                            }
                        } else {
                            GrpcReadState::Header {
                                buf: hbuf,
                                n: new_n,
                            }
                        }
                    }
                    GrpcReadState::Payload { mut remaining } => {
                        let take = remaining.min(this.pending.len()).min(buf.remaining());
                        if take > 0 {
                            let part = this.pending.split_to(take);
                            buf.put_slice(&part);
                            remaining -= take;
                            let _ = this.recv.flow_control().release_capacity(take);
                        }
                        if remaining == 0 {
                            GrpcReadState::header()
                        } else {
                            GrpcReadState::Payload { remaining }
                        }
                    }
                };
                this.state = next_state;
                if let Some(e) = error {
                    let e = this.record_error(e);
                    if buf.filled().len() > initial_filled {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(e));
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                if non_data_iters >= MAX_NON_DATA_ITERS_PER_POLL {
                    if buf.filled().len() > initial_filled {
                        return Poll::Ready(Ok(()));
                    }
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                continue;
            }

            // Never return Poll::Pending (or discard progress on a later error)
            // after we have already written payload bytes into `buf` and
            // consumed them from `this.pending`.
            if buf.filled().len() > initial_filled {
                return Poll::Ready(Ok(()));
            }

            match this.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    if data.is_empty() {
                        non_data_iters += 1;
                        if non_data_iters >= MAX_NON_DATA_ITERS_PER_POLL {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        continue;
                    }
                    this.pending = data;
                }
                Poll::Ready(Some(Err(e))) => {
                    let err = this.record_error(io::Error::other(e));
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(None) => {
                    match this.recv.poll_trailers(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(_)) => {}
                        Poll::Ready(Err(e)) => {
                            let err = this.record_error(io::Error::other(e));
                            return Poll::Ready(Err(err));
                        }
                    }
                    let truncated =
                        !matches!(&this.state, GrpcReadState::Header { n, .. } if *n == 0);
                    if truncated {
                        let err = this.record_error(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated gRPC message",
                        ));
                        return Poll::Ready(Err(err));
                    }
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for GrpcStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(err) = this.failed_error() {
            return Poll::Ready(Err(err));
        }
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "gRPC send stream is shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.wbuf.len() >= MAX_WBUF {
            match this.poll_flush_inner(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    if this.wbuf.len() >= MAX_WBUF {
                        return Poll::Pending;
                    }
                }
            }
        }

        let space = MAX_WBUF.saturating_sub(this.wbuf.len());
        if space == 0 {
            return Poll::Pending;
        }
        let n = buf.len().min(space);
        this.wbuf.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(err) = this.failed_error() {
            return Poll::Ready(Err(err));
        }
        this.poll_flush_inner(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(err) = this.failed_error() {
            return Poll::Ready(Err(err));
        }
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        match this.poll_flush_inner(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        match this.send.send_data(Bytes::new(), true) {
            Ok(()) => {
                this.write_closed = true;
                Poll::Ready(Ok(()))
            }
            Err(e) => Poll::Ready(Err(io::Error::other(e))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_accepts_zero_and_max_message_lengths() {
        assert_eq!(parse_grpc_header(&[0, 0, 0, 0, 0]).unwrap(), 0);
        assert_eq!(
            parse_grpc_header(&[0, 0x00, 0x10, 0x00, 0x00]).unwrap(),
            MAX_MESSAGE_LEN
        );
    }

    #[test]
    fn header_rejects_compressed_messages() {
        let err = parse_grpc_header(&[1, 0, 0, 0, 0]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("compressed"));
    }

    #[test]
    fn header_rejects_oversized_messages() {
        let one_over = (MAX_MESSAGE_LEN as u32 + 1).to_be_bytes();
        let err = parse_grpc_header(&[0, one_over[0], one_over[1], one_over[2], one_over[3]])
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("too large"));

        let err = parse_grpc_header(&[0, 0xff, 0xff, 0xff, 0xff]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

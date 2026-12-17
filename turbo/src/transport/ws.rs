//! WebSocket transport adapter (Stage A).
//!
//! Exposes an established WebSocket connection as a plain byte stream so the
//! framing, authentication and XMUX layers above stay transport-agnostic:
//!
//! * [`client_handshake`] performs the RFC 6455 client opening handshake over
//!   an already-established (typically TLS) stream;
//! * [`server_handshake`] validates the request head Stage D already read
//!   (replaying it through an internal prefix reader so nothing is re-read
//!   from the socket), serves the configured [`FallbackConfig`] response on
//!   any mismatch and returns [`WsServerError::FallbackSent`], otherwise
//!   completes the accept handshake;
//! * [`WsStream`] implements [`AsyncRead`]/[`AsyncWrite`]: writes are batched
//!   into [`Message::Binary`] messages of at most 64 KiB, reads reassemble
//!   incoming binary messages into a bounded buffer, Text frames are rejected
//!   with [`io::ErrorKind::InvalidData`], and Ping/Pong/Close control frames
//!   are handled by tungstenite while polling drives its automatic replies
//!   (the automatic pong is flushed from `poll_read`);
//! * both handshakes are bounded by [`DEFAULT_HANDSHAKE_TIMEOUT`] (10 s);
//!   the `*_with_timeout` variants take an explicit bound so Stage D can
//!   pass `connection.timeout_s`.
//!
//! Every buffer is bounded: `rbuf` holds at most one message (1 MiB, enforced
//! by the `WebSocketConfig` limits below plus a defensive cap) and is
//! released when drained if it grew past [`RBUF_SHRINK_CAPACITY`], `wbuf`
//! applies backpressure beyond [`WBUF_CAP`], outgoing messages are chunked to
//! [`MAX_WS_FRAME_SIZE`] so a peer configured with the same limits always
//! accepts them, and tungstenite's own write buffer is capped at
//! [`MAX_WS_WRITE_BUFFER_SIZE`] (the `poll_ready` gate in `flush_wbuf` keeps
//! it far below that cap in normal operation). `poll_read` additionally
//! charges a fairness budget ([`MAX_NON_DATA_FRAMES_PER_POLL`]) so a peer
//! flooding control or empty frames cannot monopolise a runtime worker.

use std::cmp::min;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use bytes::BytesMut;
use futures::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

use crate::config::FallbackConfig;
use crate::error::{Result, TurboError};

/// Re-exported so integration tests (and downstream users) can drive a raw
/// WebSocket peer against this adapter without a direct dependency.
pub use tokio_tungstenite;

/// Maximum size of a single incoming WebSocket message (1 MiB).
///
/// A peer sending more is rejected by tungstenite before the excess is ever
/// buffered, so a malicious 4 GiB frame declaration costs no allocation.
const MAX_WS_MESSAGE_SIZE: usize = 1024 * 1024;

/// Maximum size of one outgoing (or incoming) WebSocket frame (64 KiB).
///
/// Outgoing data is chunked to this size so every message we produce fits
/// within a peer configured with the same limit; a framed-layer packet larger
/// than 64 KiB simply spans two WebSocket messages — the adapter above is a
/// byte stream and does not care about message boundaries.
const MAX_WS_FRAME_SIZE: usize = 64 * 1024;

/// `wbuf` is pushed to the wire once it reaches this size (mirrors the
/// 64 KiB safety flush in `framed.rs`).
const WBUF_FLUSH_THRESHOLD: usize = MAX_WS_FRAME_SIZE;

/// Hard cap on the pending write buffer; further writes backpressure
/// (`poll_write` returns `Pending`) instead of growing without bound.
const WBUF_CAP: usize = 256 * 1024;

/// Cap on tungstenite's internal write buffer (`WebSocketConfig::max_write_buffer_size`).
///
/// Must stay above tungstenite's `write_buffer_size` (128 KiB default) or
/// `assert_valid` panics. Unreachable in normal operation: `flush_wbuf` only
/// calls `start_send` after `poll_ready`, so a stalled peer stops the queue
/// at roughly `write_buffer_size` + one 64 KiB chunk + one control frame.
const MAX_WS_WRITE_BUFFER_SIZE: usize = 1024 * 1024;

/// Maximum number of non-data frames (Ping/Pong/empty Binary/internal Frame)
/// a single `poll_read` will process before yielding to the runtime.
///
/// A peer flooding control frames must not monopolise a worker: on the
/// budget, `poll_read` re-wakes the task and returns `Pending`.
const MAX_NON_DATA_FRAMES_PER_POLL: usize = 32;

/// `rbuf` capacity above which a fully drained buffer is released instead of
/// retained, so one 1 MiB message does not permanently inflate an idle
/// connection. Steady traffic of ≤64 KiB messages stays below this and keeps
/// its allocation (no per-message churn).
const RBUF_SHRINK_CAPACITY: usize = 128 * 1024;

/// Default bound applied to both handshakes when the caller does not supply
/// one. Stage D passes `connection.timeout_s` via the `*_with_timeout`
/// variants instead.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

// Compile-time buffer invariants: every outgoing message fits a peer running
// the same configuration, and the hard cap leaves room above the threshold.
const _: () = assert!(WBUF_FLUSH_THRESHOLD <= MAX_WS_FRAME_SIZE);
const _: () = assert!(WBUF_CAP > WBUF_FLUSH_THRESHOLD);
const _: () = assert!(MAX_WS_WRITE_BUFFER_SIZE > 128 * 1024);

/// The `WebSocketConfig` used for both handshake directions: bounded message,
/// frame and write-buffer sizes so neither side can force unbounded allocation.
fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_MESSAGE_SIZE))
        .max_frame_size(Some(MAX_WS_FRAME_SIZE))
        .max_write_buffer_size(MAX_WS_WRITE_BUFFER_SIZE)
}

/// Byte-stream adapter over a WebSocket connection.
pub struct WsStream<S> {
    inner: WebSocketStream<S>,
    rbuf: BytesMut,
    rpos: usize,
    wbuf: BytesMut,
    closed: bool,
    /// True while a queued automatic control reply (Pong or Close ack) still
    /// needs `poll_flush` to complete.
    pending_control_flush: bool,
    /// True once a peer Close frame has been received and we should return EOF
    /// as soon as the Close ack finishes flushing.
    pending_close: bool,
    /// Waker of a reader blocked waiting for a control flush so the writer
    /// half can wake it if the writer overwrites the socket's write waker.
    control_waiter: Option<std::task::Waker>,
}

impl<S> WsStream<S> {
    fn new(inner: WebSocketStream<S>) -> Self {
        Self {
            inner,
            rbuf: BytesMut::new(),
            rpos: 0,
            wbuf: BytesMut::with_capacity(8 * 1024),
            closed: false,
            pending_control_flush: false,
            pending_close: false,
            control_waiter: None,
        }
    }

    /// Resets `rbuf` once its message has been fully consumed, releasing an
    /// oversized allocation (a single large message must not be retained for
    /// the rest of an idle connection's life) while keeping the allocation
    /// for ordinary ≤64 KiB traffic.
    fn reset_rbuf(&mut self) {
        if self.rbuf.capacity() > RBUF_SHRINK_CAPACITY {
            self.rbuf = BytesMut::new();
        } else {
            self.rbuf.clear();
        }
        self.rpos = 0;
    }
}

impl<S> fmt::Debug for WsStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately does not require `S: Debug` and prints only buffer
        // sizes — never payload bytes or key material.
        f.debug_struct("WsStream")
            .field("unread", &(self.rbuf.len().saturating_sub(self.rpos)))
            .field("pending_write", &self.wbuf.len())
            .field("closed", &self.closed)
            .finish()
    }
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
///
/// Uses [`DEFAULT_HANDSHAKE_TIMEOUT`]; use [`client_handshake_with_timeout`]
/// to supply the connection's configured timeout (`connection.timeout_s`).
pub async fn client_handshake<S>(stream: S, host: &str, path: &str) -> Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    client_handshake_with_timeout(stream, host, path, DEFAULT_HANDSHAKE_TIMEOUT).await
}

/// Performs the client side of the WebSocket handshake with an explicit bound.
///
/// A peer that completes the transport but never answers the upgrade request
/// fails with a "timed out" error instead of hanging the connection task.
pub async fn client_handshake_with_timeout<S>(
    stream: S,
    host: &str,
    path: &str,
    handshake_timeout: Duration,
) -> Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Passing the URI as a string makes tungstenite generate the mandatory
    // handshake headers (Host, Connection, Upgrade, Sec-WebSocket-Version,
    // Sec-WebSocket-Key). The stream is already TLS; `wss://` only labels the
    // scheme for the handshake itself.
    let formatted_host: std::borrow::Cow<'_, str> =
        if !host.starts_with('[') && host.parse::<std::net::Ipv6Addr>().is_ok() {
            std::borrow::Cow::Owned(format!("[{host}]"))
        } else {
            std::borrow::Cow::Borrowed(host)
        };
    let uri = format!("wss://{formatted_host}{path}");
    let (ws, _response) = tokio::time::timeout(
        handshake_timeout,
        tokio_tungstenite::client_async_with_config(uri, stream, Some(ws_config())),
    )
    .await
    .map_err(|_| TurboError::system("WebSocket handshake timed out"))?
    .map_err(|err| TurboError::system(format!("WebSocket handshake failed: {err}")))?;
    Ok(WsStream::new(ws))
}

/// Performs the server side of the WebSocket handshake over an established stream.
///
/// `prefix` is the request head (up to 8 KiB) Stage D already read from the
/// socket; it is replayed to tungstenite through a prefix reader and never
/// re-read from the wire. When the head does not match `expected_path` /
/// `expected_host` (or is not a WebSocket upgrade request at all), the
/// `fb` response is written to the stream and [`WsServerError::FallbackSent`]
/// is returned. The fallback response deliberately carries no `Server` header
/// and no version string, so it cannot reveal Turbo.
///
/// Uses [`DEFAULT_HANDSHAKE_TIMEOUT`]; use [`server_handshake_with_timeout`]
/// to supply the connection's configured timeout (`connection.timeout_s`).
pub async fn server_handshake<S>(
    stream: S,
    prefix: &[u8],
    expected_path: &str,
    expected_host: Option<&str>,
    fb: &FallbackConfig,
) -> std::result::Result<WsStream<S>, WsServerError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    server_handshake_with_timeout(
        stream,
        prefix,
        expected_path,
        expected_host,
        fb,
        DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await
}

/// Performs the server side of the WebSocket handshake with an explicit bound.
///
/// The bound covers the fallback write (a prober that stops reading a large
/// configured body must not stall the handshake), the accept dry-run and the
/// accept handshake itself.
pub async fn server_handshake_with_timeout<S>(
    stream: S,
    prefix: &[u8],
    expected_path: &str,
    expected_host: Option<&str>,
    fb: &FallbackConfig,
    handshake_timeout: Duration,
) -> std::result::Result<WsStream<S>, WsServerError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let handshake = async move {
        let mut stream = stream;

        let validated = find_head_end(prefix)
            .is_some_and(|end| validate_request_head(&prefix[..end], expected_path, expected_host));

        if !validated {
            write_fallback(&mut stream, fb).await?;
            return Err(WsServerError::FallbackSent);
        }

        // `validated` implies the terminator exists.
        let head_end = find_head_end(prefix).expect("validated request head contains a terminator");
        let head = prefix[..head_end].to_vec();
        let tail = &prefix[head_end..];

        // Dry-run tungstenite's accept against a write-discarding probe first:
        // a head that passes our validator but is rejected by tungstenite
        // (missing `Sec-WebSocket-Key`, HTTP/1.0, malformed headers, …) must
        // still receive the fallback response — not a silent close — while a
        // head tungstenite accepts gets the real 101 below. Tungstenite's
        // server handshake is deterministic in the request bytes, so the dry
        // run predicts the real one exactly (the real run can only fail on
        // socket I/O, where the fallback could not be written either).
        let probe = HandshakeProbe {
            prefix: head.clone(),
            pos: 0,
        };
        if tokio_tungstenite::accept_async_with_config(probe, Some(ws_config()))
            .await
            .is_err()
        {
            write_fallback(&mut stream, fb).await?;
            return Err(WsServerError::FallbackSent);
        }

        let reader = PrefixReader::new(stream, head);
        let accepted = tokio_tungstenite::accept_async_with_config(reader, Some(ws_config()))
            .await
            .map_err(|err| WsServerError::Rejected(format!("WebSocket accept failed: {err}")))?;

        // Unwrap the prefix reader and rebuild the stream with any bytes that
        // followed the request head (client frames pipelined after the head)
        // preserved, exactly like tungstenite's own client handshake does.
        let PrefixReader { inner, .. } = accepted.into_inner();
        let ws = if tail.is_empty() {
            WebSocketStream::from_raw_socket(inner, Role::Server, Some(ws_config())).await
        } else {
            WebSocketStream::from_partially_read(
                inner,
                tail.to_vec(),
                Role::Server,
                Some(ws_config()),
            )
            .await
        };
        Ok(WsStream::new(ws))
    };

    tokio::time::timeout(handshake_timeout, handshake)
        .await
        .map_err(|_| WsServerError::Rejected("WebSocket handshake timed out".to_string()))?
}

/// Writes the configured fallback response and flushes it.
async fn write_fallback<S: AsyncWrite + Unpin>(
    stream: &mut S,
    fb: &FallbackConfig,
) -> std::result::Result<(), WsServerError> {
    let response = render_fallback(fb);
    stream
        .write_all(&response)
        .await
        .map_err(|err| WsServerError::Rejected(format!("fallback write failed: {err}")))?;
    stream
        .flush()
        .await
        .map_err(|err| WsServerError::Rejected(format!("fallback flush failed: {err}")))?;
    Ok(())
}

/// An [`AsyncRead`]+[`AsyncWrite`] adapter that replays `prefix` bytes before
/// reading from / writing to the wrapped stream. Used to feed the already-read
/// request head to tungstenite's server handshake without touching the socket.
struct PrefixReader<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixReader<S> {
    fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixReader<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.pos < me.prefix.len() {
            let n = min(buf.remaining(), me.prefix.len() - me.pos);
            buf.put_slice(&me.prefix[me.pos..me.pos + n]);
            me.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixReader<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Write-discarding stream used to dry-run tungstenite's accept handshake
/// against a validated request head before committing the real 101 response
/// (see `server_handshake_with_timeout`).
///
/// Reads serve the request head only; a complete head is always fully served
/// before tungstenite parses it, so the socket is never touched. Anything
/// else stalls until the handshake timeout bounds it.
struct HandshakeProbe {
    prefix: Vec<u8>,
    pos: usize,
}

impl AsyncRead for HandshakeProbe {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.pos < me.prefix.len() {
            let n = min(buf.remaining(), me.prefix.len() - me.pos);
            buf.put_slice(&me.prefix[me.pos..me.pos + n]);
            me.pos += n;
            return Poll::Ready(Ok(()));
        }
        // No waker is registered: only the handshake timeout can make
        // progress here, and this path is unreachable for a complete head.
        Poll::Pending
    }
}

impl AsyncWrite for HandshakeProbe {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Discard the dry-run 101 response.
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Byte index just past the `\r\n\r\n` terminator of an HTTP request head.
fn find_head_end(head: &[u8]) -> Option<usize> {
    head.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

/// Strips a single trailing `\r` (from splitting on `\n`).
fn trim_cr(line: &[u8]) -> &[u8] {
    match line {
        [rest @ .., b'\r'] => rest,
        other => other,
    }
}

/// Trims ASCII spaces and tabs from both ends of a header value.
fn trim_ws(mut value: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = value {
        value = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }
    value
}

/// Validates a complete request head (including the trailing terminator)
/// against the WebSocket upgrade requirements and the expected path/host.
///
/// Only the checks Stage A specifies are performed: `GET`, `Upgrade:
/// websocket` (case-insensitive), `Connection: upgrade` (token,
/// case-insensitive), `Sec-WebSocket-Version: 13`, path, and host when an
/// expected host is configured. Everything else (including a missing
/// `Sec-WebSocket-Key`) is left to tungstenite's accept handshake.
fn validate_request_head(head: &[u8], expected_path: &str, expected_host: Option<&str>) -> bool {
    let mut lines = head.split(|&b| b == b'\n');

    // Request line: `<method> <target> <version>`.
    let Some(request_line) = lines.next() else {
        return false;
    };
    let request_line = trim_cr(request_line);
    let mut parts = request_line.split(|&b| b == b' ');
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return false;
    };
    if method != b"GET" {
        return false;
    }

    // Path comparison ignores any query string, mirroring `RequestHead`.
    let path = target.split(|&b| b == b'?').next().unwrap_or(target);
    if path != expected_path.as_bytes() {
        return false;
    }

    let mut upgrade_ok = false;
    let mut connection_ok = false;
    let mut version13_ok = false;
    let mut host_ok = expected_host.is_none();

    for line in lines {
        let line = trim_cr(line);
        if line.is_empty() {
            break; // end of headers
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return false; // malformed header line
        };
        let name = &line[..colon];
        let value = trim_ws(&line[colon + 1..]);

        if name.eq_ignore_ascii_case(b"upgrade") {
            upgrade_ok |= value.eq_ignore_ascii_case(b"websocket");
        } else if name.eq_ignore_ascii_case(b"connection") {
            connection_ok |= value
                .split(|&b| b == b' ' || b == b',')
                .any(|token| token.eq_ignore_ascii_case(b"upgrade"));
        } else if name.eq_ignore_ascii_case(b"sec-websocket-version") {
            version13_ok |= value == b"13";
        } else if name.eq_ignore_ascii_case(b"host") {
            if let Some(expected) = expected_host {
                if value.eq_ignore_ascii_case(expected.as_bytes()) {
                    host_ok = true;
                } else {
                    return false; // any mismatching Host header fails
                }
            }
        }
    }

    upgrade_ok && connection_ok && version13_ok && host_ok
}

/// Renders the configured fallback HTTP/1.1 response.
///
/// Delegates to [`crate::transport::web_fallback::render_fallback`] so CR/LF
/// and control-character validation on `content_type` is shared and enforced
/// identically across WebSocket and plain HTTP fallback paths. If a caller
/// passes an invalid `content_type`, falls back to a safe `text/plain` header
/// rather than ever emitting raw CR/LF bytes.
fn render_fallback(fb: &FallbackConfig) -> Vec<u8> {
    crate::transport::web_fallback::render_fallback(fb).unwrap_or_else(|_| {
        let mut safe = fb.clone();
        safe.content_type = "text/plain; charset=utf-8".to_string();
        crate::transport::web_fallback::render_fallback(&safe)
            .unwrap_or_else(|_| b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found".to_vec())
    })
}

/// Maps a tungstenite error to the `io::Error` surfaced by the byte-stream
/// adapter. Protocol/capacity violations become `InvalidData`; a gracefully
/// closed connection becomes `BrokenPipe` for write paths (read paths observe
/// EOF instead, via the fused stream).
fn ws_error_to_io(err: WsError) -> io::Error {
    match err {
        WsError::Io(err) => err,
        WsError::ConnectionClosed | WsError::AlreadyClosed => {
            io::Error::from(io::ErrorKind::BrokenPipe)
        }
        WsError::Capacity(_) => io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket message exceeds configured size limit",
        ),
        WsError::Protocol(_) | WsError::Utf8(_) | WsError::AttackAttempt => {
            io::Error::new(io::ErrorKind::InvalidData, "WebSocket protocol violation")
        }
        other => io::Error::other(format!("WebSocket error: {other}")),
    }
}

/// Whether a tungstenite error just means "the close handshake finished".
fn is_graceful_close(err: &WsError) -> bool {
    matches!(err, WsError::ConnectionClosed | WsError::AlreadyClosed)
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    /// Wakes a reader waiting on a queued control-frame flush (if any).
    fn wake_control_waiter(&mut self) {
        if let Some(waker) = self.control_waiter.take() {
            waker.wake();
        }
    }

    /// Pushes `wbuf` into the WebSocket as Binary messages of at most
    /// [`MAX_WS_FRAME_SIZE`] bytes and flushes tungstenite's write buffer.
    ///
    /// Returns `Pending` without consuming caller data when the peer stalls;
    /// once a chunk has been handed to tungstenite it is owned by
    /// tungstenite's write buffer, which [`ws_config`] caps at
    /// [`MAX_WS_WRITE_BUFFER_SIZE`].
    fn flush_wbuf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.wbuf.is_empty() {
            ready!(Pin::new(&mut self.inner).poll_ready(cx)).map_err(ws_error_to_io)?;
            let take = min(self.wbuf.len(), MAX_WS_FRAME_SIZE);
            let chunk = self.wbuf.split_to(take);
            Pin::new(&mut self.inner)
                .start_send(Message::Binary(chunk.freeze()))
                .map_err(ws_error_to_io)?;
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                // Any queued Pong/Close ack was also flushed onto the wire;
                // wake the reader half in case our poll_flush overwrote its waker.
                self.pending_control_flush = false;
                self.wake_control_waiter();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                self.pending_control_flush = false;
                self.wake_control_waiter();
                Poll::Ready(Err(ws_error_to_io(err)))
            }
        }
    }

    /// Drives tungstenite's queued automatic control replies (pong, close
    /// acknowledgement) to the wire. Polling the stream alone queues them;
    /// this flush is what actually sends them.
    fn flush_control(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => {
                self.control_waiter = Some(cx.waker().clone());
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                self.pending_control_flush = false;
                self.control_waiter = None;
                Poll::Ready(Ok(()))
            }
            // The reply bytes were written; tungstenite only reports that the
            // connection is now finished (server role after a close handshake).
            Poll::Ready(Err(err)) if is_graceful_close(&err) => {
                self.pending_control_flush = false;
                self.control_waiter = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                self.pending_control_flush = false;
                self.control_waiter = None;
                Poll::Ready(Err(ws_error_to_io(err)))
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        // Non-data frames (Ping/Pong/empty Binary/internal Frame) processed
        // in this poll; see `MAX_NON_DATA_FRAMES_PER_POLL`.
        let mut non_data = 0usize;
        loop {
            // Drain the buffered message first.
            if me.rpos < me.rbuf.len() {
                let available = &me.rbuf[me.rpos..];
                let n = min(available.len(), buf.remaining());
                buf.put_slice(&available[..n]);
                me.rpos += n;
                if me.rpos >= me.rbuf.len() {
                    me.reset_rbuf();
                }
                return Poll::Ready(Ok(()));
            }
            me.reset_rbuf();

            // Finish any in-progress control-frame flush (Pong or Close ack)
            // before polling for further incoming frames.
            if me.pending_control_flush {
                match me.flush_control(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(())) => {
                        if me.pending_close {
                            me.pending_close = false;
                            me.closed = true;
                            return Poll::Ready(Ok(()));
                        }
                    }
                    Poll::Ready(Err(err)) => {
                        me.pending_close = false;
                        me.closed = true;
                        return Poll::Ready(Err(err));
                    }
                }
            } else if me.pending_close {
                // Writer half already completed the flush that carried our Close ack.
                me.pending_close = false;
                me.closed = true;
                return Poll::Ready(Ok(()));
            }

            if me.closed {
                return Poll::Ready(Ok(())); // EOF
            }

            let message = match Pin::new(&mut me.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    // Tungstenite fused the stream: peer is gone.
                    me.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(err))) => {
                    me.closed = true;
                    return Poll::Ready(Err(ws_error_to_io(err)));
                }
                Poll::Ready(Some(Ok(message))) => message,
            };

            match message {
                Message::Binary(data) => {
                    if !data.is_empty() {
                        me.rbuf.extend_from_slice(&data);
                        // Defensive cap; tungstenite already enforces the
                        // configured 1 MiB message limit before delivering.
                        if me.rbuf.len() > MAX_WS_MESSAGE_SIZE {
                            me.closed = true;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "WebSocket message exceeds configured size limit",
                            )));
                        }
                        continue;
                    }
                    // Empty binary: no data to deliver — it counts against
                    // the fairness budget below.
                }
                Message::Ping(_) => {
                    // Tungstenite queued the automatic pong while reading;
                    // mark pending and flush it now so a peer waiting for the
                    // pong is answered without waker-clobbering deadlocks.
                    me.pending_control_flush = true;
                    match me.flush_control(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(err)) => {
                            me.closed = true;
                            return Poll::Ready(Err(err));
                        }
                    }
                }
                // Raw frames are internal to tungstenite and never surfaced
                // by `read()`; both count against the fairness budget.
                Message::Pong(_) | Message::Frame(_) => {}
                Message::Text(_) => {
                    me.closed = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected WebSocket text frame",
                    )));
                }
                Message::Close(_) => {
                    // Tungstenite queued the close acknowledgement; record
                    // `pending_close` so even if `flush_control` returns Pending,
                    // the next poll finishes flushing and reports clean EOF.
                    me.pending_control_flush = true;
                    me.pending_close = true;
                    match me.flush_control(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) => {
                            me.pending_close = false;
                            me.closed = true;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Err(err)) => {
                            me.pending_close = false;
                            me.closed = true;
                            return Poll::Ready(Err(err));
                        }
                    }
                }
            }

            // Fairness budget: a peer flooding control or empty frames must
            // not monopolise this poll (and with it a runtime worker). Yield
            // instead; data frames never reach this point.
            non_data += 1;
            if non_data >= MAX_NON_DATA_FRAMES_PER_POLL {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if me.closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }

        // Backpressure: push out anything already at the flush threshold
        // before accepting more. `Pending` here consumes nothing.
        if me.wbuf.len() >= WBUF_FLUSH_THRESHOLD {
            ready!(me.flush_wbuf(cx))?;
        }

        // Bound the buffer: accept only what fits, reporting a short write
        // (AsyncWrite callers such as `write_all` retry the remainder).
        let n = min(buf.len(), WBUF_CAP - me.wbuf.len());
        me.wbuf.extend_from_slice(&buf[..n]);

        if me.wbuf.len() >= WBUF_FLUSH_THRESHOLD || me.pending_control_flush {
            // Best-effort flush; on `Pending` the data is safely buffered and
            // `poll_flush` (or the next write) finishes the job.
            return match me.flush_wbuf(cx) {
                Poll::Pending => Poll::Ready(Ok(n)),
                Poll::Ready(result) => Poll::Ready(result.map(|()| n)),
            };
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().flush_wbuf(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if !me.closed {
            // Everything the peer should still receive goes out first…
            ready!(me.flush_wbuf(cx))?;
            // …then queue the close frame (tungstenite drops duplicates if a
            // close is already in flight).
            ready!(Pin::new(&mut me.inner).poll_ready(cx)).map_err(ws_error_to_io)?;
            match Pin::new(&mut me.inner).start_send(Message::Close(None)) {
                Ok(()) => me.closed = true,
                Err(err) if is_graceful_close(&err) => me.closed = true,
                Err(err) => return Poll::Ready(Err(ws_error_to_io(err))),
            }
        }
        // Drive the close frame out to the wire; a graceful close result here
        // means the handshake completed.
        match Pin::new(&mut me.inner).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) if is_graceful_close(&err) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(ws_error_to_io(err))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a request head from a request line and header pairs.
    fn head(request_line: &str, headers: &[(&str, &str)]) -> Vec<u8> {
        let mut out = format!("{request_line}\r\n");
        for (name, value) in headers {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
        out.push_str("\r\n");
        out.into_bytes()
    }

    fn well_formed_head(path: &str) -> Vec<u8> {
        head(
            &format!("GET {path} HTTP/1.1"),
            &[
                ("Host", "example.com"),
                ("Connection", "keep-alive, Upgrade"),
                ("Upgrade", "websocket"),
                ("Sec-WebSocket-Version", "13"),
                ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ],
        )
    }

    #[test]
    fn find_head_end_locates_terminator() {
        let h = well_formed_head("/ws");
        assert_eq!(find_head_end(&h), Some(h.len()));
        let short = b"GET /ws HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(find_head_end(short), Some(short.len()));
        assert_eq!(find_head_end(b"GET /ws HTTP/1.1\r\n"), None);
        assert_eq!(find_head_end(b""), None);
    }

    #[test]
    fn validate_accepts_well_formed_request() {
        let h = well_formed_head("/ws");
        assert!(validate_request_head(&h, "/ws", Some("example.com")));
        assert!(validate_request_head(&h, "/ws", None));
        // Header names and values are matched case-insensitively.
        let h = well_formed_head("/ws");
        let lowered = String::from_utf8(h)
            .unwrap()
            .replace("Upgrade", "uPgRaDe")
            .replace("Connection", "cOnNeCtIoN");
        assert!(validate_request_head(lowered.as_bytes(), "/ws", None));
        // Query strings are ignored for the path comparison.
        let h = well_formed_head("/ws?token=1");
        assert!(validate_request_head(&h, "/ws", None));
    }

    #[test]
    fn validate_rejects_mismatching_requests() {
        // Wrong path.
        let h = well_formed_head("/other");
        assert!(!validate_request_head(&h, "/ws", None));
        // Wrong method.
        let h = head(
            "POST /ws HTTP/1.1",
            &[
                ("Host", "example.com"),
                ("Connection", "Upgrade"),
                ("Upgrade", "websocket"),
                ("Sec-WebSocket-Version", "13"),
            ],
        );
        assert!(!validate_request_head(&h, "/ws", None));
        // Wrong host.
        let h = well_formed_head("/ws");
        assert!(!validate_request_head(&h, "/ws", Some("evil.example")));
        // Missing host while one is expected.
        let h = head(
            "GET /ws HTTP/1.1",
            &[
                ("Connection", "Upgrade"),
                ("Upgrade", "websocket"),
                ("Sec-WebSocket-Version", "13"),
            ],
        );
        assert!(!validate_request_head(&h, "/ws", Some("example.com")));
        // Missing / wrong Upgrade value.
        let h = head(
            "GET /ws HTTP/1.1",
            &[
                ("Host", "example.com"),
                ("Connection", "Upgrade"),
                ("Sec-WebSocket-Version", "13"),
            ],
        );
        assert!(!validate_request_head(&h, "/ws", None));
        // Connection without the upgrade token.
        let h = head(
            "GET /ws HTTP/1.1",
            &[
                ("Host", "example.com"),
                ("Connection", "keep-alive"),
                ("Upgrade", "websocket"),
                ("Sec-WebSocket-Version", "13"),
            ],
        );
        assert!(!validate_request_head(&h, "/ws", None));
        // Wrong WebSocket version.
        let h = head(
            "GET /ws HTTP/1.1",
            &[
                ("Host", "example.com"),
                ("Connection", "Upgrade"),
                ("Upgrade", "websocket"),
                ("Sec-WebSocket-Version", "8"),
            ],
        );
        assert!(!validate_request_head(&h, "/ws", None));
        // Malformed header line.
        let h = b"GET /ws HTTP/1.1\r\nno-colon-here\r\n\r\n".to_vec();
        assert!(!validate_request_head(&h, "/ws", None));
        // Empty input.
        assert!(!validate_request_head(b"", "/ws", None));
    }

    #[test]
    fn render_fallback_uses_config_verbatim() {
        let fb = FallbackConfig {
            status: 404,
            content_type: "text/plain; charset=utf-8".to_string(),
            body: "nope".to_string(),
        };
        let text = String::from_utf8(render_fallback(&fb)).expect("ascii response");
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{text}");
        assert!(
            text.contains("Content-Type: text/plain; charset=utf-8\r\n"),
            "{text}"
        );
        assert!(text.contains("Content-Length: 4\r\n"), "{text}");
        assert!(text.ends_with("Connection: close\r\n\r\nnope"), "{text}");
    }

    #[test]
    fn fallback_never_reveals_turbo_or_mirage() {
        let text =
            String::from_utf8(render_fallback(&FallbackConfig::default())).expect("ascii response");
        let lower = text.to_lowercase();
        assert!(!lower.contains("turbo"), "response reveals Turbo: {text}");
        assert!(!lower.contains("mirage"), "response reveals Mirage: {text}");
        assert!(
            !lower.contains("server:"),
            "response carries Server: {text}"
        );
        assert!(
            !text.contains(env!("CARGO_PKG_VERSION")),
            "response carries a version string: {text}"
        );
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    }

    #[test]
    fn ws_config_bounds_message_and_frame_sizes() {
        let cfg = ws_config();
        assert_eq!(cfg.max_message_size, Some(MAX_WS_MESSAGE_SIZE));
        assert_eq!(cfg.max_frame_size, Some(MAX_WS_FRAME_SIZE));
        // The limits are what keep `rbuf` bounded; the outgoing chunk cap
        // matches the frame limit so peers with this config always accept us.
        let frame_limit = cfg.max_frame_size.expect("frame limit is set");
        let message_limit = cfg.max_message_size.expect("message limit is set");
        assert!(frame_limit <= message_limit);
        assert!(message_limit >= 1024 * 1024);
        // Tungstenite's write buffer must be explicitly capped (B3): the cap
        // has to stay above `write_buffer_size` or `assert_valid` panics.
        assert_eq!(cfg.max_write_buffer_size, MAX_WS_WRITE_BUFFER_SIZE);
        assert!(
            cfg.max_write_buffer_size > cfg.write_buffer_size,
            "max_write_buffer_size must exceed write_buffer_size"
        );
        assert!(cfg.max_write_buffer_size > WBUF_CAP);
    }

    /// A fully drained 1 MiB read buffer must not be retained for the rest
    /// of an idle connection's life, while ordinary small buffers keep their
    /// allocation (no per-message churn).
    #[tokio::test]
    async fn large_read_buffer_is_released_when_drained() {
        let (a, _b) = tokio::io::duplex(64);
        let inner = WebSocketStream::from_raw_socket(a, Role::Client, None).await;

        // Oversized buffer: released on reset.
        let mut ws = WsStream::new(inner);
        let mut big = BytesMut::new();
        big.resize(MAX_WS_MESSAGE_SIZE, 0);
        ws.rbuf = big;
        ws.rpos = ws.rbuf.len();
        assert!(ws.rbuf.capacity() > RBUF_SHRINK_CAPACITY);
        ws.reset_rbuf();
        assert_eq!(
            ws.rbuf.capacity(),
            0,
            "a drained 1 MiB buffer must be released, not retained"
        );
        assert_eq!(ws.rpos, 0);

        // Ordinary buffer: kept for reuse.
        ws.rbuf.extend_from_slice(&[0u8; 4096]);
        ws.rpos = ws.rbuf.len();
        let capacity = ws.rbuf.capacity();
        assert!(capacity <= RBUF_SHRINK_CAPACITY);
        ws.reset_rbuf();
        assert_eq!(
            ws.rbuf.capacity(),
            capacity,
            "small buffers must keep their allocation across resets"
        );
        assert_eq!(ws.rbuf.len(), 0);
        assert_eq!(ws.rpos, 0);
    }
}

//! Minimal HTTP/1.1 request parsing and fallback responses served inside TLS.
//!
//! Also hosts the post-TLS transport sniffing shared by the server: the first
//! bytes a client sends decide whether a connection is HTTP/2 (gRPC), HTTP/1.x
//! (WebSocket or fallback), or neither (plain Turbo TCP). ALPN cannot be used
//! for that decision because the plain-TCP transport offers the same
//! historical `[h2, http/1.1]` list as a browser.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::FallbackConfig;
use crate::error::{Result, TurboError};

/// Maximum size of an HTTP request head read by the server (8 KiB).
pub const MAX_REQUEST_HEAD_SIZE: usize = 8192;

/// The HTTP/2 connection preface a gRPC client sends first over TLS.
pub const H2_CONNECTION_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Known HTTP/1.x request-line starts: a method token followed by a space.
const HTTP1_METHOD_PREFIXES: [&[u8]; 9] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

/// Classification of the first bytes a client sends after the TLS handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstBytes {
    /// A complete HTTP/2 connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`).
    Http2,
    /// The start of an HTTP/1.x request line (a known method token and space).
    Http1,
    /// Neither of the above (for example a Turbo auth frame); plain TCP.
    Other,
    /// More bytes are needed to decide (partial preface or method token).
    NeedMore,
}

fn is_strict_prefix(bytes: &[u8], full: &[u8]) -> bool {
    bytes.len() < full.len() && full.starts_with(bytes)
}

/// Classifies the first bytes a client sent after TLS without consuming them.
///
/// A prefix that could still become the HTTP/2 preface or a known HTTP/1
/// method is reported as [`FirstBytes::NeedMore`]; callers must keep reading
/// (bounded by their deadline) until the classification is decisive.
pub fn classify_first_bytes(bytes: &[u8]) -> FirstBytes {
    if bytes.is_empty() || is_strict_prefix(bytes, H2_CONNECTION_PREFACE) {
        return FirstBytes::NeedMore;
    }
    if bytes.starts_with(H2_CONNECTION_PREFACE) {
        return FirstBytes::Http2;
    }
    for method in HTTP1_METHOD_PREFIXES {
        if bytes.starts_with(method) {
            return FirstBytes::Http1;
        }
        if method.starts_with(bytes) {
            return FirstBytes::NeedMore;
        }
    }
    FirstBytes::Other
}

/// Reads just enough bytes to classify the post-TLS transport.
///
/// The whole sniff shares one deadline of `timeout` and never consumes more
/// than [`MAX_REQUEST_HEAD_SIZE`] bytes. The returned bytes are the replay
/// prefix: the caller wraps the stream in a prefix-replaying wrapper (or
/// passes the prefix to a handshake that accepts one) so no byte is lost.
///
/// A read that times out or ends at EOF before a decision returns the bytes
/// read so far (possibly empty); the caller then treats the undecided prefix
/// as [`FirstBytes::Other`].
pub async fn read_first_bytes<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut prefix = Vec::with_capacity(64);
    let mut chunk = [0u8; 1024];

    loop {
        if classify_first_bytes(&prefix) != FirstBytes::NeedMore {
            return Ok(prefix);
        }
        if prefix.len() >= MAX_REQUEST_HEAD_SIZE {
            return Ok(prefix);
        }
        let read_len = (MAX_REQUEST_HEAD_SIZE - prefix.len()).min(chunk.len());
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk[..read_len])).await {
            Ok(Ok(0)) => return Ok(prefix),
            Ok(Ok(count)) => prefix.extend_from_slice(&chunk[..count]),
            Ok(Err(e)) => return Err(e.into()),
            Err(_elapsed) => return Ok(prefix),
        }
    }
}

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

/// Returns the byte index immediately after an HTTP request-head terminator.
fn request_head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

/// Appends a repeated header as a comma-separated value. This preserves all
/// tokens for `Connection`/`Upgrade` and makes duplicate singleton headers
/// fail a subsequent exact host comparison instead of silently picking one.
fn append_header(slot: &mut Option<String>, value: &str) {
    match slot {
        Some(current) => {
            current.push_str(", ");
            current.push_str(value);
        }
        None => *slot = Some(value.to_string()),
    }
}

/// Parses a complete request head, including its terminating empty line.
fn parse_request_head(head: &[u8]) -> Result<RequestHead> {
    let text = std::str::from_utf8(head)
        .map_err(|_| TurboError::system("HTTP request head is not valid UTF-8"))?;
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .filter(|line| !line.is_empty())
        .ok_or_else(|| TurboError::system("HTTP request line is missing"))?;
    let mut request_parts = request_line.split(' ');
    let method = request_parts
        .next()
        .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase() || b == b'-'))
        .ok_or_else(|| TurboError::system("HTTP request method is missing or invalid"))?;
    let target = request_parts
        .next()
        .filter(|target| !target.is_empty() && !target.bytes().any(|b| b.is_ascii_control()))
        .ok_or_else(|| TurboError::system("HTTP request target is missing or invalid"))?;
    let version = request_parts
        .next()
        .filter(|version| {
            version.starts_with("HTTP/")
                && version.len() >= 6
                && !version.bytes().any(|b| b.is_ascii_control())
        })
        .ok_or_else(|| TurboError::system("HTTP request version is missing or invalid"))?;
    if request_parts.next().is_some() {
        return Err(TurboError::system("invalid HTTP request line"));
    }
    // Keep the variable used in the validation above explicit: this parser is
    // deliberately only for HTTP requests, not arbitrary TLS payload bytes.
    let _ = version;

    let mut parsed = RequestHead {
        method: method.to_string(),
        path: target.split('?').next().unwrap_or(target).to_string(),
        host: None,
        upgrade: None,
        connection: None,
    };

    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| TurboError::system("malformed HTTP header"))?;
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("host") {
            append_header(&mut parsed.host, value);
        } else if name.eq_ignore_ascii_case("upgrade") {
            append_header(&mut parsed.upgrade, value);
        } else if name.eq_ignore_ascii_case("connection") {
            append_header(&mut parsed.connection, value);
        }
    }

    Ok(parsed)
}

/// Reads one HTTP request head with an overall deadline and an 8 KiB limit.
///
/// The returned prefix contains exactly the bytes consumed from the stream,
/// including the head terminator and any already-read bytes following it. The
/// WebSocket handshake replays this prefix instead of reading it twice.
pub async fn read_request_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: Duration,
) -> Result<(Vec<u8>, RequestHead)> {
    let read = async {
        let mut prefix = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];

        loop {
            if let Some(end) = request_head_end(&prefix) {
                let request = parse_request_head(&prefix[..end])?;
                return Ok((prefix, request));
            }
            if prefix.len() == MAX_REQUEST_HEAD_SIZE {
                return Err(TurboError::system(
                    "HTTP request head exceeds the 8 KiB limit",
                ));
            }

            let remaining = MAX_REQUEST_HEAD_SIZE - prefix.len();
            let read_len = remaining.min(chunk.len());
            let count = stream.read(&mut chunk[..read_len]).await?;
            if count == 0 {
                return Err(TurboError::system(
                    "connection closed before the HTTP request head was complete",
                ));
            }
            prefix.extend_from_slice(&chunk[..count]);
        }
    };

    tokio::time::timeout(timeout, read)
        .await
        .map_err(|_| TurboError::system("HTTP request-head read timed out"))?
}

/// Returns true when `content_type` is safe to interpolate into a response
/// header line: non-empty and free of CR, LF and every other control
/// character. Anything else could split the header block (or smuggle a
/// second header), so the renderer fails closed on it.
fn fallback_content_type_is_valid(content_type: &str) -> bool {
    !content_type.is_empty()
        && content_type
            .chars()
            .all(|character| !character.is_control())
}

/// Renders the configured fallback response without implementation metadata.
///
/// The status line and headers are byte-identical to the WebSocket adapter's
/// fallback (`transport::ws`, which cannot yet call this shared renderer):
/// `HTTP/1.1 <status> <reason>`, `Content-Type`, `Content-Length` and
/// `Connection: close`. The reason table is therefore the same fixed set; an
/// unmapped status is written with an empty reason phrase, exactly as there.
///
/// Fails closed (renders nothing) when the configured `content_type`
/// contains CR/LF or other control characters; the offending value is never
/// echoed into the error.
pub(crate) fn render_fallback(cfg: &FallbackConfig) -> Result<Vec<u8>> {
    if !fallback_content_type_is_valid(&cfg.content_type) {
        return Err(TurboError::system(
            "fallback content_type contains CR/LF or other control characters",
        ));
    }
    let reason = match cfg.status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "",
    };
    Ok(format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        cfg.status,
        reason,
        cfg.content_type,
        cfg.body.len(),
        cfg.body
    )
    .into_bytes())
}

/// Writes and flushes the configured HTTP fallback response to a stream.
///
/// There is deliberately no `Server` header, date, or software version. The
/// caller closes the stream after this returns, honouring `Connection: close`.
///
/// Fails closed: nothing is written when the configured `content_type`
/// contains CR/LF or other control characters.
///
/// The write and flush share one deadline of `timeout`: an unauthenticated
/// peer that stops reading (zero receive window) while a large configured
/// body is still queued cannot pin the connection task. On timeout an error
/// is returned and the caller drops (closes) the stream.
pub async fn serve_fallback<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    cfg: &FallbackConfig,
    timeout: Duration,
) -> Result<()> {
    let response = render_fallback(cfg)?;
    let write = async {
        stream.write_all(&response).await?;
        stream.flush().await
    };
    match tokio::time::timeout(timeout, write).await {
        Ok(result) => Ok(result?),
        Err(_) => Err(TurboError::system(format!(
            "fallback write timed out after {} ms",
            timeout.as_millis()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_fragmented_request_head_and_normalizes_fields() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            client
                .write_all(b"GET /ws?mode=tunnel HTTP/1.1\r\nHost: CDN.Example\r\n")
                .await
                .unwrap();
            client
                .write_all(b"Upgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\n\r\n")
                .await
                .unwrap();
        });

        let (prefix, head) = read_request_head(&mut server, Duration::from_secs(1))
            .await
            .unwrap();
        writer.await.unwrap();

        assert_eq!(head.method, "GET");
        assert_eq!(head.path, "/ws");
        assert_eq!(head.host.as_deref(), Some("CDN.Example"));
        assert_eq!(head.upgrade.as_deref(), Some("WebSocket"));
        assert_eq!(head.connection.as_deref(), Some("keep-alive, Upgrade"));
        assert!(prefix.ends_with(b"\r\n\r\n"));
    }

    #[tokio::test]
    async fn rejects_a_head_larger_than_eight_kibibytes() {
        let (mut client, mut server) = tokio::io::duplex(MAX_REQUEST_HEAD_SIZE * 2);
        let request = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\n\r\n",
            "x".repeat(MAX_REQUEST_HEAD_SIZE)
        );
        let writer = tokio::spawn(async move {
            client.write_all(request.as_bytes()).await.unwrap();
        });

        let result = read_request_head(&mut server, Duration::from_secs(1)).await;
        writer.await.unwrap();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn accepts_a_head_ending_exactly_at_the_limit() {
        let fixed = "GET / HTTP/1.1\r\nHost: \r\n\r\n".len();
        let host_len = MAX_REQUEST_HEAD_SIZE - fixed;
        let request = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", "x".repeat(host_len));
        assert_eq!(request.len(), MAX_REQUEST_HEAD_SIZE);

        let (mut client, mut server) = tokio::io::duplex(MAX_REQUEST_HEAD_SIZE);
        client.write_all(request.as_bytes()).await.unwrap();
        let (prefix, _) = read_request_head(&mut server, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(prefix.len(), MAX_REQUEST_HEAD_SIZE);
    }

    #[tokio::test]
    async fn request_head_read_has_an_overall_timeout() {
        let (_client, mut server) = tokio::io::duplex(1024);
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            read_request_head(&mut server, Duration::from_millis(20)),
        )
        .await
        .expect("request-head deadline must fire");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn fallback_response_has_exact_bytes_and_no_server_metadata() {
        let cfg = FallbackConfig {
            status: 404,
            content_type: "text/plain; charset=utf-8".to_string(),
            body: "nothing here".to_string(),
        };
        let expected = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 12\r\nConnection: close\r\n\r\nnothing here";
        assert_eq!(render_fallback(&cfg).unwrap(), expected);

        let (mut client, mut server) = tokio::io::duplex(4096);
        serve_fallback(&mut server, &cfg, Duration::from_secs(1))
            .await
            .unwrap();
        drop(server);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, expected);
        assert!(!response
            .windows(b"Server:".len())
            .any(|window| window == b"Server:"));
        assert!(!response
            .windows(b"Mirage".len())
            .any(|window| window == b"Mirage"));
        assert!(!response
            .windows(b"Turbo".len())
            .any(|window| window == b"Turbo"));
    }

    #[test]
    fn fallback_content_type_with_crlf_or_controls_is_rejected() {
        for bad in [
            "",
            "text/html\r\nInjected: value",
            "text/html\nInjected: value",
            "text/html\rInjected: value",
            "text/html\u{7}bell",
            "text/html\u{1b}[31mred",
            "text/html\u{7f}del",
            "text/\thtml",
        ] {
            assert!(
                !fallback_content_type_is_valid(bad),
                "{bad:?} must be rejected"
            );
            let cfg = FallbackConfig {
                status: 404,
                content_type: bad.to_string(),
                body: "nothing here".to_string(),
            };
            assert!(render_fallback(&cfg).is_err(), "{bad:?} must not render");
        }

        for good in ["text/html; charset=utf-8", "text/plain", "application/json"] {
            assert!(fallback_content_type_is_valid(good), "{good:?} must pass");
            let cfg = FallbackConfig {
                status: 200,
                content_type: good.to_string(),
                body: "ok".to_string(),
            };
            assert!(render_fallback(&cfg).is_ok());
        }
    }

    #[tokio::test]
    async fn serve_fallback_with_bad_content_type_writes_nothing() {
        let cfg = FallbackConfig {
            status: 404,
            content_type: "text/html\r\nInjected: value".to_string(),
            body: "nothing here".to_string(),
        };
        let (mut client, mut server) = tokio::io::duplex(4096);
        assert!(serve_fallback(&mut server, &cfg, Duration::from_secs(1))
            .await
            .is_err());
        drop(server);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(response.is_empty(), "fail closed: no bytes may be written");
    }

    #[test]
    fn http2_preface_is_classified_including_partial_prefixes() {
        for len in 0..H2_CONNECTION_PREFACE.len() {
            assert_eq!(
                classify_first_bytes(&H2_CONNECTION_PREFACE[..len]),
                FirstBytes::NeedMore,
                "partial preface of {len} bytes must request more data"
            );
        }
        assert_eq!(
            classify_first_bytes(H2_CONNECTION_PREFACE),
            FirstBytes::Http2
        );

        // Frames that follow the preface stay part of the HTTP/2 stream.
        let mut with_settings = H2_CONNECTION_PREFACE.to_vec();
        with_settings.extend_from_slice(&[0x00, 0x00, 0x00, 0x04, 0x00]);
        assert_eq!(classify_first_bytes(&with_settings), FirstBytes::Http2);

        // A preface that diverges is not HTTP/2.
        let mut diverged = H2_CONNECTION_PREFACE.to_vec();
        diverged[3] = b'X';
        assert_eq!(classify_first_bytes(&diverged), FirstBytes::Other);
    }

    #[test]
    fn every_known_http1_method_is_classified() {
        assert_eq!(
            classify_first_bytes(b""),
            FirstBytes::NeedMore,
            "no data yet"
        );

        for method in HTTP1_METHOD_PREFIXES {
            assert_eq!(
                classify_first_bytes(method),
                FirstBytes::Http1,
                "{:?} must be recognised as HTTP/1",
                std::str::from_utf8(method)
            );
            // Every strict prefix of the method token needs more data.
            for len in 0..method.len() {
                assert_eq!(
                    classify_first_bytes(&method[..len]),
                    FirstBytes::NeedMore,
                    "partial method {len} bytes must request more data"
                );
            }
            // A request target following the space is still HTTP/1.
            let mut request = method.to_vec();
            request.extend_from_slice(b"/ws HTTP/1.1\r\n");
            assert_eq!(classify_first_bytes(&request), FirstBytes::Http1);
        }
    }

    #[test]
    fn turbo_auth_frames_and_garbage_are_not_http() {
        // AuthStream framing starts with a big-endian u32 length; a realistic
        // frame is well below 16 MiB, so the first byte is 0x00.
        let auth_frame = [0x00, 0x00, 0x00, 0x2a, b'{', b'"'];
        assert_eq!(classify_first_bytes(&auth_frame), FirstBytes::Other);

        for garbage in [
            &b"XYZ"[..],
            &b"GEX"[..],
            &b"GETX"[..],
            &[0xff, 0x00, 0x00, 0x00][..],
            &b"\x16\x03\x01\x02\x00"[..],
        ] {
            assert_eq!(
                classify_first_bytes(garbage),
                FirstBytes::Other,
                "{garbage:02x?} must be treated as plain TCP"
            );
        }
    }

    #[tokio::test]
    async fn read_first_bytes_returns_the_complete_preface() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client
            .write_all(H2_CONNECTION_PREFACE)
            .await
            .expect("write preface");

        let prefix = read_first_bytes(&mut server, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(prefix, H2_CONNECTION_PREFACE);
    }

    #[tokio::test]
    async fn read_first_bytes_stops_as_soon_as_the_method_is_known() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client
            .write_all(b"GET /ws HTTP/1.1\r\nHost: cdn.example\r\n\r\n")
            .await
            .unwrap();

        let prefix = read_first_bytes(&mut server, Duration::from_secs(1))
            .await
            .unwrap();
        // The read may return more than the method token, but never less.
        assert!(prefix.starts_with(b"GET "));
        assert_eq!(classify_first_bytes(&prefix), FirstBytes::Http1);
    }

    #[tokio::test]
    async fn read_first_bytes_returns_partial_bytes_at_eof() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(b"PR").await.unwrap();
        drop(client);

        let prefix = read_first_bytes(&mut server, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(prefix, b"PR");
        assert_eq!(classify_first_bytes(&prefix), FirstBytes::NeedMore);
    }

    #[tokio::test]
    async fn read_first_bytes_has_an_overall_timeout() {
        let (_client, mut server) = tokio::io::duplex(1024);
        let started = tokio::time::Instant::now();
        let prefix = read_first_bytes(&mut server, Duration::from_millis(30))
            .await
            .expect("a silent peer is not an I/O error");
        assert!(prefix.is_empty());
        assert!(started.elapsed() >= Duration::from_millis(30));
    }

    /// F-01 regression: a peer that never reads (a full send buffer stands in
    /// for a zero TCP receive window) cannot pin the fallback write: it is cut
    /// off at the deadline with an error, and the caller then closes.
    #[tokio::test]
    async fn serve_fallback_cuts_off_a_peer_that_stops_reading() {
        let cfg = FallbackConfig {
            status: 200,
            content_type: "text/html".to_string(),
            body: "x".repeat(256 * 1024),
        };
        // 1 KiB of buffer and a client that never reads: the write stalls.
        let (_client, mut server) = tokio::io::duplex(1024);
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            serve_fallback(&mut server, &cfg, Duration::from_millis(200)),
        )
        .await
        .expect("serve_fallback must return on its own deadline");
        assert!(result.is_err(), "a stalled fallback write must fail");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(200),
            "cut off early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "cut off late: {elapsed:?}"
        );
    }
}

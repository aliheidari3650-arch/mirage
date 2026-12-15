//! Stage A WebSocket adapter loopback tests.
//!
//! Everything runs over `tokio::io::duplex` pairs — no server/client wiring
//! yet (that is Stage D). Each test either drives two [`WsStream`] adapters
//! against each other or pairs one adapter with a raw peer (tungstenite's
//! accept handshake, then raw frame bytes) so specific frames — Text, Ping,
//! Close, oversized declarations — can be injected by hand.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use turbo::config::FallbackConfig;
use turbo::constants::MAX_FRAME_SIZE;
use turbo::transport::framed::{FramedReader, FramedWriter};
use turbo::transport::ws::{self, WsServerError, WsStream};

const HOST: &str = "example.com";
const PATH: &str = "/ws";

/// Maximum request-head size the server side accepts (matches Stage D's
/// `MAX_REQUEST_HEAD_SIZE`).
const MAX_HEAD: usize = 8192;

/// Reads an HTTP request head from `stream` up to and including
/// `\r\n\r\n`, exactly like Stage D's `read_request_head` does.
async fn read_request_head(stream: &mut DuplexStream) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while head.len() < MAX_HEAD {
        stream
            .read_exact(&mut byte)
            .await
            .expect("read request head");
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return head;
        }
    }
    panic!("request head exceeds {MAX_HEAD} bytes without a terminator");
}

/// A connected pair of [`WsStream`]s over one duplex, handshaken with
/// `client_handshake` on one side and `server_handshake` (with a Stage-D-style
/// head read) on the other.
async fn ws_pair() -> (WsStream<DuplexStream>, JoinHandle<WsStream<DuplexStream>>) {
    let (client_io, mut server_io) = tokio::io::duplex(512 * 1024);
    let server = tokio::spawn(async move {
        let head = read_request_head(&mut server_io).await;
        ws::server_handshake(
            server_io,
            &head,
            PATH,
            Some(HOST),
            &FallbackConfig::default(),
        )
        .await
        .expect("server handshake should succeed")
    });
    let client = ws::client_handshake(client_io, HOST, PATH)
        .await
        .expect("client handshake should succeed");
    (client, server)
}

/// A [`WsStream`] client paired with a *raw* peer: tungstenite performs the
/// server handshake, then hands back the bare duplex so tests can send
/// (and read) hand-crafted frame bytes.
async fn raw_peer_pair() -> (WsStream<DuplexStream>, JoinHandle<DuplexStream>) {
    let (client_io, server_io) = tokio::io::duplex(512 * 1024);
    let server = tokio::spawn(async move {
        let peer = ws::tokio_tungstenite::accept_async_with_config(server_io, None)
            .await
            .expect("raw peer handshake");
        peer.into_inner()
    });
    let client = ws::client_handshake(client_io, HOST, PATH)
        .await
        .expect("client handshake should succeed");
    (client, server)
}

/// Reads until the adapter reports an error; a clean EOF instead is a failure.
async fn read_until_error(client: &mut WsStream<DuplexStream>) -> std::io::Error {
    let mut buf = [0u8; 4096];
    loop {
        match client.read(&mut buf).await {
            Ok(0) => panic!("stream ended without reporting the expected error"),
            Ok(_) => {}
            Err(err) => return err,
        }
    }
}

/// Adapter wrapper that delivers at most one byte per `poll_write`, forcing
/// the WsStream's write batching to assemble frames from tiny writes.
struct OneByteWriter<W>(W);
impl<W: AsyncWrite + Unpin> AsyncWrite for OneByteWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        Pin::new(&mut self.get_mut().0).poll_write(cx, &buf[..1])
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

/// Adapter wrapper that counts how often the wrapped reader's `poll_read`
/// runs, i.e. how many times the reader had to be polled to consume a
/// stream (each call after the first is a suspension point).
struct CountingReader<R> {
    inner: R,
    polls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl<R: AsyncRead + Unpin> AsyncRead for CountingReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        me.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

#[tokio::test]
async fn handshake_round_trip_over_duplex() {
    let (mut client, server) = ws_pair().await;
    let mut server = server.await.expect("server task");

    client
        .write_all(b"hello from client")
        .await
        .expect("client write");
    client.flush().await.expect("client flush");
    let mut buf = [0u8; 17];
    server.read_exact(&mut buf).await.expect("server read");
    assert_eq!(&buf, b"hello from client");

    server
        .write_all(b"hello from server")
        .await
        .expect("server write");
    server.flush().await.expect("server flush");
    let mut buf = [0u8; 17];
    client.read_exact(&mut buf).await.expect("client read");
    assert_eq!(&buf, b"hello from server");
}

#[tokio::test]
async fn framed_frame_split_across_one_byte_writes() {
    let (client, server) = ws_pair().await;
    let server = server.await.expect("server task");

    // A full 64 KiB framed packet (3-byte header + MAX_FRAME_SIZE payload)
    // dribbled into the adapter one byte at a time; the adapter must batch,
    // chunk to ≤64 KiB messages, and reassemble on the other side.
    let payload = vec![0x5A; MAX_FRAME_SIZE];
    let mut writer = FramedWriter::new(OneByteWriter(client));
    writer.send_packet(&payload).await.expect("send packet");

    let mut reader = FramedReader::new(server);
    let got = reader.recv_packet().await.expect("recv packet");
    assert_eq!(got.len(), payload.len(), "packet length preserved");
    assert_eq!(&got[..], &payload[..], "packet payload preserved");
}

#[tokio::test]
async fn wrong_path_server_handshake_sends_fallback() {
    let (mut probe_io, server_io) = tokio::io::duplex(8192);
    let request = format!(
        "GET /wrong HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );

    let result = ws::server_handshake(
        server_io,
        request.as_bytes(),
        PATH,
        Some(HOST),
        &FallbackConfig::default(),
    )
    .await;
    let err = match result {
        Err(err) => err,
        Ok(_) => panic!("a mismatching path must not complete the handshake"),
    };
    assert!(
        matches!(err, WsServerError::FallbackSent),
        "expected FallbackSent, got: {err:?}"
    );

    // The fallback response arrives on the wire….
    let mut response = Vec::new();
    probe_io
        .read_to_end(&mut response)
        .await
        .expect("read fallback response");
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "response: {text}");
    let body = FallbackConfig::default().body;
    assert!(
        text.contains(&format!("Content-Length: {}\r\n", body.len())),
        "response: {text}"
    );
    assert!(
        text.ends_with(&format!("\r\n\r\n{body}")),
        "response: {text}"
    );

    // …and must not reveal Turbo or Mirage in any way.
    let lower = text.to_lowercase();
    assert!(
        !lower.contains("turbo") && !lower.contains("mirage"),
        "fallback reveals product name: {text}"
    );
    assert!(
        !lower.contains("server:"),
        "fallback carries a Server header: {text}"
    );
    assert!(
        !text.contains(env!("CARGO_PKG_VERSION")),
        "fallback carries a version string: {text}"
    );
}

#[tokio::test]
async fn three_concurrent_streams_interleaved() {
    let mut tasks = Vec::new();
    for id in 0u8..3 {
        let (mut client, server) = ws_pair().await;
        tasks.push(tokio::spawn(async move {
            let mut server = server.await.expect("server task");
            for seq in 0u32..64 {
                let mut message = vec![id; 512];
                message.extend_from_slice(&seq.to_le_bytes());

                client.write_all(&message).await.expect("client write");
                client.flush().await.expect("client flush");
                let mut received = vec![0u8; message.len()];
                server.read_exact(&mut received).await.expect("server read");
                assert_eq!(
                    received, message,
                    "connection {id} seq {seq} corrupted in flight"
                );

                server.write_all(&received).await.expect("server write");
                server.flush().await.expect("server flush");
                let mut echoed = vec![0u8; message.len()];
                client.read_exact(&mut echoed).await.expect("client read");
                assert_eq!(
                    echoed, message,
                    "connection {id} seq {seq} corrupted on echo"
                );
            }
        }));
    }
    for task in tasks {
        task.await.expect("stream task");
    }
}

#[tokio::test]
async fn frame_cipher_traffic_over_ws() {
    use turbo::transport::crypto::{derive_connection_keys, FrameCipher};

    // Fixed test nonces (Stage A correction: `crypto::derive_key_pair` no
    // longer exists — `derive_connection_keys` is the current API).
    let client_nonce = [0x0a_u8; 16];
    let server_nonce = [0x0b_u8; 16];
    let (c2s, s2c) = derive_connection_keys("ws-loopback-test-key", &client_nonce, &server_nonce);

    let (client, server) = ws_pair().await;
    let server = server.await.expect("server task");

    // Split halves also prove the adapter survives `tokio::io::split`.
    let (client_r, client_w) = tokio::io::split(client);
    let (server_r, server_w) = tokio::io::split(server);

    let mut client_writer = FramedWriter::new(client_w);
    client_writer.set_cipher(FrameCipher::new(&c2s));
    let mut server_reader = FramedReader::new(server_r);
    server_reader.set_cipher(FrameCipher::new(&c2s));

    let mut server_writer = FramedWriter::new(server_w);
    server_writer.set_cipher(FrameCipher::new(&s2c));
    let mut client_reader = FramedReader::new(client_r);
    client_reader.set_cipher(FrameCipher::new(&s2c));

    for seq in 0u32..8 {
        let uplink = format!("uplink-{seq}").into_bytes();
        client_writer.send_packet(&uplink).await.expect("uplink");
        let got = server_reader.recv_packet().await.expect("uplink recv");
        assert_eq!(&got[..], &uplink[..], "uplink {seq} decrypted correctly");

        let downlink = format!("downlink-{seq}").into_bytes();
        server_writer
            .send_packet(&downlink)
            .await
            .expect("downlink");
        let got = client_reader.recv_packet().await.expect("downlink recv");
        assert_eq!(
            &got[..],
            &downlink[..],
            "downlink {seq} decrypted correctly"
        );
    }
}

#[tokio::test]
async fn text_frame_is_rejected_as_invalid_data() {
    let (mut client, raw) = raw_peer_pair().await;
    let mut raw = raw.await.expect("raw peer");

    // Server-role frames are unmasked: a Text frame with payload "hello".
    raw.write_all(&[0x81, 0x05, b'h', b'e', b'l', b'l', b'o'])
        .await
        .expect("send text frame");
    raw.flush().await.expect("flush");

    let err = read_until_error(&mut client).await;
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::InvalidData,
        "a Text frame must surface as InvalidData, got: {err}"
    );
}

#[tokio::test]
async fn oversized_frame_is_rejected_without_waiting_for_payload() {
    let (mut client, raw) = raw_peer_pair().await;
    let mut raw = raw.await.expect("raw peer");

    // Binary frame declaring a 4 GiB payload (127 marker + 8-byte length);
    // only the 10-byte header is ever sent, so rejection from the header
    // alone proves no payload-sized allocation is attempted.
    raw.write_all(&[0x82, 0x7F, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00])
        .await
        .expect("send oversized frame header");
    raw.flush().await.expect("flush");

    let err = read_until_error(&mut client).await;
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::InvalidData,
        "oversized frame must be rejected, got: {err}"
    );
}

#[tokio::test]
async fn one_mib_plus_message_is_rejected_without_unbounded_allocation() {
    let (mut client, raw) = raw_peer_pair().await;
    let raw = raw.await.expect("raw peer");

    // 17 × 65535 bytes = 1,114,095 > 1 MiB while every frame stays within
    // the 64 KiB frame limit: only the first 16 frames (1,048,560 bytes)
    // are legal, so the adapter must reject the 17th — after buffering a
    // bounded ~1 MiB, never the whole message-in-progress unbounded.
    const FRAMES: usize = 17;
    const FRAME_PAYLOAD: usize = MAX_FRAME_SIZE;

    let sender = tokio::spawn(async move {
        let mut raw = raw;
        for i in 0..FRAMES {
            let opcode = if i == 0 {
                0x02 // binary, not final
            } else if i == FRAMES - 1 {
                0x80 // continuation, final
            } else {
                0x00 // continuation
            };
            let mut frame = Vec::with_capacity(4 + FRAME_PAYLOAD);
            frame.push(opcode);
            frame.push(0x7E); // 16-bit payload length follows
            frame.extend_from_slice(&(FRAME_PAYLOAD as u16).to_be_bytes());
            frame.extend(std::iter::repeat(i as u8).take(FRAME_PAYLOAD));
            raw.write_all(&frame).await.expect("send frame");
        }
        raw.flush().await.expect("flush");
    });

    let err = read_until_error(&mut client).await;
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::InvalidData,
        "message over 1 MiB must be rejected, got: {err}"
    );
    sender.await.expect("sender task");
}

#[tokio::test]
async fn ping_is_answered_by_automatic_pong_driven_by_poll_read() {
    let (client, raw) = raw_peer_pair().await;
    let mut raw = raw.await.expect("raw peer");

    // A pending read is what drives the adapter — and therefore tungstenite's
    // queued pong. The peer sends nothing else to keep things moving, so the
    // pong can only come out because `poll_read` flushes it.
    let reader = tokio::spawn(async move {
        let mut client = client;
        let mut buf = [0u8; 16];
        let n = client.read(&mut buf).await.expect("read after pong");
        buf[..n].to_vec()
    });

    raw.write_all(&[0x89, 0x03, b'a', b'b', b'c'])
        .await
        .expect("send ping");
    raw.flush().await.expect("flush");

    let mut header = [0u8; 2];
    raw.read_exact(&mut header).await.expect("pong header");
    assert_eq!(header[0], 0x8A, "expected a pong opcode");
    assert_eq!(
        header[1],
        0x80 | 3,
        "client frames are masked and the pong payload is 3 bytes"
    );
    let mut mask = [0u8; 4];
    raw.read_exact(&mut mask).await.expect("pong mask");
    let mut payload = [0u8; 3];
    raw.read_exact(&mut payload).await.expect("pong payload");
    let unmasked: Vec<u8> = payload
        .iter()
        .enumerate()
        .map(|(i, &byte)| byte ^ mask[i % 4])
        .collect();
    assert_eq!(&unmasked, b"abc", "pong must echo the ping payload");

    // The adapter keeps working afterwards.
    raw.write_all(&[0x82, 0x02, 0xAA, 0xBB])
        .await
        .expect("send data");
    raw.flush().await.expect("flush");
    let data = reader.await.expect("reader task");
    assert_eq!(&data[..], &[0xAA, 0xBB]);
}

#[tokio::test]
async fn close_handshake_completes() {
    // (a) The peer initiates the close: the adapter must acknowledge it on
    // the wire and then report EOF to its reader.
    let (mut client, raw) = raw_peer_pair().await;
    let mut raw = raw.await.expect("raw peer");

    // Close frame with code 1000 (normal closure).
    raw.write_all(&[0x88, 0x02, 0x03, 0xE8])
        .await
        .expect("send close");
    raw.flush().await.expect("flush");

    let mut buf = [0u8; 16];
    let n = client.read(&mut buf).await.expect("read after peer close");
    assert_eq!(n, 0, "the adapter must report EOF after the close reply");

    let mut header = [0u8; 2];
    raw.read_exact(&mut header)
        .await
        .expect("close reply header");
    assert_eq!(header[0], 0x88, "expected a close frame in reply");
    assert_eq!(
        header[1],
        0x80 | 2,
        "masked close frame carrying the 2-byte close code"
    );
    let mut mask = [0u8; 4];
    raw.read_exact(&mut mask).await.expect("close reply mask");
    let mut payload = [0u8; 2];
    raw.read_exact(&mut payload)
        .await
        .expect("close reply payload");
    let code = u16::from_be_bytes([payload[0] ^ mask[0], payload[1] ^ mask[1]]);
    assert_eq!(code, 1000, "the reply must echo the peer's close code");

    // (b) The adapter initiates the close via `shutdown`.
    let (mut client, raw) = raw_peer_pair().await;
    let mut raw = raw.await.expect("raw peer");

    client
        .shutdown()
        .await
        .expect("shutdown sends the close frame");

    let mut header = [0u8; 2];
    raw.read_exact(&mut header).await.expect("close header");
    assert_eq!(header[0], 0x88, "shutdown must send a close frame");
    assert_eq!(header[1] & 0x80, 0x80, "client frames are masked");
    let len = usize::from(header[1] & 0x7F);
    let mut mask = [0u8; 4];
    raw.read_exact(&mut mask).await.expect("close mask");
    if len > 0 {
        let mut payload = vec![0u8; len];
        raw.read_exact(&mut payload).await.expect("close payload");
    }

    let mut buf = [0u8; 16];
    let n = client.read(&mut buf).await.expect("read after shutdown");
    assert_eq!(n, 0, "the adapter must report EOF after its own shutdown");
}

/// A peer flooding control and empty frames must not monopolise a runtime
/// worker (sec B1): `poll_read` yields after a bounded number of non-data
/// frames per poll, so a second task keeps running while the flood is being
/// chewed through — proven both by observing the reader mid-flood and by the
/// bounded rate of its suspensions — and the data frame behind the flood is
/// still delivered.
#[tokio::test] // default current_thread runtime
async fn control_frame_flood_yields_and_does_not_starve_other_tasks() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let (client, raw) = raw_peer_pair().await;
    let mut raw = raw.await.expect("raw peer");

    // 4000 tiny non-data frames (empty pings, pongs and binary frames),
    // then the data frame the reader must deliver. Buffered before either
    // task starts, so the reader's very first poll finds the whole flood.
    const FLOOD_FRAMES: usize = 4000;
    let mut flood = Vec::new();
    for i in 0..FLOOD_FRAMES {
        match i % 4 {
            0 => flood.extend_from_slice(&[0x89, 0x00]), // empty ping
            1 => flood.extend_from_slice(&[0x8A, 0x00]), // empty pong
            _ => flood.extend_from_slice(&[0x82, 0x00]), // empty binary
        }
    }
    flood.extend_from_slice(&[0x82, 0x02, 0xAA, 0xBB]); // data after the flood
    raw.write_all(&flood).await.expect("write flood");
    raw.flush().await.expect("flush flood");

    let reader_started = Arc::new(AtomicBool::new(false));
    let started = Arc::clone(&reader_started);
    let reader_done = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&reader_done);
    let poll_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = CountingReader {
        inner: client,
        polls: Arc::clone(&poll_calls),
    };

    // Spawned first: it must chew through the whole flood — yielding every
    // `MAX_NON_DATA_FRAMES_PER_POLL` frames instead of spinning — and still
    // deliver the trailing data frame.
    let reader = tokio::spawn(async move {
        let mut client = counted;
        // Set in the same synchronous block as the read below: another task
        // observing `started && !reader_done` therefore means the read
        // suspended while the flood was still being consumed.
        started.store(true, Ordering::SeqCst);
        let mut buf = [0u8; 16];
        let n = client.read(&mut buf).await.expect("read after flood");
        flag.store(true, Ordering::SeqCst);
        buf[..n].to_vec()
    });

    // A second task that must get CPU while the flood is being chewed
    // through: it sees the reader mid-flight (started, but not finished),
    // proving the flood does not monopolise this runtime's only thread.
    let progress = tokio::spawn(async move {
        let mut saw_reader_working = false;
        for _ in 0..100_000 {
            if reader_done.load(Ordering::SeqCst) {
                break;
            }
            if reader_started.load(Ordering::SeqCst) {
                saw_reader_working = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            saw_reader_working,
            "another task never got CPU while the flood was being consumed (starvation)"
        );
    });

    progress
        .await
        .expect("progress task must run during the flood");

    let data = reader.await.expect("reader task");
    assert_eq!(
        &data[..],
        &[0xAA, 0xBB],
        "data after the flood must still be delivered"
    );

    // The reader must have suspended at a *bounded* rate while chewing the
    // flood: at least one `poll_read` return per 64 flood frames (the
    // budget is 32 non-data frames per poll, so ~125 polls are expected).
    // An unbounded loop only suspends a handful of times — tokio's
    // cooperative budget is the only thing that yields it — which this
    // threshold rejects.
    let polls = poll_calls.load(Ordering::SeqCst);
    assert!(
        polls * 64 >= FLOOD_FRAMES,
        "poll_read must yield at least once per 64 flood frames; \
         it took {polls} polls to consume {FLOOD_FRAMES} frames"
    );
}

/// Both handshakes must fail within their timeout when the peer stalls
/// (sec B2): a client whose peer never answers the upgrade, and a server
/// writing a large fallback body to a prober that stops reading.
#[tokio::test]
async fn stalled_peer_fails_handshakes_within_timeout() {
    // Client: the peer accepts the bytes but never completes the upgrade.
    let (client_io, _silent_peer) = tokio::io::duplex(8192);
    let started = Instant::now();
    let err = ws::client_handshake_with_timeout(client_io, HOST, PATH, Duration::from_millis(100))
        .await
        .expect_err("a silent peer must not complete the handshake");
    assert!(
        err.to_string().contains("timed out"),
        "unexpected error: {err}"
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "client handshake must fail within the timeout, took {elapsed:?}"
    );

    // Server: a prober stops reading while an operator-sized fallback body
    // is being written (the stall the security review called out).
    let (prober, server_io) = tokio::io::duplex(16 * 1024);
    let fb = FallbackConfig {
        status: 200,
        content_type: "text/html; charset=utf-8".to_string(),
        body: "x".repeat(4 * 1024 * 1024),
    };
    let request = format!(
        "GET /wrong HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    let started = Instant::now();
    let err = ws::server_handshake_with_timeout(
        server_io,
        request.as_bytes(),
        PATH,
        Some(HOST),
        &fb,
        Duration::from_millis(100),
    )
    .await
    .expect_err("a prober that stops reading must not stall the handshake");
    assert!(
        matches!(err, WsServerError::Rejected(_)),
        "unexpected error: {err:?}"
    );
    assert!(
        err.to_string().contains("timed out"),
        "unexpected error: {err}"
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "server handshake must fail within the timeout, took {elapsed:?}"
    );
    drop(prober);
}

/// A head that passes our validator but is rejected by tungstenite (here:
/// missing `Sec-WebSocket-Key`) must still receive the fallback response —
/// not a silent close and not a tungstenite error page.
#[tokio::test]
async fn ws_shaped_head_rejected_by_tungstenite_still_gets_fallback() {
    let (mut prober, server_io) = tokio::io::duplex(8192);
    let request = format!(
        "GET {PATH} HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );

    let result = ws::server_handshake(
        server_io,
        request.as_bytes(),
        PATH,
        Some(HOST),
        &FallbackConfig::default(),
    )
    .await;
    let err = match result {
        Err(err) => err,
        Ok(_) => panic!("tungstenite must reject a request without Sec-WebSocket-Key"),
    };
    assert!(
        matches!(err, WsServerError::FallbackSent),
        "expected the fallback response, got: {err:?}"
    );

    let mut response = Vec::new();
    prober
        .read_to_end(&mut response)
        .await
        .expect("read fallback response");
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "response: {text}");
    assert!(
        text.ends_with(&format!("\r\n\r\n{}", FallbackConfig::default().body)),
        "response: {text}"
    );
    let lower = text.to_lowercase();
    assert!(
        !lower.contains("turbo") && !lower.contains("mirage"),
        "fallback reveals product name: {text}"
    );
    assert!(
        !lower.contains("server:"),
        "fallback carries a Server header: {text}"
    );
}

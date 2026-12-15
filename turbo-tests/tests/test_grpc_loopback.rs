//! Loopback tests for the pure-`h2` gRPC transport adapter.
//!
//! All tests operate on in-memory `tokio::io::duplex` streams; no TLS, sockets
//! or server/client configuration wiring is involved.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::timeout;
use turbo::transport::framed::{FramedReader, FramedWriter};
use turbo::transport::grpc::{
    client_handshake, client_handshake_with_timeout, server_handshake,
    server_handshake_with_timeout, GrpcServerError, GrpcStream,
};

const PATH: &str = "/mirage.MirageTunnel/Stream";
const GRPC_HEADER_LEN: usize = 5;
const MAX_OUTGOING_MESSAGE_PAYLOAD: usize = 32 * 1024;
const ONE_MEBIBYTE: usize = 1024 * 1024;

fn raw_grpc_request(path: &str, content_type: &str) -> http::Request<()> {
    http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://example.com{path}"))
        .header(http::header::CONTENT_TYPE, content_type)
        .body(())
        .expect("build raw request")
}

async fn wait_until_dropped(dropped: &Arc<AtomicBool>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !dropped.load(Ordering::SeqCst) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        dropped.load(Ordering::SeqCst),
        "underlying stream was not dropped; connection task may still be running"
    );
}

async fn handshake_pair(
    duplex_buffer: usize,
) -> (GrpcStream<DuplexStream>, GrpcStream<DuplexStream>) {
    let (client_io, server_io) = tokio::io::duplex(duplex_buffer);
    let server_task = tokio::spawn(async move {
        server_handshake::<DuplexStream>(server_io, PATH, 404)
            .await
            .expect("server handshake should succeed")
    });
    let client = client_handshake::<DuplexStream>(client_io, "example.com", PATH)
        .await
        .expect("client handshake should succeed");
    let server = timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server handshake timed out")
        .expect("server handshake task panicked");
    (client, server)
}

#[tokio::test]
async fn handshake_and_framed_roundtrip() {
    let (client, server) = handshake_pair(64 * 1024).await;

    let (client_read, client_write) = tokio::io::split(client);
    let (server_read, server_write) = tokio::io::split(server);
    let mut client_writer = FramedWriter::new(client_write);
    let mut client_reader = FramedReader::new(client_read);
    let mut server_writer = FramedWriter::new(server_write);
    let mut server_reader = FramedReader::new(server_read);

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let packet = server_reader
            .recv_packet()
            .await
            .expect("server should receive a framed packet");
        assert_eq!(&packet[..], b"hello from client");
        server_writer
            .send_packet(b"hello from server")
            .await
            .expect("server should send a framed packet");
        // Keep the server adapter alive until the client has read the reply:
        // dropping a GrpcStream aborts its connection task.
        let _ = done_rx.await;
    });

    client_writer
        .send_packet(b"hello from client")
        .await
        .expect("client should send a framed packet");
    let packet = client_reader
        .recv_packet()
        .await
        .expect("client should receive a framed packet");
    assert_eq!(&packet[..], b"hello from server");

    done_tx.send(()).expect("signal server done");
    timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server task timed out")
        .expect("server task panicked");
}

#[tokio::test]
async fn sixty_four_kib_payload_across_data_frames_and_one_byte_writes() {
    let (mut client, mut server) = handshake_pair(8 * 1024).await;
    let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();

    let reader_task = tokio::spawn(async move {
        let mut got = vec![0u8; expected.len()];
        server
            .read_exact(&mut got)
            .await
            .expect("server should read the full payload");
        assert_eq!(got, expected);
    });

    for byte in &payload {
        client
            .write_all(std::slice::from_ref(byte))
            .await
            .expect("one-byte write should succeed");
    }
    client.flush().await.expect("client flush should succeed");

    timeout(Duration::from_secs(10), reader_task)
        .await
        .expect("reader task timed out")
        .expect("reader task panicked");
}

async fn raw_request_rejected(
    path: &str,
    content_type: &str,
    fb_status: u16,
) -> (
    std::result::Result<GrpcStream<DuplexStream>, GrpcServerError>,
    http::StatusCode,
    http::HeaderMap,
    Bytes,
) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_task =
        tokio::spawn(
            async move { server_handshake::<DuplexStream>(server_io, PATH, fb_status).await },
        );

    let (send_request, conn) = h2::client::handshake(client_io)
        .await
        .expect("raw h2 client handshake");
    let conn_task = tokio::spawn(conn);

    let mut ready = send_request.ready().await.expect("send request ready");
    let request = raw_grpc_request(path, content_type);
    let (response_future, send_stream) = ready
        .send_request(request, false)
        .expect("send raw request");

    let response = timeout(Duration::from_secs(5), response_future)
        .await
        .expect("response timed out")
        .expect("response error");
    let status = response.status();
    let headers = response.headers().clone();
    let mut body = response.into_body();
    let mut data = Vec::new();
    loop {
        match timeout(Duration::from_secs(5), body.data())
            .await
            .expect("response body timed out")
        {
            Some(Ok(chunk)) => {
                let _ = body.flow_control().release_capacity(chunk.len());
                data.extend_from_slice(&chunk);
            }
            Some(Err(err)) => panic!("response body error: {err}"),
            None => break,
        }
    }

    drop(send_stream);
    conn_task.abort();
    let _ = conn_task.await;

    let server_result = timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server task timed out")
        .expect("server task panicked");
    (server_result, status, headers, Bytes::from(data))
}

#[tokio::test]
async fn wrong_path_and_content_type_return_404_without_revealing_turbo() {
    let cases = [("/wrong/path", "application/grpc"), (PATH, "text/plain")];

    for (path, content_type) in cases {
        let (server_result, status, headers, body) =
            raw_request_rejected(path, content_type, 404).await;

        assert_eq!(status, http::StatusCode::NOT_FOUND);
        assert_eq!(
            headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("text/plain")
        );
        assert!(
            headers.get("server").is_none(),
            "fallback response must not include a Server header"
        );
        for value in headers.values() {
            let text = value.to_str().unwrap_or("").to_ascii_lowercase();
            assert!(
                !text.contains("turbo") && !text.contains("mirage"),
                "fallback response headers must not reveal product name: {text}"
            );
        }
        let body_text = String::from_utf8_lossy(&body).to_ascii_lowercase();
        assert!(
            !body_text.contains("turbo") && !body_text.contains("mirage"),
            "fallback response body must not reveal product name: {body_text}"
        );

        match server_result {
            Err(GrpcServerError::Rejected(_)) => {}
            Ok(_) => panic!("mismatching gRPC request should be rejected"),
        }
    }
}

#[tokio::test]
async fn three_concurrent_grpc_streams_are_isolated() {
    let mut tasks = Vec::new();
    for id in 0u8..3 {
        tasks.push(tokio::spawn(async move {
            let (mut client, mut server) = handshake_pair(64 * 1024).await;
            let length = 4096 + usize::from(id) * 1024;
            let message = vec![id.wrapping_add(1); length];
            let expected = message.clone();
            let reply = id.wrapping_add(10);

            let (done_tx, done_rx) = oneshot::channel::<()>();
            let server_task = tokio::spawn(async move {
                let mut received = vec![0u8; expected.len()];
                server
                    .read_exact(&mut received)
                    .await
                    .expect("server should read its stream payload");
                assert_eq!(received, expected);
                server
                    .write_all(&[reply; 64])
                    .await
                    .expect("server should write reply");
                server.flush().await.expect("server flush");
                let _ = done_rx.await;
            });

            client
                .write_all(&message)
                .await
                .expect("client should write payload");
            client.flush().await.expect("client flush");

            let mut ack = [0u8; 64];
            client
                .read_exact(&mut ack)
                .await
                .expect("client should read reply");
            assert!(ack.iter().all(|&byte| byte == reply));

            done_tx.send(()).expect("signal server done");
            server_task.await.expect("server task panicked");
        }));
    }

    for task in tasks {
        timeout(Duration::from_secs(10), task)
            .await
            .expect("concurrent stream task timed out")
            .expect("concurrent stream task panicked");
    }
}

#[tokio::test]
async fn shutdown_half_close_keeps_read_side_usable() {
    let (mut client, mut server) = handshake_pair(64 * 1024).await;

    client
        .write_all(b"request")
        .await
        .expect("client write request");
    client.flush().await.expect("client flush request");
    client.shutdown().await.expect("client shutdown");

    let mut request = [0u8; 7];
    server
        .read_exact(&mut request)
        .await
        .expect("server reads request after client half-close");
    assert_eq!(&request, b"request");

    server
        .write_all(b"response")
        .await
        .expect("server writes response");
    server.flush().await.expect("server flush response");

    let mut response = [0u8; 8];
    timeout(Duration::from_secs(5), client.read_exact(&mut response))
        .await
        .expect("client read timed out")
        .expect("client should still read after shutting down its write side");
    assert_eq!(&response, b"response");

    server.shutdown().await.expect("server shutdown");
    let mut eof = [0u8; 1];
    let read = timeout(Duration::from_secs(5), client.read(&mut eof))
        .await
        .expect("client EOF timed out")
        .expect("client should observe clean EOF");
    assert_eq!(read, 0);
}

async fn send_malformed_frame_and_read_error(header: [u8; GRPC_HEADER_LEN]) -> io::Result<usize> {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let mut stream = server_handshake::<DuplexStream>(server_io, PATH, 404)
            .await
            .expect("server handshake should succeed");
        let mut buf = [0u8; 32];
        stream.read(&mut buf).await
    });

    let (send_request, conn) = h2::client::handshake(client_io)
        .await
        .expect("raw h2 client handshake");
    let conn_task = tokio::spawn(conn);

    let mut ready = send_request.ready().await.expect("send request ready");
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://example.com{PATH}"))
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .body(())
        .expect("build raw request");
    let (response_future, mut send_stream) = ready
        .send_request(request, false)
        .expect("send raw request");
    let response = timeout(Duration::from_secs(5), response_future)
        .await
        .expect("response timed out")
        .expect("response error");
    assert_eq!(response.status(), http::StatusCode::OK);

    // Send only the gRPC prefix and immediately end the stream: a peer that
    // trusts the advertised length would allocate it (or wait for payload).
    send_stream
        .send_data(Bytes::copy_from_slice(&header), true)
        .expect("send malformed gRPC prefix");

    let read_result = timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server read timed out")
        .expect("server task panicked");

    drop(send_stream);
    conn_task.abort();
    let _ = conn_task.await;
    read_result
}

#[tokio::test]
async fn oversized_and_compressed_frames_rejected_without_payload() {
    let headers = [
        [0u8, 0x00, 0x10, 0x00, 0x01], // 1 MiB + 1
        [0u8, 0xff, 0xff, 0xff, 0xff], // u32::MAX
        [1u8, 0x00, 0x00, 0x00, 0x00], // compressed=1
    ];

    for header in headers {
        let err = timeout(
            Duration::from_secs(5),
            send_malformed_frame_and_read_error(header),
        )
        .await
        .expect("malformed frame test timed out")
        .expect_err("malformed gRPC frame must be rejected");
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidData,
            "unexpected error for header {header:?}: {err}"
        );
    }
}

#[tokio::test]
async fn stalled_reader_bounds_writer_and_respects_flow_control() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (drain_tx, drain_rx) = oneshot::channel::<()>();
    let payload_len: usize = 512 * 1024;
    let messages = payload_len.div_ceil(MAX_OUTGOING_MESSAGE_PAYLOAD);
    let expected_wire_len = payload_len + GRPC_HEADER_LEN * messages;

    let server_task = tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        builder
            .initial_window_size(64 * 1024)
            .initial_connection_window_size(64 * 1024)
            .max_frame_size(16 * 1024)
            .max_header_list_size(16 * 1024);
        let mut conn = builder
            .handshake::<_, Bytes>(server_io)
            .await
            .expect("raw server h2 handshake");
        let (request, mut respond) = timeout(Duration::from_secs(5), conn.accept())
            .await
            .expect("accept timed out")
            .expect("accept error")
            .expect("expected a request");
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .expect("build raw response");
        let _send = respond
            .send_response(response, false)
            .expect("send raw response");
        let mut recv = request.into_body();

        let conn_task =
            tokio::spawn(async move { std::future::poll_fn(|cx| conn.poll_closed(cx)).await });

        let _ = drain_rx.await;
        let mut wire_len = 0usize;
        while wire_len < expected_wire_len {
            match timeout(Duration::from_secs(5), recv.data())
                .await
                .expect("drain timed out")
            {
                Some(Ok(chunk)) => {
                    wire_len += chunk.len();
                    recv.flow_control()
                        .release_capacity(chunk.len())
                        .expect("release receive capacity");
                }
                Some(Err(err)) => panic!("raw server drain error: {err}"),
                None => break,
            }
        }

        conn_task.abort();
        let _ = conn_task.await;
        wire_len
    });

    let mut writer = timeout(
        Duration::from_secs(5),
        client_handshake::<DuplexStream>(client_io, "example.com", PATH),
    )
    .await
    .expect("client handshake timed out")
    .expect("client handshake failed");
    let payload = vec![0x5Au8; payload_len];
    let (done_tx, mut done_rx) = oneshot::channel();
    let writer_task = tokio::spawn(async move {
        writer
            .write_all(&payload)
            .await
            .expect("writer write_all should complete once drained");
        writer.flush().await.expect("writer flush");
        let _ = done_tx.send(writer);
    });

    tokio::time::sleep(Duration::from_millis(250)).await;
    match done_rx.try_recv() {
        Err(oneshot::error::TryRecvError::Empty) => {}
        Err(oneshot::error::TryRecvError::Closed) => {
            panic!("writer task ended while the reader was stalled")
        }
        Ok(_) => panic!("writer must block under HTTP/2 flow control when the reader stalls"),
    }

    drain_tx.send(()).expect("signal raw server to drain");
    let writer = timeout(Duration::from_secs(10), &mut done_rx)
        .await
        .expect("writer did not resume after the reader drained")
        .expect("writer completion channel closed");
    let wire_len = timeout(Duration::from_secs(10), server_task)
        .await
        .expect("server drain timed out")
        .expect("server task panicked");

    assert_eq!(wire_len, expected_wire_len);
    writer_task.await.expect("writer task panicked");
    drop(writer);
}

/// Forwards HTTP/2 frames from a server to a client while rewriting the
/// server's `SETTINGS_MAX_CONCURRENT_STREAMS` value to 100, modelling a peer
/// that ignores the server's advertised stream limit.
async fn rewrite_server_stream_limit<R, W>(mut from: R, mut to: W)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let mut header = [0u8; 9];
        if from.read_exact(&mut header).await.is_err() {
            break;
        }
        let len = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
        let frame_type = header[3];
        let flags = header[4];
        let mut payload = vec![0u8; len];
        if from.read_exact(&mut payload).await.is_err() {
            break;
        }
        // SETTINGS frame (0x4) without ACK flag: rewrite entry 0x3.
        if frame_type == 0x4 && (flags & 0x1) == 0 && len % 6 == 0 {
            for entry in payload.chunks_exact_mut(6) {
                if u16::from_be_bytes([entry[0], entry[1]]) == 0x3 {
                    entry[2..6].copy_from_slice(&100u32.to_be_bytes());
                }
            }
        }
        if to.write_all(&header).await.is_err() {
            break;
        }
        if to.write_all(&payload).await.is_err() {
            break;
        }
        if to.flush().await.is_err() {
            break;
        }
    }
}

#[tokio::test]
async fn server_refuses_second_stream_on_same_connection() {
    let (client_io, proxy_client) = tokio::io::duplex(64 * 1024);
    let (proxy_server, server_io) = tokio::io::duplex(64 * 1024);
    let (pc_read, pc_write) = tokio::io::split(proxy_client);
    let (ps_read, ps_write) = tokio::io::split(proxy_server);
    let proxy_c2s = tokio::spawn(async move {
        let mut from = pc_read;
        let mut to = ps_write;
        let _ = tokio::io::copy(&mut from, &mut to).await;
        let _ = to.shutdown().await;
    });
    let proxy_s2c = tokio::spawn(rewrite_server_stream_limit(ps_read, pc_write));

    let (release_tx, release_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let stream = server_handshake::<DuplexStream>(server_io, PATH, 404)
            .await
            .expect("first gRPC stream should be accepted");
        let _ = release_rx.await;
        drop(stream);
    });

    let (send_request, conn) = h2::client::handshake(client_io)
        .await
        .expect("raw h2 client handshake");
    let conn_task = tokio::spawn(conn);

    let mut send_request = send_request.ready().await.expect("first stream ready");
    let (response1, _send1) = send_request
        .send_request(raw_grpc_request(PATH, "application/grpc"), false)
        .expect("open first stream");
    let response1 = timeout(Duration::from_secs(5), response1)
        .await
        .expect("first response timed out")
        .expect("first response should succeed");
    assert_eq!(response1.status(), http::StatusCode::OK);

    // With the proxy rewriting the limit, the client actually sends the second
    // HEADERS frame; the server must still refuse it.
    let mut send_request = send_request.ready().await.expect("second stream ready");
    let (response2, _send2) = send_request
        .send_request(raw_grpc_request(PATH, "application/grpc"), false)
        .expect("open second stream");

    let second = timeout(Duration::from_secs(5), response2)
        .await
        .expect("second stream refusal must not hang");
    let err = second.expect_err("second stream on the same connection must be refused");
    assert_eq!(
        err.reason(),
        Some(h2::Reason::REFUSED_STREAM),
        "unexpected second stream error: {err}"
    );

    release_tx.send(()).expect("release server stream");
    timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server task timed out")
        .expect("server task panicked");
    conn_task.abort();
    let _ = conn_task.await;
    proxy_c2s.abort();
    let _ = proxy_c2s.await;
    proxy_s2c.abort();
    let _ = proxy_s2c.await;
}

#[tokio::test]
async fn client_disables_server_push() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let mut conn = h2::server::handshake(server_io)
            .await
            .expect("raw server h2 handshake");
        let (request, mut respond) = timeout(Duration::from_secs(5), conn.accept())
            .await
            .expect("accept timed out")
            .expect("accept error")
            .expect("expected a request");
        let conn_task =
            tokio::spawn(async move { std::future::poll_fn(|cx| conn.poll_closed(cx)).await });

        let push_request = http::Request::builder()
            .method(http::Method::GET)
            .uri("https://example.com/pushed")
            .body(())
            .expect("build push request");
        let push_refused = respond.push_request(push_request).is_err();

        let response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .expect("build raw response");
        let _send = respond
            .send_response(response, false)
            .expect("send raw response");
        let _keep_request = request;
        let _ = done_rx.await;

        conn_task.abort();
        let _ = conn_task.await;
        push_refused
    });

    let client = timeout(
        Duration::from_secs(5),
        client_handshake::<DuplexStream>(client_io, "example.com", PATH),
    )
    .await
    .expect("client handshake timed out")
    .expect("client handshake failed");
    done_tx.send(()).expect("signal server done");
    let push_refused = timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server task timed out")
        .expect("server task panicked");
    assert!(
        push_refused,
        "client must advertise ENABLE_PUSH=0 so push attempts are rejected"
    );
    drop(client);
}

#[tokio::test]
async fn server_handshake_times_out_without_headers() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let dropped = Arc::new(AtomicBool::new(false));
    let server_stream = DropDetectStream {
        inner: server_io,
        dropped: Arc::clone(&dropped),
    };

    let (send_request, conn) = h2::client::handshake(client_io)
        .await
        .expect("raw h2 client handshake");
    let conn_task = tokio::spawn(conn);
    let _keep_send_request = send_request;

    let start = tokio::time::Instant::now();
    let result = timeout(
        Duration::from_secs(2),
        server_handshake_with_timeout::<DropDetectStream<DuplexStream>>(
            server_stream,
            PATH,
            404,
            Duration::from_millis(150),
        ),
    )
    .await
    .expect("server handshake did not honor its handshake timeout");
    assert!(result.is_err(), "accept timeout must fail the handshake");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "server handshake timeout was not bounded: {:?}",
        start.elapsed()
    );
    wait_until_dropped(&dropped).await;

    conn_task.abort();
    let _ = conn_task.await;
}

#[tokio::test]
async fn client_handshake_times_out_without_response() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let dropped = Arc::new(AtomicBool::new(false));
    let client_stream = DropDetectStream {
        inner: client_io,
        dropped: Arc::clone(&dropped),
    };
    let (request_seen_tx, request_seen_rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let mut conn = h2::server::handshake(server_io)
            .await
            .expect("raw server h2 handshake");
        let (request, respond) = timeout(Duration::from_secs(5), conn.accept())
            .await
            .expect("accept timed out")
            .expect("accept error")
            .expect("expected a request");
        let _keep_request = request;
        let _keep_respond = respond;
        let _ = request_seen_tx.send(());
        let _ = std::future::poll_fn(|cx| conn.poll_closed(cx)).await;
    });

    let start = tokio::time::Instant::now();
    let result = timeout(
        Duration::from_secs(2),
        client_handshake_with_timeout::<DropDetectStream<DuplexStream>>(
            client_stream,
            "example.com",
            PATH,
            Duration::from_millis(150),
        ),
    )
    .await
    .expect("client handshake did not honor its handshake timeout");
    assert!(result.is_err(), "client response timeout must fail");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "client handshake timeout was not bounded: {:?}",
        start.elapsed()
    );
    timeout(Duration::from_secs(2), request_seen_rx)
        .await
        .expect("server did not observe the request before timeout")
        .expect("request-seen channel closed");
    wait_until_dropped(&dropped).await;
    timeout(Duration::from_secs(2), server_task)
        .await
        .expect("server task did not finish after client drop")
        .expect("server task panicked");
}

#[tokio::test]
async fn cancelled_handshake_stops_spawned_connection_task() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let dropped = Arc::new(AtomicBool::new(false));
    let server_stream = DropDetectStream {
        inner: server_io,
        dropped: Arc::clone(&dropped),
    };

    let (send_request, conn) = h2::client::handshake(client_io)
        .await
        .expect("raw h2 client handshake");
    let conn_task = tokio::spawn(conn);
    let _keep_send_request = send_request;

    let result = timeout(
        Duration::from_millis(100),
        server_handshake::<DropDetectStream<DuplexStream>>(server_stream, PATH, 404),
    )
    .await;
    assert!(
        result.is_err(),
        "outer timeout should cancel the in-flight server handshake"
    );
    wait_until_dropped(&dropped).await;

    conn_task.abort();
    let _ = conn_task.await;
}

#[tokio::test]
async fn framing_error_fails_closed_for_later_reads_and_writes() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let mut stream = server_handshake::<DuplexStream>(server_io, PATH, 404)
            .await
            .expect("server handshake should succeed");
        let mut buf = [0u8; 8];

        let first = timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("first read timed out")
            .expect_err("compressed frame must be rejected");
        assert_eq!(first.kind(), io::ErrorKind::InvalidData);

        let second = timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("second read timed out")
            .expect_err("reads must keep failing after a framing error");
        assert_eq!(second.kind(), io::ErrorKind::InvalidData);

        let write = timeout(Duration::from_secs(5), stream.write_all(b"x"))
            .await
            .expect("write after framing error timed out")
            .expect_err("writes must fail after a framing error");
        assert_eq!(write.kind(), io::ErrorKind::InvalidData);

        let flush = stream
            .flush()
            .await
            .expect_err("flush must fail after a framing error");
        assert_eq!(flush.kind(), io::ErrorKind::InvalidData);

        let shutdown = stream
            .shutdown()
            .await
            .expect_err("shutdown must fail after a framing error");
        assert_eq!(shutdown.kind(), io::ErrorKind::InvalidData);
    });

    let (send_request, conn) = h2::client::handshake(client_io)
        .await
        .expect("raw h2 client handshake");
    let conn_task = tokio::spawn(conn);
    let mut ready = send_request.ready().await.expect("send request ready");
    let (response_future, mut send_stream) = ready
        .send_request(raw_grpc_request(PATH, "application/grpc"), false)
        .expect("send raw request");
    let response = timeout(Duration::from_secs(5), response_future)
        .await
        .expect("response timed out")
        .expect("response error");
    assert_eq!(response.status(), http::StatusCode::OK);

    send_stream
        .send_data(Bytes::from_static(&[1, 0, 0, 0, 0]), false)
        .expect("send compressed gRPC prefix");

    timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server task timed out")
        .expect("server task panicked");
    drop(send_stream);
    conn_task.abort();
    let _ = conn_task.await;
}

#[tokio::test]
async fn peer_reset_mid_stream_returns_error() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let mut stream = server_handshake::<DuplexStream>(server_io, PATH, 404)
            .await
            .expect("server handshake should succeed");
        let mut buf = [0u8; 16];
        let result = timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("read hung after peer RST_STREAM");
        let err = result.expect_err("peer RST_STREAM mid-stream must produce an error");
        assert!(!err.to_string().is_empty());
    });

    let (send_request, conn) = h2::client::handshake(client_io)
        .await
        .expect("raw h2 client handshake");
    let conn_task = tokio::spawn(conn);
    let mut ready = send_request.ready().await.expect("send request ready");
    let (response_future, mut send_stream) = ready
        .send_request(raw_grpc_request(PATH, "application/grpc"), false)
        .expect("send raw request");
    let response = timeout(Duration::from_secs(5), response_future)
        .await
        .expect("response timed out")
        .expect("response error");
    assert_eq!(response.status(), http::StatusCode::OK);

    // Announce a 10-byte message, then reset the stream before completing it.
    send_stream
        .send_data(Bytes::from_static(&[0, 0, 0, 0, 10]), false)
        .expect("send gRPC header");
    send_stream.send_reset(h2::Reason::CANCEL);

    timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server task timed out")
        .expect("server task panicked");
    conn_task.abort();
    let _ = conn_task.await;
}

#[tokio::test]
async fn fb_status_other_than_404_is_used_for_fallback() {
    let (server_result, status, headers, body) =
        raw_request_rejected("/wrong/path", "application/grpc", 403).await;
    assert_eq!(status, http::StatusCode::FORBIDDEN);
    assert_eq!(
        headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/plain")
    );
    assert!(headers.get("server").is_none());
    assert!(body.is_empty());
    match server_result {
        Err(GrpcServerError::Rejected(_)) => {}
        Ok(_) => panic!("mismatching gRPC request should be rejected"),
    }
}

#[tokio::test]
async fn one_mebibyte_message_accepted_and_one_mebibyte_plus_one_rejected() {
    let payload: Vec<u8> = (0..ONE_MEBIBYTE).map(|i| (i % 251) as u8).collect();
    let mut wire = Vec::with_capacity(GRPC_HEADER_LEN + payload.len());
    wire.push(0);
    wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    wire.extend_from_slice(&payload);
    let expected = payload;

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let mut stream = server_handshake::<DuplexStream>(server_io, PATH, 404)
            .await
            .expect("server handshake should succeed");
        let mut got = vec![0u8; expected.len()];
        timeout(Duration::from_secs(10), stream.read_exact(&mut got))
            .await
            .expect("read timed out")
            .expect("exactly 1 MiB message should be accepted");
        assert_eq!(got, expected);
    });

    let (send_request, conn) = h2::client::handshake(client_io)
        .await
        .expect("raw h2 client handshake");
    let conn_task = tokio::spawn(conn);
    let mut ready = send_request.ready().await.expect("send request ready");
    let (response_future, mut send_stream) = ready
        .send_request(raw_grpc_request(PATH, "application/grpc"), false)
        .expect("send raw request");
    let response = timeout(Duration::from_secs(5), response_future)
        .await
        .expect("response timed out")
        .expect("response error");
    assert_eq!(response.status(), http::StatusCode::OK);

    send_stream
        .send_data(Bytes::from(wire), true)
        .expect("send 1 MiB gRPC message");
    timeout(Duration::from_secs(10), server_task)
        .await
        .expect("server task timed out")
        .expect("server task panicked");
    conn_task.abort();
    let _ = conn_task.await;

    let one_over = (ONE_MEBIBYTE as u32 + 1).to_be_bytes();
    let err = timeout(
        Duration::from_secs(5),
        send_malformed_frame_and_read_error([
            0,
            one_over[0],
            one_over[1],
            one_over[2],
            one_over[3],
        ]),
    )
    .await
    .expect("malformed frame test timed out")
    .expect_err("1 MiB + 1 frame must be rejected");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

struct DropDetectStream<S> {
    inner: S,
    dropped: Arc<AtomicBool>,
}

impl<S: AsyncRead + Unpin> AsyncRead for DropDetectStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DropDetectStream<S> {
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

impl<S> Drop for DropDetectStream<S> {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn dropping_stream_stops_spawned_connection_task() {
    let dropped = Arc::new(AtomicBool::new(false));
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        server_handshake::<DuplexStream>(server_io, PATH, 404)
            .await
            .expect("server handshake should succeed")
    });

    let client_stream = DropDetectStream {
        inner: client_io,
        dropped: Arc::clone(&dropped),
    };
    let client = client_handshake(client_stream, "example.com", PATH)
        .await
        .expect("client handshake should succeed");
    let server = timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server handshake timed out")
        .expect("server handshake task panicked");

    assert!(!dropped.load(Ordering::SeqCst));
    drop(client);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !dropped.load(Ordering::SeqCst) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        dropped.load(Ordering::SeqCst),
        "dropping GrpcStream must stop the spawned HTTP/2 connection task"
    );

    drop(server);
}

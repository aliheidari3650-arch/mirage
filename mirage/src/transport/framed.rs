//! Framed stream implementation for length-prefixed packet transport.
//!
//! This module provides a `FramedStream` that wraps any AsyncRead/AsyncWrite
//! stream and provides packet-level read/write operations using length-prefixed
//! framing. This replaces QUIC datagrams for our TCP/TLS transport.
//!
//! ## Frame Format
//!
//! Fixed 3-byte header: `[type: 1 byte] [length: 2 bytes big-endian]`
//!
//! Maximum payload: 65535 bytes (u16::MAX).

use crate::constants::MAX_FRAME_SIZE;
use crate::error::{NetworkError, Result};
use crate::transport::crypto::{FrameCipher, TAG_SIZE};
use bytes::{BufMut, BytesMut};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Frame type: Data packet
const FRAME_TYPE_DATA: u8 = 0x00;
/// Frame type: Padding (for traffic shaping)
const FRAME_TYPE_PADDING: u8 = 0x01;
/// Frame type: Heartbeat (keep-alive)
const FRAME_TYPE_HEARTBEAT: u8 = 0x02;

/// Encodes a compact frame header.
/// Format: [1 byte type] [2 bytes length BE]
/// Total: 3 bytes (down from 5 bytes in old format)
#[inline]
fn encode_compact_header(len: usize, frame_type: u8) -> ([u8; 3], usize) {
    let len_bytes = (len as u16).to_be_bytes();
    ([frame_type, len_bytes[0], len_bytes[1]], 3)
}

/// Reads and decodes a compact frame header from an async reader.
/// Returns (frame_type, payload_length).
async fn read_compact_header<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(u8, usize)> {
    let mut header = [0u8; 3];
    reader.read_exact(&mut header).await?;

    let frame_type = header[0];
    let len = u16::from_be_bytes([header[1], header[2]]) as usize;

    Ok((frame_type, len))
}

/// Reads a complete frame from an async reader using compact header format.
async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R, buffer: &mut BytesMut) -> Result<u8> {
    let (frame_type, len) = read_compact_header(reader).await?;

    if len > MAX_FRAME_SIZE {
        return Err(NetworkError::PacketError {
            reason: format!("Frame too large: {} bytes (max: {})", len, MAX_FRAME_SIZE),
        }
        .into());
    }

    buffer.clear();
    buffer.reserve(len);

    // Use take() to limit reads to exactly `len` bytes
    let mut taker = reader.take(len as u64);
    while buffer.len() < len {
        let n = taker.read_buf(buffer).await?;
        if n == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
    }

    Ok(frame_type)
}

pub struct FramedReader<R> {
    reader: R,
    read_buffer: BytesMut,
    cipher: Option<FrameCipher>,
}

impl<R: AsyncRead + Unpin> FramedReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            read_buffer: BytesMut::with_capacity(2048),
            cipher: None,
        }
    }

    /// Sets the decryption cipher for this reader.
    pub fn set_cipher(&mut self, cipher: FrameCipher) {
        self.cipher = Some(cipher);
    }

    /// Receives a data packet from the reader, skipping padding frames.
    /// If a cipher is set, DATA payloads are decrypted automatically.
    pub async fn recv_packet(&mut self) -> Result<BytesMut> {
        loop {
            let type_byte = read_frame(&mut self.reader, &mut self.read_buffer).await?;
            match type_byte {
                FRAME_TYPE_DATA => {
                    if let Some(cipher) = &mut self.cipher {
                        // Build AAD from the original frame header (type + encrypted length)
                        let encrypted_len = self.read_buffer.len();
                        let (aad, _) = encode_compact_header(encrypted_len, FRAME_TYPE_DATA);

                        let plaintext = cipher.decrypt(&aad, &self.read_buffer).map_err(|e| {
                            NetworkError::PacketError {
                                reason: format!("Decryption failed: {}", e),
                            }
                        })?;

                        self.read_buffer.clear();
                        self.read_buffer.extend_from_slice(&plaintext);
                    }
                    return Ok(self.read_buffer.split());
                }
                FRAME_TYPE_PADDING => continue,
                _ => continue,
            }
        }
    }

    /// Zero-allocation packet processing: reads a data frame into the internal
    /// buffer and calls `write_fn` with a reference to the packet data.
    ///
    /// Unlike `recv_packet()`, this does NOT call `split()` on the buffer,
    /// so the buffer retains its capacity across calls — zero heap allocations
    /// per packet after the first.
    #[inline]
    pub async fn recv_and_write<F>(&mut self, write_fn: F) -> Result<()>
    where
        F: FnOnce(&[u8]),
    {
        loop {
            let type_byte = read_frame(&mut self.reader, &mut self.read_buffer).await?;
            match type_byte {
                FRAME_TYPE_DATA => {
                    if let Some(cipher) = &mut self.cipher {
                        let encrypted_len = self.read_buffer.len();
                        let (aad, _) = encode_compact_header(encrypted_len, FRAME_TYPE_DATA);

                        let plaintext = cipher.decrypt(&aad, &self.read_buffer).map_err(|e| {
                            NetworkError::PacketError {
                                reason: format!("Decryption failed: {}", e),
                            }
                        })?;

                        write_fn(&plaintext);
                    } else {
                        write_fn(&self.read_buffer);
                    }
                    return Ok(());
                }
                FRAME_TYPE_PADDING => continue,
                _ => continue,
            }
        }
    }
}
/// Write half of a split FramedStream.
pub struct FramedWriter<W> {
    writer: W,
    padding_buffer: Vec<u8>,
    // Accumulation buffer for Write Coalescing
    write_buffer: BytesMut,
    /// Whether to pad each flush buffer up to the next `PAD_TIERS` bucket
    /// (256/512/1024/1400/4096/16384 bytes) with one PADDING frame
    tls_record_padding: bool,
    /// Optional encryption cipher for DATA payloads
    cipher: Option<FrameCipher>,
}

/// Padding tiers for `tls_record_padding`.
///
/// A flush buffer is padded up to the smallest tier that fits its length, so
/// every flush (ACKs, DNS, control, small app writes) lands on one of a small
/// set of observable sizes instead of leaking its exact length. The top tier
/// (16 KB) matches real TLS record filling behaviour.
const PAD_TIERS: [usize; 6] = [256, 512, 1024, 1400, 4096, 16384];

/// Bytes taken by a compact frame header produced by [`encode_compact_header`].
const COMPACT_HEADER_LEN: usize = 3;

/// Returns the total byte count a flush buffer of `len` bytes should reach once
/// padded, or `None` when no padding frame must be appended:
///
/// * `len` is already exactly at a tier, or above the top tier (buffers larger
///   than 16 KB are written as-is, matching previous behaviour);
/// * the gap to the tier is `1..=3` bytes — too small for a padding frame
///   (3-byte header + at least 1 payload byte) — and no larger tier exists.
///
/// The returned target always satisfies `target - len >= 4`, so the padding
/// frame payload (`gap - 3`) is at least 1 byte and never exceeds
/// [`MAX_FRAME_SIZE`] (the top gap is `16383`, giving a 16380-byte payload).
fn pad_target_len(len: usize) -> Option<usize> {
    let tier = *PAD_TIERS.iter().find(|&&t| t >= len)?;
    let gap = tier - len;

    if gap == 0 {
        // Already exactly at a tier: nothing to add.
        return None;
    }
    if gap <= COMPACT_HEADER_LEN {
        // Too small for a padding frame: jump to the next tier instead.
        // If there is no larger tier (within 3 bytes of 16 KB), leave as-is.
        return PAD_TIERS.iter().copied().find(|&t| t > tier);
    }
    Some(tier)
}

impl<W: AsyncWrite + Unpin> FramedWriter<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            padding_buffer: Vec::with_capacity(256),
            // Pre-allocate buffer for batch coalescing. 8KB holds ~5 MTU packets.
            // BytesMut will grow on demand if needed.
            write_buffer: BytesMut::with_capacity(8 * 1024),
            tls_record_padding: false,
            cipher: None,
        }
    }

    /// Enables bucket padding of flush buffers to the next `PAD_TIERS` size
    /// (default off).
    pub fn set_tls_record_padding(&mut self, enabled: bool) {
        self.tls_record_padding = enabled;
    }

    /// Sets the encryption cipher for this writer.
    pub fn set_cipher(&mut self, cipher: FrameCipher) {
        self.cipher = Some(cipher);
    }

    /// Sends a data packet immediately (buffers then flushes).
    pub async fn send_packet(&mut self, packet: &[u8]) -> Result<()> {
        self.send_packet_no_flush(packet).await?;
        self.flush().await?;
        Ok(())
    }

    /// Buffers a data packet into memory.
    /// If a cipher is set, the payload is encrypted before buffering.
    /// DOES NOT perform any system calls or encryption until flush() is called.
    /// This achieves True Write Coalescing.
    pub async fn send_packet_no_flush(&mut self, packet: &[u8]) -> Result<()> {
        if packet.len() > MAX_FRAME_SIZE {
            return Err(NetworkError::PacketError {
                reason: format!("Packet too large: {} bytes", packet.len()),
            }
            .into());
        }

        // Safety check: If buffer is getting too full (>64KB), force a flush to prevent OOM
        // or exceeding typical TLS record limits excessively.
        if self.write_buffer.len() > 64 * 1024 {
            self.flush_internal(false).await?;
        }

        if let Some(cipher) = &mut self.cipher {
            // Encrypted path: encrypt payload, then write header with encrypted length
            let encrypted_len = packet.len() + TAG_SIZE;
            let (header, header_len) = encode_compact_header(encrypted_len, FRAME_TYPE_DATA);

            // Encrypt with AAD = frame header (type + length)
            let ciphertext = cipher.encrypt(&header[..header_len], packet).map_err(|e| {
                NetworkError::PacketError {
                    reason: format!("Encryption failed: {}", e),
                }
            })?;

            self.write_buffer.put_slice(&header[..header_len]);
            self.write_buffer.put_slice(&ciphertext);
        } else {
            // Plaintext path: use compact header for minimal overhead
            let (header, header_len) = encode_compact_header(packet.len(), FRAME_TYPE_DATA);
            self.write_buffer.put_slice(&header[..header_len]);
            self.write_buffer.put_slice(packet);
        }

        Ok(())
    }

    /// Sends a padding packet.
    pub async fn send_padding(&mut self, len: usize) -> Result<()> {
        // If we have pending data, flush it first to keep padding logic simple and synchronized
        if !self.write_buffer.is_empty() {
            self.flush_internal(false).await?;
        }

        if len > MAX_FRAME_SIZE {
            return Err(NetworkError::PacketError {
                reason: format!("Padding too large: {} bytes", len),
            }
            .into());
        }

        let (header, header_len) = encode_compact_header(len, FRAME_TYPE_PADDING);

        self.writer.write_all(&header[..header_len]).await?;

        self.padding_buffer.clear();
        self.padding_buffer.resize(len, 0);
        rand::thread_rng().fill_bytes(&mut self.padding_buffer);

        self.writer.write_all(&self.padding_buffer).await?;
        self.writer.flush().await?;

        Ok(())
    }

    /// Flushes the write buffer to the underlying stream and then flushes the stream.
    pub async fn flush(&mut self) -> Result<()> {
        self.flush_internal(true).await
    }

    // Helper to flush buffer to stream, optionally flushing the stream itself
    async fn flush_internal(&mut self, flush_stream: bool) -> Result<()> {
        if !self.write_buffer.is_empty() {
            // Bucket padding: when enabled, pad this flush up to the smallest
            // PAD_TIERS entry that fits the bytes written here (one PADDING
            // frame with a random payload). Small flushes (ACKs, DNS, control)
            // no longer leak their exact size; flushes already >= 16 KB or
            // within 1..=3 bytes of a tier are written unchanged.
            if self.tls_record_padding {
                if let Some(target) = pad_target_len(self.write_buffer.len()) {
                    let gap = target - self.write_buffer.len();
                    // `gap >= 4`, so payload = gap - 3 >= 1 and <= 16380 < MAX_FRAME_SIZE.
                    let pad_payload_len = gap - COMPACT_HEADER_LEN;
                    debug_assert!(pad_payload_len <= MAX_FRAME_SIZE);
                    let (header, header_len) =
                        encode_compact_header(pad_payload_len, FRAME_TYPE_PADDING);
                    self.write_buffer.put_slice(&header[..header_len]);
                    // Fill with random bytes (not secret material)
                    let start = self.write_buffer.len();
                    self.write_buffer.resize(start + pad_payload_len, 0);
                    rand::thread_rng().fill_bytes(&mut self.write_buffer[start..]);
                }
            }

            // This Single Write Call will be encrypted as one (or few) large TLS records
            self.writer.write_all(&self.write_buffer).await?;
            self.write_buffer.clear();
        }

        if flush_stream {
            self.writer.flush().await?;
        }
        Ok(())
    }

    /// Sends a heartbeat (zero-payload keep-alive frame).
    /// Used to prevent middleboxes from closing idle TCP/TLS connections.
    pub async fn send_heartbeat(&mut self) -> Result<()> {
        let (header, header_len) = encode_compact_header(0, FRAME_TYPE_HEARTBEAT);
        self.writer.write_all(&header[..header_len]).await?;
        self.writer.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    /// Vec-backed `AsyncWrite` sink shared between the writer and the test.
    #[derive(Clone, Default)]
    struct VecSink(Arc<Mutex<Vec<u8>>>);

    impl VecSink {
        fn bytes(&self) -> Vec<u8> {
            self.0.lock().expect("sink lock").clone()
        }

        fn byte_len(&self) -> usize {
            self.0.lock().expect("sink lock").len()
        }
    }

    impl AsyncWrite for VecSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().expect("sink lock").extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// (buffer length flushed, expected bytes on the wire) with padding on.
    /// Expected values come from the bucket spec, not from `pad_target_len`.
    const PAD_CASES: [(usize, usize); 13] = [
        (1, 256),
        (100, 256),
        (253, 512),
        (255, 512),
        (256, 256),
        (257, 512),
        (1000, 1024),
        (1399, 4096),
        (1401, 4096),
        (5000, 16384),
        (16000, 16384),
        (16384, 16384),
        (20000, 20000),
    ];

    /// Top tier of [`PAD_TIERS`]; equal to a TLS record payload size.
    const TLS_TOP_TIER: usize = 16384;

    #[tokio::test]
    async fn flush_padding_pads_to_expected_tier() {
        for (len, expected) in PAD_CASES {
            let sink = VecSink::default();
            let mut writer = FramedWriter::new(sink.clone());
            writer.set_tls_record_padding(true);

            // Fill the coalescing buffer directly with `len` bytes (test-only
            // access to the private field) so the flush sees exactly that size.
            writer.write_buffer.resize(len, 0xA5);
            writer.flush().await.expect("flush should succeed");

            assert_eq!(
                sink.byte_len(),
                expected,
                "buffer of {} bytes should flush as {} bytes",
                len,
                expected
            );

            // When padding was added, the tail must be one PADDING frame whose
            // payload fills the gap exactly.
            if expected > len {
                let bytes = sink.bytes();
                assert_eq!(bytes[len], FRAME_TYPE_PADDING, "padding frame type");
                let payload = expected - len - COMPACT_HEADER_LEN;
                assert_eq!(
                    u16::from_be_bytes([bytes[len + 1], bytes[len + 2]]) as usize,
                    payload,
                    "padding payload for buffer of {} bytes",
                    len
                );
                assert!(
                    payload <= MAX_FRAME_SIZE,
                    "padding payload within frame limit"
                );
            }
        }
    }

    #[tokio::test]
    async fn flush_without_padding_writes_buffer_unchanged() {
        for (len, _) in PAD_CASES {
            let sink = VecSink::default();
            let mut writer = FramedWriter::new(sink.clone());
            writer.set_tls_record_padding(false);

            writer.write_buffer.resize(len, 0x5A);
            writer.flush().await.expect("flush should succeed");

            assert_eq!(
                sink.byte_len(),
                len,
                "padding disabled: buffer of {} bytes should flush unchanged",
                len
            );
        }
    }

    #[tokio::test]
    async fn flush_padding_preserves_data_packets() {
        let packets: Vec<Vec<u8>> = vec![
            b"hello".to_vec(),
            vec![0u8],
            vec![0x42; 1300],
            Vec::new(),
            b"tail".to_vec(),
        ];
        let framed_len: usize = packets.iter().map(|p| p.len() + COMPACT_HEADER_LEN).sum();

        let sink = VecSink::default();
        let mut writer = FramedWriter::new(sink.clone());
        writer.set_tls_record_padding(true);

        for packet in &packets {
            writer.send_packet_no_flush(packet).await.expect("buffer");
        }
        writer.flush().await.expect("flush should succeed");

        // 1325 bytes of frames -> padded to the 1400 tier.
        assert_eq!(framed_len, 1325);
        assert_eq!(sink.byte_len(), 1400);

        // The reader must return exactly the original packets, skipping the
        // padding frame.
        let bytes = sink.bytes();
        let mut reader = FramedReader::new(bytes.as_slice());
        for packet in &packets {
            let got = reader.recv_packet().await.expect("packet");
            assert_eq!(&got[..], &packet[..]);
        }
    }

    #[tokio::test]
    async fn flush_padding_ignores_buffers_above_top_tier() {
        let sink = VecSink::default();
        let mut writer = FramedWriter::new(sink.clone());
        writer.set_tls_record_padding(true);

        writer.write_buffer.resize(20000, 0x11);
        writer.flush().await.expect("flush should succeed");
        assert_eq!(sink.byte_len(), 20000);
    }

    #[test]
    fn pad_target_len_invariants() {
        for len in 1..=TLS_TOP_TIER {
            match pad_target_len(len) {
                None => {
                    // Either already at a tier, or within 1..=3 bytes of the
                    // top tier with nowhere left to jump.
                    assert!(
                        PAD_TIERS.contains(&len) || len >= TLS_TOP_TIER - COMPACT_HEADER_LEN,
                        "len {} unexpectedly unpadded",
                        len
                    );
                }
                Some(target) => {
                    let gap = target - len;
                    assert!(gap > COMPACT_HEADER_LEN, "gap {} too small", gap);
                    assert!(gap - COMPACT_HEADER_LEN <= MAX_FRAME_SIZE);
                    assert!(PAD_TIERS.contains(&target));
                }
            }
        }

        // Above the top tier: never padded.
        assert_eq!(pad_target_len(TLS_TOP_TIER + 1), None);
        assert_eq!(pad_target_len(100_000), None);
        // Exactly at a tier: no padding frame.
        assert_eq!(pad_target_len(1400), None);
        // Gap of 1..=3 at the top tier: no larger tier to jump to.
        assert_eq!(pad_target_len(TLS_TOP_TIER - 1), None);
        assert_eq!(pad_target_len(TLS_TOP_TIER - 3), None);
        // Gap of 1..=3 below the top tier: jumps to the next tier.
        assert_eq!(pad_target_len(1399), Some(4096));
        assert_eq!(pad_target_len(253), Some(512));
    }
}

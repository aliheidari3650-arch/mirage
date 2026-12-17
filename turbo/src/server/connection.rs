//! Server connection handling for the Turbo VPN.
//!
//! This module manages individual client connections over TCP/TLS,
//! handling packet relay after authentication.

use crate::config::ObfuscationConfig;
use crate::network::packet::Packet;
use crate::transport::crypto::ConnectionNonces;
use crate::transport::framed::{FramedReader, FramedWriter};
use crate::utils::tasks::abort_all;
use crate::{Result, TurboError};
use bytes::Bytes;
use futures::stream::FuturesUnordered;
use futures::StreamExt;
use ipnet::IpNet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::{Receiver, Sender};
use tracing::debug;

/// Maximum number of packets to coalesce in a single flush (Smart Batching).
const MAX_BATCH_COUNT: usize = 16;
/// Maximum total bytes to accumulate before flushing (~16 KB, one TLS record).
const MAX_BATCH_BYTES: usize = 16384;

/// Runs the packet relay for an authenticated client.
///
/// `inner_nonces` carries the per-connection nonce pair negotiated during
/// THIS connection's authentication; it is required (fail closed) when
/// `obfuscation.inner_encryption` is enabled.
#[allow(clippy::too_many_arguments)]
pub async fn run_connection_relay<R, W>(
    reader: R,
    writer: W,
    _remote_addr: SocketAddr,
    username: String,
    client_address: IpNet,
    client_address_v6: Option<IpNet>,
    egress_queue: Option<Receiver<Bytes>>,
    ingress_queue: Sender<Packet>,
    obfuscation: ObfuscationConfig,
    inner_key: Option<String>,
    inner_nonces: Option<ConnectionNonces>,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    debug!(
        "Starting relay for user '{}' with client address {} (v6={:?}, has_egress={})",
        username,
        client_address.addr(),
        client_address_v6.map(|a| a.addr()),
        egress_queue.is_some()
    );

    // FramedReader has internal buffering, no need for BufReader
    let mut framed_reader = FramedReader::new(reader);
    let mut framed_writer = FramedWriter::new(writer);
    framed_writer.set_tls_record_padding(obfuscation.tls_record_padding);

    // Application-layer encryption setup with per-connection keys derived
    // from THIS connection's negotiated nonce pair. Fail closed: if
    // encryption is requested but the key or the negotiated nonces are
    // missing, refuse to run in plaintext.
    if obfuscation.inner_encryption {
        let (c2s_key, s2c_key) = crate::transport::crypto::require_connection_keys(
            inner_key.as_deref(),
            inner_nonces.as_ref(),
        )?;
        // Server reader decrypts with c2s_key, writer encrypts with s2c_key
        framed_reader.set_cipher(crate::transport::crypto::FrameCipher::new(&c2s_key));
        framed_writer.set_cipher(crate::transport::crypto::FrameCipher::new(&s2c_key));
        debug!(
            "Application-layer encryption enabled for user '{}' (per-connection keys)",
            username
        );
    }

    // Shared flag for bidirectional padding symmetry
    let receive_activity = Arc::new(AtomicBool::new(false));

    let mut tasks = FuturesUnordered::new();

    // 1. Spawn Outbound Task (Server -> Client) - only if we have an egress queue
    if let Some(mut egress_queue) = egress_queue {
        let jitter_disabled = !obfuscation.enabled
            || (obfuscation.jitter_max_ms == 0 && obfuscation.padding_probability <= 0.0);

        if jitter_disabled {
            tasks.push(tokio::spawn(async move {
                // [Optimization] Smart Batching — coalesce queued packets into fewer flushes
                while let Some(data) = egress_queue.recv().await {
                    // 1. Send at least one packet
                    if let Err(e) = framed_writer.send_packet_no_flush(&data).await {
                        return Err(TurboError::system(format!("Failed to send packet: {}", e)));
                    }

                    // 2. Try to coalesce more packets (bounded by count and byte limits)
                    let mut current_batch_size = data.len();
                    let mut count = 0;

                    while count < MAX_BATCH_COUNT && current_batch_size < MAX_BATCH_BYTES {
                        match egress_queue.try_recv() {
                            Ok(more_data) => {
                                current_batch_size += more_data.len();
                                if let Err(e) = framed_writer.send_packet_no_flush(&more_data).await
                                {
                                    return Err(TurboError::system(format!(
                                        "Failed to send packet: {}",
                                        e
                                    )));
                                }
                                count += 1;
                            }
                            Err(_) => break,
                        }
                    }

                    // 3. Flush immediately
                    if let Err(e) = framed_writer.flush().await {
                        return Err(TurboError::system(format!("Failed to flush: {}", e)));
                    }
                }
                Ok(())
            }));
        } else {
            // Use Jitter Actor
            use crate::transport::jitter::spawn_jitter_sender;
            let recv_flag = receive_activity.clone();
            let packet_rx = {
                let (tx, rx) = tokio::sync::mpsc::channel(1024);
                tasks.push(tokio::spawn(async move {
                    while let Some(data) = egress_queue.recv().await {
                        let packet = Packet::from(data);
                        if tx.send(packet).await.is_err() {
                            break;
                        }
                    }
                    Ok(())
                }));
                rx
            };

            tasks.push(tokio::spawn(async move {
                spawn_jitter_sender(packet_rx, framed_writer, obfuscation, Some(recv_flag))
                    .await
                    .map_err(|e| TurboError::system(format!("Jitter sender task failed: {}", e)))
            }));
        }
    } // end if let Some(egress_queue)

    // 3. Spawn Incoming (Reader) with strict source IP validation
    tasks.push(tokio::spawn(process_incoming_data(
        framed_reader,
        ingress_queue,
        receive_activity,
        client_address.addr(),
        client_address_v6.map(|a| a.addr()),
    )));

    // Wait for either task to complete
    let result = match tasks.next().await {
        Some(Ok(res)) => res,
        Some(Err(join_err)) => Err(TurboError::system(format!(
            "Relay task panicked: {join_err}"
        ))),
        None => Ok(()),
    };

    let _ = abort_all(tasks).await;

    result
}

/// Processes incoming data, verifies the packet's source IP matches the
/// session's assigned IP(s) (preventing spoofing and client-isolation bypass),
/// and forwards valid packets to the TUN interface queue.
async fn process_incoming_data<R>(
    mut reader: FramedReader<R>,
    ingress_queue: Sender<Packet>,
    receive_activity: Arc<AtomicBool>,
    allowed_primary: std::net::IpAddr,
    allowed_secondary: Option<std::net::IpAddr>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    loop {
        // FramedReader handles length & type parsing (discards padding transparently)
        let packet_bytes = reader.recv_packet().await?;
        let packet: Packet = Bytes::from(packet_bytes).into();
        let src_ip = match packet.source() {
            Ok(ip) => ip,
            Err(e) => {
                tracing::warn!("Dropping malformed packet from client {allowed_primary}: {e}");
                continue;
            }
        };
        let src_allowed = src_ip == allowed_primary || allowed_secondary == Some(src_ip);
        if !src_allowed {
            tracing::warn!(
                "Dropping spoofed packet: source IP {src_ip} does not match assigned ({allowed_primary}, {allowed_secondary:?})"
            );
            continue;
        }
        // Signal to outbound jitter sender that we're receiving data
        receive_activity.store(true, Ordering::Relaxed);
        ingress_queue.send(packet).await?;
    }
}

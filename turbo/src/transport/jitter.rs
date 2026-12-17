use crate::config::ObfuscationConfig;
use crate::network::packet::Packet;
use crate::transport::framed::FramedWriter;
use rand::Rng;
use serde::Deserialize;
use std::collections::VecDeque;
use std::marker::Unpin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWrite;
use tokio::sync::mpsc::Receiver;
use tokio::time::Instant;
use tracing::{error, warn};

/// Distribution used when sampling a padding frame length.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PaddingDistribution {
    /// Every length in the range is equally likely.
    Uniform,
    /// Lengths toward the minimum are more likely (triangular distribution).
    #[default]
    Triangular,
}

/// Samples a padding frame length in `[min, max]` using the requested distribution.
///
/// `Uniform` draws uniformly across the range. `Triangular` takes the minimum of
/// two uniform draws, which biases lengths toward `min` while remaining within
/// `[min, max]`.
pub(crate) fn sample_padding_len<R: Rng>(
    rng: &mut R,
    min: usize,
    max: usize,
    dist: PaddingDistribution,
) -> usize {
    if min >= max {
        return min;
    }

    match dist {
        PaddingDistribution::Uniform => rng.gen_range(min..=max),
        PaddingDistribution::Triangular => {
            let a = rng.gen_range(min..=max);
            let b = rng.gen_range(min..=max);
            a.min(b)
        }
    }
}

/// Heartbeat padding tier: sizes that look like a bare TCP ACK / keep-alive.
const HEARTBEAT_PAD_MIN: usize = 40;
const HEARTBEAT_PAD_MAX: usize = 80;

/// Whether any padding frame may be emitted at all: obfuscation must be
/// enabled and `padding_probability` must be strictly positive.
fn padding_allowed(config: &ObfuscationConfig) -> bool {
    config.enabled && config.padding_probability > 0.0
}

/// Clamps a length tier into `[config.padding_min, config.padding_max]`.
///
/// If the tier overlaps the configured range, the overlap is used (so small
/// tiers can no longer go below the validated `padding_min`). If the ranges do
/// not overlap at all, `[padding_min, padding_max]` is used directly.
fn clamp_padding_range(
    tier_min: usize,
    tier_max: usize,
    config: &ObfuscationConfig,
) -> (usize, usize) {
    let lo = tier_min.max(config.padding_min);
    let hi = tier_max.min(config.padding_max);
    if lo <= hi {
        (lo, hi)
    } else {
        (config.padding_min, config.padding_max)
    }
}

/// Length of the padding frame that carries an idle heartbeat, or `None` when
/// padding must be suppressed (obfuscation disabled or `padding_probability`
/// of exactly 0.0). The caller may still send a bare heartbeat keep-alive;
/// only the padding is dropped.
fn heartbeat_padding_len(config: &ObfuscationConfig) -> Option<usize> {
    if !padding_allowed(config) {
        return None;
    }
    let (min, max) = clamp_padding_range(HEARTBEAT_PAD_MIN, HEARTBEAT_PAD_MAX, config);
    Some(sample_padding_len(
        &mut rand::thread_rng(),
        min,
        max,
        config.padding_distribution,
    ))
}

/// Length of the padding frame emitted right after a real data packet, or
/// `None` when padding is not allowed or the per-packet probability roll
/// fails. Lengths are always clamped into `[padding_min, padding_max]`.
fn data_padding_len<R: Rng>(rng: &mut R, config: &ObfuscationConfig) -> Option<usize> {
    let prob = config.padding_probability.clamp(0.0, 1.0);
    if !padding_allowed(config) || !rng.gen_bool(prob) {
        return None;
    }

    // Generate random 0-99 to determine packet size type
    let profile = rng.gen_range(0..100u32);
    let (tier_min, tier_max) = if profile < 60 {
        // 60% probability: simulate "control frames/ACK" (40-100 bytes)
        // Like TLS Alerts, HTTP/2 WindowUpdates
        (40, 100)
    } else if profile < 90 {
        // 30% probability: simulate "headers/metadata" (250-600 bytes)
        // Like HTTP Headers, TLS Handshake fragments
        (250, 600)
    } else {
        // 10% probability: simulate "data chunks" (800-1200 bytes)
        // Like image loading data blocks
        (800, 1200)
    };

    let (min, max) = clamp_padding_range(tier_min, tier_max, config);
    Some(sample_padding_len(
        rng,
        min,
        max,
        config.padding_distribution,
    ))
}

/// Length of the standalone (decoupled) padding frame, or `None` when padding
/// is not allowed. `boost` selects the larger tiers used when the reverse
/// direction is active while this one is idle. Lengths are always clamped
/// into `[padding_min, padding_max]`.
fn independent_padding_len<R: Rng>(
    rng: &mut R,
    config: &ObfuscationConfig,
    boost: bool,
) -> Option<usize> {
    if !padding_allowed(config) {
        return None;
    }

    let profile = rng.gen_range(0..100u32);
    let (tier_min, tier_max) = if boost {
        // Asymmetric transfer detected: send larger padding to balance
        if profile < 40 {
            (100, 300)
        } else if profile < 80 {
            (300, 800)
        } else {
            (800, 1200)
        }
    } else if profile < 70 {
        // Normal independent padding: 70% small control-like frames (40-100)
        (40, 100)
    } else {
        // 30% medium header-like frames (200-500 bytes)
        (200, 500)
    };

    let (min, max) = clamp_padding_range(tier_min, tier_max, config);
    Some(sample_padding_len(
        rng,
        min,
        max,
        config.padding_distribution,
    ))
}

/// Spawns a background task that handles packet sending with jitter.
/// Does NOT block the input channel.
///
/// # Arguments
/// * `rx`               - channel receiving outbound packets from TUN/queue
/// * `writer`           - framed writer to the TLS/TCP stream
/// * `config`           - obfuscation configuration
/// * `receive_activity` - optional flag set by the inbound reader when it receives data.
///   Used for **bidirectional padding symmetry**: when the reverse direction is active
///   but this direction is idle, extra padding is injected to balance the traffic profile.
pub fn spawn_jitter_sender<W>(
    mut rx: Receiver<Packet>,
    mut writer: FramedWriter<W>,
    config: ObfuscationConfig,
    receive_activity: Option<Arc<AtomicBool>>,
) -> tokio::task::JoinHandle<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        // Fast Path: If obfuscation is disabled or effectively zero, bypass queue overhead
        let jitter_disabled =
            !config.enabled || (config.jitter_max_ms == 0 && config.padding_probability <= 0.0);

        if jitter_disabled {
            while let Some(packet) = rx.recv().await {
                // Revert Adaptive Batching:
                // Send immediately and flush. This ensures minimum latency for TCP ACKs.
                // Stability > Peak Throughput for TCP Tunnel.
                if let Err(e) = writer.send_packet(&packet).await {
                    error!("Failed to send packet (fast path): {}", e);
                    break;
                }
            }
            return;
        }

        // Slow Path: Jitter Queue
        // Queue to hold packets waiting for their send time (bounded to preserve channel backpressure).
        // Item: (Packet, TargetSendTime)
        const MAX_JITTER_QUEUE: usize = 256;
        let mut queue: VecDeque<(Packet, Instant)> = VecDeque::with_capacity(MAX_JITTER_QUEUE);

        // Track the previous packet's target time to ensure monotonic order
        let mut last_target_time = Instant::now();

        // Initialize heartbeat timer with random 10-30 second interval.
        // Only triggers when no real data packets have been sent for this duration.
        let mut next_heartbeat =
            Instant::now() + Duration::from_secs(rand::thread_rng().gen_range(10..=30));

        // Initialize independent padding timer with random 2-8 second interval.
        // Sends decoupled padding frames even without real data, preventing
        // the pattern of padding always following DATA frames.
        let mut next_independent_padding =
            Instant::now() + Duration::from_secs(rand::thread_rng().gen_range(2..=8));

        loop {
            // Determine the deadline for the next packet
            let sleep_future = if let Some((_, target_time)) = queue.front() {
                // If target_time is in past, sleep_until returns immediately
                Some(tokio::time::sleep_until(*target_time))
            } else {
                None
            };

            // Heartbeat future
            let heartbeat_future = tokio::time::sleep_until(next_heartbeat);

            // Independent padding future
            let independent_padding_future = tokio::time::sleep_until(next_independent_padding);

            tokio::select! {
                // 1. Receive new packets (apply backpressure once local queue is full)
                res = rx.recv(), if queue.len() < MAX_JITTER_QUEUE => {
                    match res {
                        Some(packet) => {
                            // Activity detection: received real data, reset heartbeat timer.
                            // Avoids inserting unnecessary heartbeats during high-speed transfers.
                            next_heartbeat = Instant::now() + Duration::from_secs(rand::thread_rng().gen_range(10..=30));

                            // Adaptive Jitter: scale range based on queue depth
                            // - Empty queue = likely idle = larger jitter (simulates browsing pauses)
                            // - Deep queue = high traffic = minimal jitter (preserves throughput)
                            let jitter_ms = if config.enabled {
                                let adaptive_max = if queue.len() > 4 {
                                    // High traffic: minimize jitter for throughput
                                    config.jitter_min_ms.max(5)
                                } else if queue.is_empty() {
                                    // Idle: amplify jitter to look like browsing pauses
                                    config.jitter_max_ms.saturating_mul(3)
                                } else {
                                    // Normal: use configured range
                                    config.jitter_max_ms
                                };

                                let effective_min = config.jitter_min_ms;
                                let effective_max = adaptive_max.max(effective_min);
                                if effective_max > effective_min {
                                    rand::thread_rng().gen_range(effective_min..=effective_max)
                                } else {
                                    effective_min
                                }
                            } else {
                                0
                            };

                            let now = Instant::now();
                            let jitter = Duration::from_millis(jitter_ms);

                            // Target Time = max(Now + Jitter, LastTargetTime)
                            // This ensures:
                            // 1. At least 'Jitter' delay from now.
                            // 2. Strict ordering (never sent before previous packet).
                            let mut target = now + jitter;
                            if target < last_target_time {
                                target = last_target_time;
                            }
                            last_target_time = target;

                            queue.push_back((packet, target));
                        }
                        None => {
                            // Channel closed
                            // Flush remaining queue (best effort)
                            while let Some((pkt, _)) = queue.pop_front() {
                                if let Err(e) = writer.send_packet(&pkt).await {
                                     warn!("Failed to flush packet: {}", e);
                                     break;
                                }
                            }
                            break;
                        }
                    }
                }

                // 2. Send packets when deadline reached
                _ = async {
                    if let Some(s) = sleep_future { s.await } else { std::future::pending().await }
                }, if !queue.is_empty() => {
                    // Timeout reached for the front packet
                    if let Some((packet, _)) = queue.pop_front() {
                        if let Err(e) = writer.send_packet(&packet).await {
                             error!("Failed to send packet: {}", e);
                             break;
                        }

                        // Traffic shaping using weighted distribution instead of uniform random,
                        // simulating real HTTPS traffic characteristics.
                        // Lengths are clamped into [padding_min, padding_max]; no padding at
                        // all when obfuscation is off or padding_probability is 0.0.
                        // (Bound separately so the ThreadRng temporary is dropped before await.)
                        let final_len = data_padding_len(&mut rand::thread_rng(), &config);
                        if let Some(final_len) = final_len {
                            if let Err(e) = writer.send_padding(final_len).await {
                                warn!("Failed to send padding: {}", e);
                                break;
                            }
                        }
                    }
                }

                // 3. Idle Heartbeat
                // Triggers when there's no data exchange for a long time, simulating long connection keep-alive
                _ = heartbeat_future => {
                    // The keep-alive itself may always go out, but its padding
                    // must respect the config: none when obfuscation is
                    // disabled or padding_probability is 0.0, otherwise a small
                    // 40-80 byte frame clamped into [padding_min, padding_max],
                    // disguised as a TCP ACK.
                    match heartbeat_padding_len(&config) {
                        Some(pad_len) => {
                            if let Err(e) = writer.send_padding(pad_len).await {
                                warn!("Failed to send heartbeat padding: {}", e);
                                break;
                            }
                        }
                        None => {
                            // Padding suppressed: send a bare zero-payload
                            // heartbeat frame instead so the connection still
                            // looks alive to middleboxes.
                            if let Err(e) = writer.send_heartbeat().await {
                                warn!("Failed to send heartbeat keep-alive: {}", e);
                                break;
                            }
                        }
                    }

                    // Schedule next heartbeat
                    next_heartbeat = Instant::now() + Duration::from_secs(rand::thread_rng().gen_range(10..=30));
                }

                // 4. Independent Padding (decoupled from data)
                // Sends standalone padding frames at random intervals, preventing the
                // detectable pattern where padding only ever follows DATA frames.
                // Simulates browser idle activity (favicon checks, analytics pings, etc.)
                //
                // BIDIRECTIONAL SYMMETRY: When the reverse direction (inbound) is active
                // but this direction (outbound) is idle, we boost padding frequency and
                // size to balance the observable traffic profile.
                _ = independent_padding_future => {
                    if padding_allowed(&config) {
                        // Check if reverse direction is active (receiving data)
                        let reverse_active = receive_activity
                            .as_ref()
                            .map(|flag| flag.swap(false, Ordering::Relaxed))
                            .unwrap_or(false);

                        // Boost padding when reverse direction is active but we're idle
                        let boost = reverse_active && queue.is_empty();

                        // Lengths are clamped into [padding_min, padding_max];
                        // the helper re-checks the padding guards. Bound
                        // separately so the ThreadRng is dropped before await.
                        let final_len =
                            independent_padding_len(&mut rand::thread_rng(), &config, boost);
                        if let Some(final_len) = final_len {
                            if let Err(e) = writer.send_padding(final_len).await {
                                warn!("Failed to send independent padding: {}", e);
                                break;
                            }
                        }
                    }

                    // Schedule next independent padding
                    // When boosted (asymmetric transfer): faster interval (0.5-2s)
                    // Normal: standard interval (2-8s)
                    let reverse_still_active = receive_activity
                        .as_ref()
                        .map(|flag| flag.load(Ordering::Relaxed))
                        .unwrap_or(false);

                    let next_interval = if reverse_still_active && queue.is_empty() {
                        Duration::from_millis(rand::thread_rng().gen_range(500..=2000))
                    } else {
                        Duration::from_secs(rand::thread_rng().gen_range(2..=8))
                    };
                    next_independent_padding = Instant::now() + next_interval;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    #[test]
    fn sample_padding_len_stays_in_range() {
        for dist in [
            PaddingDistribution::Uniform,
            PaddingDistribution::Triangular,
        ] {
            let mut rng = StdRng::seed_from_u64(0x5eed_1234);
            for _ in 0..10_000 {
                let len = sample_padding_len(&mut rng, 40, 1200, dist);
                assert!((40..=1200).contains(&len), "len {} out of range", len);
            }
            for _ in 0..10_000 {
                let len = sample_padding_len(&mut rng, 77, 77, dist);
                assert_eq!(len, 77);
            }
        }
    }

    #[test]
    fn triangular_mean_below_uniform_mean() {
        let mut uniform_rng = StdRng::seed_from_u64(42);
        let mut triangular_rng = StdRng::seed_from_u64(42);
        let mut uniform_sum = 0usize;
        let mut triangular_sum = 0usize;
        for _ in 0..10_000 {
            uniform_sum +=
                sample_padding_len(&mut uniform_rng, 40, 1200, PaddingDistribution::Uniform);
            triangular_sum += sample_padding_len(
                &mut triangular_rng,
                40,
                1200,
                PaddingDistribution::Triangular,
            );
        }
        let uniform_mean = uniform_sum as f64 / 10_000.0;
        let triangular_mean = triangular_sum as f64 / 10_000.0;
        assert!(
            triangular_mean < uniform_mean,
            "triangular mean {} should be below uniform mean {}",
            triangular_mean,
            uniform_mean
        );
    }

    #[test]
    fn clamp_padding_range_clamps_into_config_bounds() {
        let cfg = ObfuscationConfig {
            padding_min: 100,
            padding_max: 500,
            ..Default::default()
        };

        // Overlapping tiers: intersection of tier and configured range.
        assert_eq!(clamp_padding_range(80, 200, &cfg), (100, 200));
        assert_eq!(clamp_padding_range(500, 900, &cfg), (500, 500));
        assert_eq!(clamp_padding_range(1, 100, &cfg), (100, 100));
        // Tier fully containing the configured range.
        assert_eq!(clamp_padding_range(1, 10_000, &cfg), (100, 500));
        // No overlap: configured range used directly.
        assert_eq!(clamp_padding_range(40, 80, &cfg), (100, 500));
        assert_eq!(clamp_padding_range(800, 1200, &cfg), (100, 500));
    }

    #[test]
    fn sampled_lengths_always_within_config_range() {
        let configs = [
            ObfuscationConfig::default(), // 40..=1200
            ObfuscationConfig {
                padding_min: 300,
                padding_max: 400,
                ..Default::default()
            },
            ObfuscationConfig {
                padding_min: 1,
                padding_max: 10_000,
                ..Default::default()
            },
        ];
        let tiers = [
            (40usize, 100usize),
            (40, 80),
            (100, 300),
            (250, 600),
            (200, 500),
            (800, 1200),
            (300, 800),
        ];

        for config in &configs {
            for dist in [
                PaddingDistribution::Uniform,
                PaddingDistribution::Triangular,
            ] {
                let mut rng = StdRng::seed_from_u64(0xC0FF_EE42);
                for &(tier_min, tier_max) in &tiers {
                    let (min, max) = clamp_padding_range(tier_min, tier_max, config);
                    for _ in 0..500 {
                        let len = sample_padding_len(&mut rng, min, max, dist);
                        assert!(
                            (config.padding_min..=config.padding_max).contains(&len),
                            "len {} outside [{}, {}] for tier {}..{}",
                            len,
                            config.padding_min,
                            config.padding_max,
                            tier_min,
                            tier_max
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn heartbeat_padding_respects_probability_and_bounds() {
        // padding_probability = 0.0 => no padding emitted at all.
        let zero = ObfuscationConfig {
            padding_probability: 0.0,
            ..Default::default()
        };
        for _ in 0..200 {
            assert!(heartbeat_padding_len(&zero).is_none());
        }

        // Obfuscation disabled => no padding emitted.
        let disabled = ObfuscationConfig {
            enabled: false,
            ..Default::default()
        };
        for _ in 0..200 {
            assert!(heartbeat_padding_len(&disabled).is_none());
        }

        // Default config: heartbeat tier 40..80 overlaps 40..1200.
        let default_cfg = ObfuscationConfig::default();
        for _ in 0..500 {
            let len = heartbeat_padding_len(&default_cfg).expect("padding");
            assert!((40..=80).contains(&len), "len {} outside 40..=80", len);
        }

        // Tier (40..80) does not overlap [200, 300]: configured range used.
        let narrow = ObfuscationConfig {
            padding_min: 200,
            padding_max: 300,
            ..Default::default()
        };
        for _ in 0..500 {
            let len = heartbeat_padding_len(&narrow).expect("padding");
            assert!(
                (200..=300).contains(&len),
                "len {} outside [{}, {}]",
                len,
                200,
                300
            );
        }
    }

    #[test]
    fn data_padding_respects_probability_and_bounds() {
        let mut rng = StdRng::seed_from_u64(0xDEAD_BEEF);

        // padding_probability = 0.0 => no padding emitted.
        let zero = ObfuscationConfig {
            padding_probability: 0.0,
            ..Default::default()
        };
        for _ in 0..2000 {
            assert!(data_padding_len(&mut rng, &zero).is_none());
        }

        // Obfuscation disabled => no padding emitted even at probability 1.0.
        let disabled = ObfuscationConfig {
            enabled: false,
            padding_probability: 1.0,
            ..Default::default()
        };
        for _ in 0..500 {
            assert!(data_padding_len(&mut rng, &disabled).is_none());
        }

        // probability 1.0 => always emitted, always inside the tier bounds.
        let always = ObfuscationConfig {
            padding_probability: 1.0,
            ..Default::default()
        };
        for _ in 0..1000 {
            let len = data_padding_len(&mut rng, &always).expect("padding");
            assert!((40..=1200).contains(&len), "len {} out of bounds", len);
        }

        // Narrow configured range: every tier clamps into [500, 700].
        let narrow = ObfuscationConfig {
            padding_probability: 1.0,
            padding_min: 500,
            padding_max: 700,
            ..Default::default()
        };
        for _ in 0..1000 {
            let len = data_padding_len(&mut rng, &narrow).expect("padding");
            assert!(
                (500..=700).contains(&len),
                "len {} outside [{}, {}]",
                len,
                500,
                700
            );
        }
    }

    #[test]
    fn independent_padding_respects_probability_and_bounds() {
        let mut rng = StdRng::seed_from_u64(0xFEED_F00D);

        let zero = ObfuscationConfig {
            padding_probability: 0.0,
            ..Default::default()
        };
        for boost in [false, true] {
            for _ in 0..500 {
                assert!(independent_padding_len(&mut rng, &zero, boost).is_none());
            }
        }

        let always = ObfuscationConfig {
            padding_probability: 1.0,
            padding_min: 60,
            padding_max: 900,
            ..Default::default()
        };
        for boost in [false, true] {
            for _ in 0..1000 {
                let len = independent_padding_len(&mut rng, &always, boost).expect("padding");
                assert!(
                    (60..=900).contains(&len),
                    "len {} outside [{}, {}] (boost={})",
                    len,
                    60,
                    900,
                    boost
                );
            }
        }
    }
}

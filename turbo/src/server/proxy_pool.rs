//! Shared connection pool for camouflage (turbo) mode proxying.
//!
//! In turbo mode every unauthenticated connection is forwarded to
//! `target_sni:443`. This module hardens that path:
//!
//! - [`ProxyTargetCache`] resolves `target_sni` once at startup and refreshes
//!   it in the background, so the probe path never performs a DNS lookup
//!   (no DNS leak, no per-probe timing oracle).
//! - [`WarmPool`] keeps a few pre-connected TCP streams to the target so
//!   probes are answered without a per-probe TCP handshake.
//! - [`relay`] copies both directions with proper half-close, an idle
//!   timeout, an absolute timeout and a per-connection byte cap, instead of
//!   an unbounded `tokio::try_join!`.
//!
//! Tunables are `pub const`s here; they become configurable later.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::Result;

/// Upstream port every probe connection is forwarded to (`target_sni:443`).
pub const UPSTREAM_PORT: u16 = 443;

/// Hard global cap on concurrent proxied connections (relays in flight).
///
/// Acquired before any upstream stream is taken or opened and held for the
/// whole relay. When the cap is reached the incoming probe is closed
/// immediately (fail closed, never queued — queueing would let a prober
/// park slots). Bounds the FD/task/bandwidth exhaustion an unauthenticated
/// flood could otherwise inflict on the VPN listener.
pub const MAX_CONCURRENT_PROXY: usize = 256;

/// Timeout for the startup DNS resolution of `target_sni`.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Base interval between background DNS refreshes of `target_sni`.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(120);

/// Jitter fraction applied to the refresh interval (±20 %).
pub const REFRESH_JITTER: f64 = 0.2;

/// First retry delay while nothing has ever resolved (doubles per failure,
/// capped at [`REFRESH_INTERVAL`]).
pub const STARTUP_RETRY_BASE: Duration = Duration::from_secs(2);

/// Maximum interval between refreshes after consecutive failures
/// (exponential backoff cap).
pub const REFRESH_BACKOFF_MAX: Duration = Duration::from_secs(300);

/// Number of pre-connected TCP streams kept warm to the target.
/// `0` disables the warm pool entirely.
pub const WARM_POOL_SIZE: usize = 2;

/// Hard cap on the warm pool size (applies once it becomes configurable).
pub const WARM_POOL_HARD_CAP: usize = 16;

/// A warm stream older than this is discarded instead of handed out.
pub const WARM_MAX_AGE: Duration = Duration::from_secs(30);

/// How often the warm pool prunes expired streams and refills itself.
pub const WARM_REFILL_INTERVAL: Duration = Duration::from_secs(1);

/// Connect timeout for direct upstream connections on pool exhaustion.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Close the connection when no bytes flow in either direction for this long.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Close the connection after this long regardless of activity.
pub const ABSOLUTE_TIMEOUT: Duration = Duration::from_secs(300);

/// Maximum bytes relayed per connection (both directions combined) before
/// the connection is closed.
pub const MAX_RELAY_BYTES: u64 = 64 * 1024 * 1024;

/// Per-direction relay buffer size.
pub const RELAY_BUFFER_SIZE: usize = 16 * 1024;

// ─── Resolver ────────────────────────────────────────────────────────────

/// Resolves a hostname to IP addresses (A and AAAA).
///
/// Abstracted behind a trait so tests can inject a fake resolver and the
/// proxy path never needs DNS at all (only startup/refresh do, in the
/// background).
#[async_trait]
pub trait TargetResolver: Send + Sync {
    async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>>;
}

/// Resolver backed by the system resolver via tokio's blocking DNS lookup.
pub struct SystemResolver;

/// Returns `true` only for globally routable unicast IP addresses that are safe
/// to dial as an upstream camouflage proxy target (blocks SSRF against loopback,
/// cloud metadata `169.254.0.0/16`, RFC1918/ULA private ranges, multicast,
/// broadcast, CGNAT, and IPv4-mapped internal addresses).
pub fn is_safe_proxy_target_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_documentation()
            {
                return false;
            }
            // Shared Address Space (RFC 6598): 100.64.0.0/10
            if a == 100 && (64..=127).contains(&b) {
                return false;
            }
            // "This network" (0.0.0.0/8) and Reserved / Future use (240.0.0.0/4)
            if a == 0 || a >= 240 {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_safe_proxy_target_ip(IpAddr::V4(mapped));
            }
            if v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() {
                return false;
            }
            let seg0 = v6.segments()[0];
            // Unique Local Addresses (fc00::/7)
            if (seg0 & 0xfe00) == 0xfc00 {
                return false;
            }
            // Unicast Link-Local (fe80::/10) and deprecated Site-Local (fec0::/10)
            if (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xffc0) == 0xfec0 {
                return false;
            }
            // Documentation prefix (2001:db8::/32)
            if seg0 == 0x2001 && v6.segments()[1] == 0x0db8 {
                return false;
            }
            true
        }
    }
}

#[async_trait]
impl TargetResolver for SystemResolver {
    async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        // Dedup while preserving the order returned by getaddrinfo (A and
        // AAAA both arrive here), filtering out non-global/internal IPs to
        // prevent SSRF and self-proxy loops.
        let mut seen: Vec<IpAddr> = Vec::new();
        for addr in tokio::net::lookup_host((host, 0)).await? {
            let ip = addr.ip();
            if !is_safe_proxy_target_ip(ip) {
                warn!(
                    "Ignoring non-public proxy target IP {} resolved for '{}'",
                    ip, host
                );
                continue;
            }
            if !seen.contains(&ip) {
                seen.push(ip);
            }
        }
        Ok(seen)
    }
}

// ─── Proxy target cache ──────────────────────────────────────────────────

#[derive(Default)]
struct CacheState {
    addrs: Vec<IpAddr>,
    consecutive_failures: u32,
}

/// Round-robin cache of resolved addresses for the proxy target.
///
/// Resolved once at startup, refreshed in the background; the last good
/// address set is kept across refresh failures. The probe path only ever
/// calls [`ProxyTargetCache::next_addr`], which never touches DNS.
pub struct ProxyTargetCache {
    host: String,
    port: u16,
    resolver: Arc<dyn TargetResolver>,
    state: RwLock<CacheState>,
    round_robin: AtomicU64,
}

impl ProxyTargetCache {
    /// Resolves `host` once (bounded by [`RESOLVE_TIMEOUT`]) and returns the
    /// cache WITHOUT background tasks: the owner (e.g. [`ProxyPool`]) spawns
    /// the refresh loop itself so it can abort it on drop.
    ///
    /// On startup failure the cache starts empty and the owner keeps
    /// retrying in the background — the probe path closes connections
    /// instead of doing DNS.
    pub async fn create(
        host: impl Into<String>,
        port: u16,
        resolver: Arc<dyn TargetResolver>,
    ) -> Arc<Self> {
        let cache = Arc::new(Self {
            host: host.into(),
            port,
            resolver,
            state: RwLock::new(CacheState::default()),
            round_robin: AtomicU64::new(0),
        });

        match tokio::time::timeout(RESOLVE_TIMEOUT, cache.resolver.resolve(&cache.host)).await {
            Ok(Ok(addrs)) if !addrs.is_empty() => {
                debug!(
                    "Resolved proxy target '{}': {} address(es)",
                    cache.host,
                    addrs.len()
                );
                let mut state = cache.state.write().unwrap();
                state.addrs = addrs;
                state.consecutive_failures = 0;
            }
            _ => {
                debug!(
                    "Initial resolution of proxy target '{}' failed; starting with an \
                     empty cache and retrying in the background",
                    cache.host
                );
                // Count it as a failure so refresh_loop uses the fast
                // startup-retry schedule while the cache is still empty.
                cache.state.write().unwrap().consecutive_failures = 1;
            }
        }

        cache
    }

    /// Background DNS refresh loop. Owned by [`ProxyPool`], which aborts it
    /// on drop. Refresh interval: [`REFRESH_INTERVAL`] with exponential
    /// backoff on consecutive failures (capped) and ±[`REFRESH_JITTER`]
    /// jitter.
    pub(crate) async fn refresh_loop(self: Arc<Self>) {
        loop {
            let failures = self.consecutive_failures();
            let delay = if self.has_addrs() {
                self.jittered_interval(failures)
            } else {
                Self::startup_retry_delay(failures)
            };
            tokio::time::sleep(delay).await;
            self.refresh_once().await;
        }
    }

    fn has_addrs(&self) -> bool {
        !self.state.read().unwrap().addrs.is_empty()
    }

    /// Retry delay while nothing has ever resolved: 2s, 4s, 8s, ... capped
    /// at [`REFRESH_INTERVAL`].
    fn startup_retry_delay(failures: u32) -> Duration {
        STARTUP_RETRY_BASE
            .saturating_mul(1u32 << failures.saturating_sub(1).min(8))
            .min(REFRESH_INTERVAL)
    }

    fn consecutive_failures(&self) -> u32 {
        self.state.read().unwrap().consecutive_failures
    }

    /// Refresh interval with exponential backoff on consecutive failures
    /// and ±[`REFRESH_JITTER`] jitter, clamped to [`REFRESH_BACKOFF_MAX`]
    /// AFTER the jitter so the interval can never exceed the cap.
    fn jittered_interval(&self, failures: u32) -> Duration {
        let backoff = REFRESH_INTERVAL.saturating_mul(1u32 << failures.min(8));
        let jitter = rand::thread_rng().gen_range(-REFRESH_JITTER..=REFRESH_JITTER);
        backoff.mul_f64(1.0 + jitter).min(REFRESH_BACKOFF_MAX)
    }

    /// One background refresh. `true` on success; on failure the last good
    /// addresses are kept and the failure counter grows (driving backoff).
    pub(crate) async fn refresh_once(&self) -> bool {
        let resolved =
            tokio::time::timeout(RESOLVE_TIMEOUT, self.resolver.resolve(&self.host)).await;
        match resolved {
            Ok(Ok(addrs)) if !addrs.is_empty() => {
                debug!(
                    "Refreshed proxy target '{}': {} address(es)",
                    self.host,
                    addrs.len()
                );
                let mut state = self.state.write().unwrap();
                state.addrs = addrs;
                state.consecutive_failures = 0;
                true
            }
            _ => {
                debug!(
                    "Refresh of proxy target '{}' failed; keeping last known addresses",
                    self.host
                );
                self.state.write().unwrap().consecutive_failures += 1;
                false
            }
        }
    }

    /// Next address in round-robin order across all resolved addresses
    /// (A and AAAA interleaved as returned by the resolver). `None` only
    /// when nothing has ever resolved: the caller must close the probe
    /// connection rather than resolve DNS on the probe path.
    ///
    /// Test-facing single-address view of [`ProxyTargetCache::addrs_from_next`];
    /// production code iterates all addresses instead.
    #[cfg(test)]
    pub fn next_addr(&self) -> Option<SocketAddr> {
        self.addrs_from_next()?.into_iter().next()
    }

    /// ALL cached addresses in round-robin order, starting at the next
    /// round-robin index (which advances, so successive calls rotate).
    /// `None` only when nothing has ever resolved.
    fn addrs_from_next(&self) -> Option<Vec<SocketAddr>> {
        let state = self.state.read().unwrap();
        if state.addrs.is_empty() {
            return None;
        }
        let len = state.addrs.len();
        let start = (self.round_robin.fetch_add(1, Ordering::Relaxed) % len as u64) as usize;
        Some(
            (0..len)
                .map(|i| SocketAddr::new(state.addrs[(start + i) % len], self.port))
                .collect(),
        )
    }
}

// ─── Warm pool ───────────────────────────────────────────────────────────

struct WarmSlot {
    stream: TcpStream,
    created: std::time::Instant,
}

struct WarmInner {
    cache: Arc<ProxyTargetCache>,
    size: usize,
    max_age: Duration,
    refill_interval: Duration,
    slots: tokio::sync::Mutex<Vec<WarmSlot>>,
    in_flight: AtomicUsize,
    notify: Notify,
}

/// A pool of pre-connected TCP streams to the proxy target.
///
/// Streams are established in the background, handed out only when young
/// ([`WARM_MAX_AGE`]) and healthy (no EOF, error or unsolicited data from
/// the target), and refilled asynchronously. On exhaustion the caller falls
/// back to a direct connect against a cached [`SocketAddr`].
#[derive(Clone)]
pub struct WarmPool {
    inner: Arc<WarmInner>,
}

impl WarmPool {
    fn new(
        cache: Arc<ProxyTargetCache>,
        size: usize,
        max_age: Duration,
        refill_interval: Duration,
    ) -> Self {
        Self {
            inner: Arc::new(WarmInner {
                cache,
                size: size.min(WARM_POOL_HARD_CAP),
                max_age,
                refill_interval,
                slots: tokio::sync::Mutex::new(Vec::new()),
                in_flight: AtomicUsize::new(0),
                notify: Notify::new(),
            }),
        }
    }

    /// Takes a warm stream if one is young and healthy; otherwise (or when
    /// the pool is disabled) connects directly to the cached addresses.
    pub(crate) async fn acquire(&self) -> Option<TcpStream> {
        if let Some(stream) = self.take_healthy().await {
            self.inner.notify.notify_one();
            return Some(stream);
        }
        if self.inner.size > 0 {
            // Kick the refiller; the direct connect below must not wait on it.
            self.inner.notify.notify_one();
        }

        // Exhaustion fallback: direct connect against the cached addresses —
        // still no DNS lookup on the probe path.
        connect_cached(Arc::clone(&self.inner.cache), CONNECT_TIMEOUT).await
    }

    async fn take_healthy(&self) -> Option<TcpStream> {
        if self.inner.size == 0 {
            return None;
        }
        let mut slots = self.inner.slots.lock().await;
        while let Some(mut slot) = slots.pop() {
            if slot.created.elapsed() >= self.inner.max_age {
                debug!(
                    "Discarding warm connection older than {} s",
                    self.inner.max_age.as_secs()
                );
                continue;
            }
            if !is_healthy(&mut slot.stream) {
                debug!("Discarding warm connection that closed or received unsolicited data");
                continue;
            }
            debug!("Reusing warm upstream connection");
            return Some(slot.stream);
        }
        None
    }

    /// Drops warm streams past [`WARM_MAX_AGE`].
    pub(crate) async fn prune(&self) {
        let mut slots = self.inner.slots.lock().await;
        let before = slots.len();
        slots.retain(|slot| slot.created.elapsed() < self.inner.max_age);
        if slots.len() != before {
            debug!("Pruned {} expired warm connection(s)", before - slots.len());
        }
    }

    /// Removes expired streams and tops the pool back up (asynchronously).
    pub(crate) async fn top_up(&self) {
        self.prune().await;
        loop {
            let slots = self.inner.slots.lock().await;
            let needed = self
                .inner
                .size
                .saturating_sub(slots.len() + self.inner.in_flight.load(Ordering::Relaxed));
            drop(slots);
            if needed == 0 {
                return;
            }
            // Reserve the round-robin start position now so concurrent
            // top-ups rotate rather than all trying the same first address.
            let Some(addrs) = self.inner.cache.addrs_from_next() else {
                return; // Nothing resolved yet; the refiller retries later.
            };
            self.inner.in_flight.fetch_add(1, Ordering::Relaxed);
            let inner = Arc::clone(&self.inner);
            tokio::spawn(async move {
                let slot = connect_cached_list(addrs, CONNECT_TIMEOUT)
                    .await
                    .map(|stream| WarmSlot {
                        stream,
                        created: std::time::Instant::now(),
                    });
                let mut slots = inner.slots.lock().await;
                inner.in_flight.fetch_sub(1, Ordering::Relaxed);
                if let Some(slot) = slot {
                    if slots.len() < inner.size {
                        slots.push(slot);
                    }
                }
            });
        }
    }

    #[cfg(test)]
    pub(crate) async fn warm_len(&self) -> usize {
        self.inner.slots.lock().await.len()
    }
}

/// Connects to the cached upstream addresses in round-robin order within
/// ONE overall `budget`, so one dead or unroutable address (e.g. an AAAA
/// without an IPv6 route, or a blackholed one whose connect hangs) is skipped
/// instead of failing the whole attempt. Each attempt gets an equal share of
/// the remaining budget (see `connect_list_with`), so later addresses are
/// always tried.
pub(crate) async fn connect_cached(
    cache: Arc<ProxyTargetCache>,
    budget: Duration,
) -> Option<TcpStream> {
    let addrs = cache.addrs_from_next()?;
    connect_cached_list(addrs, budget).await
}

async fn connect_cached_list(addrs: Vec<SocketAddr>, budget: Duration) -> Option<TcpStream> {
    connect_list_with(addrs, budget, |addr| async move {
        let stream = TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    })
    .await
}

/// Tries `addrs` in order within ONE overall `budget`. Each attempt is capped
/// at `remaining / addresses_left` (this one included), so an address that
/// hangs (blackholed, silently dropped packets) cannot starve the ones after
/// it, while the last address still gets everything that is left. A refused
/// or timed-out attempt moves on to the next address; `None` is returned only
/// when every address failed or the overall budget ran out.
///
/// Tradeoff: with N addresses the first gets only `budget / N` (e.g. 750 ms
/// for 4 addresses out of 3 s), so a live but lossy address that needs a SYN
/// retransmit may be cut short. The next address is still tried, and the
/// whole walk stays within the one budget.
async fn connect_list_with<S, F, Fut>(
    addrs: Vec<SocketAddr>,
    budget: Duration,
    connect: F,
) -> Option<S>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<S>>,
{
    let deadline = tokio::time::Instant::now() + budget;
    let total = addrs.len();
    for (i, addr) in addrs.into_iter().enumerate() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            debug!(
                "Upstream connect budget of {} ms exhausted before {}",
                budget.as_millis(),
                addr
            );
            return None;
        }
        let left = u32::try_from(total - i).unwrap_or(u32::MAX).max(1);
        let attempt = remaining / left;
        debug!(
            "Connecting upstream to {} (up to {} ms)",
            addr,
            attempt.as_millis()
        );
        match tokio::time::timeout(attempt, connect(addr)).await {
            Ok(Ok(stream)) => return Some(stream),
            Ok(Err(e)) => {
                debug!(
                    "Connect to upstream {} failed: {}; trying next cached address",
                    addr, e
                );
            }
            Err(_) => {
                debug!(
                    "Connect to upstream {} did not finish within {} ms; \
                     trying next cached address",
                    addr,
                    attempt.as_millis()
                );
            }
        }
    }
    debug!("All cached upstream addresses failed within the connect budget");
    None
}

/// Background warm-pool refill loop. Owned by [`ProxyPool`], which aborts
/// it on drop. Prunes expired streams and tops the pool up on a tick or
/// whenever a hand-out kicks the [`Notify`].
pub(crate) async fn refill_loop(pool: WarmPool) {
    pool.top_up().await;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(pool.inner.refill_interval) => {}
            _ = pool.inner.notify.notified() => {}
        }
        pool.top_up().await;
    }
}

/// Non-blocking health check: a warm stream is usable only if the target has
/// not already sent data (unsolicited), closed the connection (EOF) or
/// errored.
fn is_healthy(stream: &mut TcpStream) -> bool {
    let mut probe = [0u8; 16];
    match stream.try_read(&mut probe) {
        Err(e) if e.kind() == ErrorKind::WouldBlock => true,
        // EOF from the target, or data the target sent before the client
        // asked for anything (e.g. a reset or a hijacked connection).
        Ok(_) | Err(_) => false,
    }
}

// ─── Pool (cache + warm) ─────────────────────────────────────────────────

/// Bounded relay tunables, overridable by tests via constructors.
#[derive(Clone, Copy, Debug)]
pub struct RelayLimits {
    /// Close when no bytes flow in either direction for this long.
    pub idle: Duration,
    /// Close after this long regardless of activity.
    pub absolute: Duration,
    /// Maximum bytes relayed per connection (both directions combined).
    pub max_bytes: u64,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            idle: IDLE_TIMEOUT,
            absolute: ABSOLUTE_TIMEOUT,
            max_bytes: MAX_RELAY_BYTES,
        }
    }
}

/// The shared per-server proxy pool: DNS cache + warm connections to the
/// camouflage target. Created once at server startup and passed to every
/// probe connection.
///
/// Owns the background refresh/refill tasks (aborted on drop) and the
/// global concurrent-proxy cap.
pub struct ProxyPool {
    cache: Arc<ProxyTargetCache>,
    warm: WarmPool,
    limits: RelayLimits,
    proxy_slots: Arc<Semaphore>,
    tasks: Vec<JoinHandle<()>>,
}

impl ProxyPool {
    /// Creates the pool: resolves the target at startup (bounded) and
    /// starts the background DNS refresher and warm-pool refiller.
    pub async fn new(host: &str) -> Arc<Self> {
        let cache =
            ProxyTargetCache::create(host.to_string(), UPSTREAM_PORT, Arc::new(SystemResolver))
                .await;
        let warm = WarmPool::new(
            Arc::clone(&cache),
            WARM_POOL_SIZE,
            WARM_MAX_AGE,
            WARM_REFILL_INTERVAL,
        );
        let tasks = vec![
            tokio::spawn(Arc::clone(&cache).refresh_loop()),
            tokio::spawn(refill_loop(warm.clone())),
        ];
        Arc::new(Self {
            cache,
            warm,
            limits: RelayLimits::default(),
            proxy_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_PROXY)),
            tasks,
        })
    }

    /// Test constructor: injected resolver, explicit warm-pool tunables,
    /// relay limits and concurrent-proxy cap. With
    /// `spawn_background_tasks = false` no background tasks are started;
    /// tests drive [`ProxyPool::top_up`] manually.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub async fn for_tests(
        host: &str,
        port: u16,
        resolver: Arc<dyn TargetResolver>,
        warm_size: usize,
        warm_max_age: Duration,
        refill_interval: Duration,
        limits: RelayLimits,
        max_concurrent: usize,
        spawn_background_tasks: bool,
    ) -> Arc<Self> {
        let cache = ProxyTargetCache::create(host.to_string(), port, resolver).await;
        let warm = WarmPool::new(cache.clone(), warm_size, warm_max_age, refill_interval);
        let tasks = if spawn_background_tasks {
            vec![
                tokio::spawn(Arc::clone(&cache).refresh_loop()),
                tokio::spawn(refill_loop(warm.clone())),
            ]
        } else {
            Vec::new()
        };
        Arc::new(Self {
            cache,
            warm,
            limits,
            proxy_slots: Arc::new(Semaphore::new(max_concurrent)),
            tasks,
        })
    }

    /// Try to take one of the global concurrent-proxy slots without waiting.
    /// `None` means the cap is reached: the caller must fail closed (close
    /// the probe immediately) instead of queueing.
    pub(crate) fn try_acquire_proxy_slot(&self) -> Option<OwnedSemaphorePermit> {
        self.proxy_slots.clone().try_acquire_owned().ok()
    }

    pub fn target_host(&self) -> &str {
        &self.cache.host
    }

    pub(crate) fn limits(&self) -> &RelayLimits {
        &self.limits
    }

    /// Acquires an upstream connection: a warm stream if available, else a
    /// direct connect to the cached addresses; `None` means "close the
    /// probe" (empty cache, no DNS on the probe path, ever).
    pub(crate) async fn acquire(&self) -> Option<TcpStream> {
        self.warm.acquire().await
    }

    #[cfg(test)]
    pub(crate) async fn top_up(&self) {
        self.warm.top_up().await;
    }

    #[cfg(test)]
    pub(crate) async fn prune(&self) {
        self.warm.prune().await;
    }

    #[cfg(test)]
    pub(crate) async fn warm_len(&self) -> usize {
        self.warm.warm_len().await
    }
}

impl Drop for ProxyPool {
    fn drop(&mut self) {
        for handle in self.tasks.drain(..) {
            handle.abort();
        }
    }
}

// ─── Bounded bidirectional relay ─────────────────────────────────────────

/// Copies `source` <-> `target` with proper half-close, an idle timeout, an
/// absolute timeout and a per-connection byte cap.
///
/// Bounds that always hold, even against a peer that stops reading:
/// - the whole loop runs under `timeout(limits.absolute)`, so the relay can
///   never outlive [`ABSOLUTE_TIMEOUT`];
/// - every `write_all`/`shutdown` is bounded by `timeout_at` against the
///   idle deadline, which is reset whenever a byte is forwarded in either
///   direction — a stalled write (peer with a full receive window) closes
///   the connection on the idle bound, not never;
/// - the byte budget is enforced BEFORE forwarding: a chunk that would
///   exceed [`MAX_RELAY_BYTES`] is truncated to the remaining budget,
///   forwarded, and the connection is then closed — the cap is never
///   exceeded.
///
/// When one direction hits EOF its *other* side's write half is shut down
/// (forwarding the FIN) while the opposite direction keeps running. The
/// connection is dropped entirely (closing both sockets) on idle/absolute
/// timeout, byte-cap exhaustion or any I/O error.
pub(crate) async fn relay<S>(source: S, target: TcpStream, limits: &RelayLimits) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let _ = target.set_nodelay(true);

    let (mut source_read, mut source_write) = tokio::io::split(source);
    let (mut target_read, mut target_write) = tokio::io::split(target);

    let budget = Arc::new(AtomicU64::new(limits.max_bytes));
    let started = tokio::time::Instant::now();
    // Milliseconds since `started` of the most recent forwarded bytes in either direction.
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let abort_notify = Arc::new(Notify::new());
    let aborted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let idle = limits.idle;
    let max_bytes = limits.max_bytes;

    let reserve_budget = |budget: &AtomicU64, n: usize| -> usize {
        let mut cur = budget.load(Ordering::SeqCst);
        loop {
            let take = (n as u64).min(cur);
            match budget.compare_exchange_weak(cur, cur - take, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return take as usize,
                Err(next) => cur = next,
            }
        }
    };

    let trigger_abort = |aborted: &std::sync::atomic::AtomicBool, notify: &Notify| {
        aborted.store(true, Ordering::Release);
        notify.notify_waiters();
    };

    let c2t = {
        let budget = budget.clone();
        let last_activity_ms = last_activity_ms.clone();
        let abort_notify = abort_notify.clone();
        let aborted = aborted.clone();
        async move {
            let mut buf = vec![0u8; RELAY_BUFFER_SIZE];
            loop {
                if aborted.load(Ordering::Acquire) {
                    return;
                }
                let read = tokio::select! {
                    biased;
                    _ = abort_notify.notified() => return,
                    r = source_read.read(&mut buf) => r,
                };
                match read {
                    Ok(0) => {
                        debug!("Relay: client EOF; shutting down target write side");
                        let shutdown = tokio::select! {
                            biased;
                            _ = abort_notify.notified() => return,
                            r = target_write.shutdown() => r,
                        };
                        if let Err(e) = shutdown {
                            debug!("Relay: target shutdown failed ({e}); closing connection");
                            trigger_abort(&aborted, &abort_notify);
                        }
                        return;
                    }
                    Ok(n) => {
                        let to_write = reserve_budget(&budget, n);
                        if to_write > 0 {
                            let written = tokio::select! {
                                biased;
                                _ = abort_notify.notified() => return,
                                r = target_write.write_all(&buf[..to_write]) => r,
                            };
                            if let Err(e) = written {
                                debug!("Relay: target write failed ({e}); closing connection");
                                trigger_abort(&aborted, &abort_notify);
                                return;
                            }
                            let elapsed_ms =
                                started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                            last_activity_ms.store(elapsed_ms, Ordering::Relaxed);
                        }
                        if to_write < n {
                            debug!(
                                "Relay hit the {} MiB per-connection byte cap; closing connection",
                                max_bytes / (1024 * 1024)
                            );
                            trigger_abort(&aborted, &abort_notify);
                            return;
                        }
                    }
                    Err(e) => {
                        debug!("Relay: client read error: {e}; closing connection");
                        trigger_abort(&aborted, &abort_notify);
                        return;
                    }
                }
            }
        }
    };

    let t2c = {
        let budget = budget.clone();
        let last_activity_ms = last_activity_ms.clone();
        let abort_notify = abort_notify.clone();
        let aborted = aborted.clone();
        async move {
            let mut buf = vec![0u8; RELAY_BUFFER_SIZE];
            loop {
                if aborted.load(Ordering::Acquire) {
                    return;
                }
                let read = tokio::select! {
                    biased;
                    _ = abort_notify.notified() => return,
                    r = target_read.read(&mut buf) => r,
                };
                match read {
                    Ok(0) => {
                        debug!("Relay: target EOF; shutting down client write side");
                        let shutdown = tokio::select! {
                            biased;
                            _ = abort_notify.notified() => return,
                            r = source_write.shutdown() => r,
                        };
                        if let Err(e) = shutdown {
                            debug!("Relay: client shutdown failed ({e}); closing connection");
                            trigger_abort(&aborted, &abort_notify);
                        }
                        return;
                    }
                    Ok(n) => {
                        let to_write = reserve_budget(&budget, n);
                        if to_write > 0 {
                            let written = tokio::select! {
                                biased;
                                _ = abort_notify.notified() => return,
                                r = source_write.write_all(&buf[..to_write]) => r,
                            };
                            if let Err(e) = written {
                                debug!("Relay: client write failed ({e}); closing connection");
                                trigger_abort(&aborted, &abort_notify);
                                return;
                            }
                            let elapsed_ms =
                                started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                            last_activity_ms.store(elapsed_ms, Ordering::Relaxed);
                        }
                        if to_write < n {
                            debug!(
                                "Relay hit the {} MiB per-connection byte cap; closing connection",
                                max_bytes / (1024 * 1024)
                            );
                            trigger_abort(&aborted, &abort_notify);
                            return;
                        }
                    }
                    Err(e) => {
                        debug!("Relay: target read error: {e}; closing connection");
                        trigger_abort(&aborted, &abort_notify);
                        return;
                    }
                }
            }
        }
    };

    let idle_watchdog = async {
        loop {
            let last_ms = last_activity_ms.load(Ordering::Relaxed);
            let deadline = started + Duration::from_millis(last_ms) + idle;
            let now = tokio::time::Instant::now();
            if now >= deadline {
                debug!(
                    "Relay idle for {} s with no bytes in either direction; closing connection",
                    idle.as_secs()
                );
                trigger_abort(&aborted, &abort_notify);
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    };

    let copy = async {
        tokio::select! {
            _ = async { tokio::join!(c2t, t2c); } => {
                debug!("Relay finished: both directions closed");
            }
            _ = idle_watchdog => {}
        }
    };

    match tokio::time::timeout(limits.absolute, copy).await {
        Ok(()) => Ok(()),
        Err(_) => {
            debug!(
                "Relay hit the absolute timeout of {} s; closing connection",
                limits.absolute.as_secs()
            );
            Ok(())
        }
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::dispatcher::{proxy_connection, PrefixedStream};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // ─── connect_list_with (fake connector, virtual time) ─────────────────

    fn fake_addrs(n: u8) -> Vec<SocketAddr> {
        (1..=n)
            .map(|i| SocketAddr::from(([192, 0, 2, i], 443)))
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn connect_list_skips_hanging_first_address() {
        let addrs = fake_addrs(2);
        let live = addrs[1];
        let start = tokio::time::Instant::now();
        let got = connect_list_with(addrs, Duration::from_secs(3), |addr| async move {
            if addr == live {
                Ok(addr)
            } else {
                std::future::pending().await
            }
        })
        .await;
        assert_eq!(got, Some(live));
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn connect_list_all_hang_returns_none_within_budget() {
        let budget = Duration::from_secs(3);
        let start = tokio::time::Instant::now();
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let got: Option<SocketAddr> = connect_list_with(fake_addrs(3), budget, |_| {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { std::future::pending().await }
        })
        .await;
        assert_eq!(got, None);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert!(start.elapsed() <= budget);
    }

    #[tokio::test(start_paused = true)]
    async fn connect_list_single_address_gets_full_budget() {
        let budget = Duration::from_secs(3);
        let start = tokio::time::Instant::now();
        // Completes just inside the budget: only possible if the lone
        // address is not capped below the whole budget.
        let got = connect_list_with(fake_addrs(1), budget, |addr| async move {
            tokio::time::sleep(Duration::from_millis(2900)).await;
            Ok(addr)
        })
        .await;
        assert!(got.is_some());
        assert!(start.elapsed() < budget);

        // And a hang on the lone address is cut off at the full budget.
        let start = tokio::time::Instant::now();
        let got: Option<SocketAddr> = connect_list_with(fake_addrs(1), budget, |_| async {
            std::future::pending().await
        })
        .await;
        assert_eq!(got, None);
        assert_eq!(start.elapsed(), budget);
    }

    // ─── Test doubles ─────────────────────────────────────────────────────

    /// Resolver whose address list can be emptied mid-test to simulate a
    /// failing refresh; counts every call so tests can assert that the
    /// probe path performs no DNS lookups.
    struct ScriptedResolver {
        addrs: Mutex<Vec<IpAddr>>,
        calls: AtomicUsize,
    }

    impl ScriptedResolver {
        fn new(addrs: Vec<IpAddr>) -> Self {
            Self {
                addrs: Mutex::new(addrs),
                calls: AtomicUsize::new(0),
            }
        }

        fn failing() -> Self {
            Self::new(Vec::new())
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl TargetResolver for ScriptedResolver {
        async fn resolve(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let guard = self.addrs.lock().unwrap();
            if guard.is_empty() {
                Err(std::io::Error::new(ErrorKind::NotFound, "no addresses"))
            } else {
                Ok(guard.clone())
            }
        }
    }

    #[tokio::test]
    async fn initial_resolve_failure_counts_and_retries_fast() {
        let cache = ProxyTargetCache::create(
            "example.invalid",
            443,
            Arc::new(ScriptedResolver::failing()),
        )
        .await;
        assert_eq!(cache.consecutive_failures(), 1);
        assert!(!cache.has_addrs());
        assert_eq!(
            ProxyTargetCache::startup_retry_delay(1),
            Duration::from_secs(2)
        );
        assert_eq!(
            ProxyTargetCache::startup_retry_delay(3),
            Duration::from_secs(8)
        );
        assert_eq!(ProxyTargetCache::startup_retry_delay(100), REFRESH_INTERVAL);
    }

    /// Binds an ephemeral loopback listener and returns the connected
    /// (server-side, client-side) stream pair.
    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    /// Waits until `value() == expected`, polling so tests are independent
    /// of task scheduling.
    async fn wait_for(expected: usize, value: impl Fn() -> usize, what: &str) {
        // Generous: polling returns immediately on success, and a refused
        // connect to a dead loopback alias can take ~2s on Windows (SYN retries).
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while value() != expected {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what} == {expected} (now {})",
                value()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn default_limits() -> RelayLimits {
        RelayLimits {
            idle: Duration::from_millis(500),
            absolute: Duration::from_secs(5),
            max_bytes: MAX_RELAY_BYTES,
        }
    }

    /// Spawns an echo server on `listener` that counts accepts and echoes
    /// every received chunk back.
    fn spawn_echo_server(listener: TcpListener, accepts: Arc<AtomicUsize>) {
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                accepts.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
    }

    /// Spawns a target that counts every byte it receives until EOF.
    async fn spawn_counting_target() -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(AtomicUsize::new(0));
        let received_for_task = received.clone();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 1024];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                received_for_task.fetch_add(n, Ordering::SeqCst);
            }
        });
        (addr, received)
    }

    // ─── ProxyTargetCache ────────────────────────────────────────────────

    #[tokio::test]
    async fn system_resolver_rejects_loopback_and_internal_targets() {
        let cache =
            ProxyTargetCache::create("localhost", UPSTREAM_PORT, Arc::new(SystemResolver)).await;
        assert!(
            cache.next_addr().is_none(),
            "SystemResolver must reject loopback SSRF targets"
        );

        // Verify SSRF IP classification directly across IPv4 and IPv6 ranges.
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_safe_proxy_target_ip(ip), "{blocked} must be rejected");
        }
        for allowed in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_safe_proxy_target_ip(ip), "{allowed} must be allowed");
        }
    }

    #[tokio::test]
    async fn cache_round_robins_addresses() {
        let resolver = Arc::new(ScriptedResolver::new(vec![
            IpAddr::from([127, 0, 0, 1]),
            IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]),
        ]));
        let cache = ProxyTargetCache::create("round.robin.test", 443, resolver).await;

        let first = cache.next_addr().unwrap();
        let second = cache.next_addr().unwrap();
        let third = cache.next_addr().unwrap();

        assert_ne!(first.ip(), second.ip(), "addresses must rotate");
        assert_eq!(first, third, "round-robin must wrap around");
        assert_eq!(second.ip(), IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]));
    }

    #[tokio::test]
    async fn refresh_failure_keeps_last_good_addresses() {
        let fake = Arc::new(ScriptedResolver::new(vec![IpAddr::from([127, 0, 0, 1])]));
        let resolver: Arc<dyn TargetResolver> = fake.clone();
        let cache = ProxyTargetCache::create("keeps.last.test", 443, resolver).await;
        assert!(cache.next_addr().is_some());

        // Simulate a DNS outage: the resolver now always fails.
        fake.addrs.lock().unwrap().clear();

        let addr_before = cache.next_addr().unwrap();
        assert!(
            !cache.refresh_once().await,
            "empty resolver must fail the refresh"
        );
        assert_eq!(
            cache.next_addr(),
            Some(addr_before),
            "last good addresses must survive a failed refresh"
        );
    }

    // ─── Empty cache: close probes, never DNS on the probe path ─────────

    #[tokio::test]
    async fn empty_cache_closes_probe_without_dns() {
        let resolver = Arc::new(ScriptedResolver::failing());
        let pool = ProxyPool::for_tests(
            "probe-blocked.invalid",
            443,
            resolver.clone(),
            0, // warm pool disabled: nothing may connect
            WARM_MAX_AGE,
            Duration::from_secs(3600),
            default_limits(),
            MAX_CONCURRENT_PROXY,
            false, // no background tasks
        )
        .await;

        let calls_after_startup = resolver.calls();
        assert_eq!(
            calls_after_startup, 1,
            "startup performs exactly one lookup"
        );

        let (source, mut probe) = socket_pair().await;
        let source = PrefixedStream::new(b"GET / HTTP/1.1\r\n\r\n".to_vec(), source);
        let pool_for_task = pool.clone();
        let handle =
            tokio::spawn(async move { proxy_connection(Box::new(source), &pool_for_task).await });

        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), probe.read(&mut buf))
            .await
            .expect("proxy must close the probe promptly when the cache is empty")
            .unwrap();
        assert_eq!(n, 0, "probe must be closed, not served");
        handle.await.unwrap().unwrap();

        assert_eq!(
            resolver.calls(),
            calls_after_startup,
            "no DNS lookup may happen on the probe path"
        );
    }

    // ─── Warm pool ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn warm_streams_are_used_before_direct_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        spawn_echo_server(listener, accepts.clone());

        let resolver = Arc::new(ScriptedResolver::new(vec![IpAddr::from([127, 0, 0, 1])]));
        let pool = ProxyPool::for_tests(
            "warm.test",
            port,
            resolver,
            1, // exactly one warm stream
            WARM_MAX_AGE,
            Duration::from_secs(3600),
            default_limits(),
            MAX_CONCURRENT_PROXY,
            false, // no background tasks
        )
        .await;
        pool.top_up().await;
        wait_for(1, || accepts.load(Ordering::SeqCst), "warm accept").await;
        assert_eq!(pool.warm_len().await, 1);

        let (source, mut probe) = socket_pair().await;
        let source = PrefixedStream::new(b"PING".to_vec(), source);
        let pool_for_task = pool.clone();
        let handle =
            tokio::spawn(async move { proxy_connection(Box::new(source), &pool_for_task).await });

        probe.write_all(b"BODY").await.unwrap();
        let mut got = [0u8; 8]; // "PING" prefix + "BODY"
        tokio::time::timeout(Duration::from_secs(2), probe.read_exact(&mut got))
            .await
            .expect("echo must come back through the warm stream")
            .unwrap();
        assert_eq!(&got, b"PINGBODY");
        handle.await.unwrap().unwrap();

        // If the probe had direct-connected instead of reusing the warm
        // stream, the echo server would have accepted a second connection.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "the pre-warmed connection must serve the probe"
        );
    }

    #[tokio::test]
    async fn aged_out_warm_streams_are_pruned() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));

        // A target that accepts but stays silent (warm streams must be
        // healthy to be pruned by age, not by health).
        let listener_for_task = listener;
        let accepts_for_task = accepts.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener_for_task.accept().await {
                accepts_for_task.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut sink = [0u8; 64];
                    while stream.read(&mut sink).await.unwrap_or(0) > 0 {}
                });
            }
        });

        let resolver = Arc::new(ScriptedResolver::new(vec![IpAddr::from([127, 0, 0, 1])]));
        let pool = ProxyPool::for_tests(
            "aging.test",
            port,
            resolver,
            1, // exactly one warm stream
            Duration::from_millis(20),
            Duration::from_secs(3600), // no background refill in this test
            default_limits(),
            MAX_CONCURRENT_PROXY,
            false, // no background tasks
        )
        .await;
        pool.top_up().await;
        wait_for(1, || accepts.load(Ordering::SeqCst), "warm accept").await;
        assert_eq!(pool.warm_len().await, 1);

        // Past the max age the stream must be dropped, not handed out.
        tokio::time::sleep(Duration::from_millis(50)).await;
        pool.prune().await;
        assert_eq!(
            pool.warm_len().await,
            0,
            "aged-out warm stream must be dropped"
        );

        // acquire() no longer returns the aged stream: it falls back to a
        // fresh direct connect.
        assert!(pool.acquire().await.is_some());
        wait_for(2, || accepts.load(Ordering::SeqCst), "direct accept").await;
    }

    #[tokio::test]
    async fn unsolicited_data_warm_stream_is_discarded() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));

        // A "target" that talks first on its first connection: that warm
        // stream must never be handed out.
        let listener_for_task = listener;
        let accepts_for_task = accepts.clone();
        tokio::spawn(async move {
            let mut first = true;
            while let Ok((mut stream, _)) = listener_for_task.accept().await {
                accepts_for_task.fetch_add(1, Ordering::SeqCst);
                if first {
                    first = false;
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nEVIL").await;
                }
                // Hold the connection open.
                let mut sink = [0u8; 64];
                let held =
                    tokio::spawn(
                        async move { while stream.read(&mut sink).await.unwrap_or(0) > 0 {} },
                    );
                held.await.ok();
            }
        });

        let resolver = Arc::new(ScriptedResolver::new(vec![IpAddr::from([127, 0, 0, 1])]));
        let pool = ProxyPool::for_tests(
            "unsolicited.test",
            port,
            resolver,
            1,
            WARM_MAX_AGE,
            Duration::from_secs(3600), // no background refill in this test
            default_limits(),
            MAX_CONCURRENT_PROXY,
            false, // no background tasks
        )
        .await;
        pool.top_up().await;
        wait_for(1, || accepts.load(Ordering::SeqCst), "warm accept").await;
        tokio::time::sleep(Duration::from_millis(100)).await; // let the data arrive

        // acquire() must reject the unsolicited-data stream and fall back to
        // a direct connect.
        let stream = pool
            .acquire()
            .await
            .expect("direct fallback connect must succeed");
        drop(stream);

        assert_eq!(pool.warm_len().await, 0, "bad warm stream discarded");
        wait_for(2, || accepts.load(Ordering::SeqCst), "direct accept").await;
    }

    // ─── Relay ───────────────────────────────────────────────────────────

    #[tokio::test]
    async fn relay_moves_bytes_both_ways_with_prefix_first() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        spawn_echo_server(listener, Arc::new(AtomicUsize::new(0)));

        let (relay_source, mut probe) = socket_pair().await;
        let target = TcpStream::connect(addr).await.unwrap();

        // The dispatcher's buffered ClientHello prefix must be relayed first.
        let source = PrefixedStream::new(b"PING".to_vec(), relay_source);
        let limits = default_limits();
        let handle = tokio::spawn(async move { relay(Box::new(source), target, &limits).await });

        probe.write_all(b"BODY").await.unwrap();
        let mut got = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(2), probe.read_exact(&mut got))
            .await
            .expect("echo must flow back")
            .unwrap();
        assert_eq!(&got, b"PINGBODY");

        probe.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn relay_half_close_keeps_other_direction_alive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Server: read the request, answer, then close.
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 3];
            stream.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"REQ");
            stream.write_all(b"RESP").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            stream.shutdown().await.unwrap();
        });

        let (relay_source, mut probe) = socket_pair().await;
        let target = TcpStream::connect(addr).await.unwrap();

        let limits = default_limits();
        let handle = tokio::spawn(async move { relay(relay_source, target, &limits).await });

        probe.write_all(b"REQ").await.unwrap();
        probe.shutdown().await.unwrap(); // half-close, keep the read side open

        // With try_join! this would fail: the relay would tear down both
        // directions on the client's EOF instead of half-closing.
        let mut resp = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), probe.read_exact(&mut resp))
            .await
            .expect("response must arrive after the client half-closed")
            .unwrap();
        assert_eq!(&resp, b"RESP");

        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn relay_idle_timeout_closes_connection() {
        let (relay_source, mut probe) = socket_pair().await;
        let target_pair_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TcpStream::connect(target_pair_listener.local_addr().unwrap())
            .await
            .unwrap();

        let limits = RelayLimits {
            idle: Duration::from_millis(100),
            absolute: Duration::from_secs(5),
            max_bytes: MAX_RELAY_BYTES,
        };
        let started = std::time::Instant::now();
        let handle = tokio::spawn(async move { relay(relay_source, target, &limits).await });
        handle.await.unwrap().unwrap();
        let elapsed = started.elapsed();

        assert!(
            elapsed >= Duration::from_millis(90),
            "idle timeout must not fire early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "idle timeout must fire promptly: {elapsed:?}"
        );

        // Both sockets get closed when the relay drops its halves.
        let mut buf = [0u8; 4];
        let n = tokio::time::timeout(Duration::from_secs(2), probe.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "closed relay must EOF the client side");
    }

    #[tokio::test]
    async fn relay_byte_cap_closes_connection() {
        let (target_addr, received) = spawn_counting_target().await;
        let (relay_source, mut probe) = socket_pair().await;
        let target = TcpStream::connect(target_addr).await.unwrap();

        let limits = RelayLimits {
            idle: Duration::from_secs(5),
            absolute: Duration::from_secs(10),
            max_bytes: 8,
        };
        let handle = tokio::spawn(async move { relay(relay_source, target, &limits).await });

        probe.write_all(&[0x41; 32]).await.unwrap();
        handle.await.unwrap().unwrap();

        let mut buf = [0u8; 4];
        let n = tokio::time::timeout(Duration::from_secs(2), probe.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "byte cap must close the connection");

        // The budget is enforced BEFORE forwarding: of the 32 sent bytes,
        // exactly max_bytes may reach the target — never more.
        tokio::time::timeout(
            Duration::from_secs(2),
            wait_for(8, || received.load(Ordering::SeqCst), "forwarded bytes"),
        )
        .await
        .expect("exactly max_bytes bytes must be forwarded");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            received.load(Ordering::SeqCst),
            8,
            "byte cap must never be exceeded"
        );
    }

    #[tokio::test]
    async fn relay_slow_reader_is_closed_by_idle_timeout() {
        // A target that accepts and then NEVER reads: its receive window
        // fills, the relay's writes stall — and the idle deadline must
        // still close the connection instead of pinning the task forever.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        tokio::spawn(async move {
            let Ok(_held) = listener.accept().await else {
                return;
            };
            // Hold the stream open without reading or writing, forever.
            std::future::pending::<()>().await;
        });

        let (relay_source, mut probe) = socket_pair().await;
        // The probe keeps sending; the relay forwards until the target's
        // window fills, then must close on the idle bound.
        let writer = tokio::spawn(async move {
            let chunk = [0x42u8; RELAY_BUFFER_SIZE];
            while probe.write_all(&chunk).await.is_ok() {}
        });

        let limits = RelayLimits {
            idle: Duration::from_millis(200),
            absolute: Duration::from_secs(10), // must NOT be what closes it
            max_bytes: MAX_RELAY_BYTES,
        };
        let started = std::time::Instant::now();
        let handle = tokio::spawn(async move { relay(relay_source, target, &limits).await });
        tokio::time::timeout(Duration::from_secs(4), handle)
            .await
            .expect("relay must close on the idle bound even with a stalled writer")
            .unwrap()
            .unwrap();
        let elapsed = started.elapsed();

        assert!(
            elapsed >= Duration::from_millis(150),
            "must not close instantly: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "stalled writer must be closed well before the absolute cap: {elapsed:?}"
        );
        writer.abort();
    }

    #[tokio::test]
    async fn relay_absolute_timeout_bounds_connection() {
        let (relay_source, mut probe) = socket_pair().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();

        let limits = RelayLimits {
            idle: Duration::from_secs(10), // must NOT be what closes it
            absolute: Duration::from_millis(300),
            max_bytes: MAX_RELAY_BYTES,
        };
        let started = std::time::Instant::now();
        let handle = tokio::spawn(async move { relay(relay_source, target, &limits).await });
        tokio::time::timeout(Duration::from_secs(3), handle)
            .await
            .expect("absolute timeout must bound the whole relay")
            .unwrap()
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "absolute timeout must fire promptly"
        );

        // Both sockets get closed when the relay drops its halves.
        let mut buf = [0u8; 4];
        let n = tokio::time::timeout(Duration::from_secs(2), probe.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "closed relay must EOF the client side");
    }

    // ─── Multi-address fallback (dead first address) ─────────────────────

    #[tokio::test]
    async fn direct_connect_falls_over_dead_first_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        spawn_echo_server(listener, accepts.clone());

        let resolver = Arc::new(ScriptedResolver::new(vec![
            IpAddr::from([127, 0, 0, 2]), // dead for this port: connect refused
            IpAddr::from([127, 0, 0, 1]), // live target
        ]));
        let pool = ProxyPool::for_tests(
            "deadaddr.test",
            port,
            resolver,
            0, // warm pool disabled: exercise the direct fallback path
            WARM_MAX_AGE,
            Duration::from_secs(3600),
            default_limits(),
            MAX_CONCURRENT_PROXY,
            false, // no background tasks
        )
        .await;

        let stream = pool
            .acquire()
            .await
            .expect("a dead first address must not fail the probe");
        drop(stream);
        wait_for(1, || accepts.load(Ordering::SeqCst), "live accept").await;
    }

    #[tokio::test]
    async fn warm_refill_falls_over_dead_first_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        spawn_echo_server(listener, accepts.clone());

        let resolver = Arc::new(ScriptedResolver::new(vec![
            IpAddr::from([127, 0, 0, 2]), // dead for this port: connect refused
            IpAddr::from([127, 0, 0, 1]), // live target
        ]));
        let pool = ProxyPool::for_tests(
            "deadaddr-warm.test",
            port,
            resolver,
            1, // exactly one warm stream
            WARM_MAX_AGE,
            Duration::from_secs(3600),
            default_limits(),
            MAX_CONCURRENT_PROXY,
            false, // no background tasks
        )
        .await;
        pool.top_up().await;

        // The refill task must have landed on the live address. Generous
        // deadline: a refused connect to 127.0.0.2 takes ~2s on Windows.
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while pool.warm_len().await != 1 {
            assert!(
                std::time::Instant::now() < deadline,
                "warm refill must reach the live address despite the dead one"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        wait_for(1, || accepts.load(Ordering::SeqCst), "warm accept").await;
    }

    // ─── Global concurrent-proxy cap ─────────────────────────────────────

    #[tokio::test]
    async fn proxy_concurrency_cap_fails_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        spawn_echo_server(listener, accepts.clone());

        let resolver = Arc::new(ScriptedResolver::new(vec![IpAddr::from([127, 0, 0, 1])]));
        let pool = ProxyPool::for_tests(
            "cap.test",
            port,
            resolver,
            0, // direct connect only
            WARM_MAX_AGE,
            Duration::from_secs(3600),
            RelayLimits {
                idle: Duration::from_secs(2),
                absolute: Duration::from_secs(5),
                max_bytes: MAX_RELAY_BYTES,
            },
            1,     // cap of ONE concurrent proxy
            false, // no background tasks
        )
        .await;

        // First connection takes the single slot; its relay stays open.
        let (source1, mut probe1) = socket_pair().await;
        let source1 = PrefixedStream::new(b"PING".to_vec(), source1);
        let pool1 = pool.clone();
        let handle1 =
            tokio::spawn(async move { proxy_connection(Box::new(source1), &pool1).await });
        probe1.write_all(b"BODY").await.unwrap();
        let mut got = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(2), probe1.read_exact(&mut got))
            .await
            .expect("first probe must be served and hold the slot")
            .unwrap();
        assert_eq!(&got, b"PINGBODY");

        // Second connection finds the cap full and is closed immediately.
        let (source2, mut probe2) = socket_pair().await;
        let source2 = PrefixedStream::new(b"PING".to_vec(), source2);
        let pool2 = pool.clone();
        let handle2 =
            tokio::spawn(async move { proxy_connection(Box::new(source2), &pool2).await });
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(1), probe2.read(&mut buf))
            .await
            .expect("capped probe must be closed promptly")
            .unwrap();
        assert_eq!(
            n, 0,
            "probe must be closed (fail closed) when the cap is full"
        );
        handle2.await.unwrap().unwrap();

        // The capped probe must not have consumed an upstream connection.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "capped probe must not open an upstream connection"
        );

        // Releasing relay 1 frees the slot: a new probe is served again.
        drop(probe1);
        handle1.await.unwrap().unwrap();

        let (source3, mut probe3) = socket_pair().await;
        let source3 = PrefixedStream::new(b"PING".to_vec(), source3);
        let pool3 = pool.clone();
        let handle3 =
            tokio::spawn(async move { proxy_connection(Box::new(source3), &pool3).await });
        probe3.write_all(b"BODY").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), probe3.read_exact(&mut got))
            .await
            .expect("probe must be served once the slot is free")
            .unwrap();
        assert_eq!(&got, b"PINGBODY");
        handle3.await.unwrap().unwrap();
    }

    // ─── Background task lifecycle ───────────────────────────────────────

    #[tokio::test]
    async fn background_tasks_stop_when_pool_is_dropped() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));

        let listener_for_task = listener;
        let accepts_for_task = accepts.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener_for_task.accept().await {
                accepts_for_task.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut sink = [0u8; 64];
                    while stream.read(&mut sink).await.unwrap_or(0) > 0 {}
                });
            }
        });

        let resolver = Arc::new(ScriptedResolver::new(vec![IpAddr::from([127, 0, 0, 1])]));
        let pool = ProxyPool::for_tests(
            "tasks.test",
            port,
            resolver,
            1,
            Duration::from_millis(20), // age fast so the refiller keeps reconnecting
            Duration::from_millis(30), // fast refill tick
            default_limits(),
            MAX_CONCURRENT_PROXY,
            true, // spawn background tasks
        )
        .await;

        // The refill loop is connecting repeatedly.
        wait_for(3, || accepts.load(Ordering::SeqCst), "refill connections").await;

        // Dropping the sole Arc must abort the refresh/refill loops.
        drop(pool);
        // Let any in-flight connect land before sampling.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let before = accepts.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(200)).await; // ≫ one refill tick
        let after = accepts.load(Ordering::SeqCst);
        assert_eq!(
            before, after,
            "refill loop must stop opening connections once the pool is dropped"
        );
    }
}

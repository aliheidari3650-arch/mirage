//! Apple platform `InterfaceIO` implementation.
//!
//! Instead of creating a real TUN device (which requires root on macOS and is impossible on iOS),
//! this implementation uses callbacks to exchange packets with Swift's
//! `NEPacketTunnelProvider.packetFlow`. Routes and DNS are no-ops because Apple's
//! `NEPacketTunnelNetworkSettings` handles them declaratively.
//!
//! # Process-global initialization (single instance)
//!
//! Because `TurboClient::start<I: InterfaceIO>()` creates the interface internally via
//! `I::create_interface()` (a static method), the FFI callbacks and packet channel are
//! passed to `create_interface()` through process-global slots. The flow is:
//!
//! 1. `TurboRuntime::start()` acquires the single-instance guard (see
//!    `try_acquire_apple_instance()`), then stores callbacks + channel in `APPLE_IO_INIT`
//! 2. `TurboClient::start::<AppleInterfaceIO, _>()` calls `AppleInterfaceIO::create_interface()`
//! 3. `create_interface()` takes the init state from `APPLE_IO_INIT`
//! 4. The `AppleInterfaceIO` instance is ready to exchange packets via callbacks
//!
//! Only one tunnel may be active per process: a second concurrent `TurboRuntime::start()`
//! fails instead of overwriting `APPLE_IO_INIT` / `TUNNEL_CONFIG_INFO` underneath the
//! first instance. The guard is held by the spawned connection task and released (with
//! both slots cleared) when that task ends.

use std::ffi::c_void;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use ipnet::IpNet;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use turbo::network::interface::InterfaceIO;
use turbo::network::packet::Packet;
use turbo::Result;

use crate::runtime::TurboMetricsInner;
use crate::types::{TurboContextDropCallback, TurboPacketWriteCallback};

/// Reference-counted ownership guard for the opaque Swift callback context.
///
/// Shared across `AppleIOInit`, `AppleInterfaceIO`, the ready-event task, and
/// the main connection task. When the final `Arc` clone drops, `drop_cb` is
/// invoked (if supplied), guaranteeing the Swift `CallbackContext` outlives
/// every Rust callback even if `turbo_destroy` runs from a Tokio thread.
pub(crate) struct CallbackContextHandle {
    ptr: *mut c_void,
    drop_cb: TurboContextDropCallback,
}

impl CallbackContextHandle {
    pub(crate) fn new(ptr: *mut c_void, drop_cb: TurboContextDropCallback) -> Self {
        Self { ptr, drop_cb }
    }

    #[inline]
    pub(crate) fn ptr(&self) -> *mut c_void {
        self.ptr
    }
}

impl Drop for CallbackContextHandle {
    fn drop(&mut self) {
        if let Some(cb) = self.drop_cb {
            // SAFETY: Caller transferred ownership of `ptr` to Rust via
            // `turbo_start_with_drop`, and this runs strictly once when the
            // last Rust reference to `ptr` is dropped.
            unsafe {
                cb(self.ptr);
            }
        }
    }
}

// SAFETY: The opaque Swift CallbackContext is thread-safe (internally locked).
unsafe impl Send for CallbackContextHandle {}
unsafe impl Sync for CallbackContextHandle {}

/// Network config from the server, captured during `create_interface()`.
#[derive(Debug, Clone)]
pub(crate) struct TunnelConfigInfo {
    pub client_address: String,
    pub client_address_v6: String,
    pub server_address: String,
    pub server_address_v6: String,
    pub mtu: u16,
    pub dns_servers: Vec<String>,
    pub routes: Vec<String>,
    pub excluded_routes: Vec<String>,
}

/// Global state for tunnel config, set during create_interface().
///
/// Guarded by the single-instance guard: only one tunnel can be active per
/// process, so a single slot is sufficient (see `try_acquire_apple_instance`).
static TUNNEL_CONFIG_INFO: StdMutex<Option<TunnelConfigInfo>> = StdMutex::new(None);

/// Takes the tunnel config info (consuming it).
pub(crate) fn take_tunnel_config() -> Option<TunnelConfigInfo> {
    TUNNEL_CONFIG_INFO.lock().ok()?.take()
}

/// Global init state for passing FFI params into `create_interface()`.
///
/// Guarded by the single-instance guard: only one tunnel can be active per
/// process, so a single slot is sufficient (see `try_acquire_apple_instance`).
static APPLE_IO_INIT: StdMutex<Option<AppleIOInit>> = StdMutex::new(None);

/// Whether a tunnel instance currently owns the process-global slots above.
static APPLE_INSTANCE_ACTIVE: AtomicBool = AtomicBool::new(false);

/// RAII token owning the process-wide Apple tunnel instance slot.
///
/// Acquired by `TurboRuntime::start()` and held for the lifetime of the
/// connection task. Dropping it (task finished or was cancelled) clears any
/// stale `APPLE_IO_INIT` / `TUNNEL_CONFIG_INFO` left behind by a connection
/// that failed before `create_interface()` consumed them, and frees the slot
/// for a subsequent start.
pub(crate) struct AppleInstanceGuard;

impl Drop for AppleInstanceGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = APPLE_IO_INIT.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = TUNNEL_CONFIG_INFO.lock() {
            *guard = None;
        }
        APPLE_INSTANCE_ACTIVE.store(false, Ordering::Release);
    }
}

/// Tries to claim ownership of the process-global Apple tunnel slots.
///
/// Returns `None` if another tunnel is already active in this process; the
/// caller must fail the start instead of overwriting the other instance's
/// init state / tunnel config.
pub(crate) fn try_acquire_apple_instance() -> Option<AppleInstanceGuard> {
    APPLE_INSTANCE_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| AppleInstanceGuard)
}

/// Initialization parameters consumed by `create_interface()`.
pub(crate) struct AppleIOInit {
    pub write_cb: TurboPacketWriteCallback,
    pub context: Arc<CallbackContextHandle>,
    pub packet_rx: mpsc::Receiver<bytes::Bytes>,
    pub metrics: Arc<TurboMetricsInner>,
    pub excluded_routes: Vec<String>,
}

/// Sets the init state before calling `TurboClient::start()`.
///
/// Returns the init state back in `Err` if the slot is already occupied, so a
/// second concurrent start can never silently overwrite the packet channel
/// and callbacks of an instance that has not consumed its init state yet.
pub(crate) fn set_init_state(init: AppleIOInit) -> std::result::Result<(), AppleIOInit> {
    let mut guard = APPLE_IO_INIT.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_some() {
        return Err(init);
    }
    *guard = Some(init);
    Ok(())
}

/// Derives the `(server_address, server_address_v6)` tunnel-config strings
/// from the primary tunnel gateway reported to `create_interface()`.
///
/// Field semantics follow `TurboTunnelConfig` in `types.rs`: the first field
/// holds the server address of the *primary* tunnel network and the second
/// the server address of the *secondary* (opposite-family) network — either
/// family may be primary, so gateway assignment is by matching family, not
/// by assuming IPv4. Addresses are formatted as `IpNet` strings using the
/// corresponding client network's prefix length (e.g. `"10.0.0.1/24"` or
/// `"fd00::1/64"`).
///
/// Note: `create_interface()` only receives the primary gateway, so this
/// helper can only fill the primary slot from it. The secondary slot is
/// filled later by `refresh_server_addresses()` when both gateways are
/// known (see `configure_routes`).
fn server_addresses(
    primary: IpNet,
    secondary: Option<IpNet>,
    gateway: Option<IpAddr>,
) -> (String, String) {
    let Some(gateway) = gateway else {
        return (String::new(), String::new());
    };
    if gateway.is_ipv4() == primary.addr().is_ipv4() {
        return (format!("{gateway}/{}", primary.prefix_len()), String::new());
    }
    if let Some(secondary_net) = secondary {
        if gateway.is_ipv4() == secondary_net.addr().is_ipv4() {
            return (
                String::new(),
                format!("{gateway}/{}", secondary_net.prefix_len()),
            );
        }
    }
    warn!(
        "tunnel gateway {gateway} matches neither tunnel network family; reporting it without a prefix"
    );
    (gateway.to_string(), String::new())
}

/// Fills the secondary server address in a stored `TunnelConfigInfo` from the
/// per-family gateways passed to `configure_routes()`.
///
/// `Interface::create()` derives both gateways by family from the primary
/// and secondary server networks, but `create_interface()` only receives the
/// primary one. `configure_routes()` runs before the connection-ready event
/// fires, so refreshing the stored config here still reaches Swift in time.
fn refresh_server_addresses(
    info: &mut TunnelConfigInfo,
    gateway_v4: Option<IpAddr>,
    gateway_v6: Option<IpAddr>,
) {
    let primary = info.client_address.parse::<IpNet>().ok();
    let secondary = info.client_address_v6.parse::<IpNet>().ok();
    for gateway in [gateway_v4, gateway_v6].into_iter().flatten() {
        if let Some(primary_net) = primary {
            if gateway.is_ipv4() == primary_net.addr().is_ipv4() {
                info.server_address = format!("{gateway}/{}", primary_net.prefix_len());
                continue;
            }
        }
        if let Some(secondary_net) = secondary {
            if gateway.is_ipv4() == secondary_net.addr().is_ipv4() {
                info.server_address_v6 = format!("{gateway}/{}", secondary_net.prefix_len());
            }
        }
    }
}

/// Serializes `entries` as a JSON string array that fits `capacity` bytes.
///
/// The FFI tunnel-config buffers are fixed-size (`[c_char; N]`, usable
/// capacity `N - 1` bytes plus the NUL terminator); copying an over-long
/// JSON string into one would truncate it mid-string and Swift would fail
/// to decode it (silently dropping the whole list, including anti-loop
/// excluded routes). Instead, whole trailing entries are dropped here until
/// the JSON fits, and a warning is logged stating how many entries were
/// dropped, so the result is always valid JSON.
pub(crate) fn json_string_array_fitting(
    entries: &[String],
    capacity: usize,
    field: &str,
) -> String {
    let mut kept: Vec<&String> = Vec::with_capacity(entries.len());
    for entry in entries {
        let mut candidate = kept.clone();
        candidate.push(entry);
        let candidate_json = serde_json::to_string(&candidate).unwrap_or_else(|_| "[]".to_string());
        if candidate_json.len() <= capacity {
            kept = candidate;
        } else {
            break;
        }
    }
    let dropped = entries.len() - kept.len();
    if dropped > 0 {
        warn!(
            "{field} JSON exceeds the {capacity}-byte FFI buffer; \
             keeping {} of {} entries and dropping {dropped} trailing entries",
            kept.len(),
            entries.len()
        );
    }
    serde_json::to_string(&kept).unwrap_or_else(|_| "[]".to_string())
}

/// A virtual TUN interface that bridges Rust ↔ Swift via callbacks and channels.
///
/// - **Outbound (Rust → TUN → Swift)**: Calls `write_cb` to deliver packets to
///   `packetFlow.writePackets()`
/// - **Inbound (Swift → TUN → Rust)**: Receives packets via `packet_rx` channel,
///   fed by `turbo_send_packet()` from Swift's `packetFlow.readPackets()` loop
pub struct AppleInterfaceIO {
    /// Callback to write packets out to Swift (Rust → Swift)
    write_cb: TurboPacketWriteCallback,
    /// Reference-counted opaque Swift context pointer (passed to callbacks)
    context: Arc<CallbackContextHandle>,
    /// Receiver for packets from Swift (Swift → Rust)
    /// Uses `tokio::sync::Mutex` because `Receiver::recv()` requires `&mut self`
    /// but `InterfaceIO` trait methods take `&self`.
    packet_rx: tokio::sync::Mutex<mpsc::Receiver<bytes::Bytes>>,
    /// Interface MTU
    mtu: u16,
    /// Shared metrics counters
    metrics: Arc<TurboMetricsInner>,
}

impl InterfaceIO for AppleInterfaceIO {
    /// The OS VPN API applies routes and excluded routes declaratively.
    fn manages_os_routes() -> bool {
        false
    }

    /// Creates the virtual interface by consuming the init state set by `set_init_state()`.
    fn create_interface(
        interface_address: IpNet,
        // Secondary client network of the opposite family (either family may
        // be primary; the `_v6` name is the trait's legacy parameter name).
        interface_address_v6: Option<IpNet>,
        mtu: u16,
        tunnel_gateway: Option<IpAddr>,
        _tunnel_gateway_v6: Option<IpAddr>,
        _interface_name: Option<&str>,
        routes: Option<&[IpNet]>,
        dns_servers: Option<&[IpAddr]>,
    ) -> Result<Self>
    where
        Self: Sized,
    {
        let init = APPLE_IO_INIT
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or_else(|| {
                turbo::TurboError::system(
                    "AppleInterfaceIO init state not set — call set_init_state() before start()",
                )
            })?;

        debug!("AppleInterfaceIO: created virtual interface (mtu={})", mtu);

        // Server (gateway) addresses derived from the primary tunnel
        // gateway; the secondary slot is refreshed in configure_routes()
        // once both per-family gateways are known.
        let (server_address, server_address_v6) =
            server_addresses(interface_address, interface_address_v6, tunnel_gateway);

        // Store server-assigned network config for tunnel_config_cb
        if let Ok(mut guard) = TUNNEL_CONFIG_INFO.lock() {
            *guard = Some(TunnelConfigInfo {
                client_address: interface_address.to_string(),
                client_address_v6: interface_address_v6
                    .map(|a| a.to_string())
                    .unwrap_or_default(),
                server_address,
                server_address_v6,
                mtu,
                dns_servers: dns_servers
                    .map(|s| s.iter().map(|a| a.to_string()).collect())
                    .unwrap_or_default(),
                routes: routes
                    .map(|r| r.iter().map(|n| n.to_string()).collect())
                    .unwrap_or_default(),
                excluded_routes: init.excluded_routes,
            });
        }

        Ok(Self {
            write_cb: init.write_cb,
            context: init.context,
            packet_rx: tokio::sync::Mutex::new(init.packet_rx),
            mtu,
            metrics: init.metrics,
        })
    }

    /// No-op: routes are configured by Swift via `NEPacketTunnelNetworkSettings`.
    ///
    /// Side effect: refreshes the stored tunnel config's server addresses
    /// from the per-family gateways (the secondary gateway is only visible
    /// here, not in `create_interface()`).
    fn configure_routes(
        &self,
        _routes: &[IpNet],
        gateway_v4: Option<IpAddr>,
        gateway_v6: Option<IpAddr>,
    ) -> Result<()> {
        debug!(
            "AppleInterfaceIO: configure_routes (no-op, handled by NEPacketTunnelNetworkSettings)"
        );
        if let Ok(mut guard) = TUNNEL_CONFIG_INFO.lock() {
            if let Some(info) = guard.as_mut() {
                refresh_server_addresses(info, gateway_v4, gateway_v6);
            }
        }
        Ok(())
    }

    /// No-op: DNS is configured by Swift via `NEPacketTunnelNetworkSettings`.
    fn configure_dns(&self, _dns_servers: &[IpAddr]) -> Result<()> {
        debug!("AppleInterfaceIO: configure_dns (no-op, handled by NEPacketTunnelNetworkSettings)");
        Ok(())
    }

    /// No-op: route cleanup is managed by the system when the tunnel stops.
    fn cleanup_routes(&self, _routes: &[IpNet]) -> Result<()> {
        Ok(())
    }

    /// No-op: DNS cleanup is managed by the system when the tunnel stops.
    fn cleanup_dns(&self, _dns_servers: &[IpAddr]) -> Result<()> {
        Ok(())
    }

    /// No-op: the Network Extension manages the interface lifecycle.
    fn down(&self) -> Result<()> {
        debug!("AppleInterfaceIO: down (no-op)");
        Ok(())
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn name(&self) -> Option<String> {
        Some("utun-turbo".to_string())
    }

    /// Reads a packet from the Swift side (via mpsc channel).
    /// Swift calls `turbo_send_packet()` → channel → this function.
    async fn read_packet(&self) -> Result<Packet> {
        let mut rx = self.packet_rx.lock().await;
        match rx.recv().await {
            Some(data) => {
                self.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .bytes_sent
                    .fetch_add(data.len() as u64, Ordering::Relaxed);
                Ok(Packet::new(data))
            }
            None => Err(turbo::TurboError::system(
                "Packet channel closed (Swift side disconnected)",
            )),
        }
    }

    /// Drains the channel for up to 64 packets at a time.
    /// Falls back to blocking on at least 1 packet if the channel is empty.
    async fn read_packets(&self) -> Result<Vec<Packet>> {
        let mut rx = self.packet_rx.lock().await;

        // Wait for at least one packet
        let first = match rx.recv().await {
            Some(data) => data,
            None => {
                return Err(turbo::TurboError::system(
                    "Packet channel closed (Swift side disconnected)",
                ))
            }
        };

        let mut packets = Vec::with_capacity(64);
        packets.push(Packet::new(first));

        // Drain up to 63 more without blocking
        for _ in 0..63 {
            match rx.try_recv() {
                Ok(data) => packets.push(Packet::new(data)),
                Err(_) => break,
            }
        }

        let count = packets.len() as u64;
        let bytes: u64 = packets.iter().map(|p| p.data.len() as u64).sum();
        self.metrics
            .packets_sent
            .fetch_add(count, Ordering::Relaxed);
        self.metrics.bytes_sent.fetch_add(bytes, Ordering::Relaxed);

        Ok(packets)
    }

    /// Writes a packet to the Swift side via callback.
    /// Rust calls this → `write_cb` → Swift `packetFlow.writePackets()`.
    async fn write_packet(&self, packet: Packet) -> Result<()> {
        if let Some(cb) = self.write_cb {
            let data = packet.data.as_ref();
            self.metrics
                .packets_received
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .bytes_received
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            unsafe {
                cb(data.as_ptr(), data.len(), self.context.ptr());
            }
        }
        Ok(())
    }

    #[inline]
    fn supports_zero_copy_write(&self) -> bool {
        true
    }

    /// Zero-copy write: passes borrowed bytes directly to the FFI callback.
    /// No Packet/Bytes allocation — the data lives in FramedReader's reused buffer.
    #[inline]
    fn write_packet_data(&self, data: &[u8]) -> Result<()> {
        if let Some(cb) = self.write_cb {
            self.metrics
                .packets_received
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .bytes_received
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            unsafe {
                cb(data.as_ptr(), data.len(), self.context.ptr());
            }
        }
        Ok(())
    }

    /// Writes multiple packets to Swift via per-packet callback.
    async fn write_packets(&self, packets: Vec<Packet>) -> Result<()> {
        if packets.is_empty() {
            return Ok(());
        }

        let count = packets.len() as u64;
        let bytes: u64 = packets.iter().map(|p| p.data.len() as u64).sum();
        self.metrics
            .packets_received
            .fetch_add(count, Ordering::Relaxed);
        self.metrics
            .bytes_received
            .fetch_add(bytes, Ordering::Relaxed);

        if let Some(cb) = self.write_cb {
            for packet in &packets {
                let data = packet.data.as_ref();
                unsafe {
                    cb(data.as_ptr(), data.len(), self.context.ptr());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
    }

    fn strings(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn server_addresses_v4_primary() {
        let (primary, secondary) = server_addresses(
            net("10.8.0.2/24"),
            Some(net("fd00::2/64")),
            Some(v4(10, 8, 0, 1)),
        );
        assert_eq!(primary, "10.8.0.1/24");
        assert_eq!(secondary, "");
    }

    #[test]
    fn server_addresses_v6_primary() {
        // IPv6-primary: the V6 gateway fills the primary slot, not `_v6`.
        let (primary, secondary) = server_addresses(
            net("fd00::2/64"),
            Some(net("10.8.0.2/24")),
            Some(v6("fd00::1")),
        );
        assert_eq!(primary, "fd00::1/64");
        assert_eq!(secondary, "");
    }

    #[test]
    fn server_addresses_none_and_secondary_family() {
        assert_eq!(
            server_addresses(net("10.8.0.2/24"), None, None),
            (String::new(), String::new())
        );
        // A gateway of the secondary family fills the secondary slot.
        let (primary, secondary) = server_addresses(
            net("fd00::2/64"),
            Some(net("10.8.0.2/24")),
            Some(v4(10, 8, 0, 1)),
        );
        assert_eq!(primary, "");
        assert_eq!(secondary, "10.8.0.1/24");
    }

    #[test]
    fn refresh_server_addresses_by_family_v6_primary() {
        let mut info = TunnelConfigInfo {
            client_address: "fd00::2/64".to_string(),
            client_address_v6: "10.8.0.2/24".to_string(),
            server_address: "fd00::1/64".to_string(),
            server_address_v6: String::new(),
            mtu: 1280,
            dns_servers: Vec::new(),
            routes: Vec::new(),
            excluded_routes: Vec::new(),
        };
        refresh_server_addresses(&mut info, Some(v4(10, 8, 0, 1)), Some(v6("fd00::1")));
        assert_eq!(info.server_address, "fd00::1/64");
        assert_eq!(info.server_address_v6, "10.8.0.1/24");
    }

    #[test]
    fn json_fitting_drops_trailing_entries_until_it_fits() {
        let entries = strings(&["10.0.0.0/8", "192.168.0.0/16", "0.0.0.0/0"]);
        // `["10.0.0.0/8","192.168.0.0/16"]` is 31 bytes.
        let json = json_string_array_fitting(&entries, 31, "routes_json");
        assert_eq!(json, r#"["10.0.0.0/8","192.168.0.0/16"]"#);
        // The result must always be valid JSON for Swift to decode.
        let decoded: Vec<String> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.len(), 2);
    }

    #[test]
    fn json_fitting_keeps_all_when_it_fits_and_empty_when_nothing_fits() {
        let entries = strings(&["1.1.1.1", "8.8.8.8"]);
        assert_eq!(
            json_string_array_fitting(&entries, 512, "dns_servers_json"),
            r#"["1.1.1.1","8.8.8.8"]"#
        );
        assert_eq!(
            json_string_array_fitting(&[], 512, "dns_servers_json"),
            "[]"
        );
        // A single entry longer than the buffer is dropped whole, never cut.
        let oversized = strings(&["2001:db8:85a3:0000:0000:8a2e:0370:7334/128"]);
        assert_eq!(
            json_string_array_fitting(&oversized, 16, "routes_json"),
            "[]"
        );
    }

    #[test]
    fn single_instance_guard_allows_only_one_holder() {
        let first = try_acquire_apple_instance().expect("first acquire must succeed");
        assert!(
            try_acquire_apple_instance().is_none(),
            "second concurrent acquire must fail"
        );
        drop(first);
        let second = try_acquire_apple_instance().expect("acquire after release must succeed");
        drop(second);
    }
}

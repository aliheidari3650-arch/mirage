//! Android platform `InterfaceIO` implementation.
//!
//! Android gives the tunnel a real TUN file descriptor from
//! `VpnService.Builder.establish()`. Kotlin keeps the `ParcelFileDescriptor`;
//! Rust receives the raw `Int`, immediately duplicates it
//! (`fcntl(F_DUPFD_CLOEXEC)`) and owns only the duplicate for the tunnel's
//! life (design §5.2). The duplicate is handed to tun-rs
//! `AsyncDevice::from_fd`, which takes ownership of it.
//!
//! The establish upcall happens from inside `create_interface()`, when the
//! server-assigned addresses are already known: Rust asks Kotlin to build and
//! establish the `VpnService`, Kotlin returns the fd, Rust wraps it in reader/
//! writer tasks (same shape as `turbo::network::interface::tun_rs`) and the
//! rest of the client is unchanged (design §5.3).
//!
//! The fd-acquisition sequencing is factored behind [`TunProvider`] so host
//! unit tests can exercise denial, failure and dup ownership without a device.

use ipnet::IpNet;
use std::net::IpAddr;
use turbo::network::socket_protect::RawFd;
use turbo::{Result, TurboError};

// ═══════════════════════════════════════════════════════════════════════════════
//  Tunnel parameters (pure, host-testable)
// ═══════════════════════════════════════════════════════════════════════════════

/// Everything `VpnService.Builder` needs, plus the explicit carried families.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TunnelParams {
    pub(crate) primary: IpNet,
    pub(crate) secondary: Option<IpNet>,
    pub(crate) mtu: u16,
    pub(crate) gateway: Option<IpAddr>,
    pub(crate) dns_servers: Vec<IpAddr>,
    pub(crate) routes: Vec<IpNet>,
    pub(crate) excluded_routes: Vec<IpNet>,
    /// True when the tunnel carries an IPv4 address (primary or secondary).
    pub(crate) carries_v4: bool,
    /// True when the tunnel carries an IPv6 address (primary or secondary).
    pub(crate) carries_v6: bool,
}

impl TunnelParams {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        primary: IpNet,
        secondary: Option<IpNet>,
        mtu: u16,
        gateway: Option<IpAddr>,
        routes: Vec<IpNet>,
        dns_servers: Vec<IpAddr>,
        excluded_routes: Vec<IpNet>,
    ) -> Self {
        let carries_v4 = primary.addr().is_ipv4()
            || secondary
                .as_ref()
                .is_some_and(|network| network.addr().is_ipv4());
        let carries_v6 = primary.addr().is_ipv6()
            || secondary
                .as_ref()
                .is_some_and(|network| network.addr().is_ipv6());
        Self {
            primary,
            secondary,
            mtu,
            gateway,
            dns_servers,
            routes,
            excluded_routes,
            carries_v4,
            carries_v6,
        }
    }

    /// Gateway of the IPv4 family, wherever it appeared in the slots.
    #[cfg(test)]
    pub(crate) fn gateway_v4(&self) -> Option<IpAddr> {
        self.gateway.filter(IpAddr::is_ipv4)
    }

    /// Gateway of the IPv6 family, wherever it appeared in the slots.
    #[cfg(test)]
    pub(crate) fn gateway_v6(&self) -> Option<IpAddr> {
        self.gateway.filter(IpAddr::is_ipv6)
    }

    /// IP version whose packets must be dropped because the tunnel carries no
    /// address of that family; `None` for a dual-stack tunnel.
    ///
    /// This mirrors the desktop `PacketDropFilter` / Apple extension-side drop:
    /// routing the missing family into the TUN is only the first half of the
    /// no-leak rule, the packets must then be discarded instead of relayed.
    pub(crate) fn dropped_family_version(&self) -> Option<u8> {
        match (self.carries_v4, self.carries_v6) {
            (true, false) => Some(6),
            (false, true) => Some(4),
            _ => None,
        }
    }
}

/// True when a packet may be forwarded: a family the tunnel does not carry is
/// dropped by its IP version nibble (a missing/short header is never dropped
/// here; the relayer rejects malformed packets later).
pub(crate) fn packet_family_allowed(dropped_version: Option<u8>, first_byte: Option<u8>) -> bool {
    match (dropped_version, first_byte) {
        (Some(dropped), Some(byte)) => byte >> 4 != dropped,
        _ => true,
    }
}

/// Assigns two optional gateways to `(v4, v6)` by address family, never by
/// position (the same rule as `turbo`'s `gateways_by_family`).
#[cfg(test)]
pub(crate) fn family_gateways(
    first: Option<IpAddr>,
    second: Option<IpAddr>,
) -> (Option<IpAddr>, Option<IpAddr>) {
    let ips = [first, second];
    let v4 = ips.iter().flatten().find(|ip| ip.is_ipv4()).copied();
    let v6 = ips.iter().flatten().find(|ip| ip.is_ipv6()).copied();
    (v4, v6)
}

/// Derives the `(server_address, server_address_v6)` strings from the primary
/// tunnel gateway, using the prefix of the matching tunnel network. Mirrors
/// the Apple FFI helper: the `_v6` slot is a legacy name for "secondary".
pub(crate) fn server_addresses(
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
    if let Some(secondary) = secondary {
        if gateway.is_ipv4() == secondary.addr().is_ipv4() {
            return (
                String::new(),
                format!("{gateway}/{}", secondary.prefix_len()),
            );
        }
    }
    (gateway.to_string(), String::new())
}

/// Fills the secondary server address from the per-family gateways passed to
/// `configure_routes()` (only they know both families).
pub(crate) fn refresh_server_addresses(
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

/// The tunnel configuration reported to Kotlin (`onTunnelConfig`) and used by
/// the establish upcall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TunnelConfigInfo {
    pub(crate) client_address: String,
    pub(crate) client_address_v6: String,
    pub(crate) server_address: String,
    pub(crate) server_address_v6: String,
    pub(crate) mtu: u16,
    pub(crate) dns_servers: Vec<String>,
    pub(crate) routes: Vec<String>,
    pub(crate) excluded_routes: Vec<String>,
    pub(crate) carries_v4: bool,
    pub(crate) carries_v6: bool,
}

impl TunnelConfigInfo {
    pub(crate) fn from_params(params: &TunnelParams) -> Self {
        let (server_address, server_address_v6) =
            server_addresses(params.primary, params.secondary, params.gateway);
        Self {
            client_address: params.primary.to_string(),
            client_address_v6: params
                .secondary
                .map(|network| network.to_string())
                .unwrap_or_default(),
            server_address,
            server_address_v6,
            mtu: params.mtu,
            dns_servers: params.dns_servers.iter().map(ToString::to_string).collect(),
            routes: params.routes.iter().map(ToString::to_string).collect(),
            excluded_routes: params
                .excluded_routes
                .iter()
                .map(ToString::to_string)
                .collect(),
            carries_v4: params.carries_v4,
            carries_v6: params.carries_v6,
        }
    }

    pub(crate) fn dns_csv(&self) -> String {
        self.dns_servers.join(",")
    }

    pub(crate) fn routes_csv(&self) -> String {
        self.routes.join(",")
    }

    pub(crate) fn excluded_csv(&self) -> String {
        self.excluded_routes.join(",")
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  fd acquisition (host-testable sequencing)
// ═══════════════════════════════════════════════════════════════════════════════

/// Supplies the TUN fd from the platform and duplicates it.
///
/// The real implementation upcalls into Kotlin (`establishTunnel`, 10 s
/// timeout) and duplicates with `F_DUPFD_CLOEXEC`; tests return pipe fds.
pub(crate) trait TunProvider {
    /// Asks the platform to establish the tunnel and returns its raw fd, or
    /// a negative value when establishment was denied.
    fn establish(&self, params: &TunnelParams) -> Result<RawFd>;
    /// Duplicates `fd` into an independently owned descriptor.
    fn dup(&self, fd: RawFd) -> std::io::Result<std::os::fd::OwnedFd>;
}

/// Establishes the tunnel and takes an owned duplicate of its fd.
///
/// Ordering is normative: a denied establish (`fd < 0`) is an error, and the
/// duplicate is what Rust owns from then on (Kotlin keeps its original).
pub(crate) fn acquire_tun_fd(
    provider: &dyn TunProvider,
    params: &TunnelParams,
) -> Result<std::os::fd::OwnedFd> {
    let fd = provider.establish(params)?;
    if fd < 0 {
        return Err(TurboError::system(
            "android: establishTunnel was denied (no consent, or another VPN is active)",
        ));
    }
    provider
        .dup(fd)
        .map_err(|e| TurboError::system(format!("android: duplicating TUN fd {fd} failed: {e}")))
}

/// Duplicates `fd` with close-on-exec semantics.
#[cfg(unix)]
pub(crate) fn dup_raw_fd(fd: RawFd) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;

    // F_DUPFD_CLOEXEC is available on every Android API level we support.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Safety: fcntl returned a fresh owned descriptor.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(dup) })
}

/// Non-unix hosts cannot carry a TUN fd; only host tests on unix reach this.
#[cfg(not(unix))]
pub(crate) fn dup_raw_fd(_fd: RawFd) -> std::io::Result<std::os::fd::OwnedFd> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "TUN fd duplication requires a unix host",
    ))
}

/// Sets `O_NONBLOCK` on the descriptor (shared file-status flag: only ever
/// applied to Rust's duplicate, never to Kotlin's original).
#[cfg(unix)]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn set_nonblocking(fd: RawFd) -> std::io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn set_nonblocking(_fd: RawFd) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "TUN fd configuration requires a unix host",
    ))
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Android-only implementation
// ═══════════════════════════════════════════════════════════════════════════════

#[cfg(target_os = "android")]
pub(crate) use android_impl::*;

#[cfg(target_os = "android")]
mod android_impl {
    use super::*;
    use crate::runtime::TurboMetricsInner;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use tokio::sync::mpsc::{self, Receiver, Sender};
    use tokio::sync::Mutex;
    use tokio::task::JoinHandle;
    use tracing::{debug, error, info};
    use turbo::network::interface::InterfaceIO;
    use turbo::network::packet::Packet;

    /// Init state consumed by `AndroidInterfaceIO::create_interface`.
    pub(crate) struct AndroidIOInit {
        pub(crate) callbacks: crate::jni::AndroidCallbacks,
        pub(crate) metrics: Arc<TurboMetricsInner>,
        pub(crate) excluded_routes: Vec<IpNet>,
    }

    static ANDROID_IO_INIT: StdMutex<Option<AndroidIOInit>> = StdMutex::new(None);
    static ANDROID_TUNNEL_CONFIG: StdMutex<Option<TunnelConfigInfo>> = StdMutex::new(None);
    static ANDROID_INSTANCE_ACTIVE: AtomicBool = AtomicBool::new(false);

    /// RAII token for the process-global Android tunnel slots (one tunnel per
    /// process, mirroring the Apple guard).
    pub(crate) struct AndroidInstanceGuard;

    impl Drop for AndroidInstanceGuard {
        fn drop(&mut self) {
            if let Ok(mut guard) = ANDROID_IO_INIT.lock() {
                *guard = None;
            }
            if let Ok(mut guard) = ANDROID_TUNNEL_CONFIG.lock() {
                *guard = None;
            }
            // The protect hook and log callback point at Kotlin objects of
            // this tunnel: release them only when the instance really ends,
            // never when a spare handle is destroyed.
            crate::jni::release_instance_callbacks();
            ANDROID_INSTANCE_ACTIVE.store(false, Ordering::Release);
        }
    }

    /// True while a tunnel instance owns the process-global Android slots.
    /// Pin fetch is refused during that window (design §7.4).
    pub(crate) fn android_instance_active() -> bool {
        ANDROID_INSTANCE_ACTIVE.load(Ordering::Acquire)
    }

    pub(crate) fn try_acquire_android_instance() -> Option<AndroidInstanceGuard> {
        ANDROID_INSTANCE_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| AndroidInstanceGuard)
    }

    pub(crate) fn set_init_state(init: AndroidIOInit) -> std::result::Result<(), AndroidIOInit> {
        let mut guard = ANDROID_IO_INIT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_some() {
            return Err(init);
        }
        *guard = Some(init);
        Ok(())
    }

    pub(crate) fn take_tunnel_config() -> Option<TunnelConfigInfo> {
        ANDROID_TUNNEL_CONFIG
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }

    /// The real `TunProvider`: JNI establish upcall + fd duplicate.
    pub(crate) struct JniTunProvider {
        pub(crate) callbacks: crate::jni::AndroidCallbacks,
    }

    impl TunProvider for JniTunProvider {
        fn establish(&self, params: &TunnelParams) -> Result<RawFd> {
            crate::jni::establish_tunnel_with_timeout(
                &self.callbacks,
                params,
                std::time::Duration::from_secs(10),
            )
        }

        fn dup(&self, fd: RawFd) -> std::io::Result<std::os::fd::OwnedFd> {
            dup_raw_fd(fd)
        }
    }

    /// tun-rs-backed Android TUN interface.
    pub struct AndroidInterfaceIO {
        /// Kept for RAII (the reader/writer tasks hold their own `Arc`s, so
        /// this field is never read directly).
        #[allow(dead_code)]
        device: Arc<tun_rs::AsyncDevice>,
        reader_channel: Mutex<Receiver<Packet>>,
        writer_channel: Sender<Packet>,
        reader_task: JoinHandle<Result<()>>,
        writer_task: JoinHandle<Result<()>>,
        mtu: u16,
    }

    impl Drop for AndroidInterfaceIO {
        fn drop(&mut self) {
            self.reader_task.abort();
            self.writer_task.abort();
        }
    }

    impl InterfaceIO for AndroidInterfaceIO {
        /// The OS VPN API applies routes and excluded routes declaratively.
        fn manages_os_routes() -> bool {
            false
        }

        fn create_interface(
            interface_address: IpNet,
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
            let init = ANDROID_IO_INIT
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
                .ok_or_else(|| {
                    TurboError::system(
                        "android: AndroidInterfaceIO init state not set before start()",
                    )
                })?;

            let params = TunnelParams::new(
                interface_address,
                interface_address_v6,
                mtu,
                tunnel_gateway,
                routes.unwrap_or_default().to_vec(),
                dns_servers.unwrap_or_default().to_vec(),
                init.excluded_routes.clone(),
            );

            // Establish the VpnService (Kotlin) and take our own duplicate.
            let owned = acquire_tun_fd(
                &JniTunProvider {
                    callbacks: init.callbacks.clone(),
                },
                &params,
            )?;
            // Keep the OwnedFd until the hand-off: an O_NONBLOCK failure must
            // close the duplicate (the `?` drops `owned`), never leak it.
            set_nonblocking(std::os::fd::AsRawFd::as_raw_fd(&owned)).map_err(|e| {
                TurboError::system(format!("android: setting O_NONBLOCK on TUN fd failed: {e}"))
            })?;
            let raw = std::os::fd::IntoRawFd::into_raw_fd(owned);

            // Safety: `raw` is an owned, open descriptor; tun-rs takes ownership
            // on success. If `from_fd` fails, note tun-rs wraps it in a SyncDevice
            // that closes it on drop or fails before taking ownership, so we log
            // cleanly without double-closing.
            let device = unsafe { tun_rs::AsyncDevice::from_fd(raw) }.map_err(|e| {
                TurboError::system(format!("android: tun-rs from_fd({raw}) failed: {e}"))
            })?;
            let device = Arc::new(device);

            if let Ok(mut guard) = ANDROID_TUNNEL_CONFIG.lock() {
                *guard = Some(TunnelConfigInfo::from_params(&params));
            }

            let (reader_channel_tx, reader_channel_rx) =
                mpsc::channel(turbo::constants::PACKET_CHANNEL_SIZE);
            let (writer_channel_tx, writer_channel_rx) =
                mpsc::channel::<Packet>(turbo::constants::PACKET_CHANNEL_SIZE);

            let metrics = init.metrics.clone();
            let dropped_family = params.dropped_family_version();
            let reader_handle = reader_task(
                device.clone(),
                reader_channel_tx,
                mtu as usize,
                dropped_family,
                metrics.clone(),
            );
            let writer_handle = writer_task(device.clone(), writer_channel_rx, metrics);

            info!(
                "AndroidInterfaceIO created (mtu={}, carries v4={}, v6={})",
                mtu, params.carries_v4, params.carries_v6
            );

            Ok(Self {
                device,
                reader_channel: Mutex::new(reader_channel_rx),
                writer_channel: writer_channel_tx,
                reader_task: reader_handle,
                writer_task: writer_handle,
                mtu,
            })
        }

        fn configure_routes(
            &self,
            _routes: &[IpNet],
            gateway_v4: Option<IpAddr>,
            gateway_v6: Option<IpAddr>,
        ) -> Result<()> {
            // Builder already installed the routes; refresh the reported server
            // addresses now that both family gateways are known.
            if let Ok(mut guard) = ANDROID_TUNNEL_CONFIG.lock() {
                if let Some(info) = guard.as_mut() {
                    refresh_server_addresses(info, gateway_v4, gateway_v6);
                }
            }
            Ok(())
        }

        fn configure_dns(&self, _dns_servers: &[IpAddr]) -> Result<()> {
            Ok(())
        }

        fn cleanup_routes(&self, _routes: &[IpNet]) -> Result<()> {
            Ok(())
        }

        fn cleanup_dns(&self, _dns_servers: &[IpAddr]) -> Result<()> {
            Ok(())
        }

        fn down(&self) -> Result<()> {
            // Never close Kotlin's fd and never disable the VpnService: the
            // Builder owns the interface lifecycle (design §5.2).
            self.reader_task.abort();
            self.writer_task.abort();
            Ok(())
        }

        fn mtu(&self) -> u16 {
            self.mtu
        }

        fn name(&self) -> Option<String> {
            Some("android-tun".to_string())
        }

        async fn read_packet(&self) -> Result<Packet> {
            let mut channel = self.reader_channel.lock().await;
            channel
                .recv()
                .await
                .ok_or_else(|| TurboError::system("android: TUN reader channel closed"))
        }

        async fn write_packet(&self, packet: Packet) -> Result<()> {
            self.writer_channel
                .send(packet)
                .await
                .map_err(|_| TurboError::system("android: TUN writer channel closed"))
        }
    }

    fn reader_task(
        device: Arc<tun_rs::AsyncDevice>,
        channel: Sender<Packet>,
        mtu: usize,
        dropped_family: Option<u8>,
        metrics: Arc<TurboMetricsInner>,
    ) -> JoinHandle<Result<()>> {
        tokio::spawn(async move {
            // The Builder-created TUN MTU may exceed the configured MTU
            // (design §5.4 leaves setMtu to the 7B device gate): never read
            // into a buffer smaller than a normal Ethernet-sized packet.
            let buffer_size = mtu.max(1500) + 4;
            loop {
                let mut buffer = bytes::BytesMut::with_capacity(buffer_size);
                buffer.resize(buffer_size, 0);

                let size = device
                    .recv(&mut buffer)
                    .await
                    .inspect_err(|e| error!("android: failed to receive packet: {e}"))?;

                let mut data = buffer.split_to(size);
                // Android's TUN fd is IP-only (no PI header); guard anyway,
                // exactly like the desktop reader.
                if data.len() >= 4 && data[0] >> 4 == 0 {
                    use bytes::Buf;
                    tracing::warn!(
                        "android: unexpected PI header from TUN (IFF_NO_PI not honoured), stripping 4 bytes"
                    );
                    data.advance(4);
                }

                // No-leak rule (owner Q6): the family the tunnel does not
                // carry is routed into the TUN by Kotlin and must die here,
                // like the desktop `PacketDropFilter` and the Apple drop.
                if !packet_family_allowed(dropped_family, data.first().copied()) {
                    debug!(
                        "android: dropping packet of untunnelled address family {:?}",
                        dropped_family
                    );
                    continue;
                }

                if channel.is_closed() {
                    break;
                }
                let len = data.len() as u64;
                if channel.send(data.into()).await.is_err() {
                    break;
                }
                metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
                metrics.bytes_sent.fetch_add(len, Ordering::Relaxed);
            }
            info!("android: TUN reader task exiting");
            Ok(())
        })
    }

    fn writer_task(
        device: Arc<tun_rs::AsyncDevice>,
        mut channel: Receiver<Packet>,
        metrics: Arc<TurboMetricsInner>,
    ) -> JoinHandle<Result<()>> {
        tokio::spawn(async move {
            while let Some(packet) = channel.recv().await {
                device
                    .send(&packet)
                    .await
                    .inspect_err(|e| error!("android: failed to write packet: {e}"))?;
                metrics.packets_received.fetch_add(1, Ordering::Relaxed);
                metrics
                    .bytes_received
                    .fetch_add(packet.data.len() as u64, Ordering::Relaxed);
            }
            info!("android: TUN writer task exiting");
            Ok(())
        })
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Tests
// ═══════════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockProvider {
        fd: RawFd,
        establish_calls: AtomicUsize,
        dup_calls: AtomicUsize,
        establish_error: Option<&'static str>,
    }

    impl MockProvider {
        fn returning(fd: RawFd) -> Self {
            Self {
                fd,
                establish_calls: AtomicUsize::new(0),
                dup_calls: AtomicUsize::new(0),
                establish_error: None,
            }
        }
    }

    impl TunProvider for MockProvider {
        fn establish(&self, _params: &TunnelParams) -> Result<RawFd> {
            self.establish_calls.fetch_add(1, Ordering::SeqCst);
            match self.establish_error {
                Some(message) => Err(TurboError::system(message)),
                None => Ok(self.fd),
            }
        }

        fn dup(&self, fd: RawFd) -> std::io::Result<std::os::fd::OwnedFd> {
            self.dup_calls.fetch_add(1, Ordering::SeqCst);
            dup_raw_fd(fd)
        }
    }

    fn params() -> TunnelParams {
        TunnelParams::new(
            "10.8.0.2/24".parse().unwrap(),
            Some("fd00::2/64".parse().unwrap()),
            1280,
            Some("10.8.0.1".parse().unwrap()),
            vec!["0.0.0.0/0".parse().unwrap()],
            vec!["1.1.1.1".parse().unwrap()],
            vec!["192.168.1.0/24".parse().unwrap()],
        )
    }

    #[test]
    fn carried_families_follow_the_assigned_addresses() {
        let dual = params();
        assert!(dual.carries_v4 && dual.carries_v6);

        let v4_only = TunnelParams::new(
            "10.8.0.2/24".parse().unwrap(),
            None,
            1280,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        assert!(v4_only.carries_v4 && !v4_only.carries_v6);

        // IPv6-primary with an IPv4 secondary: both carried, family by address.
        let v6_primary = TunnelParams::new(
            "fd00::2/64".parse().unwrap(),
            Some("10.8.0.2/24".parse().unwrap()),
            1280,
            Some("fd00::1".parse().unwrap()),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        assert!(v6_primary.carries_v4 && v6_primary.carries_v6);
        assert_eq!(v6_primary.gateway_v6(), Some("fd00::1".parse().unwrap()));
        assert_eq!(v6_primary.gateway_v4(), None);
    }

    #[test]
    fn untunnelled_family_is_dropped_before_forwarding() {
        let v4_only = TunnelParams::new(
            "10.8.0.2/24".parse().unwrap(),
            None,
            1280,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(v4_only.dropped_family_version(), Some(6));
        assert!(packet_family_allowed(Some(6), Some(0x45)), "IPv4 kept");
        assert!(!packet_family_allowed(Some(6), Some(0x60)), "IPv6 dropped");

        let v6_only = TunnelParams::new(
            "fd00::2/64".parse().unwrap(),
            None,
            1280,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(v6_only.dropped_family_version(), Some(4));
        assert!(!packet_family_allowed(Some(4), Some(0x45)), "IPv4 dropped");
        assert!(packet_family_allowed(Some(4), Some(0x60)), "IPv6 kept");

        let dual = params();
        assert_eq!(dual.dropped_family_version(), None);
        assert!(packet_family_allowed(None, Some(0x45)));
        assert!(packet_family_allowed(None, Some(0x60)));
        // A missing/short header is never dropped by the family filter.
        assert!(packet_family_allowed(Some(6), None));
    }

    #[test]
    fn family_gateways_ignore_position() {
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        let v6: IpAddr = "fd00::1".parse().unwrap();
        assert_eq!(family_gateways(Some(v6), Some(v4)), (Some(v4), Some(v6)));
        assert_eq!(family_gateways(Some(v4), None), (Some(v4), None));
        assert_eq!(family_gateways(None, Some(v6)), (None, Some(v6)));
    }

    #[test]
    fn tunnel_config_reports_explicit_families_and_lists() {
        let info = TunnelConfigInfo::from_params(&params());
        assert_eq!(info.client_address, "10.8.0.2/24");
        assert_eq!(info.client_address_v6, "fd00::2/64");
        assert_eq!(info.server_address, "10.8.0.1/24");
        assert_eq!(info.dns_csv(), "1.1.1.1");
        assert_eq!(info.routes_csv(), "0.0.0.0/0");
        assert_eq!(info.excluded_csv(), "192.168.1.0/24");
        assert!(info.carries_v4 && info.carries_v6);

        // Split-tunnel lists flow through unchanged (7C-ready).
        let split = TunnelParams::new(
            "10.8.0.2/24".parse().unwrap(),
            None,
            1280,
            None,
            vec![
                "10.0.0.0/8".parse().unwrap(),
                "192.168.0.0/16".parse().unwrap(),
            ],
            Vec::new(),
            vec!["10.10.0.0/16".parse().unwrap()],
        );
        let info = TunnelConfigInfo::from_params(&split);
        assert_eq!(info.routes_csv(), "10.0.0.0/8,192.168.0.0/16");
        assert_eq!(info.excluded_csv(), "10.10.0.0/16");
        assert!(info.carries_v4 && !info.carries_v6);
    }

    #[test]
    fn server_addresses_are_family_based() {
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        let v6: IpAddr = "fd00::1".parse().unwrap();

        assert_eq!(
            server_addresses("10.8.0.2/24".parse().unwrap(), None, Some(v4)),
            ("10.0.0.1/24".to_string(), String::new())
        );
        // v6 primary with v4 gateway: the v6 slot holds the v6 gateway.
        assert_eq!(
            server_addresses(
                "fd00::2/64".parse().unwrap(),
                Some("10.8.0.2/24".parse().unwrap()),
                Some(v6)
            ),
            ("fd00::1/64".to_string(), String::new())
        );
        // Gateway of the secondary family fills the secondary slot.
        assert_eq!(
            server_addresses(
                "fd00::2/64".parse().unwrap(),
                Some("10.8.0.2/24".parse().unwrap()),
                Some(v4)
            ),
            (String::new(), "10.0.0.1/24".to_string())
        );
    }

    #[test]
    fn refresh_fills_secondary_server_address_by_family() {
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        let v6: IpAddr = "fd00::1".parse().unwrap();
        let mut info = TunnelConfigInfo {
            client_address: "fd00::2/64".to_string(),
            client_address_v6: "10.8.0.2/24".to_string(),
            server_address: "fd00::1/64".to_string(),
            server_address_v6: String::new(),
            mtu: 1280,
            dns_servers: Vec::new(),
            routes: Vec::new(),
            excluded_routes: Vec::new(),
            carries_v4: true,
            carries_v6: true,
        };
        refresh_server_addresses(&mut info, Some(v4), Some(v6));
        assert_eq!(info.server_address, "fd00::1/64");
        assert_eq!(info.server_address_v6, "10.0.0.1/24");
    }

    #[test]
    fn denied_establish_is_an_error_and_never_dups() {
        let provider = MockProvider::returning(-1);
        let err = acquire_tun_fd(&provider, &params()).expect_err("denied establish must fail");
        assert!(err.to_string().contains("denied"), "{err}");
        assert_eq!(provider.establish_calls.load(Ordering::SeqCst), 1);
        assert_eq!(provider.dup_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn establish_error_propagates() {
        let mut provider = MockProvider::returning(0);
        provider.establish_error = Some("establishTunnel timed out after 10s");
        let err = acquire_tun_fd(&provider, &params()).expect_err("timeout must fail");
        assert!(err.to_string().contains("timed out"), "{err}");
        assert_eq!(provider.dup_calls.load(Ordering::SeqCst), 0);
    }

    #[cfg(unix)]
    #[test]
    fn duplicate_is_independently_owned_after_the_original_closes() {
        use std::io::{Read, Write};

        let (original, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let provider = MockProvider::returning(original.as_raw_fd());

        let duplicate = acquire_tun_fd(&provider, &params()).expect("dup must succeed");
        assert_eq!(provider.dup_calls.load(Ordering::SeqCst), 1);

        // Closing Kotlin's original must not affect Rust's duplicate.
        drop(original);
        peer.write_all(b"tun").unwrap();
        let mut buf = [0u8; 3];
        let mut duplicate = std::fs::File::from(duplicate);
        duplicate.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"tun");
    }

    /// G-A4 spike: does tun-rs `AsyncDevice::from_fd` accept an injected fd on
    /// the host? A socketpair is not a TUN device, but it answers whether the
    /// wrapper itself works with a plain unix fd (the real TUN fd question is
    /// device-gated in 7B). The result is printed and recorded in the report;
    /// the test never fails so a negative spike does not break G-A1.
    #[cfg(unix)]
    #[tokio::test]
    async fn from_fd_spike_records_result() {
        use std::io::Write;
        use std::os::fd::IntoRawFd;

        let (original, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        original.set_nonblocking(true).unwrap();
        let raw = original.into_raw_fd();

        // Safety: `raw` is an owned, open descriptor.
        match unsafe { tun_rs::AsyncDevice::from_fd(raw) } {
            Ok(device) => {
                peer.write_all(b"hello").unwrap();
                let mut buf = [0u8; 8];
                match tokio::time::timeout(std::time::Duration::from_secs(2), device.recv(&mut buf))
                    .await
                {
                    Ok(Ok(n)) => {
                        eprintln!("SPIKE from_fd: OK (read {n} bytes from injected fd)")
                    }
                    Ok(Err(e)) => eprintln!("SPIKE from_fd: device created but recv failed: {e}"),
                    Err(_) => eprintln!("SPIKE from_fd: device created but recv timed out"),
                }
            }
            Err(e) => eprintln!("SPIKE from_fd: FAILED on a socketpair: {e}"),
        }
    }
}

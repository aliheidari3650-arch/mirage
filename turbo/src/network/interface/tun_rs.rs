use crate::constants::PACKET_CHANNEL_SIZE;
use crate::error::InterfaceError;
use crate::network::dns::{add_dns_servers, delete_dns_servers};
use crate::network::interface::InterfaceIO;
use crate::network::packet::Packet;
use crate::network::route::{
    add_routes, delete_routes, ipv6_is_disabled, ClientRoutePlan, IpFamily, RouteTarget,
};
use crate::Result;
use bytes::BytesMut;
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};
use tun_rs::{AsyncDevice, DeviceBuilder};

/// Pure planning helper: maps a primary network (either family) and an optional
/// secondary network of the *other* family into the two address slots the
/// `tun-rs` `DeviceBuilder` accepts.
///
/// Returns `(v4, v6)` where
/// `v4 = Some((address, netmask, destination))` and
/// `v6 = Some((address, prefix_len))`.
///
/// A secondary whose family does not fill the missing slot is ignored: config
/// validation rejects it, and the builder must never receive a mismatched
/// address. Keeping this pure makes the family routing unit-testable without a
/// real TUN device.
#[allow(clippy::type_complexity)] // Signature is fixed by the Stage C design.
fn addr_plan(
    primary: IpNet,
    secondary: Option<IpNet>,
    gw: Option<IpAddr>,
) -> (
    Option<(Ipv4Addr, Ipv4Addr, Option<Ipv4Addr>)>,
    Option<(Ipv6Addr, u8)>,
) {
    // Point-to-point destination only applies to the IPv4 side, and Windows
    // does not use it (preserving the previous behaviour).
    let v4_dest = if cfg!(not(target_os = "windows")) {
        gw.and_then(|addr| match addr {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
    } else {
        None
    };

    let mut v4 = None;
    let mut v6 = None;

    match primary {
        IpNet::V4(net) => {
            v4 = Some((net.addr(), net.netmask(), v4_dest));
            if let Some(IpNet::V6(net)) = secondary {
                v6 = Some((net.addr(), net.prefix_len()));
            }
        }
        IpNet::V6(net) => {
            v6 = Some((net.addr(), net.prefix_len()));
            if let Some(IpNet::V4(net)) = secondary {
                v4 = Some((net.addr(), net.netmask(), v4_dest));
            }
        }
    }

    (v4, v6)
}

/// Drops packets for a family which has no tunnel address. This lives below
/// `Interface::read_packets`, so both the direct relayer and MUX paths are
/// covered without changing their forwarding code.
struct PacketDropFilter {
    family: Option<IpFamily>,
    dropped: AtomicU64,
}

impl PacketDropFilter {
    fn new(family: Option<IpFamily>) -> Self {
        Self {
            family,
            dropped: AtomicU64::new(0),
        }
    }

    fn allows(&self, packet: &Packet) -> bool {
        let Some(family) = self.family else {
            return true;
        };
        let should_drop = packet
            .data
            .first()
            .is_some_and(|byte| byte >> 4 == family.version());
        if !should_drop {
            return true;
        }

        let total = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
        // Keep a metric and occasional diagnostics without per-packet logs.
        if total == 1 || total % 1024 == 0 {
            debug!(
                "Dropped {:?} packets from untunnelled address family (total: {})",
                family, total
            );
        }
        false
    }

    #[cfg(test)]
    fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// One route which was successfully installed, including the target needed by
/// backends such as Windows to identify the route during cleanup.
#[derive(Debug, Clone, PartialEq)]
struct InstalledRoute {
    network: IpNet,
    target: RouteTarget,
}

/// Successfully installed routes. Tracking successes (rather than the whole
/// plan) makes partial-error and IPv6-disabled cleanup precise.
#[derive(Default)]
struct RouteCleanupList {
    routes: StdMutex<Vec<InstalledRoute>>,
}

impl RouteCleanupList {
    /// Records only the networks `add_routes` reported as created by us. A
    /// network which already existed (not in `created`) stays unowned and is
    /// never deleted at teardown. Returns whether `network` is now owned.
    fn record_if_created(&self, created: &[IpNet], network: IpNet, target: RouteTarget) -> bool {
        if created.contains(&network) {
            self.record(network, target);
            true
        } else {
            false
        }
    }

    fn record(&self, network: IpNet, target: RouteTarget) {
        let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        if !routes.iter().any(|route| route.network == network) {
            routes.push(InstalledRoute { network, target });
        }
    }

    fn take(&self) -> Vec<InstalledRoute> {
        let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *routes)
    }
}

pub struct TunRsInterface {
    inner: Arc<AsyncDevice>,
    reader_channel: Mutex<Receiver<Packet>>,
    writer_channel: Sender<Packet>,
    reader_task: JoinHandle<Result<()>>,
    writer_task: JoinHandle<Result<()>>,
    drop_filter: PacketDropFilter,
    planned_routes: Vec<IpNet>,
    blackhole_routes: Vec<IpNet>,
    route_cleanup: RouteCleanupList,
    mtu: u16,
}

/// `route delete` command for Windows. IPv4 needs the mask (without it the
/// prefix is taken as a host or classful route); IPv6 takes `prefix/len`.
fn windows_delete_command(route: &IpNet) -> String {
    match route {
        IpNet::V4(v4) => format!("route delete {} mask {}", v4.network(), v4.netmask()),
        IpNet::V6(v6) => format!("route delete {}/{}", v6.network(), v6.prefix_len()),
    }
}

/// Fails closed when a tunnel-bound or leak-prevention route was not created
/// by this run (an identical route already existed): traffic would follow
/// the pre-existing route and bypass the VPN.
fn require_created(created: &[IpNet], route: IpNet, kind: &str) -> Result<()> {
    if created.contains(&route) {
        return Ok(());
    }
    Err(InterfaceError::ConfigurationFailed {
        reason: format!(
            "a {kind} route for {route} already exists or is shadowed by an existing route with a \
             lower metric, so traffic for it would bypass the tunnel. It may be left over from \
             a previous run that crashed or was killed, or belong to another network config. \
             `excluded_routes` does not remove prefixes from the tunnel, so it cannot fix this: \
             delete the conflicting route (Linux: `ip route del {route}`; macOS: \
             `sudo route -n delete {route}`; Windows, elevated prompt: `{win}`) or change the \
             tunnel `routes` so they no longer include this prefix, then reconnect",
            win = windows_delete_command(&route)
        ),
    }
    .into())
}

impl TunRsInterface {
    fn take_ownership(
        &self,
        created: &[IpNet],
        route: IpNet,
        target: RouteTarget,
        kind: &str,
    ) -> Result<()> {
        require_created(created, route, kind)?;
        self.route_cleanup.record_if_created(created, route, target);
        Ok(())
    }

    /// Best-effort removal of every route whose add succeeded. The list is
    /// drained first, so a later Drop cannot accidentally delete a route which
    /// this interface did not install (or delete the same route twice).
    fn cleanup_installed_routes(&self, interface_name: &str) -> Result<()> {
        let installed = self.route_cleanup.take();
        let mut cleaned = Vec::new();
        let mut cleaned_blackholes = Vec::new();
        let mut first_error = None;

        for route in installed.into_iter().rev() {
            match delete_routes(&[route.network], &route.target, interface_name) {
                Ok(()) if self.blackhole_routes.contains(&route.network) => {
                    cleaned_blackholes.push(route.network);
                }
                Ok(()) => cleaned.push(route.network),
                Err(e) => {
                    warn!("Failed to clean up route {}: {}", route.network, e);
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
            }
        }

        if !cleaned_blackholes.is_empty() {
            info!("Cleaned up fail-closed routes: {:?}", cleaned_blackholes);
        }
        info!("Cleaned up routes: {:?}", cleaned);

        match first_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

impl InterfaceIO for TunRsInterface {
    fn create_interface(
        interface_address: IpNet,
        interface_address_v6: Option<IpNet>,
        mtu: u16,
        tunnel_gateway: Option<IpAddr>,
        tunnel_gateway_v6: Option<IpAddr>,
        interface_name: Option<&str>,
        routes: Option<&[IpNet]>,
        _dns_servers: Option<&[IpAddr]>,
    ) -> Result<Self>
    where
        Self: Sized,
    {
        // Keep the synthetic routes inside the desktop TUN implementation so
        // FFI-managed mobile route settings continue to receive the original
        // configuration. Planning is idempotent for direct callers which pass
        // an already augmented route list.
        let configured_routes = routes.unwrap_or_default();
        let route_plan =
            ClientRoutePlan::new(interface_address, interface_address_v6, configured_routes);
        let dropped_family = route_plan.dropped_family();
        let planned_routes = route_plan.routes().to_vec();
        let blackhole_routes = route_plan.blackhole_routes().to_vec();
        if let Some(family) = dropped_family {
            info!(
                "Full tunnel has no {:?} address; routing that family into the TUN and dropping it",
                family
            );
        }

        let mut builder = DeviceBuilder::new().enable(true).mtu(mtu);
        if let Some(interface_name) = interface_name {
            builder = builder.name(interface_name);
        }

        // Either family may be primary. Select whichever gateway is IPv4 so
        // dual-stack IPv6-primary tunnels keep their IPv4 point-to-point dest.
        let gw_v4 = [tunnel_gateway, tunnel_gateway_v6]
            .into_iter()
            .flatten()
            .find(|ip| ip.is_ipv4());
        let (v4, v6) = addr_plan(interface_address, interface_address_v6, gw_v4);
        if let Some((addr, netmask, destination)) = v4 {
            builder = builder.ipv4(addr, netmask, destination);
        }
        if let Some((addr, prefix_len)) = v6 {
            builder = builder.ipv6(addr, prefix_len);
        }
        let builder = builder;

        #[cfg(unix)]
        let builder = builder.packet_information(false);

        #[cfg(all(target_os = "linux", feature = "offload"))]
        let builder = builder.offload(true);

        let interface = builder
            .build_async()
            .map_err(|e| InterfaceError::CreationFailed {
                reason: e.to_string(),
            })?;
        let interface = Arc::new(interface);

        info!(
            "Created interface: {}",
            interface.name().unwrap_or("Unknown".to_string())
        );

        let (reader_channel_tx, reader_channel_rx) =
            tokio::sync::mpsc::channel(PACKET_CHANNEL_SIZE);
        let (writer_channel_tx, writer_channel_rx) =
            tokio::sync::mpsc::channel::<Packet>(PACKET_CHANNEL_SIZE);

        let reader_handle = reader_task(interface.clone(), reader_channel_tx, mtu as usize);
        let writer_handle = writer_task(interface.clone(), writer_channel_rx, mtu as usize);

        Ok(Self {
            inner: interface,
            reader_channel: Mutex::new(reader_channel_rx),
            writer_channel: writer_channel_tx,
            reader_task: reader_handle,
            writer_task: writer_handle,
            drop_filter: PacketDropFilter::new(dropped_family),
            planned_routes,
            blackhole_routes,
            route_cleanup: RouteCleanupList::default(),
            mtu,
        })
    }

    fn configure_routes(
        &self,
        _routes: &[IpNet],
        gateway_v4: Option<IpAddr>,
        gateway_v6: Option<IpAddr>,
    ) -> Result<()> {
        let interface_name = self
            .name()
            .ok_or_else(|| InterfaceError::ConfigurationFailed {
                reason: "attempted to configure routes for interface without name".to_string(),
            })?;

        // Missing families have no tunnel gateway. Install their on-link /1
        // routes first to minimise the post-TUN-creation leak window;
        // PacketDropFilter then refuses to relay those packets.
        for route in &self.blackhole_routes {
            let target = RouteTarget::Interface(interface_name.clone());
            match add_routes(&[*route], &target, &interface_name) {
                Ok(created) => {
                    if let Err(error) = self.take_ownership(&created, *route, target, "fail-closed")
                    {
                        if let Err(cleanup_error) = self.cleanup_installed_routes(&interface_name) {
                            warn!(
                                "Route cleanup after a route conflict also failed: {cleanup_error}"
                            );
                        }
                        return Err(error);
                    }
                    info!("Added fail-closed route {} dev {}", route, interface_name);
                }
                Err(e) if matches!(route, IpNet::V6(_)) && ipv6_is_disabled() => {
                    // With no IPv6 stack there is nothing which can leak.
                    debug!(
                        "IPv6 is disabled; continuing without fail-closed route {}: {}",
                        route, e
                    );
                }
                Err(e) => {
                    if let Err(cleanup_error) = self.cleanup_installed_routes(&interface_name) {
                        warn!("Route cleanup after an add failure also failed: {cleanup_error}");
                    }
                    return Err(e);
                }
            }
        }

        // Use the effective plan captured at creation, not the original /0s
        // passed by Interface. Split-only plans are identical to their input.
        for route in &self.planned_routes {
            if self.blackhole_routes.contains(route) {
                continue;
            }
            let gateway = match route {
                IpNet::V4(_) => gateway_v4,
                IpNet::V6(_) => gateway_v6,
            };

            let Some(gateway) = gateway else {
                let error = InterfaceError::ConfigurationFailed {
                    reason: format!(
                        "No gateway found for route family: {}",
                        if route.addr().is_ipv4() { "v4" } else { "v6" }
                    ),
                };
                if let Err(cleanup_error) = self.cleanup_installed_routes(&interface_name) {
                    warn!("Route cleanup after a planning failure also failed: {cleanup_error}");
                }
                return Err(error.into());
            };

            let target = RouteTarget::Gateway(gateway);
            let created = match add_routes(&[*route], &target, &interface_name) {
                Ok(created) => created,
                Err(e) => {
                    if let Err(cleanup_error) = self.cleanup_installed_routes(&interface_name) {
                        warn!("Route cleanup after an add failure also failed: {cleanup_error}");
                    }
                    return Err(e);
                }
            };
            if let Err(error) = self.take_ownership(&created, *route, target, "tunnel") {
                if let Err(cleanup_error) = self.cleanup_installed_routes(&interface_name) {
                    warn!("Route cleanup after a route conflict also failed: {cleanup_error}");
                }
                return Err(error);
            }
        }
        info!("Added routes: {:?}", self.planned_routes);

        Ok(())
    }

    fn configure_dns(&self, dns_servers: &[IpAddr]) -> Result<()> {
        add_dns_servers(
            dns_servers,
            &self
                .name()
                .ok_or_else(|| InterfaceError::ConfigurationFailed {
                    reason: "attempted to configure DNS for interface without name".to_string(),
                })?,
        )?;

        info!("Added DNS servers: {dns_servers:?}");

        Ok(())
    }

    fn cleanup_routes(&self, _routes: &[IpNet]) -> Result<()> {
        let interface_name = self
            .name()
            .ok_or_else(|| InterfaceError::ConfigurationFailed {
                reason: "attempted to clean routes for interface without name".to_string(),
            })?;
        self.cleanup_installed_routes(&interface_name)
    }

    fn cleanup_dns(&self, dns_servers: &[IpAddr]) -> Result<()> {
        delete_dns_servers()?;

        info!("Cleaned up DNS servers: {:?}", dns_servers);

        Ok(())
    }

    fn down(&self) -> Result<()> {
        self.reader_task.abort();
        self.writer_task.abort();

        self.inner
            .enabled(false)
            .map_err(|e| InterfaceError::ConfigurationFailed {
                reason: format!("failed to bring down TUN interface: {e}"),
            })?;

        info!(
            "TUN interface {} is down",
            self.name().unwrap_or("Unknown".to_string())
        );

        Ok(())
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn name(&self) -> Option<String> {
        self.inner
            .name()
            .map_err(|e| error!("Failed to get interface name: {e}"))
            .ok()
    }

    #[inline]
    async fn read_packet(&self) -> Result<Packet> {
        loop {
            let packet = self
                .reader_channel
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| InterfaceError::IoError {
                    operation: "failed to receive packet from reader channel".to_string(),
                })?;

            if self.drop_filter.allows(&packet) {
                debug!("TUN read bytes: {}", packet.len());
                return Ok(packet);
            }
        }
    }

    #[inline]
    async fn read_packets(&self) -> Result<Vec<Packet>> {
        // Cap batch size to prevent greedy draining after TCP stalls.
        // Without this cap, batch_size ≈ 65535/1500 ≈ 43, and after a write stall
        // we'd read all queued packets at once, creating massive TLS writes that
        // compound the latency feedback loop.
        let batch_size = 16;

        loop {
            let mut packets_buf = Vec::with_capacity(batch_size);
            let read_packets = self
                .reader_channel
                .lock()
                .await
                .recv_many(&mut packets_buf, batch_size)
                .await;

            if read_packets == 0 {
                return Err(InterfaceError::IoError {
                    operation: "failed to receive packets from reader channel".to_string(),
                }
                .into());
            }

            let packets = packets_buf
                .into_iter()
                .take(read_packets)
                .filter(|packet| self.drop_filter.allows(packet))
                .collect::<Vec<_>>();

            if !packets.is_empty() {
                debug!("TUN read packets: {}", packets.len());
                return Ok(packets);
            }
        }
    }

    #[inline]
    async fn write_packet(&self, packet: Packet) -> Result<()> {
        let packet_len = packet.len();

        self.writer_channel
            .send(packet)
            .await
            .map_err(|_| InterfaceError::IoError {
                operation: "failed to send packet to writer channel".to_string(),
            })?;

        debug!("TUN sent bytes: {packet_len}");

        Ok(())
    }

    #[inline]
    async fn write_packets(&self, packets: Vec<Packet>) -> Result<()> {
        let packets_len = packets.len();

        for packet in packets {
            self.writer_channel
                .send(packet)
                .await
                .map_err(|_| InterfaceError::IoError {
                    operation: "failed to send packet to writer channel".to_string(),
                })?;
        }

        debug!("TUN sent packets: {packets_len}");

        Ok(())
    }
}

#[cfg(any(not(target_os = "linux"), not(feature = "offload")))]
fn reader_task(
    interface: Arc<AsyncDevice>,
    reader_channel_tx: Sender<Packet>,
    mtu: usize,
) -> JoinHandle<Result<()>> {
    tokio::spawn(async move {
        loop {
            // Ensure buffer can hold potential 4-byte PI header
            let buffer_size = mtu + 4;

            let mut packet_buf = zeroed_bytes_mut(buffer_size);

            let size = interface
                .recv(&mut packet_buf)
                .await
                .inspect_err(|e| error!("failed to receive packet: {}", e))?;

            // PI (Packet Information) header stripping.
            //
            // On Unix: we set `packet_information(false)` (IFF_NO_PI) at creation,
            // so PI should never appear. We still guard just in case a driver
            // ignores the flag.
            //
            // On Windows: TUN drivers (e.g. Wintun) never add PI headers.
            //
            // The heuristic: valid IPv4 starts with 0x4_, IPv6 with 0x6_.
            // A PI header starts with 0x00 or 0x02, so high nibble == 0.
            let mut packet_data = packet_buf.split_to(size);
            if packet_data.len() >= 4 {
                let first_byte = packet_data[0];
                if first_byte >> 4 == 0 {
                    use bytes::Buf;
                    tracing::warn!("Detected unexpected PI header (IFF_NO_PI may not be honored), stripping 4 bytes");
                    packet_data.advance(4);
                }
            }

            let packet = packet_data.into();

            if reader_channel_tx.is_closed() {
                break;
            }

            reader_channel_tx
                .send(packet)
                .await
                .map_err(|e| InterfaceError::IoError {
                    operation: format!("failed to send packet to reader channel: {e}"),
                })
                .inspect_err(|e| error!("{e}"))?;
        }

        info!("reader task exiting - channel closed");
        Ok(())
    })
}

#[cfg(any(not(target_os = "linux"), not(feature = "offload")))]
fn writer_task(
    interface: Arc<AsyncDevice>,
    mut writer_channel_rx: Receiver<Packet>,
    _mtu: usize,
) -> JoinHandle<Result<()>> {
    tokio::spawn(async move {
        loop {
            if writer_channel_rx.is_closed() {
                break;
            }

            let packet = match writer_channel_rx.recv().await {
                Some(packet) => packet,
                None => break,
            };

            // Reverted PI prepending: assume symmetry with Reader.
            // If Reader gives raw IP (mostly), Writer should take raw IP.
            interface
                .send(&packet)
                .await
                .inspect_err(|e| error!("failed to send packet: {}", e))?;
        }

        info!("writer task exiting - channel closed");
        Ok(())
    })
}

#[cfg(all(target_os = "linux", feature = "offload"))]
fn reader_task(
    interface: Arc<AsyncDevice>,
    reader_channel_tx: Sender<Packet>,
    mtu: usize,
) -> JoinHandle<Result<()>> {
    use std::io::ErrorKind;
    use tun_rs::{IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

    let batch_size = (u16::MAX as usize / mtu).clamp(1, IDEAL_BATCH_SIZE);

    tokio::spawn(async move {
        // Heap-allocate the 65 KiB GSO/GRO receive buffer instead of placing it
        // on the async Future's stack frame.
        let mut original_buffer = vec![0u8; VIRTIO_NET_HDR_LEN + u16::MAX as usize];
        let mut sizes = vec![0usize; batch_size];
        // [优化] 在循环外预分配 Vec，避免热路径重复堆分配
        let mut bufs = Vec::with_capacity(batch_size);

        loop {
            // 复用 Vec 容量，只重新填充 BytesMut
            bufs.clear();
            for _ in 0..batch_size {
                bufs.push(zeroed_bytes_mut(mtu));
            }
            sizes.fill(0);

            let num_packets = interface
                .recv_multiple(&mut original_buffer, &mut bufs, &mut sizes, 0)
                .await;

            let num_packets = match num_packets {
                Ok(num_packets) => num_packets.min(batch_size),
                Err(e) if e.kind() == ErrorKind::Other => {
                    tracing::warn!(
                        "transient tun-rs offload recv_multiple error (skipping batch): {e}"
                    );
                    continue;
                }
                Err(e) => {
                    error!("failed to receive packets from interface: {e}");
                    return Err(e.into());
                }
            };

            if reader_channel_tx.is_closed() {
                break;
            }

            for idx in 0..num_packets {
                let size = sizes[idx];
                if size == 0 || size > bufs[idx].len() {
                    continue;
                }
                let packet = bufs[idx].split_to(size).into();

                let send_res = reader_channel_tx.send(packet).await;

                if send_res.is_err() {
                    // Receiver has been dropped, exit the task
                    break;
                }
            }
        }

        info!("reader task exiting - channel closed");
        Ok(())
    })
}

#[cfg(all(target_os = "linux", feature = "offload"))]
fn writer_task(
    interface: Arc<AsyncDevice>,
    mut writer_channel_rx: Receiver<Packet>,
    mtu: usize,
) -> JoinHandle<Result<()>> {
    use tun_rs::{GROTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

    let batch_size = (u16::MAX as usize / mtu).min(IDEAL_BATCH_SIZE);
    let send_buf_size = VIRTIO_NET_HDR_LEN * batch_size + batch_size * mtu;

    let mut gro_table = GROTable::default();
    let mut send_buf = BytesMut::with_capacity(send_buf_size);

    tokio::spawn(async move {
        loop {
            send_buf.reserve(send_buf_size);
            let mut packet_buf = Vec::with_capacity(batch_size);

            let num_packets = writer_channel_rx
                .recv_many(&mut packet_buf, batch_size)
                .await;

            if num_packets == 0 || writer_channel_rx.is_closed() {
                break;
            }

            let mut send_bufs = packet_buf
                .into_iter()
                .map(|packet| {
                    send_buf.resize(VIRTIO_NET_HDR_LEN, 0);
                    send_buf.extend_from_slice(&packet);
                    send_buf.split()
                })
                .collect::<Vec<_>>();

            interface
                .send_multiple(&mut gro_table, &mut send_bufs, VIRTIO_NET_HDR_LEN)
                .await
                .inspect_err(|e| error!("failed to send packet to interface: {e}"))?;
        }

        info!("writer task exiting - channel closed");
        Ok(())
    })
}

/// Creates a `BytesMut` of `capacity` zero-initialized bytes.
///
/// This avoids the UB risk of exposing uninitialized memory via `set_len`.
/// The cost of `memset` on a ~2KB MTU buffer is negligible (< 100ns).
fn zeroed_bytes_mut(capacity: usize) -> BytesMut {
    let mut buf = BytesMut::with_capacity(capacity);
    buf.resize(capacity, 0);
    buf
}

#[cfg(test)]
mod tests {
    use super::{
        addr_plan, require_created, windows_delete_command, PacketDropFilter, RouteCleanupList,
    };
    use crate::network::route::IpFamily;
    use ipnet::IpNet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn packet(version: u8) -> crate::network::packet::Packet {
        let mut data = vec![0u8; 40];
        data[0] = version << 4;
        bytes::Bytes::from(data).into()
    }

    #[test]
    fn packet_filter_drops_only_the_untunnelled_family() {
        let filter = PacketDropFilter::new(Some(IpFamily::Ipv6));
        assert!(filter.allows(&packet(4)));
        assert!(!filter.allows(&packet(6)));
        assert!(!filter.allows(&packet(6)));
        assert_eq!(filter.dropped(), 2);

        let symmetric = PacketDropFilter::new(Some(IpFamily::Ipv4));
        assert!(!symmetric.allows(&packet(4)));
        assert!(symmetric.allows(&packet(6)));
        assert_eq!(symmetric.dropped(), 1);
    }

    #[test]
    fn packet_filter_is_inactive_for_split_routes() {
        let filter = PacketDropFilter::new(None);
        assert!(filter.allows(&packet(4)));
        assert!(filter.allows(&packet(6)));
        assert_eq!(filter.dropped(), 0);
    }

    #[test]
    fn cleanup_list_contains_each_successful_route_once_and_drains() {
        use crate::network::route::RouteTarget;

        let cleanup = RouteCleanupList::default();
        let target = RouteTarget::Interface("tun-test".to_string());
        cleanup.record(net("::/1"), target.clone());
        cleanup.record(net("8000::/1"), target.clone());
        cleanup.record(net("::/1"), target.clone());

        let installed = cleanup.take();
        assert_eq!(
            installed
                .iter()
                .map(|route| route.network)
                .collect::<Vec<_>>(),
            vec![net("::/1"), net("8000::/1")]
        );
        assert!(installed.iter().all(|route| route.target == target));
        assert!(cleanup.take().is_empty());
    }

    #[test]
    fn windows_delete_command_formats_v4_with_mask_and_v6_with_prefix_len() {
        // Non-host IPv4 prefixes must include `mask <netmask>` with masked network address.
        assert_eq!(
            windows_delete_command(&net("0.0.0.0/1")),
            "route delete 0.0.0.0 mask 128.0.0.0"
        );
        assert_eq!(
            windows_delete_command(&net("128.0.0.0/1")),
            "route delete 128.0.0.0 mask 128.0.0.0"
        );
        assert_eq!(
            windows_delete_command(&net("10.0.0.0/8")),
            "route delete 10.0.0.0 mask 255.0.0.0"
        );
        assert_eq!(
            windows_delete_command(&net("192.168.1.5/24")),
            "route delete 192.168.1.0 mask 255.255.255.0"
        );
        // Host IPv4 prefix.
        assert_eq!(
            windows_delete_command(&net("192.0.2.10/32")),
            "route delete 192.0.2.10 mask 255.255.255.255"
        );
        // Non-host and host IPv6 prefixes.
        assert_eq!(windows_delete_command(&net("::/1")), "route delete ::/1");
        assert_eq!(
            windows_delete_command(&net("8000::/1")),
            "route delete 8000::/1"
        );
        assert_eq!(
            windows_delete_command(&net("2001:db8:1::5/48")),
            "route delete 2001:db8:1::/48"
        );
        assert_eq!(
            windows_delete_command(&net("2001:db8::1/128")),
            "route delete 2001:db8::1/128"
        );
    }

    #[test]
    fn preexisting_tunnel_or_blackhole_route_fails_closed() {
        let created = vec![net("128.0.0.0/1")];
        assert!(require_created(&created, net("128.0.0.0/1"), "tunnel").is_ok());
        let err = require_created(&created, net("0.0.0.0/1"), "tunnel")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("0.0.0.0/1")
                && err.contains("previous run that crashed")
                && err.contains("route delete 0.0.0.0 mask 128.0.0.0"),
            "{err}"
        );
        let err = require_created(&[], net("::/1"), "fail-closed")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("::/1")
                && err.contains("fail-closed")
                && err.contains("route delete ::/1"),
            "{err}"
        );
    }

    #[test]
    fn cleanup_list_never_owns_a_route_that_already_existed() {
        use crate::network::route::RouteTarget;

        let cleanup = RouteCleanupList::default();
        let target = RouteTarget::Interface("tun-test".to_string());
        let created = vec![net("0.0.0.0/1")];

        assert!(cleanup.record_if_created(&created, net("0.0.0.0/1"), target.clone()));
        assert!(!cleanup.record_if_created(&created, net("10.0.0.0/8"), target.clone()));
        assert!(!cleanup.record_if_created(&[], net("128.0.0.0/1"), target));

        let installed = cleanup.take();
        assert_eq!(installed.len(), 1);
        assert_eq!(installed[0].network, net("0.0.0.0/1"));
    }

    /// The IPv4 point-to-point destination is deliberately dropped on Windows.
    fn expected_v4_destination(gateway: Ipv4Addr) -> Option<Ipv4Addr> {
        if cfg!(not(target_os = "windows")) {
            Some(gateway)
        } else {
            None
        }
    }

    #[test]
    fn addr_plan_v6_only() {
        let (v4, v6) = addr_plan(net("fd00::1/64"), None, None);
        assert_eq!(v4, None);
        assert_eq!(v6, Some(("fd00::1".parse::<Ipv6Addr>().unwrap(), 64)));
    }

    #[test]
    fn addr_plan_v6_primary_with_v4_secondary() {
        // Gateway is V6, so the V4 side has no point-to-point destination.
        let (v4, v6) = addr_plan(
            net("fd00::1/64"),
            Some(net("10.11.12.1/24")),
            Some(IpAddr::V6("fd00::1".parse().unwrap())),
        );
        assert_eq!(
            v4,
            Some((
                Ipv4Addr::new(10, 11, 12, 1),
                Ipv4Addr::new(255, 255, 255, 0),
                None,
            ))
        );
        assert_eq!(v6, Some(("fd00::1".parse().unwrap(), 64)));

        // A V4 gateway still supplies the destination for the V4 side.
        let (v4, _) = addr_plan(
            net("fd00::1/64"),
            Some(net("10.11.12.1/24")),
            Some(IpAddr::V4(Ipv4Addr::new(10, 11, 12, 254))),
        );
        assert_eq!(
            v4,
            Some((
                Ipv4Addr::new(10, 11, 12, 1),
                Ipv4Addr::new(255, 255, 255, 0),
                expected_v4_destination(Ipv4Addr::new(10, 11, 12, 254)),
            ))
        );
    }

    #[test]
    fn addr_plan_v4_only() {
        let (v4, v6) = addr_plan(
            net("10.0.0.1/24"),
            None,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254))),
        );
        assert_eq!(
            v4,
            Some((
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(255, 255, 255, 0),
                expected_v4_destination(Ipv4Addr::new(10, 0, 0, 254)),
            ))
        );
        assert_eq!(v6, None);
    }

    #[test]
    fn addr_plan_v4_primary_with_v6_legacy_secondary() {
        let (v4, v6) = addr_plan(
            net("10.0.0.1/24"),
            Some(net("fd00::1/64")),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254))),
        );
        assert!(v4.is_some());
        assert_eq!(v6, Some(("fd00::1".parse().unwrap(), 64)));
    }

    #[test]
    fn addr_plan_ignores_same_family_secondary() {
        let (v4, v6) = addr_plan(net("10.0.0.1/24"), Some(net("10.1.0.1/24")), None);
        assert!(v4.is_some());
        assert_eq!(v6, None);

        let (v4, v6) = addr_plan(net("fd00::1/64"), Some(net("fd01::1/64")), None);
        assert_eq!(v4, None);
        assert!(v6.is_some());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn addr_plan_v4_destination_is_none_on_windows() {
        let (v4, v6) = addr_plan(
            net("10.0.0.1/24"),
            None,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254))),
        );
        assert_eq!(
            v4,
            Some((
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(255, 255, 255, 0),
                None,
            ))
        );
        assert_eq!(v6, None);
    }

    /// Root-only end-to-end route check in a private network namespace. The
    /// namespace and everything in it disappear when this test thread exits.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root, CAP_SYS_ADMIN and /dev/net/tun; run manually with --ignored"]
    fn linux_full_tunnel_blackhole_routes_in_private_netns() {
        use crate::network::interface::Interface;

        let unshare_result = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(
            unshare_result,
            0,
            "unshare(CLONE_NEWNET) failed: {}",
            std::io::Error::last_os_error()
        );

        fn ipv6_routes() -> String {
            let output = std::process::Command::new("ip")
                .args(["-6", "route", "show"])
                .output()
                .expect("run ip -6 route");
            assert!(
                output.status.success(),
                "ip -6 route failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).expect("ip route output is UTF-8")
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("create current-thread runtime");
        runtime.block_on(async {
            let configured = vec![net("0.0.0.0/0")];
            let interface: Interface<super::TunRsInterface> = Interface::create(
                net("10.255.255.2/32"),
                None,
                1280,
                Some("10.255.255.1".parse().unwrap()),
                None,
                Some("turbo6e".to_string()),
                Some(configured),
                None,
            )
            .expect("create TUN in private netns");

            interface.configure().expect("apply full-tunnel plan");
            let routes = ipv6_routes();
            assert!(routes.contains("::/1 dev turbo6e"), "routes: {routes}");
            assert!(routes.contains("8000::/1 dev turbo6e"), "routes: {routes}");

            drop(interface);
            let routes = ipv6_routes();
            assert!(!routes.contains("::/1 dev turbo6e"), "routes: {routes}");
            assert!(!routes.contains("8000::/1 dev turbo6e"), "routes: {routes}");
        });
    }

    /// Full-tunnel defaults of both carried families must be captured by /1
    /// pairs, leaving the physical defaults untouched through shutdown.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root, CAP_SYS_ADMIN and /dev/net/tun; run manually with --ignored"]
    fn linux_full_tunnel_preserves_physical_defaults_in_private_netns() {
        use crate::network::interface::Interface;
        use std::process::Command;

        fn ip(args: &[&str]) {
            let output = Command::new("ip").args(args).output().expect("run ip");
            assert!(
                output.status.success(),
                "ip {args:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        fn routes(ipv6: bool) -> String {
            let mut command = Command::new("ip");
            if ipv6 {
                command.arg("-6");
            }
            let output = command
                .args(["route", "show"])
                .output()
                .expect("run ip route show");
            assert!(
                output.status.success(),
                "ip route show failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).expect("ip route output is UTF-8")
        }

        let unshare_result = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(
            unshare_result,
            0,
            "unshare(CLONE_NEWNET) failed: {}",
            std::io::Error::last_os_error()
        );

        ip(&["link", "add", "turbo-n1p", "type", "dummy"]);
        ip(&["addr", "add", "192.0.2.2/24", "dev", "turbo-n1p"]);
        ip(&["-6", "addr", "add", "fd00:192:2::2/64", "dev", "turbo-n1p"]);
        ip(&["link", "set", "turbo-n1p", "up"]);
        ip(&[
            "route",
            "add",
            "default",
            "via",
            "192.0.2.1",
            "dev",
            "turbo-n1p",
            "metric",
            "123",
        ]);
        ip(&[
            "-6",
            "route",
            "add",
            "default",
            "via",
            "fd00:192:2::1",
            "dev",
            "turbo-n1p",
            "metric",
            "123",
        ]);

        let before_v4 = routes(false);
        let before_v6 = routes(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("create current-thread runtime");
        let (during_v4, during_v6) = runtime.block_on(async {
            let configured = vec![net("0.0.0.0/0"), net("::/0")];
            let interface: Interface<super::TunRsInterface> = Interface::create(
                net("10.255.255.2/24"),
                Some(net("fd00:ffff::2/64")),
                1280,
                Some("10.255.255.1".parse().unwrap()),
                Some("fd00:ffff::1".parse().unwrap()),
                Some("turbo-n1".to_string()),
                Some(configured),
                None,
            )
            .expect("create dual-stack TUN in private netns");

            interface
                .configure()
                .expect("apply dual-stack full-tunnel plan");
            let during_v4 = routes(false);
            let during_v6 = routes(true);
            drop(interface);
            (during_v4, during_v6)
        });
        drop(runtime);

        for (route, gateway) in [
            ("0.0.0.0/1", "10.255.255.1"),
            ("128.0.0.0/1", "10.255.255.1"),
        ] {
            assert!(
                during_v4.lines().any(|line| {
                    line.starts_with(route) && line.contains(&format!("via {gateway} dev turbo-n1"))
                }),
                "missing {route} via TUN: {during_v4}"
            );
        }
        for (route, gateway) in [("::/1", "fd00:ffff::1"), ("8000::/1", "fd00:ffff::1")] {
            assert!(
                during_v6.lines().any(|line| {
                    line.starts_with(route) && line.contains(&format!("via {gateway} dev turbo-n1"))
                }),
                "missing {route} via TUN: {during_v6}"
            );
        }
        for (table, gateway) in [(&during_v4, "192.0.2.1"), (&during_v6, "fd00:192:2::1")] {
            assert!(
                table.lines().any(|line| {
                    line.starts_with("default ")
                        && line.contains(&format!("via {gateway} dev turbo-n1p"))
                        && line.contains("metric 123")
                }),
                "physical default was replaced: {table}"
            );
            assert!(
                !table.lines().any(|line| {
                    line.starts_with("default ")
                        && line.split_whitespace().any(|field| field == "turbo-n1")
                }),
                "TUN unexpectedly owns a /0: {table}"
            );
        }

        assert_eq!(
            routes(false),
            before_v4,
            "IPv4 routes differ after shutdown"
        );
        assert_eq!(routes(true), before_v6, "IPv6 routes differ after shutdown");
    }

    /// A route the user already has for the same prefix must be neither
    /// replaced when we add the same prefix nor deleted when we clean up.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root, CAP_SYS_ADMIN and /dev/net/tun; run manually with --ignored"]
    fn linux_preexisting_routes_are_not_replaced_or_removed_in_private_netns() {
        use crate::network::interface::Interface;
        use crate::network::route::{add_routes, delete_routes, RouteTarget};
        use std::process::Command;

        fn ip(args: &[&str]) {
            let output = Command::new("ip").args(args).output().expect("run ip");
            assert!(
                output.status.success(),
                "ip {args:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        fn routes() -> String {
            let output = Command::new("ip")
                .args(["route", "show"])
                .output()
                .expect("run ip route show");
            String::from_utf8(output.stdout).expect("ip route output is UTF-8")
        }

        let unshare_result = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(
            unshare_result,
            0,
            "unshare(CLONE_NEWNET) failed: {}",
            std::io::Error::last_os_error()
        );

        ip(&["link", "add", "turbo-own", "type", "dummy"]);
        ip(&["addr", "add", "192.0.2.2/24", "dev", "turbo-own"]);
        ip(&["link", "set", "turbo-own", "up"]);
        // The user's routes: one an exclusion would collide with, one a
        // full-tunnel /1 would collide with.
        ip(&[
            "route",
            "add",
            "10.0.0.0/8",
            "via",
            "192.0.2.1",
            "dev",
            "turbo-own",
        ]);
        ip(&[
            "route",
            "add",
            "0.0.0.0/1",
            "via",
            "192.0.2.1",
            "dev",
            "turbo-own",
        ]);
        let before = routes();

        // Same prefix through our API: not replaced, not reported as ours,
        // and a cleanup of only what we created leaves it alone.
        let exclusion = net("10.0.0.0/8");
        let target = RouteTarget::Gateway("192.0.2.254".parse().unwrap());
        let created =
            add_routes(&[exclusion], &target, "turbo-own").expect("add over existing prefix");
        assert!(created.is_empty(), "existing route reported as created");
        assert_eq!(routes(), before, "existing route was replaced");
        delete_routes(&created, &target, "turbo-own").expect("cleanup of created routes");
        assert_eq!(routes(), before, "existing route was removed");

        // A route we do create is reported and removable.
        let fresh = net("172.16.0.0/12");
        let created = add_routes(&[fresh], &target, "turbo-own").expect("add fresh route");
        assert_eq!(created, vec![fresh]);
        assert!(routes().contains("172.16.0.0/12"));
        delete_routes(&created, &target, "turbo-own").expect("remove fresh route");
        assert_eq!(routes(), before);

        // Full tunnel over the user's 0.0.0.0/1: fail closed with an error,
        // roll back everything this run created, and leave the user's route.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("create current-thread runtime");
        let result = runtime.block_on(async {
            let interface: Interface<super::TunRsInterface> = Interface::create(
                net("10.255.255.2/32"),
                None,
                1280,
                Some("10.255.255.1".parse().unwrap()),
                None,
                Some("turbo-own1".to_string()),
                Some(vec![net("0.0.0.0/0")]),
                None,
            )
            .expect("create TUN in private netns");
            let result = interface.configure();
            let during = routes();
            drop(interface);
            (result, during)
        });
        drop(runtime);
        let (result, during) = result;

        let error = result.expect_err("full tunnel over an existing 0.0.0.0/1 must fail");
        assert!(error.to_string().contains("0.0.0.0/1"), "{error}");
        assert!(
            during
                .lines()
                .any(|line| line.starts_with("0.0.0.0/1 via 192.0.2.1 dev turbo-own")),
            "user's 0.0.0.0/1 was replaced: {during}"
        );
        // The only extra line is the kernel's own point-to-point route for the
        // TUN address; every route this run added must have been rolled back.
        assert!(
            during
                .lines()
                .all(|line| before.contains(line) || line.contains("proto kernel")),
            "routes created by the failed run leaked: {during}"
        );
        assert_eq!(routes(), before, "routes differ after shutdown");
    }

    /// Manual probe for owner decision #5 / task requirement: does tun-rs 2.7.3
    /// accept a device with an IPv6 address and no IPv4 address?
    ///
    /// Ignored by default because it needs root and `/dev/net/tun`. Run once
    /// with `cargo test -p turbo-vpn --lib ipv6_only_tun_device -- --ignored`.
    #[tokio::test]
    #[ignore = "requires root and /dev/net/tun; run manually with --ignored"]
    async fn ipv6_only_tun_device() {
        let builder = tun_rs::DeviceBuilder::new()
            .name("turbo-v6-probe")
            .mtu(1420)
            .ipv6("fd00:1234:5678::1".parse::<Ipv6Addr>().unwrap(), 64u8);

        match builder.build_async() {
            Ok(device) => {
                // Dropping the handle closes the fd and removes the device.
                drop(device);
            }
            Err(e) => panic!("IPv6-only TUN device creation failed: {e}"),
        }
    }
}

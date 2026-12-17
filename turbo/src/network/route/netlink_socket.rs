//! Linux-native Netlink routing socket operations.
//!
//! Replaces fork+exec of `ip route` with direct NETLINK_ROUTE socket messages.
//! Critical for Android where `ip` binary may not exist.
//! Performance: ~0.1ms per operation vs ~1-10ms for process fork.

use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};

use ipnet::IpNet;
use tracing::{debug, info, warn};

use super::{AddOutcome, ExistingRoute, RouteTarget};
use crate::error::RouteError;
use crate::Result;

/// Priority (metric) of every route we add, per family.
///
/// IPv4: `0` means "attribute not sent": the kernel stores metric 0, the lowest
/// possible, so no other IPv4 route can outrank ours and an `EXCL` add collides
/// with a same-prefix metric-0 route. IPv6: an omitted priority becomes
/// `IP6_RT_PRIO_USER` (1024), which any pre-existing metric (NetworkManager 100
/// or 600, RA 256, user 50) outranks. We therefore send an explicit `1`, the
/// lowest metric a user can install for IPv6 (0 is rewritten to 1024). Add and
/// delete both go through `push_priority`, so they can never disagree.
fn route_priority(network: &IpNet) -> u32 {
    if network.addr().is_ipv6() {
        1
    } else {
        0
    }
}

/// Receive timeout on every netlink socket, so a lost reply cannot block forever.
const RECV_TIMEOUT_SECS: libc::time_t = 5;

static SEQ: AtomicU32 = AtomicU32::new(1);

// ─── Netlink Constants ────────────────────────────────────────────────

// Message types
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;

// Netlink header flags
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_DUMP: u16 = 0x0300;

// Netlink message types
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

// Route table & protocol
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;

// Route attributes
const RTA_DST: u16 = 1;
const RTA_GATEWAY: u16 = 5;
const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;
const RTA_MULTIPATH: u16 = 9;

// Netlink header: 16 bytes
const NLMSG_HDRLEN: usize = 16;
// rtmsg: 12 bytes
const RTMSG_LEN: usize = 12;

// ─── Socket RAII ──────────────────────────────────────────────────────

struct NetlinkSocket(OwnedFd);

impl NetlinkSocket {
    fn open() -> io::Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let sock = Self(unsafe { OwnedFd::from_raw_fd(fd) });

        // Bind to kernel
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_pid = 0; // let kernel assign
        addr.nl_groups = 0;
        let ret = unsafe {
            libc::bind(
                sock.0.as_raw_fd(),
                &addr as *const _ as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        let timeout = libc::timeval {
            tv_sec: RECV_TIMEOUT_SECS,
            tv_usec: 0,
        };
        let ret = unsafe {
            libc::setsockopt(
                sock.0.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &timeout as *const _ as *const libc::c_void,
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(sock)
    }

    fn send(&self, buf: &[u8]) -> io::Result<()> {
        let n = unsafe { libc::send(self.0.as_raw_fd(), buf.as_ptr() as _, buf.len(), 0) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { libc::recv(self.0.as_raw_fd(), buf.as_mut_ptr() as _, buf.len(), 0) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else if (n as usize) < NLMSG_HDRLEN {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("short netlink datagram ({n} bytes)"),
            ))
        } else {
            Ok(n as usize)
        }
    }
}

// ─── Message Builder ──────────────────────────────────────────────────

/// Align to 4-byte boundary (Netlink requires this).
fn nla_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Write the nlmsghdr (16 bytes) at the start of buf.
fn write_nlmsghdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    buf.resize(NLMSG_HDRLEN, 0);
    // nlmsg_len: will be set later by finalize()
    // nlmsg_type
    buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    // nlmsg_flags
    buf[6..8].copy_from_slice(&flags.to_ne_bytes());
    // nlmsg_seq
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nlmsg_pid = 0 (kernel fills in)
}

/// Write the rtmsg (12 bytes) after nlmsghdr.
fn write_rtmsg(buf: &mut Vec<u8>, family: u8, dst_len: u8, table: u8, protocol: u8, scope: u8) {
    let start = buf.len();
    buf.resize(start + RTMSG_LEN, 0);
    buf[start] = family; // rtm_family
    buf[start + 1] = dst_len; // rtm_dst_len
    buf[start + 2] = 0; // rtm_src_len
    buf[start + 3] = 0; // rtm_tos
    buf[start + 4] = table; // rtm_table
    buf[start + 5] = protocol; // rtm_protocol
    buf[start + 6] = scope; // rtm_scope
    buf[start + 7] = RTN_UNICAST; // rtm_type
                                  // rtm_flags at [8..12] = 0
}

/// Append a Netlink route attribute (NLA).
fn push_attr(buf: &mut Vec<u8>, attr_type: u16, data: &[u8]) {
    let nla_len = 4 + data.len(); // nla_len (u16) + nla_type (u16) + payload
    let padded = nla_align(nla_len);
    let start = buf.len();
    buf.resize(start + padded, 0);
    // nla_len
    buf[start..start + 2].copy_from_slice(&(nla_len as u16).to_ne_bytes());
    // nla_type
    buf[start + 2..start + 4].copy_from_slice(&attr_type.to_ne_bytes());
    // payload
    buf[start + 4..start + 4 + data.len()].copy_from_slice(data);
}

/// Set nlmsg_len to the buffer's current length.
fn finalize(buf: &mut [u8]) {
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
}

/// Get the address family and bytes for an IP address.
fn ip_family_and_bytes(ip: IpAddr) -> (u8, Vec<u8>) {
    match ip {
        IpAddr::V4(v4) => (libc::AF_INET as u8, v4.octets().to_vec()),
        IpAddr::V6(v6) => (libc::AF_INET6 as u8, v6.octets().to_vec()),
    }
}

/// Get the interface index from its name.
fn if_nametoindex(name: &str) -> Option<u32> {
    let c_name = std::ffi::CString::new(name).ok()?;
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        None
    } else {
        Some(idx)
    }
}

/// Why an ACK read failed. A kernel refusal keeps its raw errno so callers
/// compare numbers, never message text.
#[derive(Debug, PartialEq, Eq)]
enum AckError {
    /// Kernel error; the value is the positive errno.
    Kernel(i32),
    Other(String),
}

impl AckError {
    fn is_errno(&self, errno: i32) -> bool {
        matches!(self, Self::Kernel(e) if *e == errno)
    }
}

impl std::fmt::Display for AckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kernel(errno) => write!(
                f,
                "netlink: kernel error {} (errno {errno})",
                io::Error::from_raw_os_error(*errno)
            ),
            Self::Other(message) => f.write_str(message),
        }
    }
}

impl From<AckError> for crate::TurboError {
    fn from(e: AckError) -> Self {
        RouteError::PlatformError {
            message: e.to_string(),
        }
        .into()
    }
}

/// Classify one received ACK message. Pure so the errno handling is testable.
fn parse_ack(buf: &[u8], expected_seq: u32) -> std::result::Result<(), AckError> {
    if buf.len() < NLMSG_HDRLEN {
        return Err(AckError::Other("netlink: response too short".into()));
    }
    let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
    let seq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if seq != expected_seq {
        return Err(AckError::Other(format!(
            "netlink: seq mismatch (expected {expected_seq}, got {seq})"
        )));
    }
    if msg_type != NLMSG_ERROR {
        return Err(AckError::Other(format!(
            "netlink: unexpected reply type {msg_type} (expected NLMSG_ERROR)"
        )));
    }
    if buf.len() < NLMSG_HDRLEN + 4 {
        return Err(AckError::Other("netlink: truncated error message".into()));
    }
    // Negative errno, or 0 for a plain ACK.
    let errno = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
    if errno != 0 {
        return Err(AckError::Kernel(errno.checked_neg().unwrap_or(i32::MAX)));
    }
    Ok(())
}

/// Read and classify the ACK/error response for `expected_seq`.
fn check_ack(sock: &NetlinkSocket, expected_seq: u32) -> std::result::Result<(), AckError> {
    let mut buf = vec![0u8; 4096];
    let n = sock
        .recv(&mut buf)
        .map_err(|e| AckError::Other(format!("netlink recv: {e}")))?;
    parse_ack(&buf[..n], expected_seq)
}

/// Resolves the output interface index requested by `(target, interface_name)`.
///
/// Fails closed (`Err`) when an explicit interface name cannot be resolved via
/// `lookup`, or when `RouteTarget::Interface` names no usable interface, so
/// callers never emit an unscoped `RTM_NEWROUTE` or `RTM_DELROUTE` without
/// `RTA_OIF`.
fn resolve_oif(
    target: &RouteTarget,
    interface_name: &str,
    lookup: impl Fn(&str) -> Option<u32>,
) -> std::result::Result<Option<u32>, String> {
    match (target, super::wanted_interface(target, interface_name)) {
        (_, Some(name)) => lookup(name)
            .map(Some)
            .ok_or_else(|| format!("interface '{name}' not found")),
        (RouteTarget::Interface(_), None) => Err("no output interface specified".to_string()),
        (RouteTarget::Gateway(_) | RouteTarget::GatewayOnInterface(_, _), None) => Ok(None),
    }
}

/// Attributes shared by add and delete so both address the same route:
/// gateway, output interface and priority.
fn push_route_attrs(
    buf: &mut Vec<u8>,
    network: &IpNet,
    target: &RouteTarget,
    oif_index: Option<u32>,
) {
    match target {
        RouteTarget::Gateway(gw) | RouteTarget::GatewayOnInterface(gw, _) => {
            let (_, gw_bytes) = ip_family_and_bytes(*gw);
            push_attr(buf, RTA_GATEWAY, &gw_bytes);
        }
        RouteTarget::Interface(_) => {}
    }
    if let Some(idx) = oif_index {
        push_attr(buf, RTA_OIF, &idx.to_ne_bytes());
    }
    push_priority(buf, network);
}

fn push_priority(buf: &mut Vec<u8>, network: &IpNet) {
    let priority = route_priority(network);
    if priority != 0 {
        push_attr(buf, RTA_PRIORITY, &priority.to_ne_bytes());
    }
}

fn route_scope(target: &RouteTarget) -> u8 {
    if matches!(
        target,
        RouteTarget::Gateway(_) | RouteTarget::GatewayOnInterface(_, _)
    ) {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    }
}

fn build_route_add_msg(
    network: &IpNet,
    target: &RouteTarget,
    oif_index: Option<u32>,
    seq: u32,
) -> Vec<u8> {
    let (family, dst_bytes) = ip_family_and_bytes(network.network());
    let prefix_len = network.prefix_len();

    let mut buf = Vec::with_capacity(256);
    write_nlmsghdr(
        &mut buf,
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    write_rtmsg(
        &mut buf,
        family,
        prefix_len,
        RT_TABLE_MAIN,
        RTPROT_STATIC,
        route_scope(target),
    );
    push_attr(&mut buf, RTA_DST, &dst_bytes);
    push_route_attrs(&mut buf, network, target, oif_index);
    finalize(&mut buf);
    buf
}

fn build_route_delete_msg(
    network: &IpNet,
    target: &RouteTarget,
    oif_index: Option<u32>,
    seq: u32,
) -> Vec<u8> {
    let (family, dst_bytes) = ip_family_and_bytes(network.network());
    let prefix_len = network.prefix_len();

    let mut buf = Vec::with_capacity(128);
    write_nlmsghdr(&mut buf, RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, seq);
    write_rtmsg(
        &mut buf,
        family,
        prefix_len,
        RT_TABLE_MAIN,
        RTPROT_STATIC,
        route_scope(target),
    );
    push_attr(&mut buf, RTA_DST, &dst_bytes);
    push_route_attrs(&mut buf, network, target, oif_index);
    finalize(&mut buf);
    buf
}

// ─── Public API ───────────────────────────────────────────────────────

/// Add a route via Netlink without ever replacing an existing one.
///
/// `NLM_F_EXCL` makes the kernel refuse a route with the same
/// destination/table/metric. That is reported as `AlreadyPresent`: the route
/// belongs to someone else, so the caller must neither record it for cleanup
/// nor delete it later.
pub fn route_add(
    network: &IpNet,
    target: &RouteTarget,
    interface_name: &str,
) -> Result<AddOutcome> {
    let oif_index = resolve_oif(target, interface_name, if_nametoindex).map_err(|message| {
        RouteError::AddFailed {
            destination: network.to_string(),
            message,
        }
    })?;
    let sock = NetlinkSocket::open().map_err(|e| RouteError::PlatformError {
        message: format!("open netlink: {e}"),
    })?;

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let buf = build_route_add_msg(network, target, oif_index, seq);

    sock.send(&buf).map_err(|e| RouteError::AddFailed {
        destination: network.to_string(),
        message: format!("netlink send: {e}"),
    })?;

    match check_ack(&sock, seq) {
        Ok(()) => {
            debug!("netlink: added {} via {:?}", network, target);
            finish_verified_add(
                network,
                verify_not_shadowed(network, target, interface_name),
                || send_delete(network, target, oif_index),
            )?;
            Ok(AddOutcome::Created)
        }
        Err(e) if e.is_errno(libc::EEXIST) => {
            info!(
                "netlink: {} already exists; leaving it in place and not taking ownership",
                network
            );
            Ok(AddOutcome::AlreadyPresent)
        }
        Err(e) => Err(RouteError::AddFailed {
            destination: network.to_string(),
            message: format!("{e}"),
        }
        .into()),
    }
}

/// Decides the outcome of a just-created route. When verification failed, the
/// route is certainly ours, so `rollback` removes it directly (no dump that
/// could fail too). A failed rollback is reported as "may remain".
fn finish_verified_add(
    network: &IpNet,
    verdict: std::result::Result<(), String>,
    rollback: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let Err(message) = verdict else {
        return Ok(());
    };
    let message = match rollback() {
        Ok(()) => message,
        Err(e) => format!("{message}; rollback delete also failed ({e}), the route may remain"),
    };
    Err(RouteError::AddFailed {
        destination: network.to_string(),
        message,
    }
    .into())
}

/// Sends an exact `RTM_DELROUTE` for a route we know is ours and checks the
/// ACK. `ESRCH` (already gone) is success.
fn send_delete(network: &IpNet, target: &RouteTarget, oif_index: Option<u32>) -> Result<()> {
    let sock = NetlinkSocket::open().map_err(|e| RouteError::PlatformError {
        message: format!("open netlink: {e}"),
    })?;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let buf = build_route_delete_msg(network, target, oif_index, seq);
    sock.send(&buf).map_err(|e| RouteError::PlatformError {
        message: format!("netlink delete send: {e}"),
    })?;
    match check_ack(&sock, seq) {
        Ok(()) => {
            debug!("netlink: deleted {}", network);
            Ok(())
        }
        Err(e) if e.is_errno(libc::ESRCH) => {
            debug!("netlink: {} not found, ignoring", network);
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// After a successful add, confirms through a dump that no other same-prefix
/// main-table route would win over ours (metric <= ours, other gateway or
/// interface). `Err` carries the message; the caller removes our route.
///
/// By design, more-specific user routes inside our prefix (e.g. LAN routes
/// under a /1) are not detected: that is normal split routing.
fn verify_not_shadowed(
    network: &IpNet,
    target: &RouteTarget,
    interface_name: &str,
) -> std::result::Result<(), String> {
    let dumped = existing_dumped(network)
        .map_err(|e| format!("could not verify the new route is not shadowed: {e}"))?;
    let shadows = shadowing_routes(&dumped, target, interface_name, route_priority(network));
    if shadows.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "route would be shadowed by a pre-existing route with metric <= {}: {}",
            route_priority(network),
            shadows.join("; ")
        ))
    }
}

/// Describes every dumped route that outranks or ties our route (`priority`
/// <= `ours`) yet does not go where `target` goes. Our own route and
/// higher-metric routes are not returned.
fn shadowing_routes(
    dumped: &[DumpedRoute],
    target: &RouteTarget,
    interface_name: &str,
    ours: u32,
) -> Vec<String> {
    dumped
        .iter()
        .filter(|d| d.route.priority <= ours)
        .filter(|d| !super::existing_route_matches(target, interface_name, &d.route))
        .map(|d| {
            format!(
                "gateway {:?} dev {:?} metric {}",
                d.route.gateway, d.route.interface, d.route.priority
            )
        })
        .collect()
}

/// Delete a route via Netlink.
///
/// IPv6: the delete is pinned with an explicit `RTA_PRIORITY` of 1 (the metric
/// we installed), so it cannot remove a same-prefix route of another metric.
///
/// IPv4: priority `0` in `RTM_DELROUTE` means "any metric" (the kernel deletes
/// the lowest-metric matching route). Our routes are installed at metric `0`
/// (the lowest possible metric), so as long as our route is still present it is
/// the one removed. To avoid hitting a higher-metric route when ours is already
/// absent, the exact prefix is dumped immediately before the delete and
/// `RTM_DELROUTE` is sent only when a route with metric `0`, `RTPROT_STATIC`,
/// and our gateway/interface exists. Residual TOCTOU: because the dump-then-
/// delete pair is not atomic, if our metric-0 route disappeared in that window
/// a higher-metric route matching prefix+gateway+oif+protocol could be deleted
/// instead. The kernel API offers no way to close that window (an IPv4
/// `RTM_DELROUTE` cannot select metric 0). After a successful IPv4 delete the
/// prefix is dumped again and a warning names any matching static route other
/// than ours that vanished.
pub fn route_delete(network: &IpNet, target: &RouteTarget, interface_name: &str) -> Result<()> {
    let oif_index = match resolve_oif(target, interface_name, if_nametoindex) {
        Ok(idx) => idx,
        Err(reason) => {
            debug!(
                "netlink: not deleting {} ({}); avoiding unscoped delete",
                network, reason
            );
            return Ok(());
        }
    };
    let all = existing_dumped(network)?;
    let ours = all.iter().any(|d| {
        d.protocol == RTPROT_STATIC
            && d.route.priority == route_priority(network)
            && super::existing_route_matches(target, interface_name, &d.route)
    });
    // Same-protocol routes that RTM_DELROUTE could also hit (IPv4 cannot pin
    // the metric); used to report collateral removal afterwards.
    let before = collateral_candidates(all, target, interface_name, route_priority(network));
    if !ours {
        debug!(
            "netlink: {} is not our route (or gone), not deleting",
            network
        );
        return Ok(());
    }
    let result = send_delete(network, target, oif_index);
    if result.is_ok() && route_priority(network) == 0 {
        match existing_dumped(network) {
            Ok(after) => {
                for prio in vanished_priorities(&before, &after) {
                    warn!(
                        "netlink: route for {} (metric {}) matching our gateway/interface also \
                         disappeared during delete (IPv4 delete cannot pin the metric)",
                        network, prio
                    );
                }
            }
            Err(e) => debug!("netlink: post-delete check of {} failed: {}", network, e),
        }
    }
    result
}

/// Static routes matching our gateway/interface at a metric other than ours.
/// Our own route is excluded: it is meant to disappear.
fn collateral_candidates(
    all: Vec<DumpedRoute>,
    target: &RouteTarget,
    interface_name: &str,
    ours: u32,
) -> Vec<DumpedRoute> {
    all.into_iter()
        .filter(|d| {
            d.protocol == RTPROT_STATIC
                && d.route.priority != ours
                && super::existing_route_matches(target, interface_name, &d.route)
        })
        .collect()
}

/// Metrics of `RTPROT_STATIC` routes present in `before` but missing from
/// `after` (matched by metric, gateway and interface).
fn vanished_priorities(before: &[DumpedRoute], after: &[DumpedRoute]) -> Vec<u32> {
    before
        .iter()
        .filter(|b| {
            !after.iter().any(|a| {
                a.protocol == b.protocol
                    && a.route.priority == b.route.priority
                    && a.route.gateway == b.route.gateway
                    && a.route.interface == b.route.interface
            })
        })
        .map(|b| b.route.priority)
        .collect()
}

/// Lists the main-table routes whose destination is exactly `network`.
pub fn existing_routes(network: &IpNet) -> Result<Vec<ExistingRoute>> {
    Ok(existing_dumped(network)?
        .into_iter()
        .map(|d| d.route)
        .collect())
}

/// A dumped route plus the protocol that installed it.
struct DumpedRoute {
    route: ExistingRoute,
    protocol: u8,
}

fn existing_dumped(network: &IpNet) -> Result<Vec<DumpedRoute>> {
    let sock = NetlinkSocket::open().map_err(|e| RouteError::PlatformError {
        message: format!("open netlink: {e}"),
    })?;
    let (family, _) = ip_family_and_bytes(network.addr());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);

    let mut buf = Vec::with_capacity(64);
    write_nlmsghdr(&mut buf, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    write_rtmsg(&mut buf, family, 0, 0, 0, 0);
    finalize(&mut buf);
    sock.send(&buf).map_err(|e| RouteError::PlatformError {
        message: format!("netlink dump send: {e}"),
    })?;

    let mut found = Vec::new();
    dump_loop(&sock, |data| {
        parse_route_dump(data, network, seq, &mut found)
    })?;
    Ok(found)
}

/// Reads dump datagrams until `parse` reports `Done`. A short or empty read is
/// an error (never a busy loop); the socket receive timeout bounds each wait.
fn dump_loop(
    sock: &NetlinkSocket,
    mut parse: impl FnMut(&[u8]) -> Result<DumpState>,
) -> Result<()> {
    let mut resp = vec![0u8; 65536];
    loop {
        let n = sock
            .recv(&mut resp)
            .map_err(|e| RouteError::PlatformError {
                message: format!("netlink dump recv: {e}"),
            })?;
        match parse(&resp[..n])? {
            DumpState::More => {}
            DumpState::Done => return Ok(()),
        }
    }
}

/// True when an IPv6 route dump shows a route on an interface other than
/// loopback, i.e. some interface really has IPv6 configured.
pub fn ipv6_has_non_loopback_routes() -> Result<bool> {
    let sock = NetlinkSocket::open().map_err(|e| RouteError::PlatformError {
        message: format!("open netlink: {e}"),
    })?;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut buf = Vec::with_capacity(32);
    write_nlmsghdr(&mut buf, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    write_rtmsg(&mut buf, libc::AF_INET6 as u8, 0, 0, 0, 0);
    finalize(&mut buf);
    sock.send(&buf).map_err(|e| RouteError::PlatformError {
        message: format!("netlink dump send: {e}"),
    })?;
    let lo = if_nametoindex("lo");
    let mut found = false;
    dump_loop(&sock, |data| {
        for_each_dump_msg(data, seq, |msg| {
            found |= route_msg_has_non_loopback_oif(msg, lo);
        })
    })?;
    Ok(found)
}

/// Walks `rtnexthop` entries (len u16, flags u8, hops u8, ifindex i32, then
/// nested attributes) looking for an interface other than `lo`.
fn multipath_has_non_loopback(payload: &[u8], lo_index: Option<u32>) -> bool {
    let mut pos = 0usize;
    while pos + 8 <= payload.len() {
        let len = u16::from_ne_bytes([payload[pos], payload[pos + 1]]) as usize;
        if len < 8 || pos + len > payload.len() {
            // Malformed: IPv6 is not proven absent.
            return true;
        }
        let idx = u32::from_ne_bytes([
            payload[pos + 4],
            payload[pos + 5],
            payload[pos + 6],
            payload[pos + 7],
        ]);
        if idx != 0 && Some(idx) != lo_index {
            return true;
        }
        pos += nla_align(len);
    }
    // Leftover bytes too short for a nexthop are malformed as well.
    pos < payload.len()
}

/// True when a `RTM_NEWROUTE` message carries an `RTA_OIF` other than `lo`.
fn route_msg_has_non_loopback_oif(msg: &[u8], lo_index: Option<u32>) -> bool {
    let mut pos = NLMSG_HDRLEN + RTMSG_LEN;
    while pos + 4 <= msg.len() {
        let nla_len = u16::from_ne_bytes([msg[pos], msg[pos + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([msg[pos + 2], msg[pos + 3]]);
        if nla_len < 4 || pos + nla_len > msg.len() {
            // Malformed: IPv6 is not proven absent.
            return true;
        }
        if nla_type == RTA_OIF && nla_len >= 8 {
            let idx = u32::from_ne_bytes([msg[pos + 4], msg[pos + 5], msg[pos + 6], msg[pos + 7]]);
            if idx != 0 && Some(idx) != lo_index {
                return true;
            }
        }
        if nla_type == RTA_MULTIPATH
            && multipath_has_non_loopback(&msg[pos + 4..pos + nla_len], lo_index)
        {
            return true;
        }
        pos += nla_align(nla_len);
    }
    false
}

enum DumpState {
    More,
    Done,
}

/// Walks one datagram of a dump, validating each header (length, sequence)
/// and calling `on_route` for every `RTM_NEWROUTE` message long enough to hold
/// an `rtmsg`. Stops with `Done` at `NLMSG_DONE`; kernel errors are `Err`.
fn for_each_dump_msg(
    data: &[u8],
    expected_seq: u32,
    mut on_route: impl FnMut(&[u8]),
) -> Result<DumpState> {
    if data.len() < NLMSG_HDRLEN {
        return Err(RouteError::PlatformError {
            message: "netlink dump: datagram shorter than a header".into(),
        }
        .into());
    }
    let mut pos = 0usize;
    while pos + NLMSG_HDRLEN <= data.len() {
        let len =
            u32::from_ne_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let msg_type = u16::from_ne_bytes([data[pos + 4], data[pos + 5]]);
        let seq =
            u32::from_ne_bytes([data[pos + 8], data[pos + 9], data[pos + 10], data[pos + 11]]);
        if len < NLMSG_HDRLEN || pos + len > data.len() {
            return Err(RouteError::PlatformError {
                message: "netlink dump: malformed message".into(),
            }
            .into());
        }
        if seq != expected_seq {
            return Err(RouteError::PlatformError {
                message: format!("netlink dump: seq mismatch (expected {expected_seq}, got {seq})"),
            }
            .into());
        }
        let msg = &data[pos..pos + len];
        match msg_type {
            NLMSG_DONE => return Ok(DumpState::Done),
            NLMSG_ERROR => {
                let errno = if msg.len() >= NLMSG_HDRLEN + 4 {
                    i32::from_ne_bytes([msg[16], msg[17], msg[18], msg[19]])
                } else {
                    -libc::EBADMSG
                };
                return Err(RouteError::PlatformError {
                    message: format!(
                        "netlink dump error: {}",
                        io::Error::from_raw_os_error(errno.checked_neg().unwrap_or(i32::MAX))
                    ),
                }
                .into());
            }
            RTM_NEWROUTE if msg.len() >= NLMSG_HDRLEN + RTMSG_LEN => on_route(msg),
            _ => {}
        }
        pos += nla_align(len);
    }
    Ok(DumpState::More)
}

/// Parse one datagram of a route dump, appending routes for exactly `network`
/// in the main table to `out`.
fn parse_route_dump(
    data: &[u8],
    network: &IpNet,
    expected_seq: u32,
    out: &mut Vec<DumpedRoute>,
) -> Result<DumpState> {
    let (family, want_dst) = ip_family_and_bytes(network.network());
    for_each_dump_msg(data, expected_seq, |msg| {
        if let Some(route) = parse_dump_route(msg, network, family, &want_dst) {
            out.push(route);
        }
    })
}

fn parse_dump_route(
    msg: &[u8],
    network: &IpNet,
    family: u8,
    want_dst: &[u8],
) -> Option<DumpedRoute> {
    if msg[NLMSG_HDRLEN] != family || msg[NLMSG_HDRLEN + 1] != network.prefix_len() {
        return None;
    }
    // Only plain unicast routes (no source prefix, no TOS) are routes of the
    // kind we install; anything else must never be treated as ours.
    if msg[NLMSG_HDRLEN + 2] != 0
        || msg[NLMSG_HDRLEN + 3] != 0
        || msg[NLMSG_HDRLEN + 7] != RTN_UNICAST
    {
        return None;
    }
    let mut table = u32::from(msg[NLMSG_HDRLEN + 4]);
    let protocol = msg[NLMSG_HDRLEN + 5];
    let mut dst: Option<&[u8]> = None;
    let mut gateway = None;
    let mut oif = None;
    let mut priority = 0u32;
    let mut pos = NLMSG_HDRLEN + RTMSG_LEN;
    while pos + 4 <= msg.len() {
        let nla_len = u16::from_ne_bytes([msg[pos], msg[pos + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([msg[pos + 2], msg[pos + 3]]);
        if nla_len < 4 || pos + nla_len > msg.len() {
            break;
        }
        let payload = &msg[pos + 4..pos + nla_len];
        let word =
            || -> Option<u32> { Some(u32::from_ne_bytes(payload.get(..4)?.try_into().ok()?)) };
        match nla_type {
            RTA_DST => dst = Some(payload),
            RTA_GATEWAY => gateway = parse_ip_from_bytes(family, payload),
            RTA_OIF => oif = word(),
            RTA_PRIORITY => priority = word().unwrap_or(0),
            RTA_TABLE => table = word().unwrap_or(table),
            _ => {}
        }
        pos += nla_align(nla_len);
    }
    if table != u32::from(RT_TABLE_MAIN) {
        return None;
    }
    // A missing RTA_DST is the all-zero (default) destination.
    let dst_matches = match dst {
        Some(bytes) => bytes == want_dst,
        None => want_dst.iter().all(|b| *b == 0),
    };
    if !dst_matches {
        return None;
    }
    Some(DumpedRoute {
        route: ExistingRoute {
            gateway,
            interface: oif.and_then(if_indextoname),
            priority,
        },
        protocol,
    })
}

/// Query the routing table for the gateway/interface to reach `target`.
pub fn route_get(target: IpAddr) -> Result<RouteTarget> {
    let sock = NetlinkSocket::open().map_err(|e| RouteError::PlatformError {
        message: format!("open netlink: {e}"),
    })?;

    let (family, dst_bytes) = ip_family_and_bytes(target);
    let prefix_len: u8 = if target.is_ipv4() { 32 } else { 128 };
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);

    let mut buf = Vec::with_capacity(128);
    write_nlmsghdr(&mut buf, RTM_GETROUTE, NLM_F_REQUEST, seq);
    write_rtmsg(&mut buf, family, prefix_len, 0, 0, 0);
    push_attr(&mut buf, RTA_DST, &dst_bytes);
    finalize(&mut buf);

    sock.send(&buf).map_err(|e| RouteError::PlatformError {
        message: format!("netlink get send: {e}"),
    })?;

    let mut resp = vec![0u8; 4096];
    let n = sock
        .recv(&mut resp)
        .map_err(|e| RouteError::PlatformError {
            message: format!("netlink get recv: {e}"),
        })?;
    parse_get_reply(&resp[..n], seq)
}

/// Validates the reply to an `RTM_GETROUTE` (header length, sequence, type)
/// and parses exactly the bytes the message claims.
fn parse_get_reply(resp: &[u8], expected_seq: u32) -> Result<RouteTarget> {
    let bad =
        |message: String| -> crate::TurboError { RouteError::PlatformError { message }.into() };
    if resp.len() < NLMSG_HDRLEN {
        return Err(bad("netlink get: response too short".into()));
    }
    let len = u32::from_ne_bytes([resp[0], resp[1], resp[2], resp[3]]) as usize;
    let msg_type = u16::from_ne_bytes([resp[4], resp[5]]);
    let seq = u32::from_ne_bytes([resp[8], resp[9], resp[10], resp[11]]);
    if len < NLMSG_HDRLEN || len > resp.len() {
        return Err(bad("netlink get: malformed message length".into()));
    }
    if seq != expected_seq {
        return Err(bad(format!(
            "netlink get: seq mismatch (expected {expected_seq}, got {seq})"
        )));
    }
    if msg_type == NLMSG_ERROR {
        if len < NLMSG_HDRLEN + 4 {
            return Err(bad("netlink get: truncated error message".into()));
        }
        let errno = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
        return Err(bad(format!(
            "netlink get error: {}",
            io::Error::from_raw_os_error(errno.checked_neg().unwrap_or(i32::MAX))
        )));
    }
    if msg_type != RTM_NEWROUTE {
        return Err(bad(format!(
            "netlink get: unexpected message type {msg_type}"
        )));
    }
    if len < NLMSG_HDRLEN + RTMSG_LEN {
        return Err(bad("netlink get: response too short".into()));
    }
    parse_route_response(&resp[..len])
}

fn parse_route_response(data: &[u8]) -> Result<RouteTarget> {
    let attr_start = NLMSG_HDRLEN + RTMSG_LEN;
    if data.len() < attr_start {
        return Err(RouteError::PlatformError {
            message: "netlink: no attributes in response".into(),
        }
        .into());
    }

    let family = data[NLMSG_HDRLEN]; // rtm_family
    let mut gateway: Option<IpAddr> = None;
    let mut oif_index: Option<u32> = None;
    let mut pos = attr_start;

    while pos + 4 <= data.len() {
        let nla_len = u16::from_ne_bytes([data[pos], data[pos + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([data[pos + 2], data[pos + 3]]);

        if nla_len < 4 || pos + nla_len > data.len() {
            break;
        }

        let payload = &data[pos + 4..pos + nla_len];

        match nla_type {
            RTA_GATEWAY => {
                gateway = parse_ip_from_bytes(family, payload);
            }
            RTA_OIF if payload.len() >= 4 => {
                oif_index = Some(u32::from_ne_bytes([
                    payload[0], payload[1], payload[2], payload[3],
                ]));
            }
            _ => {}
        }

        pos += nla_align(nla_len);
    }

    // Convert OIF index to interface name
    let interface = oif_index.and_then(if_indextoname);

    match (gateway, interface) {
        (Some(gw), Some(iface)) => Ok(RouteTarget::GatewayOnInterface(gw, iface)),
        (Some(gw), None) => Ok(RouteTarget::Gateway(gw)),
        (None, Some(iface)) => Ok(RouteTarget::Interface(iface)),
        (None, None) => Err(RouteError::PlatformError {
            message: "netlink get: no gateway or interface found".into(),
        }
        .into()),
    }
}

fn parse_ip_from_bytes(family: u8, data: &[u8]) -> Option<IpAddr> {
    match family as i32 {
        libc::AF_INET if data.len() >= 4 => {
            let oct: [u8; 4] = data[..4].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(oct)))
        }
        libc::AF_INET6 if data.len() >= 16 => {
            let oct: [u8; 16] = data[..16].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(oct)))
        }
        _ => None,
    }
}

fn if_indextoname(index: u32) -> Option<String> {
    let mut buf = [0u8; libc::IF_NAMESIZE];
    let ptr = unsafe { libc::if_indextoname(index, buf.as_mut_ptr() as _) };
    if ptr.is_null() {
        None
    } else {
        let cstr = unsafe { std::ffi::CStr::from_ptr(ptr) };
        Some(cstr.to_string_lossy().into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ack(seq: u32, msg_type: u16, errno: i32) -> Vec<u8> {
        let mut buf = Vec::new();
        write_nlmsghdr(&mut buf, msg_type, 0, seq);
        buf.extend_from_slice(&errno.to_ne_bytes());
        finalize(&mut buf);
        buf
    }

    #[test]
    fn ack_errno_is_carried_numerically() {
        assert_eq!(parse_ack(&ack(7, NLMSG_ERROR, 0), 7), Ok(()));
        let eexist = parse_ack(&ack(7, NLMSG_ERROR, -libc::EEXIST), 7).unwrap_err();
        assert_eq!(eexist, AckError::Kernel(libc::EEXIST));
        assert!(eexist.is_errno(libc::EEXIST));
        assert!(!eexist.is_errno(libc::ESRCH));
        assert!(parse_ack(&ack(7, NLMSG_ERROR, -libc::ESRCH), 7)
            .unwrap_err()
            .is_errno(libc::ESRCH));
        // Message text that merely looks like EEXIST is not EEXIST.
        assert!(!AckError::Other("File exists (os error 17)".into()).is_errno(libc::EEXIST));
        // Wrong sequence, short or truncated messages are not successes.
        assert!(matches!(
            parse_ack(&ack(8, NLMSG_ERROR, 0), 7),
            Err(AckError::Other(_))
        ));
        assert!(matches!(parse_ack(&[0u8; 4], 7), Err(AckError::Other(_))));
        let mut truncated = ack(7, NLMSG_ERROR, -libc::EEXIST);
        truncated.truncate(NLMSG_HDRLEN + 2);
        assert!(matches!(parse_ack(&truncated, 7), Err(AckError::Other(_))));
    }

    fn dump_route(
        prefix_len: u8,
        table: u8,
        dst: Option<[u8; 4]>,
        gw: [u8; 4],
        prio: u32,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        write_nlmsghdr(&mut buf, RTM_NEWROUTE, 0, 5);
        write_rtmsg(
            &mut buf,
            libc::AF_INET as u8,
            prefix_len,
            table,
            RTPROT_STATIC,
            RT_SCOPE_UNIVERSE,
        );
        if let Some(dst) = dst {
            push_attr(&mut buf, RTA_DST, &dst);
        }
        push_attr(&mut buf, RTA_GATEWAY, &gw);
        if prio != 0 {
            push_attr(&mut buf, RTA_PRIORITY, &prio.to_ne_bytes());
        }
        finalize(&mut buf);
        buf
    }

    #[test]
    fn route_dump_keeps_only_exact_main_table_prefix() {
        let net: IpNet = "10.0.0.0/8".parse().unwrap();
        let mut data = Vec::new();
        data.extend(dump_route(
            8,
            RT_TABLE_MAIN,
            Some([10, 0, 0, 0]),
            [192, 0, 2, 1],
            0,
        ));
        data.extend(dump_route(
            8,
            RT_TABLE_MAIN,
            Some([10, 0, 0, 0]),
            [192, 0, 2, 9],
            100,
        ));
        data.extend(dump_route(
            16,
            RT_TABLE_MAIN,
            Some([10, 0, 0, 0]),
            [192, 0, 2, 2],
            0,
        ));
        data.extend(dump_route(
            8,
            RT_TABLE_MAIN,
            Some([11, 0, 0, 0]),
            [192, 0, 2, 3],
            0,
        ));
        data.extend(dump_route(8, 100, Some([10, 0, 0, 0]), [192, 0, 2, 4], 0));
        let mut done = Vec::new();
        write_nlmsghdr(&mut done, NLMSG_DONE, 0, 5);
        finalize(&mut done);
        data.extend(&done);

        let mut found = Vec::new();
        let state = parse_route_dump(&data, &net, 5, &mut found).unwrap();
        assert!(matches!(state, DumpState::Done));
        let gateways: Vec<_> = found
            .iter()
            .map(|r| (r.route.gateway, r.route.priority))
            .collect();
        assert_eq!(
            gateways,
            vec![
                (Some("192.0.2.1".parse().unwrap()), 0),
                (Some("192.0.2.9".parse().unwrap()), 100)
            ]
        );
        // A different sequence number is rejected.
        assert!(parse_route_dump(&data, &net, 6, &mut Vec::new()).is_err());
    }

    #[test]
    fn route_dump_missing_dst_is_the_default_route() {
        let net: IpNet = "0.0.0.0/0".parse().unwrap();
        let data = dump_route(0, RT_TABLE_MAIN, None, [192, 0, 2, 1], 0);
        let mut found = Vec::new();
        parse_route_dump(&data, &net, 5, &mut found).unwrap();
        assert_eq!(found.len(), 1);
    }

    fn collect_attrs(msg: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut attrs = Vec::new();
        let mut pos = NLMSG_HDRLEN + RTMSG_LEN;
        while pos + 4 <= msg.len() {
            let nla_len = u16::from_ne_bytes([msg[pos], msg[pos + 1]]) as usize;
            let nla_type = u16::from_ne_bytes([msg[pos + 2], msg[pos + 3]]);
            assert!(nla_len >= 4 && pos + nla_len <= msg.len());
            attrs.push((nla_type, msg[pos + 4..pos + nla_len].to_vec()));
            pos += nla_align(nla_len);
        }
        attrs
    }

    #[test]
    fn resolve_oif_fails_closed_when_requested_interface_is_missing() {
        let lookup = |name: &str| (name == "eth0").then_some(7);
        let gw: IpAddr = "192.0.2.1".parse().unwrap();

        // Explicit interface present -> resolves to its index.
        assert_eq!(
            resolve_oif(
                &RouteTarget::GatewayOnInterface(gw, "eth0".into()),
                "auto",
                lookup
            ),
            Ok(Some(7))
        );
        assert_eq!(
            resolve_oif(&RouteTarget::Gateway(gw), "eth0", lookup),
            Ok(Some(7))
        );
        assert_eq!(
            resolve_oif(&RouteTarget::Interface("eth0".into()), "auto", lookup),
            Ok(Some(7))
        );
        // Interface("auto") falls back to interface_name.
        assert_eq!(
            resolve_oif(&RouteTarget::Interface("auto".into()), "eth0", lookup),
            Ok(Some(7))
        );

        // Missing explicit interface fails closed (never silently omits RTA_OIF).
        assert!(resolve_oif(
            &RouteTarget::GatewayOnInterface(gw, "missing0".into()),
            "auto",
            lookup
        )
        .is_err());
        assert!(resolve_oif(&RouteTarget::Gateway(gw), "missing0", lookup).is_err());
        assert!(resolve_oif(&RouteTarget::Interface("missing0".into()), "auto", lookup).is_err());
        // Interface target with no usable name at all fails closed.
        assert!(resolve_oif(&RouteTarget::Interface("auto".into()), "auto", lookup).is_err());
        assert!(resolve_oif(&RouteTarget::Interface(String::new()), "", lookup).is_err());

        // Plain Gateway with "auto" or "" legitimately omits RTA_OIF.
        assert_eq!(
            resolve_oif(&RouteTarget::Gateway(gw), "auto", lookup),
            Ok(None)
        );
        assert_eq!(resolve_oif(&RouteTarget::Gateway(gw), "", lookup), Ok(None));
    }

    #[test]
    fn route_delete_message_pins_ipv6_priority_1_and_canonicalizes_dst() {
        let v6_net: IpNet = "2001:db8:1::5/48".parse().unwrap();
        let v6_gw = RouteTarget::GatewayOnInterface("2001:db8::1".parse().unwrap(), "eth0".into());
        let del6 = build_route_delete_msg(&v6_net, &v6_gw, Some(9), 42);
        let attrs6 = collect_attrs(&del6);
        assert_eq!(
            attrs6
                .iter()
                .find(|(t, _)| *t == RTA_PRIORITY)
                .map(|(_, v)| v.as_slice()),
            Some(&1u32.to_ne_bytes()[..])
        );
        assert_eq!(
            attrs6
                .iter()
                .find(|(t, _)| *t == RTA_OIF)
                .map(|(_, v)| v.as_slice()),
            Some(&9u32.to_ne_bytes()[..])
        );
        // Host bits in 2001:db8:1::5/48 are masked to 2001:db8:1::/48.
        let expected_v6_dst: Ipv6Addr = "2001:db8:1::".parse().unwrap();
        assert_eq!(
            attrs6
                .iter()
                .find(|(t, _)| *t == RTA_DST)
                .map(|(_, v)| v.as_slice()),
            Some(&expected_v6_dst.octets()[..])
        );

        // IPv4 delete omits RTA_PRIORITY (metric 0 cannot be pinned on IPv4).
        let v4_net: IpNet = "10.0.0.5/24".parse().unwrap();
        let v4_gw = RouteTarget::Gateway("192.0.2.1".parse().unwrap());
        let del4 = build_route_delete_msg(&v4_net, &v4_gw, Some(3), 43);
        let attrs4 = collect_attrs(&del4);
        assert!(attrs4.iter().all(|(t, _)| *t != RTA_PRIORITY));
        assert_eq!(
            attrs4
                .iter()
                .find(|(t, _)| *t == RTA_DST)
                .map(|(_, v)| v.as_slice()),
            Some(&[10u8, 0, 0, 0][..])
        );

        // IPv6 add carries the same explicit priority 1; IPv4 add omits it.
        let add6 = build_route_add_msg(&v6_net, &v6_gw, Some(9), 44);
        assert_eq!(
            collect_attrs(&add6)
                .iter()
                .find(|(t, _)| *t == RTA_PRIORITY)
                .map(|(_, v)| v.clone()),
            Some(1u32.to_ne_bytes().to_vec())
        );
        let add4 = build_route_add_msg(&v4_net, &v4_gw, Some(3), 45);
        assert!(collect_attrs(&add4).iter().all(|(t, _)| *t != RTA_PRIORITY));
    }

    fn dumped(gw: &str, iface: &str, priority: u32) -> DumpedRoute {
        DumpedRoute {
            route: ExistingRoute {
                gateway: Some(gw.parse().unwrap()),
                interface: Some(iface.into()),
                priority,
            },
            protocol: RTPROT_STATIC,
        }
    }

    #[test]
    fn shadowing_detects_lower_or_equal_metric_foreign_routes() {
        let ours = RouteTarget::GatewayOnInterface("fd00::1".parse().unwrap(), "tun0".into());
        let list = vec![
            dumped("fd00::1", "tun0", 1),   // ours
            dumped("fe80::1", "eth0", 100), // higher metric: harmless
            dumped("fe80::1", "eth0", 1),   // tie on another iface
            dumped("fd00::1", "eth0", 0),   // lower metric, other iface
        ];
        let shadows = shadowing_routes(&list, &ours, "tun0", 1);
        assert_eq!(shadows.len(), 2, "{shadows:?}");
        assert!(shadowing_routes(&list[..2], &ours, "tun0", 1).is_empty());
        assert_eq!(route_priority(&"::/1".parse().unwrap()), 1);
        assert_eq!(route_priority(&"0.0.0.0/1".parse().unwrap()), 0);
    }

    fn v4_msg(src_len: u8, tos: u8, rtype: u8, table: u8) -> Vec<u8> {
        let mut m = dump_route(8, table, Some([10, 0, 0, 0]), [192, 0, 2, 1], 0);
        m[NLMSG_HDRLEN + 2] = src_len;
        m[NLMSG_HDRLEN + 3] = tos;
        m[NLMSG_HDRLEN + 7] = rtype;
        m
    }

    #[test]
    fn dump_route_rejects_src_tos_and_non_unicast() {
        let net: IpNet = "10.0.0.0/8".parse().unwrap();
        let want = [10u8, 0, 0, 0];
        let parse = |m: &[u8]| parse_dump_route(m, &net, libc::AF_INET as u8, &want).is_some();
        assert!(parse(&v4_msg(0, 0, RTN_UNICAST, RT_TABLE_MAIN)));
        assert!(!parse(&v4_msg(8, 0, RTN_UNICAST, RT_TABLE_MAIN)));
        assert!(!parse(&v4_msg(0, 4, RTN_UNICAST, RT_TABLE_MAIN)));
        assert!(!parse(&v4_msg(0, 0, 6, RT_TABLE_MAIN))); // RTN_BLACKHOLE
        assert!(!parse(&v4_msg(0, 0, 7, RT_TABLE_MAIN))); // RTN_UNREACHABLE
        assert!(!parse(&v4_msg(0, 0, RTN_UNICAST, 255)));
    }

    #[test]
    fn dump_rejects_empty_and_short_datagrams() {
        let net: IpNet = "10.0.0.0/8".parse().unwrap();
        assert!(parse_route_dump(&[], &net, 5, &mut Vec::new()).is_err());
        assert!(parse_route_dump(&[0u8; 8], &net, 5, &mut Vec::new()).is_err());
    }

    fn get_reply(seq: u32, msg_type: u16, gw: [u8; 4]) -> Vec<u8> {
        let mut buf = Vec::new();
        write_nlmsghdr(&mut buf, msg_type, 0, seq);
        write_rtmsg(&mut buf, libc::AF_INET as u8, 32, RT_TABLE_MAIN, 0, 0);
        push_attr(&mut buf, RTA_GATEWAY, &gw);
        finalize(&mut buf);
        buf
    }

    #[test]
    fn get_reply_is_validated() {
        let ok = get_reply(9, RTM_NEWROUTE, [192, 0, 2, 1]);
        assert!(matches!(
            parse_get_reply(&ok, 9).unwrap(),
            RouteTarget::Gateway(g) if g == "192.0.2.1".parse::<IpAddr>().unwrap()
        ));
        assert!(parse_get_reply(&ok, 10).is_err(), "wrong seq");
        assert!(parse_get_reply(&get_reply(9, RTM_DELROUTE, [1, 1, 1, 1]), 9).is_err());
        assert!(parse_get_reply(&ack(9, NLMSG_ERROR, -libc::ENETUNREACH), 9).is_err());
        assert!(parse_get_reply(&ok[..10], 9).is_err(), "short");
        // nlmsg_len larger than the buffer is malformed.
        let mut long = ok.clone();
        long[0..4].copy_from_slice(&(ok.len() as u32 + 8).to_ne_bytes());
        assert!(parse_get_reply(&long, 9).is_err());
        // Trailing bytes beyond nlmsg_len are ignored (a bogus attribute there
        // must not change the result).
        let mut trailing = ok.clone();
        trailing.extend_from_slice(&[8, 0, 5, 0, 9, 9, 9, 9]);
        assert!(matches!(
            parse_get_reply(&trailing, 9).unwrap(),
            RouteTarget::Gateway(g) if g == "192.0.2.1".parse::<IpAddr>().unwrap()
        ));
    }

    #[test]
    fn v6_oif_detection_ignores_loopback() {
        let mk = |oif: u32| {
            let mut buf = Vec::new();
            write_nlmsghdr(&mut buf, RTM_NEWROUTE, 0, 1);
            write_rtmsg(&mut buf, libc::AF_INET6 as u8, 128, RT_TABLE_MAIN, 0, 0);
            push_attr(&mut buf, RTA_OIF, &oif.to_ne_bytes());
            finalize(&mut buf);
            buf
        };
        assert!(!route_msg_has_non_loopback_oif(&mk(1), Some(1)));
        assert!(route_msg_has_non_loopback_oif(&mk(2), Some(1)));
    }

    #[test]
    fn verify_error_triggers_direct_delete_rollback() {
        let net: IpNet = "::/1".parse().unwrap();
        let mut called = false;
        let err = finish_verified_add(&net, Err("dump failed".into()), || {
            called = true;
            Ok(())
        })
        .unwrap_err();
        assert!(called, "rollback must not depend on a dump");
        assert!(err.to_string().contains("dump failed"));
        // A failing rollback says the route may remain.
        let err = finish_verified_add(&net, Err("shadowed".into()), || {
            Err(RouteError::PlatformError {
                message: "boom".into(),
            }
            .into())
        })
        .unwrap_err();
        assert!(err.to_string().contains("may remain"), "{err}");
        // Success never rolls back.
        let mut called = false;
        finish_verified_add(&net, Ok(()), || {
            called = true;
            Ok(())
        })
        .unwrap();
        assert!(!called);
        // The rollback message is the exact RTM_DELROUTE for our route.
        let gw = RouteTarget::GatewayOnInterface("fd00::1".parse().unwrap(), "tun0".into());
        let msg = build_route_delete_msg(&net, &gw, Some(4), 77);
        assert_eq!(u16::from_ne_bytes([msg[4], msg[5]]), RTM_DELROUTE);
        assert!(collect_attrs(&msg)
            .iter()
            .any(|(t, v)| *t == RTA_PRIORITY && v == &1u32.to_ne_bytes()));
    }

    #[test]
    fn vanished_priorities_names_collateral_deletes() {
        let before = vec![
            dumped("192.0.2.1", "nlt0", 0),
            dumped("192.0.2.1", "nlt0", 50),
        ];
        let after = vec![dumped("192.0.2.1", "nlt0", 0)];
        assert_eq!(vanished_priorities(&before, &after), vec![50]);
        assert!(vanished_priorities(&before, &before).is_empty());
    }

    #[test]
    fn own_route_is_never_reported_as_collateral() {
        let target = RouteTarget::Gateway("192.0.2.1".parse().unwrap());
        let all = vec![
            dumped("192.0.2.1", "nlt0", 0),
            dumped("192.0.2.1", "nlt0", 50),
        ];
        let before = collateral_candidates(all, &target, "nlt0", 0);
        assert_eq!(before.len(), 1);
        // After our delete only the metric-50 route is left: nothing vanished.
        let after = vec![dumped("192.0.2.1", "nlt0", 50)];
        assert!(vanished_priorities(&before, &after).is_empty());
        // If the metric-50 route vanished too, that is reported.
        assert_eq!(vanished_priorities(&before, &[]), vec![50]);
    }

    #[test]
    fn malformed_attribute_lengths_do_not_prove_ipv6_absent() {
        let mut m = v6_dump_msg(false, None, None);
        // Append an attribute whose nla_len overruns the message.
        m.extend_from_slice(&[200, 0, 1, 0]);
        assert!(route_msg_has_non_loopback_oif(&m, Some(1)));
        // Zero-length attribute.
        let mut z = v6_dump_msg(false, None, None);
        z.extend_from_slice(&[0, 0, 0, 0]);
        assert!(route_msg_has_non_loopback_oif(&z, Some(1)));
        // Bad rtnexthop length inside multipath.
        assert!(multipath_has_non_loopback(
            &[4, 0, 0, 0, 0, 0, 0, 0],
            Some(1)
        ));
        assert!(multipath_has_non_loopback(
            &[200, 0, 0, 0, 0, 0, 0, 0],
            Some(1)
        ));
        // Trailing junk shorter than a nexthop.
        assert!(multipath_has_non_loopback(&[0u8; 4], Some(1)));
        assert!(!multipath_has_non_loopback(&[], Some(1)));
    }

    fn v6_dump_msg(oif_first: bool, prio: Option<u32>, multipath: Option<u32>) -> Vec<u8> {
        let mut buf = Vec::new();
        write_nlmsghdr(&mut buf, RTM_NEWROUTE, 0, 5);
        write_rtmsg(
            &mut buf,
            libc::AF_INET6 as u8,
            48,
            RT_TABLE_MAIN,
            RTPROT_STATIC,
            0,
        );
        let dst: Ipv6Addr = "2001:db8:1::".parse().unwrap();
        push_attr(&mut buf, RTA_DST, &dst.octets());
        // A 5-byte attribute forces 3 bytes of padding before the next one.
        push_attr(&mut buf, 99, &[1, 2, 3, 4, 5]);
        if oif_first {
            push_attr(&mut buf, RTA_OIF, &1u32.to_ne_bytes());
        }
        if let Some(p) = prio {
            push_attr(&mut buf, RTA_PRIORITY, &p.to_ne_bytes());
        }
        if let Some(idx) = multipath {
            let mut nh = Vec::new();
            nh.extend_from_slice(&8u16.to_ne_bytes());
            nh.extend_from_slice(&[0, 0]);
            nh.extend_from_slice(&idx.to_ne_bytes());
            push_attr(&mut buf, RTA_MULTIPATH, &nh);
        }
        finalize(&mut buf);
        buf
    }

    #[test]
    fn ipv6_dump_parses_dst_priority_and_aligned_attrs() {
        let net: IpNet = "2001:db8:1::/48".parse().unwrap();
        let want = "2001:db8:1::".parse::<Ipv6Addr>().unwrap().octets();
        let m = v6_dump_msg(true, Some(1), None);
        let d = parse_dump_route(&m, &net, libc::AF_INET6 as u8, &want).unwrap();
        assert_eq!(d.route.priority, 1);
        assert_eq!(d.protocol, RTPROT_STATIC);
        // A different destination is not matched.
        let other = "2001:db8:2::".parse::<Ipv6Addr>().unwrap().octets();
        assert!(parse_dump_route(&m, &net, libc::AF_INET6 as u8, &other).is_none());
        // OIF after a padded attribute is still found (alignment).
        assert!(route_msg_has_non_loopback_oif(&m, Some(99)));
        assert!(!route_msg_has_non_loopback_oif(&m, Some(1)));
    }

    #[test]
    fn multipath_nexthops_are_inspected() {
        let m = v6_dump_msg(false, None, Some(3));
        assert!(route_msg_has_non_loopback_oif(&m, Some(1)));
        assert!(!route_msg_has_non_loopback_oif(&m, Some(3)));
        assert!(!route_msg_has_non_loopback_oif(
            &v6_dump_msg(false, None, None),
            Some(1)
        ));
    }

    /// Needs root: runs in a private network namespace of this thread.
    #[test]
    #[ignore = "requires root and CAP_SYS_ADMIN; run manually with --ignored"]
    fn linux_delete_and_verify_match_gateway_and_metric_in_private_netns() {
        use std::process::Command;
        fn ip(args: &[&str]) {
            let out = Command::new("ip").args(args).output().expect("run ip");
            assert!(
                out.status.success(),
                "ip {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        fn routes() -> String {
            let out = Command::new("ip").args(["route", "show"]).output().unwrap();
            String::from_utf8(out.stdout).unwrap()
        }
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        ip(&["link", "add", "nlt0", "type", "dummy"]);
        ip(&["addr", "add", "192.0.2.2/24", "dev", "nlt0"]);
        ip(&["link", "set", "nlt0", "up"]);

        // User's same-prefix route with another metric must survive our delete.
        ip(&[
            "route",
            "add",
            "10.0.0.0/8",
            "via",
            "192.0.2.1",
            "dev",
            "nlt0",
            "metric",
            "50",
        ]);
        let net: IpNet = "10.0.0.0/8".parse().unwrap();
        let ours = RouteTarget::Gateway("192.0.2.1".parse().unwrap());
        route_delete(&net, &ours, "nlt0").unwrap();
        assert!(routes().contains("10.0.0.0/8"), "user's route was deleted");
        // With ours present too, only ours (the default-metric one) goes.
        assert_eq!(route_add(&net, &ours, "nlt0").unwrap(), AddOutcome::Created);
        route_delete(&net, &ours, "nlt0").unwrap();
        let after = routes();
        assert!(
            after.contains("metric 50"),
            "user's route was deleted: {after}"
        );
        assert_eq!(
            after.matches("10.0.0.0/8").count(),
            1,
            "ours remains: {after}"
        );
        ip(&["route", "del", "10.0.0.0/8"]);

        // A foreign metric-0 route makes our add AlreadyPresent; verify must
        // accept a matching gateway and reject another one.
        ip(&[
            "route",
            "add",
            "10.0.0.0/8",
            "via",
            "192.0.2.1",
            "dev",
            "nlt0",
        ]);
        assert_eq!(
            route_add(&net, &ours, "nlt0").unwrap(),
            AddOutcome::AlreadyPresent
        );
        let found = existing_routes(&net).unwrap();
        assert!(super::super::verify_existing_with(&net, &ours, "nlt0", Ok(found.clone())).is_ok());
        let other = RouteTarget::Gateway("192.0.2.77".parse().unwrap());
        assert!(super::super::verify_existing_with(&net, &other, "nlt0", Ok(found)).is_err());
        // Our delete with a different gateway leaves the foreign route alone.
        route_delete(&net, &other, "nlt0").unwrap();
        assert!(routes().contains("10.0.0.0/8"));

        // IPv6: the delete is pinned to metric 1024 and spares a metric-50 route.
        ip(&["addr", "add", "2001:db8::2/64", "dev", "nlt0", "nodad"]);
        let net6: IpNet = "2001:db8:1::/48".parse().unwrap();
        let ours6 = RouteTarget::Gateway("2001:db8::1".parse().unwrap());
        ip(&[
            "-6",
            "route",
            "add",
            "2001:db8:1::/48",
            "via",
            "2001:db8::1",
            "dev",
            "nlt0",
            "metric",
            "50",
        ]);
        assert_eq!(
            route_add(&net6, &ours6, "nlt0").unwrap(),
            AddOutcome::Created
        );
        route_delete(&net6, &ours6, "nlt0").unwrap();
        let after6 = String::from_utf8(
            Command::new("ip")
                .args(["-6", "route", "show"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        assert_eq!(after6.matches("2001:db8:1::/48").count(), 1, "v6: {after6}");
        assert!(after6.contains("metric 50"), "v6: {after6}");
    }
}

//! macOS-native routing socket operations.
//!
//! Replaces fork+exec of `/usr/sbin/route` with direct PF_ROUTE socket messages.
//! Performance: ~0.1ms per operation vs ~10ms for process fork.

use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use tracing::debug;

use super::{AddOutcome, ExistingRoute, RouteTarget};
use crate::error::RouteError;
use crate::Result;

/// Overall deadline for a routing-socket reply; each read's `SO_RCVTIMEO` is
/// set to the time remaining, so the deadline is not overrun.
const RECV_TIMEOUT: Duration = Duration::from_secs(5);

/// Messages read while waiting for our reply before giving up.
const MAX_REPLY_READS: usize = 64;

static SEQ: AtomicI32 = AtomicI32::new(1);

/// Alignment for sockaddr in routing messages. XNU uses `ROUNDUP32`
/// (sizeof(uint32_t) = 4), unlike FreeBSD's sizeof(long); a zero `sa_len`
/// still occupies one 4-byte unit.
const SA_ALIGN: usize = mem::size_of::<u32>();

fn sa_roundup(len: usize) -> usize {
    if len == 0 {
        SA_ALIGN
    } else {
        1 + ((len - 1) | (SA_ALIGN - 1))
    }
}

// ─── Socket RAII ──────────────────────────────────────────────────────

struct RouteSocket(OwnedFd);

impl RouteSocket {
    fn open() -> io::Result<Self> {
        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let sock = Self(unsafe { OwnedFd::from_raw_fd(fd) });
        // Prevent route socket inheritance across child hook execs.
        let rc = unsafe { libc::fcntl(sock.0.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // A reply that never arrives must not block the caller forever.
        sock.set_recv_timeout(RECV_TIMEOUT)?;
        Ok(sock)
    }

    /// Sets `SO_RCVTIMEO` (a zero timeout would mean "block forever", so it is
    /// raised to 1 ms).
    fn set_recv_timeout(&self, timeout: Duration) -> io::Result<()> {
        let timeout = timeout.max(Duration::from_millis(1));
        let tv = libc::timeval {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_usec: timeout.subsec_micros() as _,
        };
        let rc = unsafe {
            libc::setsockopt(
                self.0.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn send(&self, buf: &[u8]) -> io::Result<()> {
        let n = unsafe { libc::write(self.0.as_raw_fd(), buf.as_ptr() as _, buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { libc::read(self.0.as_raw_fd(), buf.as_mut_ptr() as _, buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

// ─── Message Builder ──────────────────────────────────────────────────

/// Copies the rt_msghdr out of the start of `buf`. Byte buffers carry no
/// alignment guarantee, so this reads unaligned.
fn read_hdr(buf: &[u8]) -> libc::rt_msghdr {
    assert!(buf.len() >= mem::size_of::<libc::rt_msghdr>());
    unsafe { ptr::read_unaligned(buf.as_ptr() as *const libc::rt_msghdr) }
}

/// Writes `hdr` over the start of `buf` (unaligned); see `read_hdr`.
fn write_hdr(buf: &mut [u8], hdr: libc::rt_msghdr) {
    assert!(buf.len() >= mem::size_of::<libc::rt_msghdr>());
    unsafe { ptr::write_unaligned(buf.as_mut_ptr() as *mut libc::rt_msghdr, hdr) }
}

/// Build the rt_msghdr header, returning the sequence number used.
fn build_header(buf: &mut Vec<u8>, msg_type: u8, flags: i32, addrs: i32) -> i32 {
    let hdr_size = mem::size_of::<libc::rt_msghdr>();
    buf.resize(hdr_size, 0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);

    let mut hdr = read_hdr(buf);
    hdr.rtm_version = libc::RTM_VERSION as u8;
    hdr.rtm_type = msg_type;
    hdr.rtm_flags = flags;
    hdr.rtm_addrs = addrs;
    hdr.rtm_seq = seq;
    hdr.rtm_pid = unsafe { libc::getpid() };
    write_hdr(buf, hdr);
    seq
}

/// Set rtm_msglen to the buffer's current length.
fn finalize(buf: &mut [u8]) {
    let len = buf.len() as u16;
    buf[0..2].copy_from_slice(&len.to_ne_bytes());
}

// ─── Sockaddr Helpers ─────────────────────────────────────────────────

fn push_sa4(buf: &mut Vec<u8>, addr: Ipv4Addr) {
    let sa_len = mem::size_of::<libc::sockaddr_in>();
    let padded = sa_roundup(sa_len);
    let start = buf.len();
    buf.resize(start + padded, 0);
    buf[start] = sa_len as u8;
    buf[start + 1] = libc::AF_INET as u8;
    buf[start + 4..start + 8].copy_from_slice(&addr.octets());
}

fn push_sa6(buf: &mut Vec<u8>, addr: Ipv6Addr) {
    let sa_len = mem::size_of::<libc::sockaddr_in6>();
    let padded = sa_roundup(sa_len);
    let start = buf.len();
    buf.resize(start + padded, 0);
    buf[start] = sa_len as u8;
    buf[start + 1] = libc::AF_INET6 as u8;
    buf[start + 8..start + 24].copy_from_slice(&addr.octets());
}

fn push_addr(buf: &mut Vec<u8>, addr: IpAddr) {
    match addr {
        IpAddr::V4(v4) => push_sa4(buf, v4),
        IpAddr::V6(v6) => push_sa6(buf, v6),
    }
}

fn push_netmask(buf: &mut Vec<u8>, net: &IpNet) {
    match net {
        IpNet::V4(v4) => push_sa4(buf, v4.netmask()),
        IpNet::V6(v6) => push_sa6(buf, v6.netmask()),
    }
}

fn push_sockaddr_dl(
    buf: &mut Vec<u8>,
    iface_name: &str,
    index: u16,
) -> std::result::Result<(), String> {
    let name = iface_name.as_bytes();
    let nlen = name.len();
    let sa_len = 8 + nlen; // fixed sdl header (8) + name
    if sa_len > u8::MAX as usize {
        return Err(format!("interface name '{iface_name}' is too long"));
    }
    let padded = sa_roundup(sa_len);
    let start = buf.len();
    buf.resize(start + padded, 0);
    buf[start] = sa_len as u8;
    buf[start + 1] = libc::AF_LINK as u8;
    buf[start + 2..start + 4].copy_from_slice(&index.to_ne_bytes());
    buf[start + 5] = nlen as u8; // sdl_nlen
    buf[start + 8..start + 8 + nlen].copy_from_slice(name);
    Ok(())
}

/// Empty `sockaddr_dl` placeholder. A request must carry one for `RTA_IFP`
/// so the kernel fills in the output interface of an `RTM_GET` reply.
fn push_sockaddr_dl_placeholder(buf: &mut Vec<u8>) {
    let sa_len = mem::size_of::<libc::sockaddr_dl>();
    let start = buf.len();
    buf.resize(start + sa_roundup(sa_len), 0);
    buf[start] = sa_len as u8;
    buf[start + 1] = libc::AF_LINK as u8;
}

// ─── Response Parsing ─────────────────────────────────────────────────

fn interface_name_for_index(index: u16) -> Option<String> {
    let mut name = [0; libc::IF_NAMESIZE];
    let p = unsafe { libc::if_indextoname(u32::from(index), name.as_mut_ptr()) };
    if p.is_null() {
        return None;
    }
    let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
    Some(name.to_string_lossy().into_owned())
}

/// A validated, parsed `RTM_GET` reply.
struct Reply {
    target: RouteTarget,
    addrs: super::BsdRouteAddrs,
    host: bool,
}

fn parse_reply(data: &[u8]) -> Result<Reply> {
    let hdr_size = mem::size_of::<libc::rt_msghdr>();
    if data.len() < hdr_size {
        return Err(RouteError::PlatformError {
            message: "response too short".into(),
        }
        .into());
    }
    let hdr = read_hdr(data);
    if hdr.rtm_errno != 0 {
        return Err(RouteError::PlatformError {
            message: format!("route get errno {}", hdr.rtm_errno),
        }
        .into());
    }
    let addrs = super::parse_bsd_route_addrs(
        &data[hdr_size..],
        hdr.rtm_addrs,
        SA_ALIGN,
        libc::AF_INET as u8,
        libc::AF_INET6 as u8,
        libc::AF_LINK as u8,
    )
    .ok_or_else(|| RouteError::PlatformError {
        message: "route get: malformed reply addresses".into(),
    })?;
    let target = addrs
        .target(hdr.rtm_index, &interface_name_for_index)
        .ok_or_else(|| RouteError::PlatformError {
            message: "route get: no gateway or interface found".into(),
        })?;
    Ok(Reply {
        target,
        addrs,
        host: hdr.rtm_flags & libc::RTF_HOST != 0,
    })
}

/// Sends an RTM_GET request and returns the raw reply message for `seq`,
/// cut to its `rtm_msglen`. Unrelated messages are skipped within a bounded
/// number of reads and an overall deadline.
fn exchange_raw(request: &[u8], seq: i32) -> Result<Vec<u8>> {
    let sock = RouteSocket::open().map_err(|e| RouteError::PlatformError {
        message: format!("open route socket: {e}"),
    })?;

    sock.send(request).map_err(|e| RouteError::PlatformError {
        message: format!("route get send: {e}"),
    })?;

    let pid = unsafe { libc::getpid() };
    let hdr_size = mem::size_of::<libc::rt_msghdr>();
    let deadline = Instant::now() + RECV_TIMEOUT;
    let mut resp = vec![0u8; 4096];
    for _ in 0..MAX_REPLY_READS {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        sock.set_recv_timeout(remaining)
            .map_err(|e| RouteError::PlatformError {
                message: format!("route get: set receive timeout: {e}"),
            })?;
        let n = sock
            .recv(&mut resp)
            .map_err(|e| RouteError::PlatformError {
                message: format!("route get recv: {e}"),
            })?;
        if n == 0 {
            return Err(RouteError::PlatformError {
                message: "route get: routing socket closed".into(),
            }
            .into());
        }
        if n < hdr_size {
            continue;
        }
        let hdr = read_hdr(&resp[..n]);
        let Some(len) = super::bsd_reply_len(usize::from(hdr.rtm_msglen), n, hdr_size) else {
            continue;
        };
        if hdr.rtm_seq == seq && hdr.rtm_pid == pid && i32::from(hdr.rtm_type) == libc::RTM_GET {
            return Ok(resp[..len].to_vec());
        }
    }

    Err(RouteError::PlatformError {
        message: "route get: no matching response".into(),
    }
    .into())
}

// ─── Public API ───────────────────────────────────────────────────────

/// Query the routing table for the gateway/interface to reach `target`.
/// Requests `RTA_IFP` so on-link routes and gateway routes report their
/// output interface.
pub fn route_get(target: IpAddr) -> Result<RouteTarget> {
    let mut buf = Vec::with_capacity(256);
    let flags = libc::RTF_UP | libc::RTF_GATEWAY;
    let addrs = libc::RTA_DST | libc::RTA_IFP;
    let seq = build_header(&mut buf, libc::RTM_GET as u8, flags, addrs);
    push_addr(&mut buf, target);
    push_sockaddr_dl_placeholder(&mut buf);
    finalize(&mut buf);
    Ok(parse_reply(&exchange_raw(&buf, seq)?)?.target)
}

/// Looks up the route for exactly `network`. RTM_GET answers with the
/// longest-prefix match, so the reply's destination and prefix are compared
/// against `network` and anything else (e.g. a covering default route) is an
/// error. Host routes are looked up without `RTA_NETMASK` (they are stored
/// without a mask). When the kernel has no such route the reply carries an
/// errno and this returns an error as well; callers treat every error as
/// unverified.
pub fn existing_routes(network: &IpNet, _target: &RouteTarget) -> Result<Vec<ExistingRoute>> {
    let host = is_host_route(network);
    let mut flags = libc::RTF_UP;
    let mut addrs = libc::RTA_DST | libc::RTA_IFP;
    if host {
        flags |= libc::RTF_HOST;
    } else {
        addrs |= libc::RTA_NETMASK;
    }

    let mut buf = Vec::with_capacity(256);
    let seq = build_header(&mut buf, libc::RTM_GET as u8, flags, addrs);
    push_addr(&mut buf, network.network());
    if !host {
        push_netmask(&mut buf, network);
    }
    push_sockaddr_dl_placeholder(&mut buf);
    finalize(&mut buf);

    let reply = parse_reply(&exchange_raw(&buf, seq)?)?;
    let dst = reply.addrs.destination(reply.host);
    if dst != Some((network.network(), network.prefix_len())) {
        return Err(RouteError::AddFailed {
            destination: network.to_string(),
            message: format!(
                "route lookup returned a different prefix ({dst:?}), not the exact route"
            ),
        }
        .into());
    }
    let (gateway, interface) = match reply.target {
        RouteTarget::Gateway(gw) => (Some(gw), None),
        RouteTarget::GatewayOnInterface(gw, iface) => (Some(gw), Some(iface)),
        RouteTarget::Interface(iface) => (None, Some(iface)),
    };
    Ok(vec![ExistingRoute {
        gateway,
        interface,
        priority: 0,
    }])
}

fn is_host_route(network: &IpNet) -> bool {
    match network {
        IpNet::V4(v4) => v4.prefix_len() == 32,
        IpNet::V6(v6) => v6.prefix_len() == 128,
    }
}

/// Name and index of the interface a `GatewayOnInterface` target names, if
/// any. The interface is passed as `RTA_IFP` only: `RTF_IFSCOPE` is never set,
/// because scoped routes are ignored by unbound sockets. Fails closed (`Err`)
/// if an explicit interface name cannot be resolved so callers never fall back
/// to a route on some other interface.
fn resolve_ifp<'a>(
    target: &'a RouteTarget,
    interface_name: &'a str,
) -> std::result::Result<Option<(&'a str, u16)>, String> {
    let iface = match target {
        RouteTarget::Gateway(_) | RouteTarget::GatewayOnInterface(_, _) => {
            match super::wanted_interface(target, interface_name) {
                Some(name) if !name.is_empty() && name != "auto" => name,
                _ => return Ok(None),
            }
        }
        RouteTarget::Interface(_) => return Ok(None),
    };
    let c_name =
        std::ffi::CString::new(iface).map_err(|_| format!("invalid interface name '{iface}'"))?;
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        return Err(format!("interface '{iface}' not found"));
    }
    let idx =
        u16::try_from(idx).map_err(|_| format!("interface '{iface}' index {idx} out of range"))?;
    Ok(Some((iface, idx)))
}

/// Appends the gateway sockaddr `route_add` writes for `target`.
fn push_gateway(
    buf: &mut Vec<u8>,
    target: &RouteTarget,
    interface_name: &str,
) -> std::result::Result<(), String> {
    match target {
        RouteTarget::Gateway(gw) | RouteTarget::GatewayOnInterface(gw, _) => {
            push_addr(buf, *gw);
            Ok(())
        }
        RouteTarget::Interface(_) => {
            let Some(dl_name) = super::wanted_interface(target, interface_name) else {
                return Err("no output interface specified".to_string());
            };
            let c_name = std::ffi::CString::new(dl_name)
                .map_err(|_| format!("invalid interface name '{dl_name}'"))?;
            let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
            if index == 0 {
                return Err(format!("interface '{dl_name}' not found"));
            }
            let index = u16::try_from(index)
                .map_err(|_| format!("interface '{dl_name}' index {index} out of range"))?;
            push_sockaddr_dl(buf, dl_name, index)
        }
    }
}

/// Builds the RTM_ADD / RTM_DELETE message for one route. Add and delete use
/// this same builder so they address exactly the same route: host routes
/// carry `RTF_HOST` and no netmask, network routes carry a netmask, and an
/// interface named by the target travels as `RTA_IFP` (never `RTF_IFSCOPE`).
fn build_route_message(
    msg_type: u8,
    network: &IpNet,
    target: &RouteTarget,
    interface_name: &str,
) -> std::result::Result<Vec<u8>, String> {
    let host = is_host_route(network);
    let mut flags = libc::RTF_UP | libc::RTF_STATIC;
    if host {
        flags |= libc::RTF_HOST;
    }
    if matches!(
        target,
        RouteTarget::Gateway(_) | RouteTarget::GatewayOnInterface(_, _)
    ) {
        flags |= libc::RTF_GATEWAY;
    }
    let ifp = resolve_ifp(target, interface_name)?;

    // Every RouteTarget arm writes a gateway sockaddr. For an Interface
    // target that sockaddr is a sockaddr_dl naming the TUN, so RTA_GATEWAY
    // must be present even though RTF_GATEWAY is not set.
    let mut addrs = libc::RTA_DST | libc::RTA_GATEWAY;
    if !host {
        addrs |= libc::RTA_NETMASK;
    }
    if ifp.is_some() {
        addrs |= libc::RTA_IFP;
    }

    let mut buf = Vec::with_capacity(256);
    build_header(&mut buf, msg_type, flags, addrs);
    push_addr(&mut buf, network.network());
    push_gateway(&mut buf, target, interface_name)?;
    if !host {
        push_netmask(&mut buf, network);
    }
    if let Some((name, index)) = ifp {
        push_sockaddr_dl(&mut buf, name, index)?;
    }
    finalize(&mut buf);
    Ok(buf)
}

/// Add a route via the routing socket.
///
/// Never deletes first: an existing route for the prefix is not ours.
/// EEXIST from RTM_ADD is reported as `AlreadyPresent` (not owned).
pub fn route_add(
    network: &IpNet,
    target: &RouteTarget,
    interface_name: &str,
) -> Result<AddOutcome> {
    let buf = build_route_message(libc::RTM_ADD as u8, network, target, interface_name).map_err(
        |message| RouteError::AddFailed {
            destination: network.to_string(),
            message,
        },
    )?;

    let sock = RouteSocket::open().map_err(|e| RouteError::PlatformError {
        message: format!("open route socket: {e}"),
    })?;

    match sock.send(&buf) {
        Ok(()) => {
            debug!("route_socket: added {} via {:?}", network, target);
            Ok(AddOutcome::Created)
        }
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            tracing::info!(
                "route_socket: {} already exists; leaving it in place and not taking ownership",
                network
            );
            Ok(AddOutcome::AlreadyPresent)
        }
        Err(e) => Err(RouteError::AddFailed {
            destination: network.to_string(),
            message: format!("routing socket: {e}"),
        }
        .into()),
    }
}

/// Delete a route via the routing socket.
///
/// Uses the same message layout as `route_add`. RTM_DELETE matches on
/// destination and mask only, so the installed route is read back first and
/// only deleted when it still goes where we installed it; a user's route for
/// the same prefix with another gateway or interface is left alone. If the
/// read-back fails the route is not deleted. The check narrows but cannot
/// close a race: the route could be replaced between the read-back and the
/// delete (TOCTOU), which the routing socket offers no way to prevent.
pub fn route_delete(network: &IpNet, target: &RouteTarget, interface_name: &str) -> Result<()> {
    let buf = match build_route_message(libc::RTM_DELETE as u8, network, target, interface_name) {
        Ok(buf) => buf,
        Err(reason) => {
            debug!(
                "route_socket: not deleting {} ({}); avoiding unowned delete",
                network, reason
            );
            return Ok(());
        }
    };

    match existing_routes(network, target) {
        Ok(found) => {
            if let Err(detail) = super::existing_routes_verdict(target, interface_name, &found) {
                tracing::warn!(
                    "route_socket: not deleting {}: not the route we installed ({})",
                    network,
                    detail
                );
                return Ok(());
            }
        }
        Err(e) => {
            tracing::warn!(
                "route_socket: not deleting {}: could not read it back ({}); \
                 it is gone or not verifiably ours",
                network,
                e
            );
            return Ok(());
        }
    }

    let sock = RouteSocket::open().map_err(|e| RouteError::PlatformError {
        message: format!("open route socket: {e}"),
    })?;

    match sock.send(&buf) {
        Ok(()) => {
            debug!("route_socket: deleted {}", network);
            Ok(())
        }
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
            debug!("route_socket: {} not found, ignoring", network);
            Ok(())
        }
        Err(e) => Err(RouteError::PlatformError {
            message: format!("route delete {}: {e}", network),
        }
        .into()),
    }
}

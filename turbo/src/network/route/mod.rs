use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq)]
pub enum RouteTarget {
    Gateway(IpAddr),
    Interface(String),
    GatewayOnInterface(IpAddr, String),
}

/// Result of installing one route. Only `Created` routes are ours: a route
/// which was `AlreadyPresent` belongs to the user or another program and must
/// never be recorded for cleanup or deleted at disconnect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddOutcome {
    Created,
    AlreadyPresent,
}

/// Prefix length of a netmask given as raw address bytes, or `None` when the
/// mask is not contiguous (leading ones, then zeros).
#[cfg(any(target_os = "macos", test))]
fn netmask_prefix_len(mask: &[u8]) -> Option<u8> {
    let mut ones = 0u32;
    let mut seen_zero = false;
    for byte in mask {
        if seen_zero {
            if *byte != 0 {
                return None;
            }
            continue;
        }
        let lead = byte.leading_ones();
        ones += lead;
        if lead < 8 {
            seen_zero = true;
            if byte.count_ones() != lead {
                return None;
            }
        }
    }
    u8::try_from(ones).ok()
}

/// Parses a BSD/XNU routing-message `sockaddr`, returning
/// `(parsed_ip, bytes_consumed)`.
///
/// Returns `None` if `data` is empty or the sockaddr is truncated/malformed
/// (`sa_len > data.len()` or `sa_len == 1`). Returns `Some((None, consumed))`
/// for non-IP sockaddrs (such as `AF_LINK` or a zero-length placeholder) or
/// IP sockaddrs too short to carry an address, so callers never mistake a
/// malformed or non-IP sockaddr for `0.0.0.0`.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_bsd_sockaddr_ip(
    data: &[u8],
    sa_align: usize,
    af_inet: u8,
    af_inet6: u8,
) -> Option<(Option<IpAddr>, usize)> {
    let sa_len = *data.first()? as usize;
    if sa_len == 0 {
        return Some((None, sa_align));
    }
    if sa_len < 2 || sa_len > data.len() {
        return None;
    }
    let family = data[1];
    let consumed = 1 + ((sa_len - 1) | (sa_align - 1));
    let ip = if family == af_inet && sa_len >= 8 {
        let oct: [u8; 4] = data[4..8].try_into().ok()?;
        Some(IpAddr::V4(Ipv4Addr::from(oct)))
    } else if family == af_inet6 && sa_len >= 24 {
        let mut oct: [u8; 16] = data[8..24].try_into().ok()?;
        // macOS/BSD KAME embeds the interface scope index in bytes 2..4 of
        // IPv6 link-local (fe80::/10) and interface-local multicast (ff01::/16,
        // ff02::/16) addresses. Clear it so standard Ipv6Addr parsing matches.
        if (oct[0] == 0xfe && (oct[1] & 0xc0) == 0x80)
            || (oct[0] == 0xff && (oct[1] & 0x0f) <= 0x02)
        {
            oct[2] = 0;
            oct[3] = 0;
        }
        Some(IpAddr::V6(Ipv6Addr::from(oct)))
    } else {
        None
    };
    Some((ip, consumed))
}

/// Parses a BSD/XNU `RTA_NETMASK` sockaddr (which the kernel may truncate
/// after its last non-zero byte, or encode with `sa_len == 0` for `/0`).
/// Fails closed (`None`) if `sa_len > sa.len()` or the mask is non-contiguous.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_bsd_netmask(sa: &[u8], dst: IpAddr) -> Option<u8> {
    let sa_len = *sa.first()? as usize;
    if sa_len > sa.len() {
        return None;
    }
    let (mask_offset, mask_size) = match dst {
        IpAddr::V4(_) => (4usize, 4usize),
        IpAddr::V6(_) => (8usize, 16usize),
    };
    let mut mask = vec![0u8; mask_size];
    if sa_len > mask_offset {
        let take = (sa_len - mask_offset).min(mask_size);
        mask[..take].copy_from_slice(&sa[mask_offset..mask_offset + take]);
    }
    netmask_prefix_len(&mask)
}

/// `RTA_*` address-presence bits of a BSD/XNU routing message (`net/route.h`).
/// Fixed values: `libc`'s `RTA_*` on non-BSD targets mean something else.
#[cfg(any(target_os = "macos", test))]
mod bsd_rta {
    pub(super) const DST: i32 = 0x1;
    pub(super) const GATEWAY: i32 = 0x2;
    pub(super) const NETMASK: i32 = 0x4;
    pub(super) const GENMASK: i32 = 0x8;
    pub(super) const IFP: i32 = 0x10;
    pub(super) const IFA: i32 = 0x20;
}

/// A parsed `AF_LINK` (`sockaddr_dl`) from a routing message.
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BsdSockaddrDl {
    /// `sdl_index`; 0 when the kernel did not fill it in.
    pub index: u16,
    /// `sdl_data[..sdl_nlen]`, when the kernel supplied an interface name.
    pub name: Option<String>,
}

/// Parses a `sockaddr_dl`, returning `(link, bytes_consumed)`. `Some((None, n))`
/// means the sockaddr is not `AF_LINK` (or is a zero-length placeholder);
/// `None` means it is truncated or malformed.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_bsd_sockaddr_dl(
    data: &[u8],
    sa_align: usize,
    af_link: u8,
) -> Option<(Option<BsdSockaddrDl>, usize)> {
    let sa_len = *data.first()? as usize;
    if sa_len == 0 {
        return Some((None, sa_align));
    }
    if sa_len < 2 || sa_len > data.len() {
        return None;
    }
    let consumed = 1 + ((sa_len - 1) | (sa_align - 1));
    if data[1] != af_link || sa_len < 8 {
        return Some((None, consumed));
    }
    let index = u16::from_ne_bytes([data[2], data[3]]);
    let nlen = data[5] as usize;
    if 8 + nlen > sa_len {
        return None;
    }
    let name = (nlen > 0).then(|| String::from_utf8_lossy(&data[8..8 + nlen]).into_owned());
    Some((Some(BsdSockaddrDl { index, name }), consumed))
}

/// The sockaddrs of a BSD/XNU routing message that matter to this crate.
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BsdRouteAddrs {
    pub dst: Option<IpAddr>,
    /// `RTA_GATEWAY` when it is an IP address.
    pub gateway: Option<IpAddr>,
    /// `RTA_GATEWAY` when it is `AF_LINK`: an on-link/direct route.
    pub gateway_link: Option<BsdSockaddrDl>,
    /// Prefix length from `RTA_NETMASK`, if present and contiguous.
    pub netmask_prefix: Option<u8>,
    pub ifp: Option<BsdSockaddrDl>,
}

/// Walks the sockaddrs that follow the `rt_msghdr` (`data` starts right after
/// it) in `RTA_*` bit order. Fails closed (`None`) on any truncated sockaddr or
/// when `rtm_addrs` announces a sockaddr that is not there.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_bsd_route_addrs(
    data: &[u8],
    rtm_addrs: i32,
    sa_align: usize,
    af_inet: u8,
    af_inet6: u8,
    af_link: u8,
) -> Option<BsdRouteAddrs> {
    let mut out = BsdRouteAddrs::default();
    let mut pos = 0usize;
    for bit in [
        bsd_rta::DST,
        bsd_rta::GATEWAY,
        bsd_rta::NETMASK,
        bsd_rta::GENMASK,
        bsd_rta::IFP,
        bsd_rta::IFA,
    ] {
        if rtm_addrs & bit == 0 {
            continue;
        }
        let sa = data.get(pos..).filter(|sa| !sa.is_empty())?;
        let consumed = match bit {
            bsd_rta::DST => {
                let (ip, n) = parse_bsd_sockaddr_ip(sa, sa_align, af_inet, af_inet6)?;
                out.dst = ip;
                n
            }
            bsd_rta::GATEWAY if sa.get(1) == Some(&af_link) => {
                let (link, n) = parse_bsd_sockaddr_dl(sa, sa_align, af_link)?;
                out.gateway_link = link;
                n
            }
            bsd_rta::GATEWAY => {
                let (ip, n) = parse_bsd_sockaddr_ip(sa, sa_align, af_inet, af_inet6)?;
                out.gateway = ip;
                n
            }
            bsd_rta::NETMASK => {
                let sa_len = *sa.first()? as usize;
                if sa_len > sa.len() {
                    return None;
                }
                out.netmask_prefix = out.dst.and_then(|dst| parse_bsd_netmask(sa, dst));
                if sa_len == 0 {
                    sa_align
                } else {
                    1 + ((sa_len - 1) | (sa_align - 1))
                }
            }
            bsd_rta::IFP => {
                let (link, n) = parse_bsd_sockaddr_dl(sa, sa_align, af_link)?;
                out.ifp = link;
                n
            }
            _ => {
                let sa_len = *sa.first()? as usize;
                if sa_len > sa.len() {
                    return None;
                }
                if sa_len == 0 {
                    sa_align
                } else {
                    1 + ((sa_len - 1) | (sa_align - 1))
                }
            }
        };
        pos += consumed;
    }
    Some(out)
}

#[cfg(any(target_os = "macos", test))]
impl BsdRouteAddrs {
    /// Where the route goes. `resolve_index` maps an interface index to its
    /// name (used when the kernel gave only an index); `hdr_index` is the
    /// reply header's `rtm_index`. An unspecified gateway counts as none.
    pub(crate) fn target(
        &self,
        hdr_index: u16,
        resolve_index: &dyn Fn(u16) -> Option<String>,
    ) -> Option<RouteTarget> {
        let named = |link: &Option<BsdSockaddrDl>| {
            let link = link.as_ref()?;
            link.name.clone().or_else(|| {
                (link.index != 0)
                    .then(|| resolve_index(link.index))
                    .flatten()
            })
        };
        let interface = named(&self.ifp)
            .or_else(|| named(&self.gateway_link))
            .or_else(|| (hdr_index != 0).then(|| resolve_index(hdr_index)).flatten());
        let gateway = self.gateway.filter(|ip| !ip.is_unspecified());
        match (gateway, interface) {
            (Some(gw), Some(iface)) => Some(RouteTarget::GatewayOnInterface(gw, iface)),
            (Some(gw), None) => Some(RouteTarget::Gateway(gw)),
            (None, Some(iface)) => Some(RouteTarget::Interface(iface)),
            (None, None) => None,
        }
    }

    /// Destination and prefix length. A reply without `RTA_NETMASK` for an
    /// `RTF_HOST` route is a host route (/32 or /128).
    pub(crate) fn destination(&self, host_flag: bool) -> Option<(IpAddr, u8)> {
        let dst = self.dst?;
        match self.netmask_prefix {
            Some(prefix) => Some((dst, prefix)),
            None if host_flag => Some((dst, if dst.is_ipv4() { 32 } else { 128 })),
            None => None,
        }
    }
}

/// Length of the routing-socket message at the start of a `read_len`-byte
/// read, or `None` when `rtm_msglen` is shorter than the header or claims more
/// than was read. Parsing is bounded by this length, never by the buffer.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn bsd_reply_len(msglen: usize, read_len: usize, hdr_size: usize) -> Option<usize> {
    (msglen >= hdr_size && msglen <= read_len).then_some(msglen)
}

/// A route found in the OS table for an exact prefix. Used only to check that
/// a route which was `AlreadyPresent` really goes where we asked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(any(target_os = "ios", target_os = "android"), allow(dead_code))]
pub(crate) struct ExistingRoute {
    pub gateway: Option<IpAddr>,
    pub interface: Option<String>,
    /// Metric; lower wins.
    pub priority: u32,
}

/// Interface a route request names: explicit target interface first, then the
/// caller's `interface_name` unless it is empty or "auto".
#[cfg_attr(any(target_os = "ios", target_os = "android"), allow(dead_code))]
pub(crate) fn wanted_interface<'a>(
    wanted: &'a RouteTarget,
    interface_name: &'a str,
) -> Option<&'a str> {
    let usable = |name: &'a str| (!name.is_empty() && name != "auto").then_some(name);
    match wanted {
        RouteTarget::GatewayOnInterface(_, iface) => usable(iface),
        RouteTarget::Interface(iface) => usable(iface).or_else(|| usable(interface_name)),
        RouteTarget::Gateway(_) => usable(interface_name),
    }
}

/// Does one existing route send traffic where `wanted` would?
#[cfg_attr(any(target_os = "ios", target_os = "android"), allow(dead_code))]
fn existing_route_matches(
    wanted: &RouteTarget,
    interface_name: &str,
    existing: &ExistingRoute,
) -> bool {
    let iface = wanted_interface(wanted, interface_name);
    let iface_ok = match iface {
        Some(name) => existing.interface.as_deref() == Some(name),
        // Nothing was requested: any interface is what the kernel would pick.
        None => !matches!(wanted, RouteTarget::Interface(_)),
    };
    match wanted {
        RouteTarget::Gateway(gw) | RouteTarget::GatewayOnInterface(gw, _) => {
            existing.gateway == Some(*gw) && iface_ok
        }
        RouteTarget::Interface(_) => existing.gateway.is_none() && iface_ok,
    }
}

/// Decides whether a pre-existing same-prefix route is acceptable. Only the
/// lowest-metric routes carry traffic, so all of those must match; no route at
/// all means the claim cannot be verified. `Err` carries a description of what
/// is there instead.
#[cfg_attr(any(target_os = "ios", target_os = "android"), allow(dead_code))]
fn existing_routes_verdict(
    wanted: &RouteTarget,
    interface_name: &str,
    existing: &[ExistingRoute],
) -> std::result::Result<(), String> {
    let Some(best) = existing.iter().map(|r| r.priority).min() else {
        return Err("no matching route could be read back".to_string());
    };
    let describe = |r: &ExistingRoute| {
        format!(
            "gateway {} on {} (metric {})",
            r.gateway
                .map_or_else(|| "none".to_string(), |g| g.to_string()),
            r.interface.as_deref().unwrap_or("unknown interface"),
            r.priority
        )
    };
    let mismatched: Vec<String> = existing
        .iter()
        .filter(|r| r.priority == best && !existing_route_matches(wanted, interface_name, r))
        .map(describe)
        .collect();
    if mismatched.is_empty() {
        Ok(())
    } else {
        Err(format!("existing route is {}", mismatched.join("; ")))
    }
}

/// Fails closed unless the pre-existing route for `network` goes where
/// `target` would. A read-back failure is treated as a mismatch.
#[cfg_attr(any(target_os = "ios", target_os = "android"), allow(dead_code))]
pub(crate) fn verify_existing_with(
    network: &ipnet::IpNet,
    target: &RouteTarget,
    interface_name: &str,
    existing: crate::Result<Vec<ExistingRoute>>,
) -> crate::Result<()> {
    let verdict = match existing {
        Ok(routes) => existing_routes_verdict(target, interface_name, &routes),
        Err(e) => Err(format!("could not be read back: {e}")),
    };
    verdict.map_err(|detail| {
        crate::error::RouteError::AddFailed {
            destination: network.to_string(),
            message: format!(
                "a route for this prefix already exists and does not go where requested \
                 ({target:?}, interface '{interface_name}'): {detail}"
            ),
        }
        .into()
    })
}

#[cfg(all(unix, not(any(target_os = "ios", target_os = "android"))))]
mod posix;
#[cfg(all(unix, not(any(target_os = "ios", target_os = "android"))))]
pub use posix::{
    add_routes, delete_routes, get_default_gateway, get_default_gateway_for, get_gateway_for,
    ipv6_is_disabled, verify_existing_route,
};

#[cfg(target_os = "macos")]
mod route_socket;

#[cfg(target_os = "linux")]
mod netlink_socket;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::{
    add_routes, delete_routes, get_default_gateway, get_default_gateway_for, get_gateway_for,
    ipv6_is_disabled, resolve_source_ip, verify_existing_route,
};

// iOS: routes are managed by NEPacketTunnelNetworkSettings
#[cfg(target_os = "ios")]
pub fn add_routes(
    _networks: &[ipnet::IpNet],
    _target: &RouteTarget,
    _iface: &str,
) -> crate::Result<Vec<ipnet::IpNet>> {
    Ok(Vec::new())
}
/// Never reachable: `add_routes` installs nothing here, so no pre-existing
/// route is ever claimed. Fails closed rather than vouching for a route that
/// cannot be read back.
#[cfg(target_os = "ios")]
pub fn verify_existing_route(
    _network: &ipnet::IpNet,
    _target: &RouteTarget,
    _iface: &str,
) -> crate::Result<()> {
    Err(crate::TurboError::system(
        "verify_existing_route not supported on iOS: the OS VPN API owns routing",
    ))
}
#[cfg(target_os = "ios")]
pub fn delete_routes(
    _networks: &[ipnet::IpNet],
    _target: &RouteTarget,
    _iface: &str,
) -> crate::Result<()> {
    Ok(())
}
#[cfg(target_os = "ios")]
pub fn get_default_gateway() -> crate::Result<IpAddr> {
    Err(crate::TurboError::system(
        "get_default_gateway not supported on iOS",
    ))
}
#[cfg(target_os = "ios")]
pub fn get_gateway_for(_target: IpAddr) -> crate::Result<RouteTarget> {
    Err(crate::TurboError::system(
        "get_gateway_for not supported on iOS",
    ))
}
#[cfg(target_os = "ios")]
pub fn get_default_gateway_for(_family: IpAddr) -> crate::Result<IpAddr> {
    Err(crate::TurboError::system(
        "get_default_gateway_for not supported on iOS",
    ))
}

// Android: routes are managed by VpnService.Builder; the Rust route layer has
// no business touching the routing table of an unprivileged app.
#[cfg(target_os = "android")]
pub fn add_routes(
    _networks: &[ipnet::IpNet],
    _target: &RouteTarget,
    _iface: &str,
) -> crate::Result<Vec<ipnet::IpNet>> {
    Ok(Vec::new())
}
/// Never reachable: `add_routes` installs nothing here, so no pre-existing
/// route is ever claimed. Fails closed rather than vouching for a route that
/// cannot be read back.
#[cfg(target_os = "android")]
pub fn verify_existing_route(
    _network: &ipnet::IpNet,
    _target: &RouteTarget,
    _iface: &str,
) -> crate::Result<()> {
    Err(crate::TurboError::system(
        "verify_existing_route not supported on Android: the OS VPN API owns routing",
    ))
}
#[cfg(target_os = "android")]
pub fn delete_routes(
    _networks: &[ipnet::IpNet],
    _target: &RouteTarget,
    _iface: &str,
) -> crate::Result<()> {
    Ok(())
}
#[cfg(target_os = "android")]
pub fn get_default_gateway() -> crate::Result<IpAddr> {
    Err(crate::TurboError::system(
        "get_default_gateway not supported on Android",
    ))
}
#[cfg(target_os = "android")]
pub fn get_gateway_for(_target: IpAddr) -> crate::Result<RouteTarget> {
    Err(crate::TurboError::system(
        "get_gateway_for not supported on Android",
    ))
}
#[cfg(target_os = "android")]
pub fn get_default_gateway_for(_family: IpAddr) -> crate::Result<IpAddr> {
    Err(crate::TurboError::system(
        "get_default_gateway_for not supported on Android",
    ))
}

use ipnet::IpNet;
use tracing::{info, warn};

/// Pure HRESULT classification shared with the Windows route backend. The
/// comparison values are supplied by that backend with HRESULT::from_win32,
/// keeping the Windows 0.52 API conversion executable in Linux unit tests.
#[cfg(any(target_os = "windows", test))]
fn ipv6_disabled_hresult_matches<H: PartialEq>(
    actual: H,
    not_supported: H,
    address_family_not_supported: H,
) -> bool {
    actual == not_supported || actual == address_family_not_supported
}

/// Interface index and next-hop recorded when Windows installs a route.
/// On-link routes (`RouteTarget::Interface`) record the unspecified address
/// matching the route's IP family (`0.0.0.0` or `::`).
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WindowsRecordedRoute {
    pub interface_index: u32,
    pub next_hop: IpAddr,
}

/// Fields of a Windows `MIB_IPFORWARD_ROW2` entry relevant to ownership
/// matching during route deletion.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WindowsRouteEntry {
    pub metric: u32,
    pub interface_index: u32,
    pub next_hop: IpAddr,
}

/// Next-hop IP written into `MIB_IPFORWARD_ROW2::NextHop` for `target`.
/// On-link routes (`RouteTarget::Interface`) use the unspecified address
/// matching `network`'s address family.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn windows_expected_next_hop(network: &IpNet, target: &RouteTarget) -> IpAddr {
    match target {
        RouteTarget::Gateway(gw) | RouteTarget::GatewayOnInterface(gw, _) => *gw,
        RouteTarget::Interface(_) => match network {
            IpNet::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpNet::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        },
    }
}

/// Returns true only when a Windows forwarding-table entry matches the route
/// we installed: exact VPN metric, known interface index, and expected
/// next-hop (preferring the recorded next-hop if present, otherwise derived
/// from `target`).
///
/// Fails closed (`false`) when `our_interface_index` is unknown, when metric
/// or interface differs, or when next-hop disagrees (including on-link
/// unspecified vs non-unspecified gateway).
#[cfg(any(target_os = "windows", test))]
pub(crate) fn windows_route_entry_matches(
    network: &IpNet,
    target: &RouteTarget,
    recorded: Option<WindowsRecordedRoute>,
    our_interface_index: Option<u32>,
    vpn_route_metric: u32,
    entry: WindowsRouteEntry,
) -> bool {
    let Some(expected_if) = our_interface_index else {
        return false;
    };
    let expected_next_hop = recorded
        .map(|r| r.next_hop)
        .unwrap_or_else(|| windows_expected_next_hop(network, target));
    let next_hop_matches = if expected_next_hop.is_unspecified() {
        entry.next_hop.is_unspecified()
    } else {
        !entry.next_hop.is_unspecified() && entry.next_hop == expected_next_hop
    };
    entry.metric == vpn_route_metric && entry.interface_index == expected_if && next_hop_matches
}

/// An IP address family which can be missing from a single-stack tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    Ipv4,
    Ipv6,
}

impl IpFamily {
    /// IP version nibble used on the packet-drop path.
    pub fn version(self) -> u8 {
        match self {
            Self::Ipv4 => 4,
            Self::Ipv6 => 6,
        }
    }

    fn matches(self, network: &IpNet) -> bool {
        matches!(
            (self, network),
            (Self::Ipv4, IpNet::V4(_)) | (Self::Ipv6, IpNet::V6(_))
        )
    }

    /// The two longest-prefix routes which together cover this whole family.
    /// They win over an existing system /0 without replacing that /0.
    fn covering_halves(self) -> [IpNet; 2] {
        match self {
            Self::Ipv4 => [
                IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1).unwrap(),
                IpNet::new(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1).unwrap(),
            ],
            Self::Ipv6 => [
                IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1).unwrap(),
                IpNet::new(IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1).unwrap(),
            ],
        }
    }

    pub(crate) fn is_covering_route(self, network: &IpNet) -> bool {
        if !self.matches(network) {
            return false;
        }
        if network.prefix_len() == 0 {
            return true;
        }
        self.covering_halves()
            .iter()
            .any(|half| half.network() == network.network() && half.prefix_len() == 1)
            && network.prefix_len() == 1
    }
}

/// Route plan for a desktop client tunnel.
///
/// Every configured /0 is translated into the two /1 routes for its family.
/// Longer-prefix routes capture the same traffic without replacing or deleting
/// the physical system default on any desktop route backend.
///
/// In full-tunnel mode, a missing address family is routed into the TUN using
/// the same /1 pair and is then discarded by the packet filter. Full-tunnel
/// mode is detected from a /0 or a complete pair of /1 routes in either
/// configured family, because a single-stack tunnel cannot have a gateway for
/// the other family.
///
/// Explicit split-route-only configurations are deliberately left unchanged:
/// no synthetic routes are installed and no packets are filtered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRoutePlan {
    routes: Vec<IpNet>,
    blackhole_routes: Vec<IpNet>,
    dropped_family: Option<IpFamily>,
}

impl ClientRoutePlan {
    pub fn new(primary: IpNet, secondary: Option<IpNet>, configured_routes: &[IpNet]) -> Self {
        // Route backends key on the canonical network, so `10.0.0.1/8` and
        // `10.0.0.2/8` are the same route; a second add of it would look like a
        // pre-existing foreign route and fail closed. Canonicalise first.
        let canonical: Vec<IpNet> = configured_routes.iter().map(IpNet::trunc).collect();
        let configured_routes = canonical.as_slice();
        let has_v4 = matches!(primary, IpNet::V4(_)) || matches!(secondary, Some(IpNet::V4(_)));
        let has_v6 = matches!(primary, IpNet::V6(_)) || matches!(secondary, Some(IpNet::V6(_)));
        let missing_family = match (has_v4, has_v6) {
            (true, false) => Some(IpFamily::Ipv6),
            (false, true) => Some(IpFamily::Ipv4),
            _ => None,
        };
        let full_tunnel = [IpFamily::Ipv4, IpFamily::Ipv6]
            .into_iter()
            .any(|family| Self::covers_family(configured_routes, family));

        // A /0 must never reach a platform route backend: Linux would replace
        // the physical default and macOS explicitly deletes a prefix before
        // adding it. Expand defaults before applying the missing-family rule.
        // If a configuration contains both a /0 and explicit /1s, add each
        // covering route once; unrelated split routes retain their input order
        // and are deduplicated on their canonical prefix.
        let has_v4_default = configured_routes
            .iter()
            .any(|route| IpFamily::Ipv4.matches(route) && route.prefix_len() == 0);
        let has_v6_default = configured_routes
            .iter()
            .any(|route| IpFamily::Ipv6.matches(route) && route.prefix_len() == 0);
        let mut routes = Vec::with_capacity(configured_routes.len() + 4);
        for route in configured_routes {
            let family = match route {
                IpNet::V4(_) => IpFamily::Ipv4,
                IpNet::V6(_) => IpFamily::Ipv6,
            };
            let has_default = match family {
                IpFamily::Ipv4 => has_v4_default,
                IpFamily::Ipv6 => has_v6_default,
            };

            if route.prefix_len() == 0 {
                for half in family.covering_halves() {
                    if !routes.contains(&half) {
                        routes.push(half);
                    }
                }
            } else if has_default && family.is_covering_route(route) {
                if !routes.contains(route) {
                    routes.push(*route);
                }
            } else if !routes.contains(route) {
                routes.push(*route);
            }
        }

        let dropped_family = missing_family.filter(|_| full_tunnel);

        if let Some(family) = dropped_family {
            // The missing family uses on-link /1s and a packet filter. Replace
            // any partial coverage with exactly one complete pair so it cannot
            // be installed a second time as an ordinary gateway route.
            routes.retain(|route| !family.is_covering_route(route));
            routes.extend(family.covering_halves());
        }

        let blackhole_routes = dropped_family
            .map(|family| {
                routes
                    .iter()
                    .copied()
                    .filter(|route| family.is_covering_route(route))
                    .collect()
            })
            .unwrap_or_default();

        Self {
            routes,
            blackhole_routes,
            dropped_family,
        }
    }

    fn covers_family(routes: &[IpNet], family: IpFamily) -> bool {
        if routes
            .iter()
            .any(|route| family.matches(route) && route.prefix_len() == 0)
        {
            return true;
        }
        family.covering_halves().iter().all(|half| {
            routes.iter().any(|route| {
                family.matches(route)
                    && route.prefix_len() == half.prefix_len()
                    && route.network() == half.network()
            })
        })
    }

    /// Effective routes after expanding configured defaults and replacing
    /// missing-family coverage with the synthetic fail-closed pair.
    pub fn routes(&self) -> &[IpNet] {
        &self.routes
    }

    /// Routes which must point at the TUN without a gateway and be removed on
    /// teardown. This is also the exact candidate list for cleanup tracking.
    pub fn blackhole_routes(&self) -> &[IpNet] {
        &self.blackhole_routes
    }

    /// Family read from the TUN which must be discarded instead of relayed.
    pub fn dropped_family(&self) -> Option<IpFamily> {
        self.dropped_family
    }
}

/// A guard that cleans up an exclusion route when dropped. It is only created
/// for routes this process actually installed (`AddOutcome::Created`).
pub struct ExclusionRouteGuard {
    pub network: IpNet,
    pub target: RouteTarget,
    pub interface: String,
}

impl Drop for ExclusionRouteGuard {
    fn drop(&mut self) {
        info!("Cleaning up exclusion route for {}", self.network);
        if let Err(e) = delete_routes(&[self.network], &self.target, &self.interface) {
            warn!("Failed to clean up exclusion route: {}", e);
        } else {
            info!("Exclusion route cleaned up successfully");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ClientRoutePlan, IpFamily, RouteTarget};
    use ipnet::IpNet;

    fn net(value: &str) -> IpNet {
        value.parse().unwrap()
    }

    fn nets(values: &[&str]) -> Vec<IpNet> {
        values.iter().map(|value| net(value)).collect()
    }

    fn existing(gw: Option<&str>, iface: Option<&str>, priority: u32) -> super::ExistingRoute {
        super::ExistingRoute {
            gateway: gw.map(|g| g.parse().unwrap()),
            interface: iface.map(str::to_string),
            priority,
        }
    }

    #[test]
    fn netmask_prefix_len_accepts_only_contiguous_masks() {
        use super::netmask_prefix_len as len;
        assert_eq!(len(&[255, 255, 255, 0]), Some(24));
        assert_eq!(len(&[255, 255, 255, 255]), Some(32));
        assert_eq!(len(&[0, 0, 0, 0]), Some(0));
        assert_eq!(len(&[255, 128, 0, 0]), Some(9));
        assert_eq!(len(&[255, 0, 255, 0]), None);
        assert_eq!(len(&[255, 64, 0, 0]), None);
        let mut v6 = [0u8; 16];
        v6[..8].fill(255);
        assert_eq!(len(&v6), Some(64));
    }

    #[test]
    fn bsd_sockaddr_ip_never_fabricates_unspecified_on_malformed_or_non_ip() {
        use super::{parse_bsd_netmask, parse_bsd_sockaddr_ip};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        const AF_INET: u8 = 2;
        const AF_INET6: u8 = 30;
        const AF_LINK: u8 = 18;
        const ALIGN: usize = 4;

        // Empty or truncated sockaddrs fail closed (None).
        assert_eq!(parse_bsd_sockaddr_ip(&[], ALIGN, AF_INET, AF_INET6), None);
        assert_eq!(parse_bsd_sockaddr_ip(&[1], ALIGN, AF_INET, AF_INET6), None);
        assert_eq!(
            parse_bsd_sockaddr_ip(&[16, AF_INET, 0, 0, 10, 0, 0, 1], ALIGN, AF_INET, AF_INET6),
            None
        );

        // Zero-length placeholder, AF_LINK, or short AF_INET/AF_INET6 yield
        // Some((None, consumed)) — never 0.0.0.0.
        assert_eq!(
            parse_bsd_sockaddr_ip(&[0, 0, 0, 0, 0, 0, 0, 0], ALIGN, AF_INET, AF_INET6),
            Some((None, ALIGN))
        );
        let af_link = [12, AF_LINK, 0, 0, 0, 3, 0, 0, b'e', b'n', b'0', 0];
        assert_eq!(
            parse_bsd_sockaddr_ip(&af_link, ALIGN, AF_INET, AF_INET6),
            Some((None, 12))
        );
        assert_eq!(
            parse_bsd_sockaddr_ip(&[4, AF_INET, 0, 0], ALIGN, AF_INET, AF_INET6),
            Some((None, 4))
        );
        let short_v6 = [16u8; 16];
        let mut short_v6 = short_v6;
        short_v6[0] = 16;
        short_v6[1] = AF_INET6;
        assert_eq!(
            parse_bsd_sockaddr_ip(&short_v6, ALIGN, AF_INET, AF_INET6),
            Some((None, 16))
        );

        // Valid IPv4 (including 0.0.0.0) and IPv6 parse accurately.
        let mut sa4 = [0u8; 16];
        sa4[0] = 16;
        sa4[1] = AF_INET;
        sa4[4..8].copy_from_slice(&[10, 0, 0, 0]);
        assert_eq!(
            parse_bsd_sockaddr_ip(&sa4, ALIGN, AF_INET, AF_INET6),
            Some((Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0))), 16))
        );

        let mut sa6 = [0u8; 28];
        sa6[0] = 28;
        sa6[1] = AF_INET6;
        let v6: Ipv6Addr = "2001:db8::".parse().unwrap();
        sa6[8..24].copy_from_slice(&v6.octets());
        assert_eq!(
            parse_bsd_sockaddr_ip(&sa6, ALIGN, AF_INET, AF_INET6),
            Some((Some(IpAddr::V6(v6)), 28))
        );

        // BSD compact netmask parsing: /0 (sa_len=0), compact /1, full /24,
        // truncated (sa_len > slice) fails closed, non-contiguous fails closed.
        let v4_dst = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        assert_eq!(parse_bsd_netmask(&[0, 0, 0, 0], v4_dst), Some(0));
        assert_eq!(
            parse_bsd_netmask(&[5, AF_INET, 0, 0, 0x80], v4_dst),
            Some(1)
        );
        assert_eq!(
            parse_bsd_netmask(&[7, AF_INET, 0, 0, 255, 255, 255], v4_dst),
            Some(24)
        );
        assert_eq!(parse_bsd_netmask(&[8, AF_INET, 0, 0, 255], v4_dst), None);
        assert_eq!(
            parse_bsd_netmask(&[8, AF_INET, 0, 0, 255, 0, 255, 0], v4_dst),
            None
        );
    }

    #[test]
    fn windows_route_delete_matching_verifies_metric_interface_and_next_hop() {
        use super::{
            windows_expected_next_hop, windows_route_entry_matches, RouteTarget,
            WindowsRecordedRoute, WindowsRouteEntry,
        };
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        const METRIC: u32 = 5;
        let v4_net = net("10.0.0.0/8");
        let v6_net = net("2001:db8::/32");
        let gw4: IpAddr = "192.0.2.1".parse().unwrap();
        let other_gw4: IpAddr = "192.0.2.9".parse().unwrap();
        let gw6: IpAddr = "2001:db8::1".parse().unwrap();

        let target_gw = RouteTarget::Gateway(gw4);
        let recorded = Some(WindowsRecordedRoute {
            interface_index: 12,
            next_hop: gw4,
        });

        // Matching metric + interface + gateway returns true.
        assert!(windows_route_entry_matches(
            &v4_net,
            &target_gw,
            recorded,
            Some(12),
            METRIC,
            WindowsRouteEntry {
                metric: METRIC,
                interface_index: 12,
                next_hop: gw4,
            },
        ));

        // Mismatched gateway returns false (preserves route).
        assert!(!windows_route_entry_matches(
            &v4_net,
            &target_gw,
            recorded,
            Some(12),
            METRIC,
            WindowsRouteEntry {
                metric: METRIC,
                interface_index: 12,
                next_hop: other_gw4,
            },
        ));

        // Mismatched interface returns false.
        assert!(!windows_route_entry_matches(
            &v4_net,
            &target_gw,
            recorded,
            Some(12),
            METRIC,
            WindowsRouteEntry {
                metric: METRIC,
                interface_index: 99,
                next_hop: gw4,
            },
        ));

        // Mismatched metric returns false.
        assert!(!windows_route_entry_matches(
            &v4_net,
            &target_gw,
            recorded,
            Some(12),
            METRIC,
            WindowsRouteEntry {
                metric: 25,
                interface_index: 12,
                next_hop: gw4,
            },
        ));

        // Unknown interface index returns false (fail closed).
        assert!(!windows_route_entry_matches(
            &v4_net,
            &target_gw,
            None,
            None,
            METRIC,
            WindowsRouteEntry {
                metric: METRIC,
                interface_index: 12,
                next_hop: gw4,
            },
        ));

        // Fallback to target gateway when not recorded still verifies gateway.
        assert!(windows_route_entry_matches(
            &v4_net,
            &target_gw,
            None,
            Some(12),
            METRIC,
            WindowsRouteEntry {
                metric: METRIC,
                interface_index: 12,
                next_hop: gw4,
            },
        ));
        assert!(!windows_route_entry_matches(
            &v4_net,
            &target_gw,
            None,
            Some(12),
            METRIC,
            WindowsRouteEntry {
                metric: METRIC,
                interface_index: 12,
                next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            },
        ));

        // On-link / unspecified next-hop matches RouteTarget::Interface(_) and
        // rejects non-unspecified gateway (and vice versa).
        let target_if = RouteTarget::Interface("tun0".into());
        assert_eq!(
            windows_expected_next_hop(&v4_net, &target_if),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(
            windows_expected_next_hop(&v6_net, &target_if),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        );
        assert!(windows_route_entry_matches(
            &v4_net,
            &target_if,
            Some(WindowsRecordedRoute {
                interface_index: 7,
                next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            }),
            Some(7),
            METRIC,
            WindowsRouteEntry {
                metric: METRIC,
                interface_index: 7,
                next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            },
        ));
        assert!(!windows_route_entry_matches(
            &v4_net,
            &target_if,
            Some(WindowsRecordedRoute {
                interface_index: 7,
                next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            }),
            Some(7),
            METRIC,
            WindowsRouteEntry {
                metric: METRIC,
                interface_index: 7,
                next_hop: gw4,
            },
        ));
        // IPv6 on-link matches :: (and also AF_UNSPEC-decoded 0.0.0.0) and rejects a real IPv6 gateway.
        assert!(windows_route_entry_matches(
            &v6_net,
            &target_if,
            Some(WindowsRecordedRoute {
                interface_index: 7,
                next_hop: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            }),
            Some(7),
            METRIC,
            WindowsRouteEntry {
                metric: METRIC,
                interface_index: 7,
                next_hop: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            },
        ));
        assert!(windows_route_entry_matches(
            &v6_net,
            &target_if,
            Some(WindowsRecordedRoute {
                interface_index: 7,
                next_hop: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            }),
            Some(7),
            METRIC,
            WindowsRouteEntry {
                metric: METRIC,
                interface_index: 7,
                next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            },
        ));
        assert!(!windows_route_entry_matches(
            &v6_net,
            &target_if,
            Some(WindowsRecordedRoute {
                interface_index: 7,
                next_hop: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            }),
            Some(7),
            METRIC,
            WindowsRouteEntry {
                metric: METRIC,
                interface_index: 7,
                next_hop: gw6,
            },
        ));
    }

    #[test]
    fn existing_route_verdict_requires_same_gateway_and_interface() {
        use super::{existing_routes_verdict as verdict, RouteTarget};
        let gw = RouteTarget::Gateway("192.0.2.1".parse().unwrap());
        let gw_if = RouteTarget::GatewayOnInterface("192.0.2.1".parse().unwrap(), "eth0".into());
        let dev = RouteTarget::Interface("tun0".into());

        assert!(verdict(&gw, "auto", &[existing(Some("192.0.2.1"), Some("eth9"), 0)]).is_ok());
        assert!(verdict(&gw, "eth0", &[existing(Some("192.0.2.1"), Some("eth0"), 0)]).is_ok());
        assert!(verdict(&gw, "eth0", &[existing(Some("192.0.2.1"), Some("eth9"), 0)]).is_err());
        assert!(verdict(&gw, "auto", &[existing(Some("192.0.2.9"), Some("eth0"), 0)]).is_err());
        assert!(verdict(&gw, "auto", &[existing(None, Some("tun0"), 0)]).is_err());
        assert!(verdict(&gw_if, "x", &[existing(Some("192.0.2.1"), Some("eth0"), 0)]).is_ok());
        assert!(verdict(&gw_if, "x", &[existing(Some("192.0.2.1"), Some("tun0"), 0)]).is_err());
        assert!(verdict(&gw_if, "x", &[existing(Some("192.0.2.1"), None, 0)]).is_err());
        assert!(verdict(&dev, "auto", &[existing(None, Some("tun0"), 0)]).is_ok());
        assert!(verdict(
            &dev,
            "auto",
            &[existing(Some("192.0.2.1"), Some("tun0"), 0)]
        )
        .is_err());
        assert!(verdict(&dev, "auto", &[existing(None, Some("eth0"), 0)]).is_err());
    }

    #[test]
    fn existing_route_verdict_fails_closed_without_evidence() {
        use super::{existing_routes_verdict as verdict, RouteTarget};
        let gw = RouteTarget::Gateway("192.0.2.1".parse().unwrap());
        assert!(verdict(&gw, "auto", &[]).is_err());
        // Only the lowest-metric routes carry traffic.
        let mixed = [
            existing(Some("192.0.2.1"), Some("eth0"), 0),
            existing(Some("192.0.2.9"), Some("eth1"), 100),
        ];
        assert!(verdict(&gw, "auto", &mixed).is_ok());
        let shadowed = [
            existing(Some("192.0.2.9"), Some("eth1"), 0),
            existing(Some("192.0.2.1"), Some("eth0"), 100),
        ];
        let err = verdict(&gw, "auto", &shadowed).unwrap_err();
        assert!(err.contains("192.0.2.9"), "{err}");
    }

    #[test]
    fn verify_existing_with_names_prefix_and_existing_gateway() {
        let net = net("10.0.0.0/8");
        let gw = super::RouteTarget::Gateway("192.0.2.1".parse().unwrap());
        let err = super::verify_existing_with(
            &net,
            &gw,
            "auto",
            Ok(vec![existing(Some("192.0.2.9"), Some("eth1"), 0)]),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("10.0.0.0/8") && err.contains("192.0.2.9"),
            "{err}"
        );
        assert!(super::verify_existing_with(
            &net,
            &gw,
            "auto",
            Err(crate::error::RouteError::PlatformError {
                message: "x".into()
            }
            .into())
        )
        .is_err());
        assert!(super::verify_existing_with(
            &net,
            &gw,
            "auto",
            Ok(vec![existing(Some("192.0.2.1"), None, 0)])
        )
        .is_ok());
    }

    #[test]
    fn ipv6_disabled_hresult_classification_uses_converted_win32_codes() {
        const ERROR_NOT_SUPPORTED_HRESULT: i32 = 0x80070032u32 as i32;
        const WSAEAFNOSUPPORT_HRESULT: i32 = 0x8007273fu32 as i32;
        let matches = |actual| {
            super::ipv6_disabled_hresult_matches(
                actual,
                ERROR_NOT_SUPPORTED_HRESULT,
                WSAEAFNOSUPPORT_HRESULT,
            )
        };

        assert!(matches(ERROR_NOT_SUPPORTED_HRESULT));
        assert!(matches(WSAEAFNOSUPPORT_HRESULT));
        assert!(!matches(0));
        assert!(!matches(50));
        assert!(!matches(10047));
        assert!(!matches(0x80070005u32 as i32));
    }

    #[test]
    fn v4_only_full_tunnel_adds_ipv6_covering_routes_and_cleanup_list() {
        let plan = ClientRoutePlan::new(net("10.0.0.2/32"), None, &nets(&["0.0.0.0/0"]));

        assert_eq!(
            plan.routes(),
            nets(&["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"])
        );
        assert_eq!(plan.blackhole_routes(), nets(&["::/1", "8000::/1"]));
        assert_eq!(plan.dropped_family(), Some(IpFamily::Ipv6));
    }

    #[test]
    fn v4_only_replaces_an_existing_ipv6_default_with_covering_halves() {
        let configured = nets(&["0.0.0.0/0", "::/0"]);
        let plan = ClientRoutePlan::new(net("10.0.0.2/32"), None, &configured);

        assert_eq!(
            plan.routes(),
            nets(&["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"])
        );
        assert_eq!(plan.blackhole_routes(), nets(&["::/1", "8000::/1"]));
        assert!(!plan.routes().contains(&net("::/0")));
        assert_eq!(plan.dropped_family(), Some(IpFamily::Ipv6));
    }

    #[test]
    fn v6_only_full_tunnel_adds_ipv4_covering_routes() {
        let plan = ClientRoutePlan::new(net("fd00::2/128"), None, &nets(&["::/0"]));

        assert_eq!(
            plan.routes(),
            nets(&["::/1", "8000::/1", "0.0.0.0/1", "128.0.0.0/1"])
        );
        assert_eq!(plan.blackhole_routes(), nets(&["0.0.0.0/1", "128.0.0.0/1"]));
        assert_eq!(plan.dropped_family(), Some(IpFamily::Ipv4));
    }

    #[test]
    fn dual_stack_expands_both_defaults_without_blackholing_either_family() {
        let configured = nets(&["0.0.0.0/0", "::/0"]);
        let plan = ClientRoutePlan::new(net("10.0.0.2/32"), Some(net("fd00::2/128")), &configured);

        assert_eq!(
            plan.routes(),
            nets(&["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"])
        );
        assert!(!plan.routes().iter().any(|route| route.prefix_len() == 0));
        assert!(plan.blackhole_routes().is_empty());
        assert_eq!(plan.dropped_family(), None);
    }

    #[test]
    fn configured_defaults_and_explicit_covering_halves_are_deduplicated() {
        let configured = nets(&[
            "::/1",
            "0.0.0.0/0",
            "128.0.0.0/1",
            "::/0",
            "8000::/1",
            "10.0.0.0/8",
        ]);
        let plan = ClientRoutePlan::new(net("10.0.0.2/32"), Some(net("fd00::2/128")), &configured);

        assert_eq!(
            plan.routes(),
            nets(&["::/1", "0.0.0.0/1", "128.0.0.0/1", "8000::/1", "10.0.0.0/8",])
        );
        assert!(plan.blackhole_routes().is_empty());
    }

    #[test]
    fn split_routes_keep_existing_behaviour() {
        let configured = nets(&["10.0.0.0/8", "192.168.0.0/16"]);
        let plan = ClientRoutePlan::new(net("10.0.0.2/32"), None, &configured);

        assert_eq!(plan.routes(), configured);
        assert!(plan.blackhole_routes().is_empty());
        assert_eq!(plan.dropped_family(), None);
    }

    #[test]
    fn covering_halves_count_as_full_tunnel_and_planning_is_idempotent() {
        let configured = nets(&["0.0.0.0/1", "128.0.0.0/1"]);
        let first = ClientRoutePlan::new(net("10.0.0.2/32"), None, &configured);
        let second = ClientRoutePlan::new(net("10.0.0.2/32"), None, first.routes());

        assert_eq!(first, second);
        assert_eq!(first.dropped_family(), Some(IpFamily::Ipv6));
        assert_eq!(first.blackhole_routes(), nets(&["::/1", "8000::/1"]));
    }

    #[test]
    fn existing_covering_routes_for_missing_family_are_not_duplicated() {
        let configured = nets(&["0.0.0.0/0", "::/1"]);
        let plan = ClientRoutePlan::new(net("10.0.0.2/32"), None, &configured);

        assert_eq!(
            plan.routes(),
            nets(&["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"])
        );
        assert_eq!(plan.blackhole_routes(), nets(&["::/1", "8000::/1"]));
    }

    #[test]
    fn non_canonical_duplicate_routes_collapse_to_one() {
        let configured = nets(&["10.0.0.1/8", "10.0.0.2/8", "192.168.1.5/24"]);
        let plan = ClientRoutePlan::new(net("10.0.0.2/32"), None, &configured);
        assert_eq!(plan.routes(), nets(&["10.0.0.0/8", "192.168.1.0/24"]));

        let configured = nets(&["0.0.0.0/0", "1.2.3.4/1"]);
        let plan = ClientRoutePlan::new(net("10.0.0.2/32"), None, &configured);
        assert_eq!(
            plan.routes()
                .iter()
                .filter(|r| r.to_string() == "0.0.0.0/1")
                .count(),
            1
        );
    }

    const AF_INET: u8 = 2;
    const AF_INET6: u8 = 30;
    const AF_LINK: u8 = 18;
    const ALIGN: usize = 4;

    fn sa4(ip: [u8; 4]) -> Vec<u8> {
        let mut v = vec![0u8; 16];
        v[0] = 16;
        v[1] = AF_INET;
        v[4..8].copy_from_slice(&ip);
        v
    }

    fn sdl(index: u16, name: &str) -> Vec<u8> {
        let len = 8 + name.len();
        let mut v = vec![0u8; (len + 3) & !3];
        v[0] = len as u8;
        v[1] = AF_LINK;
        v[2..4].copy_from_slice(&index.to_ne_bytes());
        v[5] = name.len() as u8;
        v[8..8 + name.len()].copy_from_slice(name.as_bytes());
        v
    }

    fn parse(data: &[u8], addrs: i32) -> Option<super::BsdRouteAddrs> {
        super::parse_bsd_route_addrs(data, addrs, ALIGN, AF_INET, AF_INET6, AF_LINK)
    }

    #[test]
    fn bsd_sockaddr_dl_parses_name_index_and_rejects_truncation() {
        use super::parse_bsd_sockaddr_dl as dl;
        let (link, n) = dl(&sdl(7, "en0"), ALIGN, AF_LINK).unwrap();
        let link = link.unwrap();
        assert_eq!((link.index, link.name.as_deref(), n), (7, Some("en0"), 12));
        // Index only, no name.
        let link = dl(&sdl(9, ""), ALIGN, AF_LINK).unwrap().0.unwrap();
        assert_eq!((link.index, link.name), (9, None));
        // Not AF_LINK, placeholder, truncated, name longer than sa_len.
        assert_eq!(dl(&sa4([1, 2, 3, 4]), ALIGN, AF_LINK), Some((None, 16)));
        assert_eq!(dl(&[0; 8], ALIGN, AF_LINK), Some((None, 4)));
        assert_eq!(dl(&sdl(1, "en0")[..10], ALIGN, AF_LINK), None);
        let mut bad = sdl(1, "en0");
        bad[5] = 30;
        assert_eq!(dl(&bad, ALIGN, AF_LINK), None);
    }

    #[test]
    fn bsd_route_addrs_on_link_gateway_yields_interface_target() {
        let none = |_| None;
        // RTM_GET reply for an on-link route: dst, AF_LINK gateway, netmask.
        let mut data = sa4([192, 168, 1, 0]);
        data.extend(sdl(4, "en0"));
        data.extend([7, AF_INET, 0, 0, 255, 255, 255, 0]);
        let a = parse(&data, 0x1 | 0x2 | 0x4).unwrap();
        assert_eq!(a.gateway, None);
        assert_eq!(
            a.target(0, &none),
            Some(RouteTarget::Interface("en0".into()))
        );
        assert_eq!(
            a.destination(false),
            Some(("192.168.1.0".parse().unwrap(), 24))
        );

        // Gateway IP plus RTA_IFP gives GatewayOnInterface.
        let mut data = sa4([0, 0, 0, 0]);
        data.extend(sa4([10, 0, 0, 1]));
        data.extend(sdl(5, "en1"));
        let a = parse(&data, 0x1 | 0x2 | 0x10).unwrap();
        assert_eq!(
            a.target(0, &none),
            Some(RouteTarget::GatewayOnInterface(
                "10.0.0.1".parse().unwrap(),
                "en1".into()
            ))
        );

        // Index-only link and header index are resolved through the callback.
        let mut data = sa4([10, 0, 0, 0]);
        data.extend(sdl(6, ""));
        let a = parse(&data, 0x1 | 0x2).unwrap();
        let resolve = |i: u16| (i == 6).then(|| "utun3".to_string());
        assert_eq!(
            a.target(0, &resolve),
            Some(RouteTarget::Interface("utun3".into()))
        );
        let a = parse(&sa4([10, 0, 0, 0]), 0x1).unwrap();
        assert_eq!(a.target(0, &resolve), None);
        assert_eq!(
            a.target(6, &resolve),
            Some(RouteTarget::Interface("utun3".into()))
        );
    }

    #[test]
    fn bsd_route_addrs_host_route_without_netmask_and_malformed_input() {
        let a = parse(&sa4([10, 1, 2, 3]), 0x1).unwrap();
        assert_eq!(a.destination(false), None);
        assert_eq!(a.destination(true), Some(("10.1.2.3".parse().unwrap(), 32)));
        // Announced sockaddr missing or truncated: fail closed.
        assert_eq!(parse(&[], 0x1), None);
        assert_eq!(parse(&sa4([1, 1, 1, 1]), 0x1 | 0x2), None);
        assert_eq!(parse(&sa4([1, 1, 1, 1])[..10], 0x1), None);
    }

    #[test]
    fn bsd_reply_len_bounds_parsing_by_msglen() {
        use super::bsd_reply_len;
        assert_eq!(bsd_reply_len(100, 200, 92), Some(100));
        assert_eq!(bsd_reply_len(100, 100, 92), Some(100));
        assert_eq!(bsd_reply_len(100, 99, 92), None);
        assert_eq!(bsd_reply_len(0, 99, 92), None);
        assert_eq!(bsd_reply_len(91, 99, 92), None);
    }

    #[test]
    fn bsd_route_addrs_use_four_byte_alignment_after_dl_gateway() {
        // sockaddr_dl "en0" is 11 bytes: ROUNDUP32 pads it to 12, not 16.
        let dl = sdl(4, "en0");
        assert_eq!(dl.len(), 12);
        assert_eq!(dl[0], 11);
        let mut data = sa4([10, 0, 0, 0]);
        data.extend(&dl);
        // Netmask /16 starts at offset 28, immediately after the 12-byte dl.
        assert_eq!(data.len(), 28);
        data.extend([6, AF_INET, 0, 0, 255, 255, 0, 0]);
        let a = parse(&data, 0x1 | 0x2 | 0x4).unwrap();
        assert_eq!(
            a.destination(false),
            Some(("10.0.0.0".parse().unwrap(), 16))
        );
        // A zero sa_len occupies 4 bytes (a /0 netmask).
        let mut data = sa4([0, 0, 0, 0]);
        data.extend([0, 0, 0, 0]);
        let a = parse(&data, 0x1 | 0x4).unwrap();
        assert_eq!(a.destination(false), Some(("0.0.0.0".parse().unwrap(), 0)));
    }
}

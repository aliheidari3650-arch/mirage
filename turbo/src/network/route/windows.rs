use crate::error::RouteError;
use crate::Result;
use ipnet::IpNet;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::sync::{Mutex, OnceLock};
use tracing::{debug, info, warn};

use windows::core::{HRESULT, PCWSTR};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToAlias, ConvertInterfaceLuidToIndex,
    CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable, GetBestRoute2, GetIpForwardTable2,
    GetIpInterfaceEntry, InitializeIpForwardEntry, InitializeIpInterfaceEntry, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN6_ADDR, IN_ADDR, MIB_IPPROTO_NETMGMT, SOCKADDR_INET,
};

use super::{AddOutcome, ExistingRoute, RouteTarget, WindowsRecordedRoute, WindowsRouteEntry};

/// Adds routes and returns only the networks this call created. A route which
/// already exists is left alone and not returned, so the caller never cleans
/// it up. On error, routes created by this call are removed again.
pub fn add_routes(
    networks: &[IpNet],
    target: &RouteTarget,
    interface_name: &str,
) -> Result<Vec<IpNet>> {
    let mut created = Vec::new();
    for network in networks {
        match add_route(network, target, interface_name) {
            Ok(AddOutcome::Created) => created.push(*network),
            Ok(AddOutcome::AlreadyPresent) => {}
            Err(e) => {
                for done in created.iter().rev() {
                    if let Err(del) = delete_route(done, target, interface_name) {
                        warn!("Rollback: failed to delete route {}: {}", done, del);
                    }
                }
                return Err(e);
            }
        }
    }
    Ok(created)
}

/// Deletes a list of routes from the routing table.
/// Attempts every delete and returns the first error, matching `posix.rs`.
pub fn delete_routes(networks: &[IpNet], target: &RouteTarget, interface_name: &str) -> Result<()> {
    let mut first_error = None;
    for network in networks {
        if let Err(e) = delete_route(network, target, interface_name) {
            warn!("Failed to delete route {}: {}", network, e);
            first_error.get_or_insert(e);
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Low metric for VPN routes so they take priority over system defaults.
/// System default routes typically have metric >= 25, so metric 5 ensures
/// our VPN routes win without destroying the originals.
const VPN_ROUTE_METRIC: u32 = 5;

/// Identity of one forwarding entry we created: prefix, interface and
/// next-hop. Windows keys entries by (interface, prefix, next-hop), so the
/// prefix alone cannot identify what we own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RouteKey {
    prefix: IpNet,
    interface_index: u32,
    next_hop: IpAddr,
}

/// Entries created by this process. The caller may have used "auto"
/// (gateway-resolved interface), in which case the name cannot identify the
/// index at delete time, and a delete that cannot identify both interface and
/// next-hop must not run.
fn created_routes() -> &'static Mutex<HashSet<RouteKey>> {
    static CREATED: OnceLock<Mutex<HashSet<RouteKey>>> = OnceLock::new();
    CREATED.get_or_init(|| Mutex::new(HashSet::new()))
}

fn lock_created() -> std::sync::MutexGuard<'static, HashSet<RouteKey>> {
    created_routes()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Debug, PartialEq, Eq)]
enum Recorded {
    None,
    One(RouteKey),
    Ambiguous,
}

/// Picks the recorded entry a delete refers to. The recorded interface index
/// always wins over a name lookup; the name only disambiguates between several
/// recorded entries for the same prefix and next-hop.
fn select_recorded(
    records: &HashSet<RouteKey>,
    prefix: &IpNet,
    next_hop: IpAddr,
    index_by_name: Option<u32>,
) -> Recorded {
    let candidates: Vec<RouteKey> = records
        .iter()
        .filter(|k| k.prefix == *prefix && k.next_hop == next_hop)
        .copied()
        .collect();
    if let Some(idx) = index_by_name {
        if let Some(k) = candidates.iter().find(|k| k.interface_index == idx) {
            return Recorded::One(*k);
        }
    }
    match candidates.as_slice() {
        [] => Recorded::None,
        [one] => Recorded::One(*one),
        _ => Recorded::Ambiguous,
    }
}

/// Effective ranking metric: route metric plus interface metric.
fn effective_metric(route_metric: u32, interface_metric: u32) -> u64 {
    u64::from(route_metric) + u64::from(interface_metric)
}

/// A competing route wins (or ties) when its effective metric is not worse.
fn shadows(ours: u64, other: u64) -> bool {
    other <= ours
}

/// RAII owner of a `MIB_IPFORWARD_TABLE2` allocated by `GetIpForwardTable2`.
struct MibTable(*mut MIB_IPFORWARD_TABLE2);

impl MibTable {
    fn load(
        family: windows::Win32::Networking::WinSock::ADDRESS_FAMILY,
    ) -> windows::core::Result<Self> {
        let mut guard = MibTable(std::ptr::null_mut());
        // Even on failure the guard frees whatever was allocated.
        unsafe { GetIpForwardTable2(family, &mut guard.0)? };
        Ok(guard)
    }

    fn rows(&self) -> &[MIB_IPFORWARD_ROW2] {
        if self.0.is_null() {
            return &[];
        }
        // SAFETY: the table holds `NumEntries` rows laid out contiguously from
        // `Table`. The pointer is derived without an intermediate reference so
        // it keeps provenance over the whole allocation.
        unsafe {
            let len = (*self.0).NumEntries as usize;
            let first = std::ptr::addr_of!((*self.0).Table).cast::<MIB_IPFORWARD_ROW2>();
            std::slice::from_raw_parts(first, len)
        }
    }
}

impl Drop for MibTable {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let _ = unsafe { FreeMibTable(self.0 as *const _) };
        }
    }
}

fn family_of(network: &IpNet) -> windows::Win32::Networking::WinSock::ADDRESS_FAMILY {
    match network {
        IpNet::V4(_) => AF_INET,
        IpNet::V6(_) => AF_INET6,
    }
}

/// Interface metric of `index` for the family of `network`.
fn interface_metric(network: &IpNet, index: u32) -> Result<u32> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family_of(network);
    row.InterfaceIndex = index;
    unsafe { GetIpInterfaceEntry(&mut row) }.map_err(|e| RouteError::PlatformError {
        message: format!("GetIpInterfaceEntry failed for interface {}: {}", index, e),
    })?;
    Ok(row.Metric)
}

/// After a successful create, makes sure no other entry for the same prefix
/// would out-rank ours (effective metric = route + interface metric). Such an
/// entry would silently capture the traffic the route is meant to steer.
fn find_shadowing_route(network: &IpNet, ours: &RouteKey) -> Result<Option<String>> {
    let target_net = network.trunc();
    let our_effective = effective_metric(
        VPN_ROUTE_METRIC,
        interface_metric(network, ours.interface_index)?,
    );
    let table = MibTable::load(family_of(network)).map_err(|e| RouteError::PlatformError {
        message: format!("GetIpForwardTable2 failed: {}", e),
    })?;
    for entry in table.rows() {
        let Some(entry_net) = sockaddr_to_ipnet(&entry.DestinationPrefix) else {
            continue;
        };
        if entry_net.trunc() != target_net {
            continue;
        }
        let entry_next_hop =
            sockaddr_to_ip_with_family(&entry.NextHop, matches!(entry_net, IpNet::V6(_)));
        if entry.InterfaceIndex == ours.interface_index && entry_next_hop == Some(ours.next_hop) {
            continue; // the entry we just created
        }
        // An unreadable interface metric counts as 0: assume the worst.
        let other_effective = effective_metric(
            entry.Metric,
            interface_metric(network, entry.InterfaceIndex).unwrap_or(0),
        );
        if shadows(our_effective, other_effective) {
            return Ok(Some(format!(
                "existing route on interface {} (next hop {:?}, effective metric {}) is not worse than ours (effective metric {})",
                entry.InterfaceIndex, entry_next_hop, other_effective, our_effective
            )));
        }
    }
    Ok(None)
}

fn add_route(network: &IpNet, target: &RouteTarget, interface_name: &str) -> Result<AddOutcome> {
    debug!(
        "Preparing to add route: {} via {:?} on interface '{}'",
        network, target, interface_name
    );

    // [Safety] Don't delete conflicting routes. Use low metric so VPN routes
    // take priority. Original system routes remain intact for automatic recovery.

    let mut route_row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut route_row) };

    fill_ip_prefix(network, &mut route_row);

    let next_hop = super::windows_expected_next_hop(network, target);
    route_row.NextHop = ip_to_sockaddr(next_hop);

    match target {
        RouteTarget::Gateway(gw_ip) => {
            // An explicit interface name must resolve: falling back to the
            // gateway lookup would install the route on the physical NIC.
            if interface_name != "auto" && !interface_name.is_empty() {
                match get_interface_index_by_name(interface_name) {
                    Ok(index) => {
                        debug!("Resolved interface '{}' to index {}", interface_name, index);
                        route_row.InterfaceIndex = index;
                    }
                    Err(e) => {
                        return Err(RouteError::PlatformError {
                            message: format!(
                                "Interface '{}' not found in system: {}",
                                interface_name, e
                            ),
                        }
                        .into());
                    }
                }
            } else {
                let (best, _) = best_route2_for_ip(*gw_ip)?;
                debug!(
                    "Resolved gateway {} to interface index {}",
                    gw_ip, best.InterfaceIndex
                );
                route_row.InterfaceIndex = best.InterfaceIndex;
            }
        }
        RouteTarget::GatewayOnInterface(_, iface_name) => {
            // Resolve the provided interface name to an index
            match get_interface_index_by_name(iface_name) {
                Ok(index) => {
                    debug!("Resolved interface '{}' to index {}", iface_name, index);
                    route_row.InterfaceIndex = index;
                }
                Err(e) => {
                    return Err(RouteError::PlatformError {
                        message: format!("Interface '{}' not found in system: {}", iface_name, e),
                    }
                    .into());
                }
            }
        }
        RouteTarget::Interface(iface_name_override) => {
            let name_to_resolve =
                if !iface_name_override.is_empty() && iface_name_override != "auto" {
                    iface_name_override
                } else {
                    interface_name
                };

            match get_interface_index_by_name(name_to_resolve) {
                Ok(index) => route_row.InterfaceIndex = index,
                Err(e) => {
                    return Err(RouteError::PlatformError {
                        message: format!(
                            "Interface '{}' not found in system: {}",
                            name_to_resolve, e
                        ),
                    }
                    .into());
                }
            }
        }
    }

    route_row.Metric = VPN_ROUTE_METRIC;
    // MIB_IPPROTO_NETMGMT (3) — marks this as a static/management route.
    route_row.Protocol = MIB_IPPROTO_NETMGMT;
    route_row.ValidLifetime = 0xffffffff;
    route_row.PreferredLifetime = 0xffffffff;

    let key = RouteKey {
        prefix: network.trunc(),
        interface_index: route_row.InterfaceIndex,
        next_hop,
    };
    let result = unsafe { CreateIpForwardEntry2(&route_row) };

    if let Err(e) = result {
        if e.code() == HRESULT::from_win32(5010) {
            // 5010 = ERROR_OBJECT_ALREADY_EXISTS
            info!(
                "Route {} already exists on interface {}; leaving it in place and not taking ownership",
                network, route_row.InterfaceIndex
            );
            // Never touch records: an entry recorded by an earlier successful
            // creation is still ours and its owner removes it.
            return Ok(AddOutcome::AlreadyPresent);
        }
        return Err(RouteError::AddFailed {
            destination: network.to_string(),
            message: format!("CreateIpForwardEntry2 failed: {}", e),
        }
        .into());
    }

    // Fail closed when another route for this prefix would still win.
    let shadow = find_shadowing_route(network, &key);
    let failure = match shadow {
        Ok(None) => None,
        Ok(Some(detail)) => Some(detail),
        Err(e) => Some(format!("could not check for shadowing routes: {}", e)),
    };
    if let Some(detail) = failure {
        let cleanup = unsafe { DeleteIpForwardEntry2(&route_row) };
        let cleanup_note = match cleanup {
            Ok(()) => String::new(),
            Err(e) => format!("; failed to remove the route just created: {}", e),
        };
        return Err(RouteError::AddFailed {
            destination: network.to_string(),
            message: format!(
                "route would be shadowed and traffic could leak: {}{}",
                detail, cleanup_note
            ),
        }
        .into());
    }

    lock_created().insert(key);
    info!(
        "Successfully added route {} via {} on interface index {} (Native API)",
        network, next_hop, route_row.InterfaceIndex
    );
    Ok(AddOutcome::Created)
}

fn delete_route(network: &IpNet, target: &RouteTarget, interface_name: &str) -> Result<()> {
    // Prefer the entry recorded when we added the route; its interface index
    // is never replaced by a name lookup. Without a record nothing is deleted.
    let key = network.trunc();
    let next_hop = super::windows_expected_next_hop(&key, target);
    let index_by_name = super::wanted_interface(target, interface_name)
        .and_then(|name| get_interface_index_by_name(name).ok());
    let selected = select_recorded(&lock_created(), &key, next_hop, index_by_name);
    match selected {
        Recorded::Ambiguous => Err(RouteError::PlatformError {
            message: format!(
                "Several recorded routes for {} match; not deleting any to avoid removing a route we do not own",
                key
            ),
        }
        .into()),
        Recorded::One(rk) => {
            // Only the exact entry we created is removed (and its record).
            remove_vpn_routes(
                &key,
                target,
                WindowsRecordedRoute {
                    interface_index: rk.interface_index,
                    next_hop: rk.next_hop,
                },
                rk.interface_index,
            )?;
            lock_created().remove(&rk);
            Ok(())
        }
        Recorded::None => {
            // Only entries recorded by this process are ours; never delete an
            // unrecorded route that merely looks like one of ours.
            warn!(
                "No recorded route for {} (next hop {}); not deleting",
                key, next_hop
            );
            Ok(())
        }
    }
}

/// Scans the routing table and deletes only the route recorded in `recorded`
/// (matched by protocol, metric, interface index, and next-hop). System routes
/// are preserved so networking recovers automatically when VPN stops.
/// Unrecorded routes (for example ones left by a crashed earlier process) are
/// deliberately never deleted.
fn remove_vpn_routes(
    network: &IpNet,
    target: &RouteTarget,
    recorded: WindowsRecordedRoute,
    our_interface_index: u32,
) -> Result<()> {
    let target_net = network.trunc();
    let mut first_error: Option<crate::TurboError> = None;

    let table = MibTable::load(family_of(network)).map_err(|e| RouteError::PlatformError {
        message: format!("GetIpForwardTable2 failed: {}", e),
    })?;
    for entry in table.rows() {
        let Some(entry_net) = sockaddr_to_ipnet(&entry.DestinationPrefix) else {
            continue;
        };
        if entry_net.trunc() != target_net {
            continue;
        }
        let Some(entry_next_hop) =
            sockaddr_to_ip_with_family(&entry.NextHop, matches!(entry_net, IpNet::V6(_)))
        else {
            debug!("Skipping route {} with unreadable next hop", entry_net);
            continue;
        };
        // Only delete routes carrying our VPN metric, on our known
        // interface, and matching our recorded/target next-hop.
        // The live row must also carry our protocol, so a route someone else
        // recreated with an identical key is left alone.
        let is_our_route = entry.Protocol == MIB_IPPROTO_NETMGMT
            && super::windows_route_entry_matches(
                &target_net,
                target,
                Some(recorded),
                Some(our_interface_index),
                VPN_ROUTE_METRIC,
                WindowsRouteEntry {
                    metric: entry.Metric,
                    interface_index: entry.InterfaceIndex,
                    next_hop: entry_next_hop,
                },
            );

        if is_our_route {
            debug!(
                "Removing VPN route: {} via {} on interface {} (metric={})",
                entry_net, entry_next_hop, entry.InterfaceIndex, entry.Metric
            );
            if let Err(e) = unsafe { DeleteIpForwardEntry2(entry) } {
                warn!("Failed to delete VPN route {}: {}", entry_net, e);
                first_error.get_or_insert_with(|| {
                    RouteError::PlatformError {
                        message: format!("DeleteIpForwardEntry2 failed for {}: {}", entry_net, e),
                    }
                    .into()
                });
            }
        } else {
            debug!(
                "Preserving system route: {} via {} on interface {} (metric={})",
                entry_net, entry_next_hop, entry.InterfaceIndex, entry.Metric
            );
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Checks that a route which `add_routes` reported as already present sends
/// traffic where `target` would. Fails closed when it does not, or when the
/// table cannot be read.
pub fn verify_existing_route(
    network: &IpNet,
    target: &RouteTarget,
    interface_name: &str,
) -> Result<()> {
    super::verify_existing_with(network, target, interface_name, existing_routes(network))
}

/// Lists forwarding-table entries whose destination prefix is exactly `network`.
///
/// Windows ranks routes by route metric plus interface metric, so the raw
/// `Metric` of an entry does not say which one carries traffic. Every entry is
/// therefore reported with the same `priority` (0): the shared verdict then
/// requires EVERY entry for the exact prefix to match the requested gateway and
/// interface, whichever one Windows would actually pick.
fn existing_routes(network: &IpNet) -> Result<Vec<ExistingRoute>> {
    let table = MibTable::load(family_of(network)).map_err(|e| RouteError::PlatformError {
        message: format!("GetIpForwardTable2 failed: {}", e),
    })?;
    let target_net = network.trunc();
    let mut found = Vec::new();
    for entry in table.rows() {
        let Some(entry_net) = sockaddr_to_ipnet(&entry.DestinationPrefix) else {
            continue;
        };
        if entry_net.trunc() != target_net {
            continue;
        }
        let Some(next_hop) =
            sockaddr_to_ip_with_family(&entry.NextHop, matches!(entry_net, IpNet::V6(_)))
        else {
            return Err(RouteError::PlatformError {
                message: format!("route {} has an unreadable next hop", entry_net),
            }
            .into());
        };
        found.push(ExistingRoute {
            gateway: (!next_hop.is_unspecified()).then_some(next_hop),
            interface: get_interface_alias_by_luid(&entry.InterfaceLuid).ok(),
            priority: 0,
        });
    }
    Ok(found)
}

pub fn get_gateway_for(target: IpAddr) -> Result<RouteTarget> {
    let (best_route, _) = best_route2_for_ip(target)?;
    let next_hop =
        sockaddr_to_ip_with_family(&best_route.NextHop, target.is_ipv6()).ok_or_else(|| {
            RouteError::PlatformError {
                message: format!("best route for {} has an unreadable next hop", target),
            }
        })?;

    if next_hop.is_unspecified() {
        let alias = get_interface_alias_by_luid(&best_route.InterfaceLuid)
            .unwrap_or_else(|_| "auto".to_string());
        return Ok(RouteTarget::Interface(alias));
    }

    // Try to resolve interface alias for better precision
    if let Ok(alias) = get_interface_alias_by_luid(&best_route.InterfaceLuid) {
        return Ok(RouteTarget::GatewayOnInterface(next_hop, alias));
    }

    Ok(RouteTarget::Gateway(next_hop))
}

/// Returns the default gateway reached by probing an address of the given
/// family (V4: `1.1.1.1`, V6: `2606:4700:4700::1111`).
pub fn get_default_gateway_for(family: IpAddr) -> Result<IpAddr> {
    match get_gateway_for(family)? {
        RouteTarget::Gateway(ip) | RouteTarget::GatewayOnInterface(ip, _) => Ok(ip),
        RouteTarget::Interface(_) => Err(RouteError::PlatformError {
            message: "Failed to detect default gateway".to_string(),
        }
        .into()),
    }
}

pub fn get_default_gateway() -> Result<IpAddr> {
    get_default_gateway_for("1.1.1.1".parse().unwrap())
}

/// Returns true only when Windows reports that the IPv6 address family is not
/// supported. Other route-add failures must remain fatal to avoid a leak.
pub fn ipv6_is_disabled() -> bool {
    match MibTable::load(AF_INET6) {
        Ok(_) => false,
        Err(e) => super::ipv6_disabled_hresult_matches(
            e.code(),
            HRESULT::from_win32(50),
            HRESULT::from_win32(10047),
        ),
    }
}

// --- Helper functions ---

fn fill_ip_prefix(network: &IpNet, row: &mut MIB_IPFORWARD_ROW2) {
    let prefix_len = network.prefix_len();
    row.DestinationPrefix.PrefixLength = prefix_len;
    row.DestinationPrefix.Prefix = ip_to_sockaddr(network.network());
}

fn ip_to_sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut sockaddr = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(v4) => {
            sockaddr.Ipv4.sin_family = AF_INET;
            sockaddr.Ipv4.sin_addr = IN_ADDR {
                S_un: windows::Win32::Networking::WinSock::IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(v4.octets()),
                },
            };
        }
        IpAddr::V6(v6) => {
            sockaddr.Ipv6.sin6_family = AF_INET6;
            sockaddr.Ipv6.sin6_addr = IN6_ADDR {
                u: windows::Win32::Networking::WinSock::IN6_ADDR_0 { Byte: v6.octets() },
            };
        }
    }
    sockaddr
}

fn sockaddr_to_ip(sockaddr: &SOCKADDR_INET) -> Option<IpAddr> {
    unsafe {
        match sockaddr.si_family {
            AF_INET => {
                let bytes = sockaddr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                Some(IpAddr::V4(Ipv4Addr::from(bytes)))
            }
            AF_INET6 => {
                let bytes = sockaddr.Ipv6.sin6_addr.u.Byte;
                Some(IpAddr::V6(Ipv6Addr::from(bytes)))
            }
            _ => None,
        }
    }
}

/// Like [`sockaddr_to_ip`], but treats `AF_UNSPEC` (0) as an unspecified
/// on-link next hop (`0.0.0.0` or `::`) matching `prefer_v6`.
fn sockaddr_to_ip_with_family(sockaddr: &SOCKADDR_INET, prefer_v6: bool) -> Option<IpAddr> {
    unsafe {
        if sockaddr.si_family == windows::Win32::Networking::WinSock::AF_UNSPEC {
            return Some(if prefer_v6 {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            });
        }
    }
    sockaddr_to_ip(sockaddr)
}

fn sockaddr_to_ipnet(
    prefix: &windows::Win32::NetworkManagement::IpHelper::IP_ADDRESS_PREFIX,
) -> Option<IpNet> {
    let ip = sockaddr_to_ip(&prefix.Prefix)?;
    IpNet::new(ip, prefix.PrefixLength).ok()
}

/// Calls `GetBestRoute2` for the given IP and returns (route_row, source_addr).
/// Shared by `get_gateway_for`, `add_route`, and `resolve_source_ip`.
fn best_route2_for_ip(target: IpAddr) -> Result<(MIB_IPFORWARD_ROW2, SOCKADDR_INET)> {
    let dest_addr = ip_to_sockaddr(target);
    let mut best_route = MIB_IPFORWARD_ROW2::default();
    let mut best_src_addr = SOCKADDR_INET::default();

    let result = unsafe {
        GetBestRoute2(
            None,
            0,
            None,
            &dest_addr as *const _,
            0,
            &mut best_route,
            &mut best_src_addr,
        )
    };

    if let Err(e) = result {
        return Err(RouteError::PlatformError {
            message: format!("GetBestRoute2 failed for {}: {:?}", target, e),
        }
        .into());
    }
    Ok((best_route, best_src_addr))
}

/// Returns the local source IP address used to reach `target`.
/// Used by socket_protect to bind sockets to the physical interface.
pub fn resolve_source_ip(target: IpAddr) -> Result<IpAddr> {
    let (_, src_addr) = best_route2_for_ip(target)?;
    sockaddr_to_ip(&src_addr).ok_or_else(|| {
        RouteError::PlatformError {
            message: format!("GetBestRoute2 returned no source address for {}", target),
        }
        .into()
    })
}

fn get_interface_index_by_name(name: &str) -> Result<u32> {
    if name == "auto" {
        return Err(RouteError::PlatformError {
            message: "Cannot resolve 'auto' to index directly".into(),
        }
        .into());
    }

    let wide_name: Vec<u16> = OsStr::new(name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut luid = NET_LUID_LH::default();

    let result = unsafe { ConvertInterfaceAliasToLuid(PCWSTR(wide_name.as_ptr()), &mut luid) };
    if let Err(e) = result {
        return Err(RouteError::PlatformError {
            message: format!("Interface '{}' not found: {}", name, e),
        }
        .into());
    }

    let mut index = 0u32;
    let result = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
    if let Err(e) = result {
        return Err(RouteError::PlatformError {
            message: format!("LUID conversion failed for {}: {}", name, e),
        }
        .into());
    }

    Ok(index)
}

fn get_interface_alias_by_luid(luid: &NET_LUID_LH) -> Result<String> {
    const NDIS_IF_MAX_STRING_SIZE: usize = 256;
    let mut buffer = [0u16; NDIS_IF_MAX_STRING_SIZE + 1];
    let result = unsafe { ConvertInterfaceLuidToAlias(luid, &mut buffer) };
    if let Err(e) = result {
        return Err(RouteError::PlatformError {
            message: format!("Failed to convert LUID: {}", e),
        }
        .into());
    }
    let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    Ok(String::from_utf16_lossy(&buffer[..len]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn key(prefix: &str, idx: u32, nh: &str) -> RouteKey {
        RouteKey {
            prefix: net(prefix),
            interface_index: idx,
            next_hop: nh.parse().unwrap(),
        }
    }

    #[test]
    fn sockaddr_round_trips_and_rejects_unknown_family() {
        for ip in ["10.1.2.3", "2001:db8::7"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(sockaddr_to_ip(&ip_to_sockaddr(ip)), Some(ip));
        }
        assert_eq!(sockaddr_to_ip(&SOCKADDR_INET::default()), None);
    }

    #[test]
    fn sockaddr_to_ipnet_skips_malformed_rows() {
        use windows::Win32::NetworkManagement::IpHelper::IP_ADDRESS_PREFIX;
        let mut p = IP_ADDRESS_PREFIX::default();
        assert_eq!(sockaddr_to_ipnet(&p), None);
        p.Prefix = ip_to_sockaddr("10.0.0.0".parse().unwrap());
        p.PrefixLength = 8;
        assert_eq!(sockaddr_to_ipnet(&p), Some(net("10.0.0.0/8")));
        p.PrefixLength = 33;
        assert_eq!(sockaddr_to_ipnet(&p), None);
    }

    #[test]
    fn shadow_comparison_uses_route_plus_interface_metric() {
        let ours = effective_metric(5, 25);
        assert!(shadows(ours, effective_metric(0, 25)));
        assert!(shadows(ours, effective_metric(5, 25)));
        assert!(!shadows(ours, effective_metric(6, 25)));
        assert_eq!(
            effective_metric(u32::MAX, u32::MAX),
            2 * u64::from(u32::MAX)
        );
    }

    #[test]
    fn recorded_index_wins_over_name_lookup() {
        let mut set = HashSet::new();
        set.insert(key("0.0.0.0/1", 12, "10.8.0.1"));
        let nh = "10.8.0.1".parse().unwrap();
        // Stale name index 99 does not override recorded index 12.
        assert_eq!(
            select_recorded(&set, &net("0.0.0.0/1"), nh, Some(99)),
            Recorded::One(key("0.0.0.0/1", 12, "10.8.0.1"))
        );
        assert_eq!(
            select_recorded(&set, &net("128.0.0.0/1"), nh, None),
            Recorded::None
        );
        assert_eq!(
            select_recorded(&set, &net("0.0.0.0/1"), "10.8.0.2".parse().unwrap(), None),
            Recorded::None
        );
    }

    #[test]
    fn same_prefix_on_two_interfaces_is_tracked_separately() {
        let mut set = HashSet::new();
        set.insert(key("192.0.2.1/32", 3, "192.168.1.1"));
        set.insert(key("192.0.2.1/32", 12, "192.168.1.1"));
        let p = net("192.0.2.1/32");
        let nh = "192.168.1.1".parse().unwrap();
        assert_eq!(select_recorded(&set, &p, nh, None), Recorded::Ambiguous);
        assert_eq!(
            select_recorded(&set, &p, nh, Some(12)),
            Recorded::One(key("192.0.2.1/32", 12, "192.168.1.1"))
        );
        // Removing one exact entry leaves the other.
        set.remove(&key("192.0.2.1/32", 12, "192.168.1.1"));
        assert_eq!(
            select_recorded(&set, &p, nh, None),
            Recorded::One(key("192.0.2.1/32", 3, "192.168.1.1"))
        );
    }
}

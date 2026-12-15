use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq)]
pub enum RouteTarget {
    Gateway(IpAddr),
    Interface(String),
    GatewayOnInterface(IpAddr, String),
}

#[cfg(all(unix, not(any(target_os = "ios", target_os = "android"))))]
mod posix;
#[cfg(all(unix, not(any(target_os = "ios", target_os = "android"))))]
pub use posix::{
    add_routes, delete_routes, get_default_gateway, get_default_gateway_for, get_gateway_for,
    ipv6_is_disabled,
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
    ipv6_is_disabled, resolve_source_ip,
};

// iOS: routes are managed by NEPacketTunnelNetworkSettings
#[cfg(target_os = "ios")]
pub fn add_routes(
    _networks: &[ipnet::IpNet],
    _target: &RouteTarget,
    _iface: &str,
) -> crate::Result<()> {
    Ok(())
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
    Err(crate::MirageError::system(
        "get_default_gateway not supported on iOS",
    ))
}
#[cfg(target_os = "ios")]
pub fn get_gateway_for(_target: IpAddr) -> crate::Result<RouteTarget> {
    Err(crate::MirageError::system(
        "get_gateway_for not supported on iOS",
    ))
}
#[cfg(target_os = "ios")]
pub fn get_default_gateway_for(_family: IpAddr) -> crate::Result<IpAddr> {
    Err(crate::MirageError::system(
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
) -> crate::Result<()> {
    Ok(())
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
    Err(crate::MirageError::system(
        "get_default_gateway not supported on Android",
    ))
}
#[cfg(target_os = "android")]
pub fn get_gateway_for(_target: IpAddr) -> crate::Result<RouteTarget> {
    Err(crate::MirageError::system(
        "get_gateway_for not supported on Android",
    ))
}
#[cfg(target_os = "android")]
pub fn get_default_gateway_for(_family: IpAddr) -> crate::Result<IpAddr> {
    Err(crate::MirageError::system(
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
        // and multiplicity.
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
            } else {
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

/// A guard that cleans up an exclusion route when dropped.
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
    use super::{ClientRoutePlan, IpFamily};
    use ipnet::IpNet;

    fn net(value: &str) -> IpNet {
        value.parse().unwrap()
    }

    fn nets(values: &[&str]) -> Vec<IpNet> {
        values.iter().map(|value| net(value)).collect()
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
}

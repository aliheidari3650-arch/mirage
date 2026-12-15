use crate::error::RouteError;
use crate::Result;
use ipnet::IpNet;
use std::net::IpAddr;
use tracing::{debug, info, warn};

use super::{AddOutcome, RouteTarget};

/// Adds routes without replacing existing ones and returns only the networks
/// this call created. A pre-existing identical route is left alone and is not
/// returned, so the caller never cleans it up. On error, routes created by
/// this call are removed again.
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

fn add_route(network: &IpNet, target: &RouteTarget, interface_name: &str) -> Result<AddOutcome> {
    debug!(
        "Adding route: {} via {:?} dev {}",
        network, target, interface_name
    );

    let outcome = platform_add(network, target, interface_name)?;

    if outcome == AddOutcome::Created {
        info!(
            "Successfully added route {} dev {}",
            network, interface_name
        );
    }
    Ok(outcome)
}

#[cfg(target_os = "linux")]
fn platform_add(network: &IpNet, target: &RouteTarget, interface_name: &str) -> Result<AddOutcome> {
    super::netlink_socket::route_add(network, target, interface_name)
}

// Native routing socket (no external process is forked).
#[cfg(target_os = "macos")]
fn platform_add(network: &IpNet, target: &RouteTarget, interface_name: &str) -> Result<AddOutcome> {
    super::route_socket::route_add(network, target, interface_name)
}

// Other unix targets have no native backend and the old code installed
// nothing there. Fail closed rather than let the tunnel run unrouted.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_add(
    network: &IpNet,
    _target: &RouteTarget,
    _interface_name: &str,
) -> Result<AddOutcome> {
    Err(RouteError::PlatformError {
        message: format!("no route backend for this OS; cannot add {network}"),
    }
    .into())
}

fn delete_route(network: &IpNet, target: &RouteTarget, interface_name: &str) -> Result<()> {
    debug!("Deleting route: {} via {:?}", network, target);
    platform_delete(network, target, interface_name)
}

#[cfg(target_os = "linux")]
fn platform_delete(network: &IpNet, target: &RouteTarget, interface_name: &str) -> Result<()> {
    super::netlink_socket::route_delete(network, target, interface_name)
}

#[cfg(target_os = "macos")]
fn platform_delete(network: &IpNet, target: &RouteTarget, interface_name: &str) -> Result<()> {
    super::route_socket::route_delete(network, target, interface_name)
}

// Nothing was ever installed on other targets (platform_add fails closed), so
// there is nothing to delete.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_delete(_network: &IpNet, _target: &RouteTarget, _interface_name: &str) -> Result<()> {
    Ok(())
}

/// Checks that a route which `add_routes` reported as already present sends
/// traffic where `target` would. Fails closed when it does not, or when the
/// existing route cannot be read back.
pub fn verify_existing_route(
    network: &IpNet,
    target: &RouteTarget,
    interface_name: &str,
) -> Result<()> {
    let existing = platform_existing_routes(network, target);
    super::verify_existing_with(network, target, interface_name, existing)
}

#[cfg(target_os = "linux")]
fn platform_existing_routes(
    network: &IpNet,
    _target: &RouteTarget,
) -> Result<Vec<super::ExistingRoute>> {
    super::netlink_socket::existing_routes(network)
}

#[cfg(target_os = "macos")]
fn platform_existing_routes(
    network: &IpNet,
    target: &RouteTarget,
) -> Result<Vec<super::ExistingRoute>> {
    super::route_socket::existing_routes(network, target)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_existing_routes(
    _network: &IpNet,
    _target: &RouteTarget,
) -> Result<Vec<super::ExistingRoute>> {
    Err(RouteError::PlatformError {
        message: "no route lookup on this platform".into(),
    }
    .into())
}

pub fn get_gateway_for(target: IpAddr) -> Result<RouteTarget> {
    platform_route_get(target)
}

#[cfg(target_os = "linux")]
fn platform_route_get(target: IpAddr) -> Result<RouteTarget> {
    super::netlink_socket::route_get(target)
}

#[cfg(target_os = "macos")]
fn platform_route_get(target: IpAddr) -> Result<RouteTarget> {
    super::route_socket::route_get(target)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_route_get(_target: IpAddr) -> Result<RouteTarget> {
    Err(RouteError::PlatformError {
        message: "Failed to determine gateway".into(),
    }
    .into())
}

/// Returns the default gateway reached by probing an address of the given
/// family. Use a V6 probe (e.g. `2606:4700:4700::1111`) for IPv6-primary
/// tunnels; the old `get_default_gateway` keeps probing V4.
pub fn get_default_gateway_for(family: IpAddr) -> Result<IpAddr> {
    match get_gateway_for(family)? {
        RouteTarget::Gateway(gw) | RouteTarget::GatewayOnInterface(gw, _) => Ok(gw),
        RouteTarget::Interface(_) => Err(RouteError::PlatformError {
            message: "Default gateway is not an IP".into(),
        }
        .into()),
    }
}

pub fn get_default_gateway() -> Result<IpAddr> {
    get_default_gateway_for("8.8.8.8".parse().unwrap())
}

/// Returns true only when the operating system has no usable IPv6 stack.
/// Called after an IPv6 route-add failure; other routing failures remain fatal.
pub fn ipv6_is_disabled() -> bool {
    platform_ipv6_is_disabled()
}

/// Linux: IPv6 counts as disabled only when the kernel has no IPv6 socket
/// support, or a route dump shows no IPv6 route on any non-loopback interface.
/// `disable_ipv6` sysctls and a missing /proc are deliberately not trusted: a
/// physical interface can still carry IPv6 (and leak) while `conf/all` says 1.
/// Any doubt (dump failure) means "not disabled", so route failures stay fatal.
#[cfg(target_os = "linux")]
fn platform_ipv6_is_disabled() -> bool {
    let socket = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if socket >= 0 {
        unsafe { libc::close(socket) };
        return matches!(
            super::netlink_socket::ipv6_has_non_loopback_routes(),
            Ok(false)
        );
    }
    matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EAFNOSUPPORT) | Some(libc::EPROTONOSUPPORT)
    )
}

#[cfg(target_os = "macos")]
fn platform_ipv6_is_disabled() -> bool {
    let socket = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
    if socket >= 0 {
        // macOS has no SOCK_CLOEXEC; the probe socket is closed immediately.
        unsafe { libc::close(socket) };
        return false;
    }
    matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EAFNOSUPPORT) | Some(libc::EPROTONOSUPPORT)
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_ipv6_is_disabled() -> bool {
    false
}

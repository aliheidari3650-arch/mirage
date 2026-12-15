use crate::error::RouteError;
use crate::Result;
use ipnet::IpNet;
use std::net::IpAddr;
use tracing::{debug, info};

use super::RouteTarget;

/// Adds a list of routes to the routing table.
pub fn add_routes(networks: &[IpNet], target: &RouteTarget, interface_name: &str) -> Result<()> {
    for network in networks {
        add_route(network, target, interface_name)?;
    }
    Ok(())
}

/// Deletes a list of routes from the routing table.
pub fn delete_routes(networks: &[IpNet], target: &RouteTarget, interface_name: &str) -> Result<()> {
    for network in networks {
        delete_route(network, target, interface_name)?;
    }
    Ok(())
}

fn add_route(network: &IpNet, target: &RouteTarget, interface_name: &str) -> Result<()> {
    debug!(
        "Adding route: {} via {:?} dev {}",
        network, target, interface_name
    );

    #[cfg(target_os = "linux")]
    {
        super::netlink_socket::route_add(network, target, interface_name)?;
    }

    #[cfg(target_os = "macos")]
    {
        // 使用原生 routing socket (无需 fork 外部进程)
        super::route_socket::route_add(network, target, interface_name)?;
    }

    info!(
        "Successfully added route {} dev {}",
        network, interface_name
    );
    Ok(())
}

fn delete_route(network: &IpNet, target: &RouteTarget, interface_name: &str) -> Result<()> {
    delete_route_impl(network, target, interface_name)
}

fn delete_route_impl(network: &IpNet, target: &RouteTarget, _interface_name: &str) -> Result<()> {
    debug!("Deleting route: {} via {:?}", network, target);

    #[cfg(target_os = "linux")]
    {
        let _ = super::netlink_socket::route_delete(network);
    }

    #[cfg(target_os = "macos")]
    {
        let _ = super::route_socket::route_delete(network);
    }

    Ok(())
}

pub fn get_gateway_for(target: IpAddr) -> Result<RouteTarget> {
    get_gateway_by_exec(target)
}

/// Returns the default gateway reached by probing an address of the given
/// family. Use a V6 probe (e.g. `2606:4700:4700::1111`) for IPv6-primary
/// tunnels; the old `get_default_gateway` keeps probing V4.
pub fn get_default_gateway_for(family: IpAddr) -> Result<IpAddr> {
    match get_gateway_for(family)? {
        RouteTarget::Gateway(gw) => Ok(gw),
        _ => Err(RouteError::PlatformError {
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
    #[cfg(target_os = "linux")]
    {
        if std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6")
            .is_ok_and(|value| value.trim() == "1")
        {
            return true;
        }
        return !std::path::Path::new("/proc/sys/net/ipv6").exists();
    }

    #[cfg(target_os = "macos")]
    {
        let socket = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
        if socket >= 0 {
            unsafe { libc::close(socket) };
            return false;
        }
        return matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EAFNOSUPPORT) | Some(libc::EPROTONOSUPPORT)
        );
    }

    #[allow(unreachable_code)]
    false
}

fn get_gateway_by_exec(target: IpAddr) -> Result<RouteTarget> {
    #[cfg(target_os = "linux")]
    {
        return super::netlink_socket::route_get(target);
    }

    #[cfg(target_os = "macos")]
    {
        return super::route_socket::route_get(target);
    }

    #[allow(unreachable_code)]
    Err(RouteError::PlatformError {
        message: "Failed to determine gateway".into(),
    }
    .into())
}

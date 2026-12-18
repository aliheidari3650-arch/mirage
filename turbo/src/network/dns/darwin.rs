use crate::error::DnsError;
use crate::utils::command::run_command;
use crate::Result;
use dashmap::DashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::LazyLock;

const NETWORK_SETUP_COMMAND: &str = "/usr/sbin/networksetup";
const DNS_GET_ARG: &str = "-getdnsservers";
const DNS_SET_ARG: &str = "-setdnsservers";
const SERVICES_GET_ARG: &str = "-listallnetworkservices";

static SERVICE_DNS_SERVERS: LazyLock<DashMap<String, Vec<IpAddr>>> = LazyLock::new(DashMap::new);

/// Gets the names of all enabled network services on the endpoint.
///
/// Filters out blank lines and disabled services prefixed with `*` (e.g.
/// `*Bluetooth PAN`), which `networksetup -getdnsservers` / `-setdnsservers`
/// reject.
fn get_service_names() -> Result<Vec<String>> {
    // networksetup -listallnetworkservices
    let output = run_command(NETWORK_SETUP_COMMAND, [SERVICES_GET_ARG])
        .map_err(|e| DnsError::PlatformError {
            message: format!("failed to execute command: {e}"),
        })?
        .wait_with_output()
        .map_err(|e| DnsError::PlatformError {
            message: format!("failed to wait for command: {e}"),
        })?;

    if !output.status.success() {
        return Err(DnsError::PlatformError {
            message: format!(
                "failed to get network services: {}",
                String::from_utf8_lossy(&output.stdout)
            ),
        }
        .into());
    }

    let output_str = String::from_utf8_lossy(&output.stdout);
    let service_names = output_str
        .lines()
        .skip(1) // the first line is "An asterisk (*) denotes that a network service is disabled."
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('*'))
        .map(ToOwned::to_owned)
        .collect();

    Ok(service_names)
}

/// Adds a list of DNS servers to all enabled network services on the endpoint.
///
/// Rolls back any services already updated if a subsequent service fails.
pub fn add_dns_servers(dns_servers: &[IpAddr], _interface_name: &str) -> Result<()> {
    let service_names = get_service_names()?;
    let dns_servers_args = dns_servers
        .iter()
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>();

    for service_name in service_names {
        // networksetup -getdnsservers <service_name>
        let get_args = [DNS_GET_ARG, &service_name];
        let get_output = match run_command(NETWORK_SETUP_COMMAND, get_args).and_then(|c| {
            c.wait_with_output().map_err(|e| {
                DnsError::PlatformError {
                    message: format!("failed to wait for command: {e}"),
                }
                .into()
            })
        }) {
            Ok(out) => out,
            Err(e) => {
                let _ = delete_dns_servers();
                return Err(e);
            }
        };

        if !get_output.status.success() {
            let _ = delete_dns_servers();
            return Err(DnsError::ConfigurationFailed.into());
        }

        let original_dns_servers = match String::from_utf8(get_output.stdout) {
            Ok(text) => text
                .lines()
                .filter_map(|dns_str| IpAddr::from_str(dns_str.trim()).ok())
                .collect(),
            Err(e) => {
                let _ = delete_dns_servers();
                return Err(DnsError::PlatformError {
                    message: format!("Failed to parse DNS servers output: {e}"),
                }
                .into());
            }
        };

        // Only record the original servers if we haven't already saved them
        // (avoids overwriting the pre-VPN state on repeated calls).
        SERVICE_DNS_SERVERS
            .entry(service_name.clone())
            .or_insert(original_dns_servers);

        // networksetup -setdnsservers <service_name> <dns_servers...>
        let set_args = [DNS_SET_ARG, &service_name].into_iter().chain(
            dns_servers_args
                .iter()
                .map(|addr_string| addr_string.as_str()),
        );

        let set_output = match run_command(NETWORK_SETUP_COMMAND, set_args).and_then(|c| {
            c.wait_with_output().map_err(|e| {
                DnsError::PlatformError {
                    message: format!("failed to wait for command: {e}"),
                }
                .into()
            })
        }) {
            Ok(out) => out,
            Err(e) => {
                let _ = delete_dns_servers();
                return Err(e);
            }
        };

        if !set_output.status.success() {
            let _ = delete_dns_servers();
            return Err(DnsError::ConfigurationFailed.into());
        }
    }

    flush_macos_dns_cache();
    Ok(())
}

/// Flushes the macOS DNS resolver cache so stale pre-VPN or VPN-only records
/// are evicted immediately on connect/disconnect.
fn flush_macos_dns_cache() {
    let _ = run_command("/usr/bin/dscacheutil", ["-flushcache"]).and_then(|c| {
        c.wait_with_output().map_err(|e| {
            DnsError::PlatformError {
                message: format!("dscacheutil failed: {e}"),
            }
            .into()
        })
    });
    let _ = run_command("/usr/bin/killall", ["-HUP", "mDNSResponder"]).and_then(|c| {
        c.wait_with_output().map_err(|e| {
            DnsError::PlatformError {
                message: format!("killall mDNSResponder failed: {e}"),
            }
            .into()
        })
    });
}

/// Restores original DNS servers for every modified network service and drains
/// the saved map. Continues restoring remaining services even if one fails.
pub fn delete_dns_servers() -> Result<()> {
    let entries: Vec<(String, Vec<IpAddr>)> = SERVICE_DNS_SERVERS
        .iter()
        .map(|entry| (entry.key().clone(), entry.value().clone()))
        .collect();
    SERVICE_DNS_SERVERS.clear();

    let mut first_error: Option<crate::TurboError> = None;

    for (service_name, original_dns_servers) in entries {
        // If the original DNS servers are empty (set by DHCP, ...), pass "Empty"
        let dns_servers_args = if original_dns_servers.is_empty() {
            vec!["Empty".to_owned()]
        } else {
            original_dns_servers
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
        };

        // networksetup -setdnsservers <service_name> <original_dns_servers...>
        let set_args = [DNS_SET_ARG, &service_name].into_iter().chain(
            dns_servers_args
                .iter()
                .map(|addr_string| addr_string.as_str()),
        );

        let set_res = run_command(NETWORK_SETUP_COMMAND, set_args).and_then(|c| {
            c.wait_with_output().map_err(|e| {
                DnsError::PlatformError {
                    message: format!("failed to wait for command: {e}"),
                }
                .into()
            })
        });

        match set_res {
            Ok(output) if output.status.success() => {}
            Ok(_) => {
                tracing::warn!(
                    "Failed to restore DNS servers for macOS service '{}'",
                    service_name
                );
                if first_error.is_none() {
                    first_error = Some(DnsError::RestoreFailed.into());
                }
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to run networksetup restore for '{}': {}",
                    service_name,
                    e
                );
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
        }
    }

    flush_macos_dns_cache();

    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

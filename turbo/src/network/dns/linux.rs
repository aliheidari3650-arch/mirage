use crate::error::DnsError;
use crate::utils::command::run_command;
use crate::Result;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;

const RESOLVCONF_PATHS: &[&str] = &[
    "/usr/sbin/resolvconf",
    "/sbin/resolvconf",
    "/usr/bin/resolvconf",
];
const RESOLVECTL_PATHS: &[&str] = &["/usr/bin/resolvectl", "/bin/resolvectl"];

#[derive(Clone, Copy, Debug)]
enum LinuxDnsBackend {
    Resolvconf,
    Resolvectl,
}

/// Tracks the last configured DNS backend and interface name so
/// `delete_dns_servers()` can explicitly revert `resolvectl` / `resolvconf`.
static ACTIVE_LINUX_DNS: Mutex<Option<(LinuxDnsBackend, String)>> = Mutex::new(None);

/// Validates an interface name before passing it as a CLI argument to
/// `resolvconf` / `resolvectl` (prevents option injection via leading `-`).
fn validate_interface_name(interface_name: &str) -> Result<()> {
    if interface_name.is_empty()
        || interface_name.len() > 15
        || interface_name.starts_with('-')
        || !interface_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
    {
        return Err(DnsError::PlatformError {
            message: format!("invalid interface name for DNS configuration: {interface_name:?}"),
        }
        .into());
    }
    Ok(())
}

/// Resolves the first existing absolute system binary path from `candidates`.
fn find_system_binary(candidates: &[&str], name: &str) -> Result<&'static str> {
    // Pick the first static path that exists on disk; never search untrusted PATH entries.
    for path in candidates {
        if Path::new(path).is_file() {
            // SAFETY-equivalent: `candidates` elements are `'static` literals at all call sites.
            return Ok(match *path {
                "/usr/sbin/resolvconf" => "/usr/sbin/resolvconf",
                "/sbin/resolvconf" => "/sbin/resolvconf",
                "/usr/bin/resolvconf" => "/usr/bin/resolvconf",
                "/usr/bin/resolvectl" => "/usr/bin/resolvectl",
                "/bin/resolvectl" => "/bin/resolvectl",
                _ => unreachable!(),
            });
        }
    }
    Err(DnsError::PlatformError {
        message: format!("system binary '{name}' not found in standard system directories"),
    }
    .into())
}

/// Adds a list of DNS servers to the given interface.
///
/// Fails closed if neither `resolvectl` nor `resolvconf` succeeds so the
/// client never silently leaks DNS queries to the local network.
pub fn add_dns_servers(dns_servers: &[IpAddr], interface_name: &str) -> Result<()> {
    validate_interface_name(interface_name)?;

    // Attempt 1: Try `resolvectl` (systemd-resolved — supports `~.` catch-all routing domain)
    match add_dns_via_resolvectl(dns_servers, interface_name) {
        Ok(()) => {
            *ACTIVE_LINUX_DNS.lock().unwrap_or_else(|e| e.into_inner()) =
                Some((LinuxDnsBackend::Resolvectl, interface_name.to_string()));
            Ok(())
        }
        Err(resolvectl_err) => {
            tracing::warn!("Failed to configure DNS via resolvectl: {}", resolvectl_err);

            // Attempt 2: Try `resolvconf` (Debian/Ubuntu/openresolv legacy)
            match add_dns_via_resolvconf(dns_servers, interface_name) {
                Ok(()) => {
                    *ACTIVE_LINUX_DNS.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some((LinuxDnsBackend::Resolvconf, interface_name.to_string()));
                    Ok(())
                }
                Err(resolvconf_err) => {
                    tracing::error!(
                        "Could not configure DNS via resolvectl ({}) or resolvconf ({})",
                        resolvectl_err,
                        resolvconf_err
                    );
                    Err(DnsError::PlatformError {
                        message: format!(
                            "failed to configure DNS (resolvectl: {resolvectl_err}; resolvconf: {resolvconf_err})"
                        ),
                    }
                    .into())
                }
            }
        }
    }
}

fn run_resolvconf_with_args(
    bin: &str,
    args: &[&str],
    input: &str,
) -> std::result::Result<(), String> {
    let mut process =
        run_command(bin, args).map_err(|e| format!("failed to execute {bin}: {e}"))?;

    if let Some(mut stdin) = process.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| format!("failed to write to resolvconf stdin: {e}"))?;
    } else {
        return Err("failed to open resolvconf stdin".to_string());
    }

    let output = process
        .wait_with_output()
        .map_err(|e| format!("failed to wait for resolvconf: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("resolvconf failed: {}", stderr.trim()));
    }
    Ok(())
}

fn add_dns_via_resolvconf(dns_servers: &[IpAddr], interface_name: &str) -> Result<()> {
    let bin = find_system_binary(RESOLVCONF_PATHS, "resolvconf")?;
    let mut input = dns_servers
        .iter()
        .map(|ip| format!("nameserver {ip}"))
        .collect::<Vec<_>>()
        .join("\n");
    input.push('\n');

    // Prefer openresolv's `-x` exclusive flag; fall back to standard Debian
    // `resolvconf -a <iface>` when `-x` is unsupported.
    match run_resolvconf_with_args(bin, &["-a", interface_name, "-x"], &input) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            tracing::debug!(
                "resolvconf -x failed ({first_err}); retrying without -x for Debian resolvconf"
            );
            run_resolvconf_with_args(bin, &["-a", interface_name], &input).map_err(|second_err| {
                DnsError::PlatformError {
                    message: format!("{first_err}; fallback: {second_err}"),
                }
                .into()
            })
        }
    }
}

/// Returns true only when `/etc/resolv.conf` actually routes libc DNS queries
/// through `systemd-resolved` (symlink into `/run/systemd/resolve/` or sole
/// stub nameserver `127.0.0.53`). Otherwise `resolvectl` changes would not
/// prevent plaintext DNS leaks via `/etc/resolv.conf`.
fn resolv_conf_uses_systemd_resolved() -> bool {
    if let Ok(target) = std::fs::read_link("/etc/resolv.conf") {
        let t = target.to_string_lossy();
        if t.contains("/systemd/resolve/") {
            return true;
        }
    }
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        let servers: Vec<&str> = content
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
            .filter_map(|l| l.strip_prefix("nameserver"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !servers.is_empty() && servers.iter().all(|s| *s == "127.0.0.53") {
            return true;
        }
    }
    false
}

fn run_resolvectl(bin: &str, args: &[&str]) -> Result<()> {
    let output = run_command(bin, args)
        .map_err(|e| DnsError::PlatformError {
            message: format!("failed to execute {bin}: {e}"),
        })?
        .wait_with_output()
        .map_err(|e| DnsError::PlatformError {
            message: format!("failed to wait for {bin}: {e}"),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DnsError::PlatformError {
            message: format!("resolvectl {:?} failed: {}", args, stderr.trim()),
        }
        .into());
    }
    Ok(())
}

fn add_dns_via_resolvectl(dns_servers: &[IpAddr], interface_name: &str) -> Result<()> {
    if !resolv_conf_uses_systemd_resolved() {
        return Err(DnsError::PlatformError {
            message: "/etc/resolv.conf does not point to systemd-resolved stub (127.0.0.53)"
                .to_string(),
        }
        .into());
    }
    let bin = find_system_binary(RESOLVECTL_PATHS, "resolvectl")?;

    // 1. Set DNS servers on the TUN interface.
    let mut dns_args = vec!["dns", interface_name];
    let ip_strings: Vec<String> = dns_servers.iter().map(|ip| ip.to_string()).collect();
    for ip in &ip_strings {
        dns_args.push(ip);
    }
    run_resolvectl(bin, &dns_args)?;

    // 2. Route ALL DNS queries (`~.`) exclusively to the TUN interface so
    //    systemd-resolved does not leak queries to the physical link's DNS.
    if let Err(e) = run_resolvectl(bin, &["domain", interface_name, "~."]) {
        let _ = run_resolvectl(bin, &["revert", interface_name]);
        return Err(e);
    }

    // 3. Mark the TUN link as the default DNS route (best-effort rollback on failure).
    if let Err(e) = run_resolvectl(bin, &["default-route", interface_name, "true"]) {
        let _ = run_resolvectl(bin, &["revert", interface_name]);
        return Err(e);
    }

    Ok(())
}

/// Deletes/reverts DNS servers previously configured via `resolvectl` or `resolvconf`.
pub fn delete_dns_servers() -> Result<()> {
    let active = ACTIVE_LINUX_DNS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    let Some((backend, interface_name)) = active else {
        return Ok(());
    };

    match backend {
        LinuxDnsBackend::Resolvectl => {
            if let Ok(bin) = find_system_binary(RESOLVECTL_PATHS, "resolvectl") {
                if let Err(e) = run_resolvectl(bin, &["revert", &interface_name]) {
                    tracing::warn!("Failed to revert DNS via resolvectl: {}", e);
                }
            }
        }
        LinuxDnsBackend::Resolvconf => {
            if let Ok(bin) = find_system_binary(RESOLVCONF_PATHS, "resolvconf") {
                if let Ok(child) = run_command(bin, ["-d", &interface_name, "-f"]) {
                    if let Ok(output) = child.wait_with_output() {
                        if !output.status.success() {
                            tracing::warn!(
                                "resolvconf -d failed: {}",
                                String::from_utf8_lossy(&output.stderr).trim()
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

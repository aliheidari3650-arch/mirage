use ipnet::IpNet;
use std::env;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Formats `host:port`, bracketing IPv6 literals (`[fd00::1]:443`).
///
/// Plain `format!("{host}:{port}")` is ambiguous for IPv6 addresses.
pub fn format_host_port(host: &str, port: u16) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Formats one tunnel address with its IP family: `fd00::2/64 (IPv6)`.
pub fn format_tunnel_address(address: &IpNet) -> String {
    let family = if address.addr().is_ipv6() {
        "IPv6"
    } else {
        "IPv4"
    };
    format!("{address} ({family})")
}

/// Returns `(label, value)` pairs for the primary and optional secondary
/// (opposite-family) tunnel addresses.
///
/// The primary address may be of either family: an IPv6-primary server
/// assigns an IPv6 primary and an optional IPv4 secondary.
pub fn tunnel_address_fields(
    primary: Option<IpNet>,
    secondary: Option<IpNet>,
) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    for (address, role) in [(primary, "primary"), (secondary, "secondary")] {
        let Some(address) = address else {
            continue;
        };
        let family = if address.addr().is_ipv6() {
            "IPv6"
        } else {
            "IPv4"
        };
        fields.push((
            format!("Tunnel IP ({family}, {role})"),
            format_tunnel_address(&address),
        ));
    }
    fields
}

/// Formats byte counts into human-readable strings with appropriate units.
///
/// This function converts byte counts into readable format using binary units
/// (1024-based) with one decimal place precision.
///
/// # Arguments
/// * `bytes` - Number of bytes to format
///
/// # Returns
/// Formatted string with value and unit (e.g., "1.5 MB")
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit_index = 0;

    while size >= 1024.0 && unit_index < UNITS.len() - 1 {
        size /= 1024.0;
        unit_index += 1;
    }

    format!("{:.1} {}", size, UNITS[unit_index])
}

/// Formats a duration into a human-readable string showing days, hours, minutes,
/// and seconds. Units with zero values are omitted.
///
/// # Arguments
/// * `duration` - Duration to format
///
/// # Returns
/// A formatted string (e.g., "1d 2h 30m 45s", "5m 23s", "42s")
pub fn format_duration(duration: Duration) -> String {
    let total_seconds = duration.as_secs();

    let days = total_seconds / 86400;
    let hours = (total_seconds % 86400) / 3600;
    let minutes = (total_seconds % 3600) / 60;
    let seconds = total_seconds % 60;

    let mut parts = Vec::new();

    if days > 0 {
        parts.push(format!("{days}d"));
    }
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if minutes > 0 {
        parts.push(format!("{minutes}m"));
    }
    if seconds > 0 || parts.is_empty() {
        parts.push(format!("{seconds}s"));
    }

    parts.join(" ")
}

/// Expands environment variables and home directory shortcuts in file paths.
///
/// This function handles platform-specific path expansion:
/// - On Unix: Expands `~/` to the user's home directory
/// - On Windows: Expands `%AppData%` to the application data directory
///
/// # Arguments
/// * `path` - Path that may contain environment variables or shortcuts
///
/// # Returns
/// Expanded path with environment variables resolved
pub fn expand_path(path: &Path) -> PathBuf {
    let path_str = path.to_string_lossy();

    #[cfg(unix)]
    if path_str.starts_with("~/") {
        if let Ok(home) = env::var("HOME") {
            return PathBuf::from(path_str.replacen("~", &home, 1));
        }
    }

    #[cfg(windows)]
    if path_str.contains("%AppData%") {
        if let Ok(app_data) = env::var("APPDATA") {
            return PathBuf::from(path_str.replace("%AppData%", &app_data));
        }
    }

    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_host_port_brackets_only_ipv6() {
        assert_eq!(format_host_port("example.com", 443), "example.com:443");
        assert_eq!(format_host_port("10.0.0.1", 443), "10.0.0.1:443");
        assert_eq!(format_host_port("fd00::1", 443), "[fd00::1]:443");
        assert_eq!(format_host_port("::1", 8443), "[::1]:8443");
        // An already bracketed literal is not double-bracketed.
        assert_eq!(format_host_port("[fd00::1]", 443), "[fd00::1]:443");
    }

    #[test]
    fn format_tunnel_address_names_the_family() {
        let v6: IpNet = "fd00::2/64".parse().unwrap();
        let v4: IpNet = "10.11.12.13/24".parse().unwrap();
        assert_eq!(format_tunnel_address(&v6), "fd00::2/64 (IPv6)");
        assert_eq!(format_tunnel_address(&v4), "10.11.12.13/24 (IPv4)");
    }

    #[test]
    fn tunnel_address_fields_supports_v6_primary_plus_v4_secondary() {
        let primary: IpNet = "fd00::2/64".parse().unwrap();
        let secondary: IpNet = "10.11.12.13/24".parse().unwrap();

        let fields = tunnel_address_fields(Some(primary), Some(secondary));
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].0, "Tunnel IP (IPv6, primary)");
        assert_eq!(fields[0].1, "fd00::2/64 (IPv6)");
        assert_eq!(fields[1].0, "Tunnel IP (IPv4, secondary)");
        assert_eq!(fields[1].1, "10.11.12.13/24 (IPv4)");
    }

    #[test]
    fn tunnel_address_fields_supports_v4_primary_plus_v6_secondary_and_v6_only() {
        let primary: IpNet = "10.11.12.13/24".parse().unwrap();
        let secondary: IpNet = "fd00::2/64".parse().unwrap();
        let fields = tunnel_address_fields(Some(primary), Some(secondary));
        assert_eq!(fields[0].0, "Tunnel IP (IPv4, primary)");
        assert_eq!(fields[1].0, "Tunnel IP (IPv6, secondary)");

        let v6_only: IpNet = "fd00::2/64".parse().unwrap();
        let fields = tunnel_address_fields(Some(v6_only), None);
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].0, "Tunnel IP (IPv6, primary)");
    }

    #[test]
    fn tunnel_address_fields_is_empty_without_addresses() {
        assert!(tunnel_address_fields(None, None).is_empty());
    }
}

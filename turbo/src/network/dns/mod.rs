#[cfg(not(target_os = "ios"))]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// DNS resolvers selected for a desktop tunnel, plus the configured resolvers
/// which were excluded because their address family is not carried.
#[cfg(not(target_os = "ios"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DesktopDnsPlan {
    pub(crate) install: Vec<IpAddr>,
    pub(crate) dropped: Vec<IpAddr>,
}

/// Selects resolvers whose address families the tunnel carries. If every
/// configured resolver is excluded, installs public resolvers of the carried
/// families instead. An empty configuration stays empty unless `full_tunnel` is
/// enabled (via [`plan_desktop_dns_for_routes`]).
#[cfg(all(test, not(target_os = "ios")))]
pub(crate) fn plan_desktop_dns(
    carries_ipv4: bool,
    carries_ipv6: bool,
    configured: &[IpAddr],
) -> DesktopDnsPlan {
    plan_dns(carries_ipv4, carries_ipv6, configured, false)
}

/// Desktop resolver plan that activates carried-family fallback DNS resolvers
/// whenever `full_tunnel` is true and `configured` is empty, ensuring OS DNS
/// leak prevention (including Windows WFP lock and Linux `~.`) is always armed.
#[cfg(not(target_os = "ios"))]
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) fn plan_desktop_dns_for_routes(
    carries_ipv4: bool,
    carries_ipv6: bool,
    configured: &[IpAddr],
    full_tunnel: bool,
) -> DesktopDnsPlan {
    plan_dns(carries_ipv4, carries_ipv6, configured, full_tunnel)
}

/// Android variant of the resolver plan (owner decision Q5, Apple parity):
/// the same family filter, but public resolvers of the carried families are
/// installed even when the configuration is empty. The Android `VpnService`
/// Builder owns DNS, so the list handed to Kotlin must be final.
///
/// Only the Android client path (and the unit tests) calls this on a host
/// build, hence the dead-code allowance elsewhere.
#[cfg(not(target_os = "ios"))]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn plan_android_dns(
    carries_ipv4: bool,
    carries_ipv6: bool,
    configured: &[IpAddr],
) -> DesktopDnsPlan {
    plan_dns(carries_ipv4, carries_ipv6, configured, true)
}

/// Shared family filter/fallback for the resolver plans.
///
/// `fallback_when_empty` distinguishes the Android/Apple/full-tunnel rule
/// (always fall back when nothing is left) from the split-tunnel desktop rule
/// (only when the user did configure resolvers, all of which were filtered out).
#[cfg(not(target_os = "ios"))]
fn plan_dns(
    carries_ipv4: bool,
    carries_ipv6: bool,
    configured: &[IpAddr],
    fallback_when_empty: bool,
) -> DesktopDnsPlan {
    let mut install = Vec::with_capacity(configured.len());
    let mut dropped = Vec::new();

    for server in configured.iter().copied() {
        let carried = match server {
            IpAddr::V4(_) => carries_ipv4,
            IpAddr::V6(_) => carries_ipv6,
        };
        if carried {
            install.push(server);
        } else {
            dropped.push(server);
        }
    }

    if (fallback_when_empty || !configured.is_empty()) && install.is_empty() {
        if carries_ipv4 {
            install.extend([
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            ]);
        }
        if carries_ipv6 {
            install.extend([
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
            ]);
        }
    }

    DesktopDnsPlan { install, dropped }
}

#[cfg(target_os = "macos")]
mod darwin;
#[cfg(target_os = "macos")]
pub use darwin::{add_dns_servers, delete_dns_servers};

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
mod linux;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub use linux::{add_dns_servers, delete_dns_servers};

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::{add_dns_servers, delete_dns_servers};

// iOS/Android: DNS is managed by NEPacketTunnelNetworkSettings / VpnService.Builder
#[cfg(any(target_os = "ios", target_os = "android"))]
pub fn add_dns_servers(
    _dns_servers: &[std::net::IpAddr],
    _interface_name: &str,
) -> crate::Result<()> {
    Ok(())
}
#[cfg(any(target_os = "ios", target_os = "android"))]
pub fn delete_dns_servers(
    _dns_servers: &[std::net::IpAddr],
    _interface_name: &str,
) -> crate::Result<()> {
    Ok(())
}

#[cfg(all(test, not(target_os = "ios")))]
mod tests {
    use super::{plan_android_dns, plan_desktop_dns};
    use std::net::IpAddr;

    fn ips(values: &[&str]) -> Vec<IpAddr> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    #[test]
    fn ipv4_only_tunnel_keeps_ipv4_and_drops_ipv6() {
        let configured = ips(&["9.9.9.9", "2620:fe::fe", "8.8.4.4"]);
        let plan = plan_desktop_dns(true, false, &configured);

        assert_eq!(plan.install, ips(&["9.9.9.9", "8.8.4.4"]));
        assert_eq!(plan.dropped, ips(&["2620:fe::fe"]));
    }

    #[test]
    fn ipv6_only_tunnel_keeps_ipv6_and_drops_ipv4() {
        let configured = ips(&["9.9.9.9", "2620:fe::fe", "2001:4860:4860::8844"]);
        let plan = plan_desktop_dns(false, true, &configured);

        assert_eq!(plan.install, ips(&["2620:fe::fe", "2001:4860:4860::8844"]));
        assert_eq!(plan.dropped, ips(&["9.9.9.9"]));
    }

    #[test]
    fn dual_stack_tunnel_keeps_every_configured_resolver() {
        let configured = ips(&["2620:fe::fe", "9.9.9.9", "2001:4860:4860::8844"]);
        let plan = plan_desktop_dns(true, true, &configured);

        assert_eq!(plan.install, configured);
        assert!(plan.dropped.is_empty());
    }

    #[test]
    fn ipv4_only_all_filtered_uses_public_ipv4_fallback() {
        let configured = ips(&["2620:fe::fe", "2001:4860:4860::8844"]);
        let plan = plan_desktop_dns(true, false, &configured);

        assert_eq!(plan.install, ips(&["1.1.1.1", "8.8.8.8"]));
        assert_eq!(plan.dropped, configured);
    }

    #[test]
    fn ipv6_only_all_filtered_uses_public_ipv6_fallback() {
        let configured = ips(&["9.9.9.9", "8.8.4.4"]);
        let plan = plan_desktop_dns(false, true, &configured);

        assert_eq!(
            plan.install,
            ips(&["2606:4700:4700::1111", "2001:4860:4860::8888"])
        );
        assert_eq!(plan.dropped, configured);
    }

    #[test]
    fn empty_configuration_never_adds_fallback_resolvers() {
        for (carries_ipv4, carries_ipv6) in [(true, false), (false, true), (true, true)] {
            let plan = plan_desktop_dns(carries_ipv4, carries_ipv6, &[]);

            assert!(plan.install.is_empty());
            assert!(plan.dropped.is_empty());
        }
    }

    #[test]
    fn android_empty_configuration_uses_family_fallbacks() {
        // Q5: Apple parity on Android — never leave a full tunnel without a
        // resolver of a carried family.
        assert_eq!(
            plan_android_dns(true, false, &[]).install,
            ips(&["1.1.1.1", "8.8.8.8"])
        );
        assert_eq!(
            plan_android_dns(false, true, &[]).install,
            ips(&["2606:4700:4700::1111", "2001:4860:4860::8888"])
        );
        assert_eq!(
            plan_android_dns(true, true, &[]).install,
            ips(&[
                "1.1.1.1",
                "8.8.8.8",
                "2606:4700:4700::1111",
                "2001:4860:4860::8888"
            ])
        );
    }

    #[test]
    fn android_filters_by_carried_family_and_falls_back_only_when_empty() {
        let configured = ips(&["9.9.9.9", "2620:fe::fe"]);
        let plan = plan_android_dns(true, false, &configured);
        assert_eq!(plan.install, ips(&["9.9.9.9"]));
        assert_eq!(plan.dropped, ips(&["2620:fe::fe"]));

        // A carried-family resolver is kept as-is, without fallback.
        let plan = plan_android_dns(false, true, &configured);
        assert_eq!(plan.install, ips(&["2620:fe::fe"]));
        assert_eq!(plan.dropped, ips(&["9.9.9.9"]));

        // Nothing of the carried family left: fallback resolvers are added.
        let plan = plan_android_dns(false, true, &ips(&["9.9.9.9"]));
        assert_eq!(
            plan.install,
            ips(&["2606:4700:4700::1111", "2001:4860:4860::8888"])
        );
        assert_eq!(plan.dropped, ips(&["9.9.9.9"]));
    }
}

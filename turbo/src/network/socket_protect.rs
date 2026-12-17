//! Cross-platform socket protection — keeps outbound sockets off the TUN.
//!
//! Prevents VPN traffic loops by ensuring server-bound sockets always use
//! the physical NIC, never the TUN interface. Replaces exclusion routes with
//! a more robust, per-socket approach.
//!
//! Desktop binds sockets to the detected physical interface. Android cannot
//! do that (an unprivileged app has no `CAP_NET_RAW`): its sanctioned
//! mechanism is `VpnService.protect(fd)`, so a [`ProtectHook`] registered by
//! the embedding app is applied instead. Android is fail-closed: without a
//! hook (or when the hook reports failure) the outbound socket is refused.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(not(any(target_os = "ios", target_os = "android")))]
use tracing::{debug, info, warn};

#[cfg(not(target_os = "ios"))]
use crate::error::RouteError;
use crate::Result;

#[cfg(unix)]
pub type RawFd = std::os::fd::RawFd;
#[cfg(windows)]
pub type RawFd = std::os::windows::io::RawSocket;

/// A process-wide callback which protects one outbound socket descriptor.
///
/// Returns `true` only when the platform confirmed the socket bypasses the
/// VPN (on Android: `VpnService.protect(fd)`). A hook must be a leaf call:
/// no re-entry into the native library and no locks shared with the tunnel.
pub type ProtectHook = Arc<dyn Fn(RawFd) -> bool + Send + Sync>;

static PROTECT_HOOK: OnceLock<Mutex<Option<ProtectHook>>> = OnceLock::new();

fn protect_hook_slot() -> &'static Mutex<Option<ProtectHook>> {
    PROTECT_HOOK.get_or_init(|| Mutex::new(None))
}

/// Registers (or clears, with `None`) the process-wide protect hook.
///
/// The Android app registers the hook before starting its tunnel; desktop
/// callers never register one and keep the interface-binding behaviour.
pub fn set_protect_hook(hook: Option<ProtectHook>) {
    match protect_hook_slot().lock() {
        Ok(mut slot) => *slot = hook,
        Err(poisoned) => *poisoned.into_inner() = hook,
    }
}

/// Protects an outbound socket before it is connected (or first used).
///
/// - Android: delegates to the registered [`ProtectHook`] and fails closed
///   (`Err`) when no hook is registered or the hook reports failure. The
///   `interface` argument is meaningless there and is ignored.
/// - Linux/macOS/other Unix: binds the socket to `interface` when one was
///   detected; `None` is a no-op preserving the desktop best-effort path.
/// - iOS/Windows: as before (`iOS` is implicit, Windows binds the local IP).
///
/// Returns `Ok(true)` when the socket is protected (or protection is not
/// needed on this platform).
pub fn protect_outbound(fd: RawFd, interface: Option<&str>, is_ipv6: bool) -> Result<bool> {
    #[cfg(target_os = "android")]
    {
        let _ = (interface, is_ipv6);
        let hook = match protect_hook_slot().lock() {
            Ok(slot) => slot.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        let Some(hook) = hook else {
            return Err(RouteError::PlatformError {
                message: format!("no Android socket-protect hook registered for fd {fd}"),
            }
            .into());
        };
        if hook(fd) {
            Ok(true)
        } else {
            Err(RouteError::PlatformError {
                message: format!("VpnService.protect failed for fd {fd}"),
            }
            .into())
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        match interface {
            Some(interface) => protect_socket(fd, interface, is_ipv6).map(|()| true),
            None => Ok(true),
        }
    }
}

/// Snapshot of the physical interface and which address families are really
/// protected by binding to it. Owned by one client session and handed to every
/// dial of that session (connect, rotation, heal), so a task outliving its
/// session can never read another session's state. Families left unprotected
/// are covered by physical host exclusion routes instead.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SocketBinding {
    interface: Option<std::sync::Arc<str>>,
    v4: bool,
    v6: bool,
}

impl SocketBinding {
    pub fn new(interface: Option<String>, v4_protected: bool, v6_protected: bool) -> Self {
        Self {
            interface: interface.map(Into::into),
            v4: v4_protected,
            v6: v6_protected,
        }
    }

    /// The interface to bind a socket of this family to, or `None` (no bind,
    /// no fatal protect error) when the family is not protected.
    pub fn for_family(&self, is_ipv6: bool) -> Option<&str> {
        let protected = if is_ipv6 { self.v6 } else { self.v4 };
        self.interface.as_deref().filter(|_| protected)
    }

    /// The interface to bind a socket dialing `dest` to. Loopback
    /// destinations never traverse the TUN, so there is nothing to protect;
    /// binding to the physical NIC would also break them (on Windows the
    /// bind to the NIC's source IP makes a connect to 127.0.0.1/::1 fail).
    /// Returning `None` leaves the Android protect hook behaviour unchanged.
    pub fn for_destination(&self, dest: std::net::SocketAddr) -> Option<&str> {
        if dest.ip().to_canonical().is_loopback() {
            None
        } else {
            self.for_family(dest.is_ipv6())
        }
    }
}

/// Whether a failed [`protect_outbound`] must abort the connection.
///
/// Fatal on Android (VpnService.protect is the only anti-loop) and on desktop
/// Unix whenever an interface was detected: the client then installs no
/// host exclusion route for that family, so an unbound socket would loop
/// through the TUN. With no interface (detection failed) or on Windows,
/// exclusion routes cover the server, so the failure stays a warning.
pub fn protect_failure_is_fatal(interface: Option<&str>) -> bool {
    cfg!(target_os = "android") || (interface.is_some() && !cfg!(target_os = "windows"))
}

/// Checks that a throwaway socket of the given family can really be bound to
/// `interface` (Linux `SO_BINDTODEVICE` needs CAP_NET_RAW, which a client
/// with only CAP_NET_ADMIN lacks). Used at the probe stage so such hosts
/// fall back to exclusion routes instead of failing every later connect.
#[cfg(all(not(target_os = "ios"), not(target_os = "android")))]
pub fn verify_bind_capability(interface: &str, is_ipv6: bool) -> Result<()> {
    #[cfg(unix)]
    {
        let bind_addr: std::net::SocketAddr = if is_ipv6 {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let socket =
            std::net::UdpSocket::bind(bind_addr).map_err(|e| RouteError::PlatformError {
                message: format!("cannot create probe socket: {e}"),
            })?;
        protect_udp_socket(&socket, interface, is_ipv6)
    }
    #[cfg(not(unix))]
    {
        let _ = (interface, is_ipv6);
        Ok(())
    }
}

// ─── Detect outbound interface ────────────────────────────────────────

/// Detects the physical network interface used to reach `target`.
/// Must be called BEFORE TUN is created (while default route still
/// points to the physical NIC).
/// If `tun_name` is provided, any match is rejected (stale route from previous session).
#[cfg(all(not(target_os = "ios"), not(target_os = "android")))]
pub fn detect_outbound_interface(target: IpAddr, tun_name: Option<&str>) -> Result<String> {
    use crate::network::route::{get_gateway_for, RouteTarget};

    let iface = match get_gateway_for(target)? {
        RouteTarget::Interface(iface) => iface,
        RouteTarget::GatewayOnInterface(_, iface) => iface,
        RouteTarget::Gateway(gw) => {
            info!(
                "Detected gateway {} for {}, resolving interface...",
                gw, target
            );
            match get_gateway_for(gw) {
                Ok(RouteTarget::Interface(iface))
                | Ok(RouteTarget::GatewayOnInterface(_, iface)) => iface,
                _ => return reject_tun(detect_default_interface()?, target, tun_name),
            }
        }
    };

    if tun_name == Some(iface.as_str()) {
        warn!(
            "Detected TUN interface '{}' for {} — stale routes from previous session. Falling back.",
            iface, target
        );
        return reject_tun(detect_default_interface()?, target, tun_name);
    }

    #[cfg(target_os = "windows")]
    if let Ok(src_ip) = resolve_source_ip_for(target) {
        if let Ok(mut cache) = WINDOWS_INTERFACE_SOURCE_IPS.lock() {
            cache.insert((iface.clone(), target.is_ipv6()), src_ip);
        }
    }

    info!("Detected outbound interface for {}: {}", target, iface);
    Ok(iface)
}

#[cfg(target_os = "windows")]
static WINDOWS_INTERFACE_SOURCE_IPS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<(String, bool), IpAddr>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Rejects an interface equal to the configured TUN name, including when it
/// came from the default-interface fallback.
#[cfg(all(not(target_os = "ios"), not(target_os = "android")))]
fn reject_tun(iface: String, target: IpAddr, tun_name: Option<&str>) -> Result<String> {
    if tun_name == Some(iface.as_str()) {
        return Err(RouteError::PlatformError {
            message: format!(
                "outbound interface for {target} resolves to the configured TUN '{iface}' \
                 (stale routes from a previous session)"
            ),
        }
        .into());
    }
    Ok(iface)
}

/// Fallback: detect the default outbound interface.
#[cfg(all(not(target_os = "ios"), not(target_os = "android")))]
fn detect_default_interface() -> Result<String> {
    // Try to detect via 8.8.8.8 route (common approach)
    use crate::network::route::{get_gateway_for, RouteTarget};
    let probe: IpAddr = "8.8.8.8".parse().unwrap();
    match get_gateway_for(probe) {
        Ok(RouteTarget::Interface(iface)) | Ok(RouteTarget::GatewayOnInterface(_, iface)) => {
            info!("Default outbound interface: {}", iface);
            Ok(iface)
        }
        _ => Err(RouteError::PlatformError {
            message: "Could not detect default outbound interface".into(),
        }
        .into()),
    }
}

/// iOS/Android: no interface to detect. iOS protects implicitly; Android
/// uses the protect hook instead, so callers skip detection entirely.
#[cfg(any(target_os = "ios", target_os = "android"))]
pub fn detect_outbound_interface(_target: IpAddr) -> Result<String> {
    Ok(String::new())
}

// ─── Socket Protection ───────────────────────────────────────────────

/// Bind a raw file descriptor to a specific network interface.
/// This ensures traffic on this socket NEVER enters the TUN.
#[cfg(target_os = "macos")]
pub fn protect_socket(fd: RawFd, interface: &str, is_ipv6: bool) -> Result<()> {
    let if_index = unsafe {
        let c_name = std::ffi::CString::new(interface).map_err(|_| RouteError::PlatformError {
            message: "Invalid interface name".into(),
        })?;
        libc::if_nametoindex(c_name.as_ptr())
    };

    if if_index == 0 {
        return Err(RouteError::PlatformError {
            message: format!("Interface '{}' not found", interface),
        }
        .into());
    }

    let ret = if is_ipv6 {
        // IPV6_BOUND_IF
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_BOUND_IF,
                &if_index as *const _ as *const libc::c_void,
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        }
    } else {
        // IP_BOUND_IF
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                &if_index as *const _ as *const libc::c_void,
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        }
    };

    if ret < 0 {
        let err = std::io::Error::last_os_error();
        warn!("Failed to bind socket to {}: {}", interface, err);
        return Err(RouteError::PlatformError {
            message: format!("setsockopt IP_BOUND_IF: {err}"),
        }
        .into());
    }

    debug!("Socket fd={} bound to interface {}", fd, interface);
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn protect_socket(fd: RawFd, interface: &str, _is_ipv6: bool) -> Result<()> {
    let c_name = std::ffi::CString::new(interface).map_err(|_| RouteError::PlatformError {
        message: "Invalid interface name".into(),
    })?;

    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_name.as_ptr() as *const libc::c_void,
            c_name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };

    if ret < 0 {
        let err = std::io::Error::last_os_error();
        warn!("Failed to bind socket to {}: {}", interface, err);
        return Err(RouteError::PlatformError {
            message: format!("setsockopt SO_BINDTODEVICE: {err}"),
        }
        .into());
    }

    debug!("Socket fd={} bound to interface {}", fd, interface);
    Ok(())
}

/// Android: protection is `VpnService.protect(fd)` through the registered
/// hook; the interface name is not usable by an unprivileged app.
#[cfg(target_os = "android")]
pub fn protect_socket(fd: RawFd, interface: &str, is_ipv6: bool) -> Result<()> {
    protect_outbound(fd, Some(interface), is_ipv6).map(|_| ())
}

/// iOS: NEPacketTunnelProvider automatically protects sockets.
#[cfg(target_os = "ios")]
pub fn protect_socket(_fd: RawFd, _interface: &str, _is_ipv6: bool) -> Result<()> {
    Ok(())
}

/// Windows: Bind socket to the physical interface's local IP address captured
/// before TUN routes were installed. This prevents the socket from binding to
/// the TUN interface's own IP during reconnects/mux rotation.
#[cfg(target_os = "windows")]
pub fn protect_socket(
    fd: std::os::windows::io::RawSocket,
    interface: &str,
    is_ipv6: bool,
) -> Result<()> {
    use std::os::windows::io::FromRawSocket;

    let cached_ip = WINDOWS_INTERFACE_SOURCE_IPS
        .lock()
        .ok()
        .and_then(|cache| cache.get(&(interface.to_string(), is_ipv6)).copied());

    let Some(local_ip) = cached_ip else {
        // Do not probe 8.8.8.8 while TUN /1 routes are active — that would
        // resolve to the TUN adapter's own IP and break every subsequent socket.
        // Windows host exclusion routes cover the server endpoint.
        debug!(
            "No cached pre-TUN source IP for Windows interface '{}' (ipv6={}); relying on host exclusion routes",
            interface, is_ipv6
        );
        return Err(RouteError::PlatformError {
            message: format!(
                "no cached pre-TUN local IP for interface '{interface}' (ipv6={is_ipv6})"
            ),
        }
        .into());
    };

    let bind_addr: std::net::SocketAddr = (local_ip, 0).into();

    // ManuallyDrop guarantees we never close the caller-owned socket even on unwind.
    let sock2 = std::mem::ManuallyDrop::new(unsafe { socket2::Socket::from_raw_socket(fd) });
    let result = sock2.bind(&bind_addr.into());

    match result {
        Ok(_) => {
            debug!(
                "Socket fd={} bound to {} (interface '{}')",
                fd, bind_addr, interface
            );
            Ok(())
        }
        Err(e) => {
            warn!(
                "Failed to bind socket to {} for interface '{}': {}",
                local_ip, interface, e
            );
            Err(RouteError::PlatformError {
                message: format!("bind() to {}: {}", local_ip, e),
            }
            .into())
        }
    }
}

/// Windows: resolve the local source IP used to reach `target`.
#[cfg(target_os = "windows")]
fn resolve_source_ip_for(target: IpAddr) -> Result<IpAddr> {
    crate::network::route::resolve_source_ip(target)
}

// ─── High-Level Helpers ──────────────────────────────────────────────

/// Protect a tokio TcpStream by binding it to the physical interface.
/// Must be called on the socket2 Socket BEFORE connecting.
#[cfg(unix)]
pub fn protect_tcp_socket(socket: &socket2::Socket, interface: &str, is_ipv6: bool) -> Result<()> {
    use std::os::fd::AsRawFd;
    protect_socket(socket.as_raw_fd(), interface, is_ipv6)
}

/// Protect a tokio TcpStream by binding it to the physical interface.
/// Must be called on the socket2 Socket BEFORE connecting.
#[cfg(target_os = "windows")]
pub fn protect_tcp_socket(socket: &socket2::Socket, interface: &str, is_ipv6: bool) -> Result<()> {
    use std::os::windows::io::AsRawSocket;
    protect_socket(socket.as_raw_socket(), interface, is_ipv6)
}

/// Protect a std::net::UdpSocket by binding it to the physical interface.
#[cfg(unix)]
pub fn protect_udp_socket(
    socket: &std::net::UdpSocket,
    interface: &str,
    is_ipv6: bool,
) -> Result<()> {
    use std::os::fd::AsRawFd;
    protect_socket(socket.as_raw_fd(), interface, is_ipv6)
}

/// Protect a std::net::UdpSocket by binding it to the physical interface.
#[cfg(target_os = "windows")]
pub fn protect_udp_socket(
    socket: &std::net::UdpSocket,
    interface: &str,
    is_ipv6: bool,
) -> Result<()> {
    use std::os::windows::io::AsRawSocket;
    protect_socket(socket.as_raw_socket(), interface, is_ipv6)
}

#[cfg(all(test, unix))]
mod tests {
    use super::{
        protect_failure_is_fatal, protect_outbound, set_protect_hook, ProtectHook, SocketBinding,
    };
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::sync::Arc;

    #[test]
    fn loopback_destinations_are_never_bound_to_the_physical_interface() {
        let b = SocketBinding::new(Some("eth0".into()), true, true);
        assert_eq!(b.for_destination("127.0.0.1:443".parse().unwrap()), None);
        assert_eq!(b.for_destination("[::1]:443".parse().unwrap()), None);
        assert_eq!(
            b.for_destination("[::ffff:127.0.0.1]:443".parse().unwrap()),
            None
        );
        assert_eq!(
            b.for_destination("203.0.113.5:443".parse().unwrap()),
            Some("eth0")
        );
        assert_eq!(
            b.for_destination("[2001:db8::1]:443".parse().unwrap()),
            Some("eth0")
        );
    }

    #[test]
    fn bind_interface_is_selected_per_family() {
        let b = SocketBinding::new(Some("eth0".into()), true, false);
        assert_eq!(b.for_family(false), Some("eth0"));
        assert_eq!(b.for_family(true), None);
        let b = SocketBinding::new(Some("eth0".into()), false, true);
        assert_eq!(b.for_family(false), None);
        assert_eq!(b.for_family(true), Some("eth0"));
        assert_eq!(SocketBinding::new(None, true, true).for_family(false), None);
        assert_eq!(SocketBinding::default().for_family(true), None);
        // An unprotected family never yields a fatal protect failure.
        let denied = SocketBinding::new(Some("eth0".into()), true, false);
        assert!(!protect_failure_is_fatal(denied.for_family(true)) || cfg!(target_os = "android"));
    }

    #[test]
    fn protect_failure_policy() {
        // Detected interface on desktop Unix: no exclusion route, so fatal.
        assert_eq!(
            protect_failure_is_fatal(Some("eth0")),
            !cfg!(target_os = "windows")
        );
        // No interface: covered by exclusion routes, warn only (not Android).
        assert_eq!(protect_failure_is_fatal(None), cfg!(target_os = "android"));
    }

    #[cfg(all(not(target_os = "ios"), not(target_os = "android")))]
    #[test]
    fn reject_tun_applies_to_fallback_result() {
        use super::reject_tun;
        let t: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        assert!(reject_tun("tun0".into(), t, Some("tun0")).is_err());
        assert_eq!(reject_tun("eth0".into(), t, Some("tun0")).unwrap(), "eth0");
        assert_eq!(reject_tun("tun0".into(), t, None).unwrap(), "tun0");
    }

    /// One test at a time: the hook registry is process-global.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[test]
    fn hook_is_called_on_android_and_desktop_noop_stays_noop() {
        let _guard = lock();
        let seen = Arc::new(AtomicI32::new(-1));
        let seen_hook = seen.clone();
        let hook: ProtectHook = Arc::new(move |fd| {
            seen_hook.store(fd, Ordering::SeqCst);
            true
        });
        set_protect_hook(Some(hook));

        let protected = protect_outbound(42, None, false).expect("protect_outbound succeeded");
        assert!(protected);
        // Android delegates to the hook; desktop `iface = None` is the
        // documented best-effort no-op and never consults it.
        #[cfg(target_os = "android")]
        assert_eq!(seen.load(Ordering::SeqCst), 42);
        #[cfg(not(target_os = "android"))]
        assert_eq!(seen.load(Ordering::SeqCst), -1);

        set_protect_hook(None);
    }

    #[test]
    fn hook_false_fails_closed_on_android() {
        let _guard = lock();
        let hook: ProtectHook = Arc::new(|_fd| false);
        set_protect_hook(Some(hook));

        let result = protect_outbound(7, None, false);

        #[cfg(target_os = "android")]
        assert!(result.is_err(), "a refusing hook must fail the socket");
        #[cfg(not(target_os = "android"))]
        assert!(result.expect("desktop ignores the hook"));

        set_protect_hook(None);
    }

    #[test]
    fn missing_hook_fails_closed_on_android_and_noops_on_desktop() {
        let _guard = lock();
        set_protect_hook(None);

        let result = protect_outbound(9, None, false);

        #[cfg(target_os = "android")]
        assert!(result.is_err(), "Android must refuse an unprotected socket");
        #[cfg(not(target_os = "android"))]
        assert!(result.expect("desktop iface=None is a no-op"));
    }

    #[test]
    fn desktop_keeps_interface_binding_behaviour() {
        // The hook is never consulted on desktop: with an interface the
        // existing setsockopt path runs (and fails on this invalid fd/name),
        // with None it is a no-op. This pins the semantics the call sites rely on.
        let _guard = lock();
        let called = Arc::new(AtomicI32::new(0));
        let called_hook = called.clone();
        let hook: ProtectHook = Arc::new(move |_fd| {
            called_hook.fetch_add(1, Ordering::SeqCst);
            true
        });
        set_protect_hook(Some(hook));

        #[cfg(not(target_os = "android"))]
        {
            assert!(protect_outbound(-1, None, false).unwrap());
            // A bogus interface on a bogus fd fails in the platform layer,
            // exactly as before this change.
            let result = protect_outbound(-1, Some("definitely-not-an-iface"), false);
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            assert!(result.is_err());
            let _ = result;
            assert_eq!(
                called.load(Ordering::SeqCst),
                0,
                "desktop must never consult the Android hook"
            );
        }

        set_protect_hook(None);
    }
}

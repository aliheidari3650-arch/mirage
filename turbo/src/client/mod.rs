//! Turbo VPN Client implementation.
//!
//! This module provides the main TurboClient that establishes TCP/TLS connections
//! to the server and relays packets between the TUN interface and the tunnel.
//!
//! The implementation is split across several files:
//! - `mod.rs` — struct definition, orchestration (`start`), auth, and exclusion routes
//! - `connection.rs` — TCP/QUIC connection establishment, Happy Eyeballs, DNS resolution
//! - `rotation.rs` — MUX relay setup and connection rotation factories
//! - `relayer.rs` — packet relay between TUN and tunnel

mod connection;
mod relayer;
mod rotation;

use crate::auth::client_auth::AuthClient;
use crate::auth::users_file::UsersFileClientAuthenticator;

use crate::config::ClientConfig;
use crate::network::interface::{Interface, InterfaceIO};
#[cfg(not(any(target_os = "ios", target_os = "android")))]
use crate::network::socket_protect;
use crate::Result;
use tokio::sync::oneshot;

use ipnet::IpNet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};

use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

// Type alias to abstract over TCP/TLS and QUIC streams
// wrapper trait
pub trait TransportStreamTrait: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> TransportStreamTrait for T {}

pub type TransportStream = Box<dyn TransportStreamTrait>;

use crate::client::relayer::ClientRelayer;
use tracing::{info, warn};

/// Global storage for the active transport protocol, set during connection.
static ACTIVE_PROTOCOL: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// Returns the currently active transport protocol (e.g. "TCP" or "UDP").
/// Called by the FFI layer to report it in metrics.
pub fn get_active_protocol() -> String {
    ACTIVE_PROTOCOL
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default()
}

/// Server addresses which the planned tunnel routes would capture. Windows
/// needs a physical host exclusion for every such address a MUX factory may
/// dial, not just the Happy Eyeballs winner.
fn server_ips_captured_by_routes(server_ips: &[IpAddr], routes: &[IpNet]) -> Vec<IpAddr> {
    let mut captured: Vec<_> = server_ips
        .iter()
        .copied()
        .filter(|server_ip| routes.iter().any(|route| route.contains(server_ip)))
        .collect();
    captured.sort_unstable();
    captured.dedup();
    captured
}

/// Desktop platforms fail closed when the physical gateway for a configured
/// excluded route cannot be determined. Mobile platforms (iOS/Android) manage
/// routes via the OS VPN API and do not support `get_gateway_for`, so they
/// warn and skip instead.
const EXCLUDED_ROUTE_GATEWAY_FAIL_CLOSED: bool =
    !cfg!(any(target_os = "ios", target_os = "android"));

/// Address families whose outbound sockets are bound to the physical
/// interface (anti-loop by socket protection), decided per family so an
/// unreachable family cannot disable protection for the one actually used.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ProtectedFamilies {
    v4: bool,
    v6: bool,
}

impl ProtectedFamilies {
    fn covers(self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.v4,
            IpAddr::V6(_) => self.v6,
        }
    }

    fn mark(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(_) => self.v4 = true,
            IpAddr::V6(_) => self.v6 = true,
        }
    }
}

/// Server addresses which need a physical host exclusion route: those the
/// tunnel routes capture and whose sockets are not protected by interface
/// binding. Without binding (`socket_binding == false`, i.e. Windows) every
/// captured address needs one. This fails closed: when protection could not
/// be established the route is installed instead.
fn server_ips_needing_exclusion(
    captured: &[IpAddr],
    protected: ProtectedFamilies,
    socket_binding: bool,
) -> Vec<IpAddr> {
    captured
        .iter()
        .copied()
        .filter(|ip| !(socket_binding && protected.covers(*ip)))
        .collect()
}

/// Whether a probed route target provably avoids the configured TUN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunCheck {
    /// Does not use the configured TUN (or no TUN name is configured).
    Safe,
    /// Uses the configured TUN (a stale persistent TUN from an earlier session).
    UsesTun,
    /// The outgoing interface could not be determined: not proven safe.
    Unknown,
}

/// Classifies a route target against the configured TUN name. A bare
/// gateway names no interface, so `resolve_gateway_iface` looks up the
/// interface that reaches that gateway.
///
/// With `lenient` (Windows, where the interface alias lookup can fail for a
/// healthy route), an unresolved gateway outside every `tunnel_nets` range is
/// treated as Safe with a warning rather than aborting the connect.
fn classify_target_tun(
    target: &crate::network::route::RouteTarget,
    tun_name: Option<&str>,
    tunnel_nets: &[IpNet],
    lenient: bool,
    resolve_gateway_iface: impl FnOnce(IpAddr) -> Option<String>,
) -> TunCheck {
    use crate::network::route::RouteTarget;
    let iface = match target {
        RouteTarget::Interface(iface) | RouteTarget::GatewayOnInterface(_, iface) => {
            Some(iface.clone())
        }
        RouteTarget::Gateway(gw) => resolve_gateway_iface(*gw),
    };
    let Some(tun) = tun_name else {
        // Even without an explicit configured interface_name, catch routes
        // pointing through a leftover `turbo*` interface or a gateway inside
        // the tunnel's own address range.
        if let Some(ref name) = iface {
            if name.starts_with("turbo") {
                return TunCheck::UsesTun;
            }
        }
        if let RouteTarget::Gateway(gw) | RouteTarget::GatewayOnInterface(gw, _) = target {
            if tunnel_nets.iter().any(|net| net.contains(gw)) {
                return TunCheck::UsesTun;
            }
        }
        return TunCheck::Safe;
    };
    match iface {
        Some(iface) if iface == tun => TunCheck::UsesTun,
        Some(_) => TunCheck::Safe,
        None => match target {
            crate::network::route::RouteTarget::Gateway(gw)
                if lenient && !tunnel_nets.iter().any(|net| net.contains(gw)) =>
            {
                warn!(
                    "Cannot resolve the interface for gateway {}; it is outside the tunnel address ranges, treating it as not the TUN",
                    gw
                );
                TunCheck::Safe
            }
            _ => TunCheck::Unknown,
        },
    }
}

/// Production resolver: the interface the OS uses to reach `gateway`.
fn gateway_interface(gateway: IpAddr) -> Option<String> {
    use crate::network::route::RouteTarget;
    match crate::network::route::get_gateway_for(gateway) {
        Ok(RouteTarget::Interface(iface)) | Ok(RouteTarget::GatewayOnInterface(_, iface)) => {
            Some(iface)
        }
        _ => None,
    }
}

/// Result of probing one address family's physical interface.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    /// First usable family: its interface becomes the socket-binding interface.
    Adopt,
    /// Same interface as the one sockets already bind to.
    Agree,
    /// A different interface than the one sockets bind to: not protected.
    Differs,
    /// A throwaway socket could not be bound to it (e.g. no CAP_NET_RAW).
    BindDenied,
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
impl ProbeOutcome {
    fn protected(self) -> bool {
        matches!(self, Self::Adopt | Self::Agree)
    }
}

/// Pure probe decision. A family is protected only when sockets can really
/// be bound to its interface and it matches the one binding interface.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn classify_probe(iface: &str, bound: Option<&str>, bind_ok: bool) -> ProbeOutcome {
    if !bind_ok {
        return ProbeOutcome::BindDenied;
    }
    match bound {
        None => ProbeOutcome::Adopt,
        Some(existing) if existing == iface => ProbeOutcome::Agree,
        Some(_) => ProbeOutcome::Differs,
    }
}

/// Inputs and outputs of the pre-TUN protection decision made in `start()`.
#[derive(Debug, PartialEq, Eq)]
struct ProtectionPlan {
    /// Server IPs which need a physical host exclusion route.
    exclusion_ips: Vec<IpAddr>,
    /// Whether the client installs host routes at all (false on OS VPN APIs).
    install_routes: bool,
}

/// Families whose probe produced a working socket-binding interface.
fn protected_from_probes(probes: &[(IpAddr, bool)]) -> ProtectedFamilies {
    let mut protected = ProtectedFamilies::default();
    for (ip, ok) in probes {
        if *ok {
            protected.mark(*ip);
        }
    }
    protected
}

/// Pure decision: per-family probe results to exclusion routes.
/// `probes` holds, per probed family, the address and whether detection
/// produced the interface sockets bind to.
fn plan_protection(
    probes: &[(IpAddr, bool)],
    captured_server_ips: &[IpAddr],
    socket_binding: bool,
    manages_os_routes: bool,
) -> ProtectionPlan {
    let protected = protected_from_probes(probes);
    ProtectionPlan {
        exclusion_ips: server_ips_needing_exclusion(captured_server_ips, protected, socket_binding),
        install_routes: manages_os_routes,
    }
}

/// Address to probe for the physical gateway of an excluded route. A prefix
/// whose network address is unspecified (`0.0.0.0/x`, `::/x`) would probe the
/// local host and resolve to loopback, so a representative routable address
/// inside the prefix is used instead, or the prefix is rejected.
fn excluded_route_probe_addr(route: IpNet) -> Result<IpAddr> {
    if !route.network().is_unspecified() {
        return Ok(route.addr());
    }
    let probe: Option<IpAddr> = match route {
        IpNet::V4(v4) if (1..=7).contains(&v4.prefix_len()) => Some("1.0.0.1".parse().unwrap()),
        IpNet::V6(v6) if (1..=2).contains(&v6.prefix_len()) => Some("2000::1".parse().unwrap()),
        _ => None,
    };
    probe.ok_or_else(|| {
        crate::TurboError::system(format!(
            "configured excluded route {route} has an unspecified network address and covers no \
             routable destination prefix this client can probe for a physical gateway (a default \
             route would bypass the tunnel entirely); use explicit destination prefixes"
        ))
    })
}

/// Excluded routes as canonical prefixes (host bits cleared), first
/// occurrence order, repeats dropped. A duplicate or non-canonical entry
/// would otherwise hit `AlreadyPresent` against our own route.
fn canonical_excluded_routes(routes: &[IpNet]) -> Vec<IpNet> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for route in routes {
        let canonical = route.trunc();
        if seen.insert(canonical) {
            out.push(canonical);
        } else {
            tracing::debug!("Skipping duplicate excluded route {route} (canonical {canonical})");
        }
    }
    out
}

/// Why a configured excluded route is skipped instead of installed, if so.
fn excluded_route_skip_reason(
    route: IpNet,
    dropped_family: Option<crate::network::route::IpFamily>,
    host_ipv6_disabled: bool,
) -> Option<&'static str> {
    let version = if route.addr().is_ipv4() { 4 } else { 6 };
    if dropped_family.is_some_and(|f| f.version() == version) {
        return Some(
            "its address family is not carried by the tunnel and is blackholed, so a physical \
             route would leak that traffic",
        );
    }
    if version == 6 && host_ipv6_disabled {
        return Some("IPv6 is disabled on this host");
    }
    None
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn host_ipv6_disabled() -> bool {
    crate::network::route::ipv6_is_disabled()
}

#[cfg(any(target_os = "ios", target_os = "android"))]
fn host_ipv6_disabled() -> bool {
    false
}

/// Handles a gateway lookup for a server-IP anti-loop exclusion. A failure
/// for the address family the connection actually uses fails closed so
/// tunnel traffic cannot loop through the TUN. A failure for the other
/// family (e.g. a pool AAAA address on an IPv4-only host, unreachable
/// anyway) is skipped with a warning.
fn resolve_server_ip_gateway(
    server_ip: IpAddr,
    active_server_ip: IpAddr,
    gateway_result: Result<crate::network::route::RouteTarget>,
) -> Result<Option<crate::network::route::RouteTarget>> {
    match gateway_result {
        Ok(target) => Ok(Some(target)),
        Err(e) if server_ip.is_ipv4() == active_server_ip.is_ipv4() => {
            Err(crate::TurboError::system(format!(
                "failed to detect physical gateway for server IP {server_ip} \
                 (needed to keep tunnel traffic from looping): {e}"
            )))
        }
        Err(e) => {
            warn!(
                "No physical route for pool server IP {} ({}); it is not the active family. Skipping its exclusion route.",
                server_ip, e
            );
            Ok(None)
        }
    }
}

/// Handles a gateway lookup for a user-configured excluded route.
/// Fails closed when `fail_closed` is true (desktop), or warns and skips when
/// `fail_closed` is false (mobile, where `get_gateway_for` is unsupported).
fn resolve_excluded_route_gateway(
    excluded_route: IpNet,
    gateway_result: Result<crate::network::route::RouteTarget>,
    fail_closed: bool,
) -> Result<Option<crate::network::route::RouteTarget>> {
    match gateway_result {
        Ok(target) => Ok(Some(target)),
        Err(e) if fail_closed => Err(crate::TurboError::system(format!(
            "failed to detect physical gateway for configured excluded route {excluded_route}: {e}"
        ))),
        Err(e) => {
            warn!(
                "Could not detect gateway for excluded route {} ({}). Skipping.",
                excluded_route, e
            );
            Ok(None)
        }
    }
}

/// Represents a Turbo client that connects to a server and relays packets between the server and a TUN interface.
pub struct TurboClient {
    pub(super) config: ClientConfig,
    pub(super) client_address: Option<IpNet>,
    pub(super) server_address: Option<IpNet>,
    // QUIC persistent connection state
    pub(super) quic_endpoint: Option<quinn::Endpoint>,
    pub(super) quic_connection: Option<quinn::Connection>,
    pub(super) last_quic_refresh: Option<std::time::Instant>,
    /// Physical interface name for socket binding (anti-loop).
    /// Detected before TUN is created, used to bind all outbound sockets.
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    pub(super) physical_interface: Option<String>,
    /// Per-session snapshot of the binding interface and protected families,
    /// handed to every dial (connect, rotation, heal).
    pub(super) socket_binding: crate::network::socket_protect::SocketBinding,
}

impl TurboClient {
    /// Creates a new instance of a Turbo client.
    pub fn new(config: ClientConfig) -> Self {
        Self {
            config,
            client_address: None,
            server_address: None,
            quic_endpoint: None,
            quic_connection: None,
            last_quic_refresh: None,
            #[cfg(not(any(target_os = "ios", target_os = "android")))]
            physical_interface: None,
            socket_binding: Default::default(),
        }
    }

    /// Connects to the Turbo server, authenticates, and starts the packet relay.
    ///
    /// Orchestrates the full connection lifecycle:
    /// 1. DNS resolution
    /// 2. TCP/TLS or QUIC connection
    /// 3. Authentication and full-tunnel route planning
    /// 4. Exclusion routes (anti-loop)
    /// 5. Interface creation + relay setup (single or MUX)
    /// 6. Shutdown handling
    pub async fn start<I: InterfaceIO, F>(
        &mut self,
        shutdown_signal: Option<F>,
        connection_event_tx: Option<oneshot::Sender<()>>,
    ) -> Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        // 1. Resolve server addresses (support Dual Stack)
        let resolved_addrs = self.resolve_server_address().await?;

        // 2. Detect physical interface BEFORE connecting (for socket binding anti-loop)
        //    This must happen before TUN is created, while default route is on physical NIC.
        //    iOS protects implicitly; Android uses VpnService.protect through the hook
        //    registry, so there is no interface to detect on either.
        #[cfg_attr(any(target_os = "ios", target_os = "android"), allow(unused_mut))]
        let mut probes: Vec<(IpAddr, bool)> = Vec::new();
        // A reused client must not compare against a previous session's interface.
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        {
            self.physical_interface = None;
        }
        self.socket_binding = Default::default();
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        {
            // In macOS Network Extension sandbox, socket bind/protect is denied.
            // Skip detect_outbound_interface and rely on exclusion routes instead.
            let skip =
                cfg!(target_os = "macos") && std::env::var_os("APP_SANDBOX_CONTAINER_ID").is_some();

            if !skip {
                let tun_name = self.config.network.interface_name.as_deref();
                // Probe each resolved family separately: the first address may
                // be an unreachable family (AAAA on an IPv4-only host).
                for want_v4 in [true, false] {
                    let Some(probe) = resolved_addrs.iter().find(|a| a.is_ipv4() == want_v4) else {
                        continue;
                    };
                    let probe_ip = probe.ip();
                    match socket_protect::detect_outbound_interface(probe_ip, tun_name) {
                        Ok(iface) => {
                            let bind =
                                socket_protect::verify_bind_capability(&iface, probe_ip.is_ipv6());
                            let outcome = classify_probe(
                                &iface,
                                self.physical_interface.as_deref(),
                                bind.is_ok(),
                            );
                            match outcome {
                                ProbeOutcome::Adopt => {
                                    info!("Physical interface for anti-loop binding: {}", iface);
                                    self.physical_interface = Some(iface);
                                }
                                ProbeOutcome::Agree => {}
                                ProbeOutcome::Differs => warn!(
                                    "{} reaches the server via '{}' but sockets bind to another interface; using exclusion routes for that family",
                                    probe_ip, iface
                                ),
                                ProbeOutcome::BindDenied => warn!(
                                    "Cannot bind sockets to '{}' ({}); Linux SO_BINDTODEVICE needs CAP_NET_RAW. Using exclusion routes for {} instead",
                                    iface,
                                    bind.as_ref().err().map(|e| e.to_string()).unwrap_or_default(),
                                    probe_ip
                                ),
                            }
                            probes.push((probe_ip, outcome.protected()));
                        }
                        Err(e) => {
                            probes.push((probe_ip, false));
                            warn!(
                                "Could not detect physical interface for {}: {}. Falling back to exclusion routes for that family.",
                                probe_ip, e
                            );
                        }
                    }
                }
            } else {
                info!(
                    "macOS sandbox detected, skipping socket protection (using exclusion routes)"
                );
            }
        }

        // Runtime socket protection is per family: only protected families
        // bind to the physical interface and treat a protect failure as fatal.
        // The snapshot lives in this client and is passed to every dial.
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        {
            let protected = protected_from_probes(&probes);
            self.socket_binding = socket_protect::SocketBinding::new(
                self.physical_interface.clone(),
                protected.v4,
                protected.v6,
            );
        }

        // 3. Connect to server (tries all resolved addresses × protocols)
        let (tls_stream, remote_addr, protocol): (TransportStream, SocketAddr, String) =
            self.connect_to_server(&resolved_addrs).await?;

        // Store the active protocol for metrics reporting
        if let Ok(mut proto) = ACTIVE_PROTOCOL.lock() {
            *proto = protocol.to_uppercase();
        }
        // 4. Authenticate
        let session = self.authenticate_connection(tls_stream).await?;

        // Plan fail-closed routes before installing exclusions so a server in
        // the otherwise untunnelled family still gets its physical host route.
        let route_plan = crate::network::route::ClientRoutePlan::new(
            session.client_address,
            session.client_address_v6,
            &self.config.network.routes,
        );

        // Include every address the MUX rotation/heal factory may dial. The
        // primary winner alone is not enough when the pool contains another
        // address in a family captured by the synthetic routes.
        let mut server_ips = vec![remote_addr.ip()];
        if self.config.transport.parallel_connections > 1 {
            server_ips.extend(
                self.build_pool_addrs(&resolved_addrs, remote_addr)
                    .into_iter()
                    .map(|addr| addr.ip()),
            );
        }
        let captured_server_ips = server_ips_captured_by_routes(&server_ips, route_plan.routes());
        // Windows has no socket binding; elsewhere any family whose protection
        // could not be established also gets a physical host route. OS VPN
        // APIs (Apple Network Extension, Android) apply excluded routes
        // declaratively and forbid raw route-table access.
        let plan = plan_protection(
            &probes,
            &captured_server_ips,
            !cfg!(target_os = "windows"),
            I::manages_os_routes(),
        );
        let tunnel_nets: Vec<IpNet> = [
            Some(session.client_address),
            session.client_address_v6,
            Some(session.server_address),
            session.server_address_v6,
        ]
        .into_iter()
        .flatten()
        .map(|n| n.trunc())
        .collect();
        let _route_guards = if plan.install_routes {
            Self::setup_exclusion_routes(
                &self.config,
                &plan.exclusion_ips,
                remote_addr.ip(),
                route_plan.dropped_family(),
                &tunnel_nets,
            )?
        } else {
            info!("OS VPN API applies excluded routes; skipping host exclusion routes");
            Vec::new()
        };

        // Select desktop DNS from the same assigned addresses used by the
        // fail-closed route plan. Interface retains this exact list for both
        // configure_dns() and cleanup_dns(), including any fallback resolvers.
        #[cfg(not(target_os = "ios"))]
        let dns_servers = {
            let carries_ipv4 = matches!(session.client_address, IpNet::V4(_))
                || matches!(session.client_address_v6, Some(IpNet::V4(_)));
            let carries_ipv6 = matches!(session.client_address, IpNet::V6(_))
                || matches!(session.client_address_v6, Some(IpNet::V6(_)));
            // Android's Builder owns DNS and needs a final list (owner Q5:
            // Apple parity, i.e. fallback resolvers even for an empty
            // configuration). Desktop keeps its documented empty-stays-empty rule.
            #[cfg(target_os = "android")]
            let plan = crate::network::dns::plan_android_dns(
                carries_ipv4,
                carries_ipv6,
                &self.config.network.dns_servers,
            );
            #[cfg(not(target_os = "android"))]
            let plan = {
                let full_tunnel = self
                    .config
                    .network
                    .routes
                    .iter()
                    .any(|r| r.prefix_len() == 0);
                crate::network::dns::plan_desktop_dns_for_routes(
                    carries_ipv4,
                    carries_ipv6,
                    &self.config.network.dns_servers,
                    full_tunnel,
                )
            };
            if !plan.dropped.is_empty() {
                warn!(
                    "Excluded DNS resolvers on address families not carried by the tunnel: {:?}; selected resolvers: {:?}",
                    plan.dropped, plan.install
                );
            }
            plan.install
        };
        // The Apple app applies its own family filter and fallback in Swift.
        #[cfg(target_os = "ios")]
        let dns_servers = self.config.network.dns_servers.clone();

        // 5. Create TUN interface
        let interface: Interface<I> = Interface::create(
            session.client_address,
            session.client_address_v6,
            self.config.connection.mtu,
            Some(session.server_address.addr()),
            session.server_address_v6.map(|n: ipnet::IpNet| n.addr()),
            self.config.network.interface_name.clone(),
            // TunRsInterface owns the synthetic routes internally. Keeping the
            // original list here avoids changing FFI-managed mobile settings.
            Some(self.config.network.routes.clone()),
            Some(dns_servers),
        )?;

        // 6. Start relay (single-connection or MUX)
        let primary_reader = session.reader;
        let primary_writer = session.writer;
        let session_id = session.session_id;
        // Per-connection nonce pair negotiated during the primary auth; every
        // relay path (single or MUX) derives its keys from its OWN exchange.
        let primary_nonces = session.inner_nonces;
        let target_parallel_connections = self.config.transport.parallel_connections;
        let use_mux = target_parallel_connections > 1;

        let mut relayer = if use_mux {
            self.setup_mux_relay(
                interface,
                primary_reader,
                primary_writer,
                session_id,
                primary_nonces,
                &resolved_addrs,
                remote_addr,
                &protocol,
            )
            .await?
        } else {
            ClientRelayer::start(
                interface,
                primary_reader,
                primary_writer,
                self.config.obfuscation.clone(),
                self.config.camouflage.inner_key.clone(),
                primary_nonces,
            )?
        };

        // 7. Signal successful connection (routes and DNS are already installed)
        if let Some(tx) = connection_event_tx {
            let _ = tx.send(());
        }

        // 8. Wait for shutdown — explicitly await relayer teardown before
        // returning so Interface::drop cleans up /1 routes and DNS before
        // `_route_guards` is dropped.
        if let Some(signal) = shutdown_signal {
            tokio::select! {
                res = relayer.wait_for_shutdown() => res?,
                _ = signal => {
                    info!("Shutdown signal received, closing connection...");
                    if let Err(e) = relayer.shutdown().await {
                        warn!("Relayer shutdown returned error: {e}");
                    }
                }
            }
        } else {
            relayer.wait_for_shutdown().await?;
        }

        Ok(())
    }

    /// Sets up exclusion routes for anti-loop and user-configured excluded networks.
    ///
    /// Server IP anti-loop is normally handled by socket binding (IP_BOUND_IF /
    /// SO_BINDTODEVICE). `server_ips` are the addresses for which that is not
    /// available (Windows, or physical interface detection failed for the
    /// family), and get a routing table entry via the physical gateway.
    /// User-configured `excluded_routes` get routing table entries, except
    /// those in a blackholed family or on an IPv6-less host.
    fn setup_exclusion_routes(
        config: &ClientConfig,
        server_ips: &[IpAddr],
        active_server_ip: IpAddr,
        dropped_family: Option<crate::network::route::IpFamily>,
        tunnel_nets: &[IpNet],
    ) -> Result<Vec<crate::network::route::ExclusionRouteGuard>> {
        use crate::network::route::{
            add_routes, get_gateway_for, verify_existing_route, ExclusionRouteGuard, RouteTarget,
        };

        let mut route_guards: Vec<ExclusionRouteGuard> = Vec::new();

        let tun_name = config.network.interface_name.as_deref();

        // Add every captured server-pool host exclusion that socket binding
        // does not protect. The caller has already matched these addresses
        // against the planned routes, including synthetic /1s.
        for server_ip in server_ips.iter().copied() {
            let server_net: ipnet::IpNet = match server_ip {
                IpAddr::V4(v4) => ipnet::IpNet::V4(ipnet::Ipv4Net::new(v4, 32).unwrap()),
                IpAddr::V6(v6) => ipnet::IpNet::V6(ipnet::Ipv6Net::new(v6, 128).unwrap()),
            };

            // Without a physical gateway for the server IP, tunnel traffic
            // could loop through the TUN; fail closed. Guards already
            // collected are dropped (and cleaned up) on error return.
            let Some(target) =
                resolve_server_ip_gateway(server_ip, active_server_ip, get_gateway_for(server_ip))?
            else {
                continue;
            };
            match classify_target_tun(
                &target,
                tun_name,
                tunnel_nets,
                cfg!(target_os = "windows"),
                gateway_interface,
            ) {
                TunCheck::Safe => {}
                TunCheck::UsesTun => {
                    return Err(crate::TurboError::system(format!(
                        "the route to server IP {server_ip} goes through the configured TUN \
                         interface {target:?} (stale routes from a previous session?); remove \
                         them and reconnect"
                    )));
                }
                TunCheck::Unknown => {
                    return Err(crate::TurboError::system(format!(
                        "cannot determine the interface used to reach server IP {server_ip} \
                         via {target:?}; refusing to risk a tunnel loop"
                    )));
                }
            }
            let (iface, result) = match &target {
                RouteTarget::Gateway(_) => (
                    "auto".to_string(),
                    add_routes(&[server_net], &target, "auto"),
                ),
                RouteTarget::GatewayOnInterface(_, iface) | RouteTarget::Interface(iface) => {
                    (iface.clone(), add_routes(&[server_net], &target, iface))
                }
            };
            match result {
                Ok(created) if created.is_empty() => {
                    // Not ours, so never touched; but it must send the
                    // server somewhere that is not the tunnel. Fail
                    // closed if it does not go where we asked.
                    verify_existing_route(&server_net, &target, &iface)?;
                    info!(
                        "Server IP route {} already exists and matches; not owned, left in place",
                        server_net
                    );
                }
                Ok(_) => {
                    info!(
                        "Added server IP exclusion route: {} (anti-loop)",
                        server_net
                    );
                    route_guards.push(ExclusionRouteGuard {
                        network: server_net,
                        target: target.clone(),
                        interface: iface,
                    });
                }
                Err(e) => {
                    // Without this route the tunnel's own traffic could
                    // loop through the TUN; fail closed. Guards already
                    // collected are dropped (and cleaned up) on return.
                    return Err(crate::TurboError::system(format!(
                        "failed to add the server IP exclusion route for {server_net} \
                         (needed to keep tunnel traffic from looping): {e}"
                    )));
                }
            }
        }

        if config.network.excluded_routes.is_empty() {
            return Ok(route_guards);
        }

        let canonical_routes = canonical_excluded_routes(&config.network.excluded_routes);
        for excluded_route in &canonical_routes {
            let ipv6_disabled = excluded_route.addr().is_ipv6() && host_ipv6_disabled();
            if let Some(reason) =
                excluded_route_skip_reason(*excluded_route, dropped_family, ipv6_disabled)
            {
                warn!("Skipping excluded route {}: {}", excluded_route, reason);
                continue;
            }
            let probe = excluded_route_probe_addr(*excluded_route)?;
            let Some(target) = resolve_excluded_route_gateway(
                *excluded_route,
                get_gateway_for(probe),
                EXCLUDED_ROUTE_GATEWAY_FAIL_CLOSED,
            )?
            else {
                continue;
            };
            match classify_target_tun(
                &target,
                tun_name,
                tunnel_nets,
                cfg!(target_os = "windows"),
                gateway_interface,
            ) {
                TunCheck::Safe => {}
                TunCheck::UsesTun => {
                    return Err(crate::TurboError::system(format!(
                        "the route to configured excluded route {excluded_route} goes through \
                         the configured TUN interface {target:?} (stale routes from a previous \
                         session?); remove them and reconnect"
                    )));
                }
                TunCheck::Unknown => {
                    warn!(
                        "Skipping excluded route {}: cannot prove {:?} avoids the TUN",
                        excluded_route, target
                    );
                    continue;
                }
            }

            let (iface_to_use, result) = match &target {
                RouteTarget::Gateway(gw) => {
                    info!(
                        "Detected gateway for excluded route {}: {}. Adding exclusion route.",
                        excluded_route, gw
                    );
                    (
                        "auto".to_string(),
                        add_routes(&[*excluded_route], &target, "auto"),
                    )
                }
                RouteTarget::GatewayOnInterface(gw, iface) => {
                    info!(
                        "Detected gateway for excluded route {}: {} on {}. Adding exclusion route.",
                        excluded_route, gw, iface
                    );
                    (
                        iface.clone(),
                        add_routes(&[*excluded_route], &target, iface),
                    )
                }
                RouteTarget::Interface(iface) => {
                    info!(
                        "Detected interface for excluded route {}: {}. Adding exclusion route.",
                        excluded_route, iface
                    );
                    (
                        iface.clone(),
                        add_routes(&[*excluded_route], &target, iface),
                    )
                }
            };

            match result {
                Ok(created) if created.is_empty() => {
                    verify_existing_route(excluded_route, &target, &iface_to_use)?;
                    info!(
                        "Exclusion route {} already exists and matches; not owned, left in place",
                        excluded_route
                    );
                }
                Ok(_) => {
                    info!("Added exclusion route for {}", excluded_route);
                    route_guards.push(ExclusionRouteGuard {
                        network: *excluded_route,
                        target: target.clone(),
                        interface: iface_to_use,
                    });
                }
                Err(e) => {
                    return Err(crate::TurboError::system(format!(
                        "failed to add the configured excluded route {excluded_route}: {e}"
                    )));
                }
            }
        }

        Ok(route_guards)
    }

    /// Authenticates the connection and stores address assignments.
    ///
    /// Splits the transport stream, sends credentials, and receives the
    /// session configuration (client/server addresses, session ID).
    async fn authenticate_connection(
        &mut self,
        tls_stream: TransportStream,
    ) -> Result<
        crate::auth::client_auth::AuthenticatedSession<
            tokio::io::ReadHalf<TransportStream>,
            tokio::io::WriteHalf<TransportStream>,
        >,
    > {
        let (read_half, write_half) = tokio::io::split(tls_stream);

        let authenticator = Box::new(UsersFileClientAuthenticator::new(
            &self.config.authentication,
            self.config.static_client_ip,
            self.config.static_client_ip_v6,
        ));
        let auth_client = AuthClient::new(
            authenticator,
            Duration::from_secs(self.config.connection.timeout_s),
            // Encrypt & authenticate auth handshake + exchange a fresh
            // per-connection nonce when inner encryption is enabled.
            self.config.obfuscation.inner_encryption,
            self.config.camouflage.inner_key.clone(),
        );

        let session = auth_client.authenticate(read_half, write_half).await?;

        info!("Successfully authenticated");
        tracing::debug!("Session ID: {:02x?}", session.session_id);
        info!(
            "Parallel connections configured: {}",
            self.config.transport.parallel_connections
        );
        info!("Received client address: {} (v4)", session.client_address);
        if let Some(v6) = session.client_address_v6 {
            info!("Received client address: {v6} (v6)");
        }
        info!("Received server address: {} (v4)", session.server_address);
        if let Some(v6) = session.server_address_v6 {
            info!("Received server address: {v6} (v6)");
        }

        self.client_address = Some(session.client_address);
        self.server_address = Some(session.server_address);

        Ok(session)
    }

    pub fn client_address(&self) -> Option<IpNet> {
        self.client_address
    }

    pub fn server_address(&self) -> Option<IpNet> {
        self.server_address
    }

    pub fn config(&self) -> &ClientConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::{
        canonical_excluded_routes, classify_target_tun, excluded_route_probe_addr,
        excluded_route_skip_reason, plan_protection, resolve_excluded_route_gateway,
        resolve_server_ip_gateway, server_ips_captured_by_routes, server_ips_needing_exclusion,
        ProtectedFamilies, TunCheck, EXCLUDED_ROUTE_GATEWAY_FAIL_CLOSED,
    };
    use crate::network::route::{ClientRoutePlan, IpFamily, RouteTarget};
    use ipnet::IpNet;
    use std::net::IpAddr;

    #[test]
    fn windows_exclusion_candidates_include_the_whole_captured_server_pool() {
        let primary = "10.0.0.2/32".parse().unwrap();
        let configured = ["0.0.0.0/0".parse().unwrap()];
        let plan = ClientRoutePlan::new(primary, None, &configured);
        let v4: IpAddr = "192.0.2.10".parse().unwrap();
        let v6_a: IpAddr = "2001:db8::10".parse().unwrap();
        let v6_b: IpAddr = "2001:db8::20".parse().unwrap();

        let captured = server_ips_captured_by_routes(&[v6_a, v4, v6_b, v6_a], plan.routes());

        assert_eq!(captured.len(), 3);
        assert!(captured.contains(&v4));
        assert!(captured.contains(&v6_a));
        assert!(captured.contains(&v6_b));
    }

    #[test]
    fn server_ip_gateway_missing_fails_closed_for_active_family_only() {
        let server_ip: IpAddr = "198.51.100.10".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let gw = RouteTarget::Gateway("192.0.2.1".parse().unwrap());

        assert_eq!(
            resolve_server_ip_gateway(server_ip, server_ip, Ok(gw.clone())).unwrap(),
            Some(gw)
        );
        let err = resolve_server_ip_gateway(
            server_ip,
            server_ip,
            Err(crate::TurboError::system("GetBestRoute2 failed")),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("198.51.100.10") && err.contains("GetBestRoute2 failed"),
            "{err}"
        );
        // An unreachable inactive family is skipped, not fatal.
        assert_eq!(
            resolve_server_ip_gateway(v6, server_ip, Err(crate::TurboError::system("ENETUNREACH")))
                .unwrap(),
            None
        );
    }

    #[test]
    fn unprotected_families_get_server_exclusions() {
        let v4: IpAddr = "192.0.2.10".parse().unwrap();
        let v6: IpAddr = "2001:db8::10".parse().unwrap();
        let none = ProtectedFamilies::default();
        let mut v4_only = ProtectedFamilies::default();
        v4_only.mark(v4);
        assert!(v4_only.covers(v4) && !v4_only.covers(v6));

        // Detection failed everywhere: every captured address is excluded.
        assert_eq!(
            server_ips_needing_exclusion(&[v4, v6], none, true),
            [v4, v6]
        );
        // Only the v4 family is protected: v6 still gets a route.
        assert_eq!(server_ips_needing_exclusion(&[v4, v6], v4_only, true), [v6]);
        // Windows has no socket binding: protection is irrelevant.
        assert_eq!(
            server_ips_needing_exclusion(&[v4, v6], v4_only, false),
            [v4, v6]
        );
    }

    #[test]
    fn excluded_routes_are_canonicalised_and_deduplicated() {
        let routes: Vec<IpNet> = ["10.0.0.5/8", "10.0.0.0/8", "192.168.1.0/24", "10.1.2.3/8"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let got = canonical_excluded_routes(&routes);
        let want: Vec<IpNet> = ["10.0.0.0/8", "192.168.1.0/24"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn stale_tun_target_is_classified() {
        let gw: IpAddr = "10.8.0.1".parse().unwrap();
        let on_tun = RouteTarget::GatewayOnInterface(gw, "tun0".into());
        let none = |_| None;
        assert_eq!(
            classify_target_tun(&on_tun, Some("tun0"), &[], false, none),
            TunCheck::UsesTun
        );
        assert_eq!(
            classify_target_tun(
                &RouteTarget::Interface("tun0".into()),
                Some("tun0"),
                &[],
                false,
                none
            ),
            TunCheck::UsesTun
        );
        assert_eq!(
            classify_target_tun(&on_tun, Some("tun1"), &[], false, none),
            TunCheck::Safe
        );
        assert_eq!(
            classify_target_tun(&on_tun, None, &[], false, none),
            TunCheck::Safe
        );
        // Bare gateway: resolved interface decides; unresolved is not safe.
        let bare = RouteTarget::Gateway(gw);
        assert_eq!(
            classify_target_tun(&bare, Some("tun0"), &[], false, |_| Some("tun0".into())),
            TunCheck::UsesTun
        );
        assert_eq!(
            classify_target_tun(&bare, Some("tun0"), &[], false, |_| Some("eth0".into())),
            TunCheck::Safe
        );
        assert_eq!(
            classify_target_tun(&bare, Some("tun0"), &[], false, none),
            TunCheck::Unknown
        );
        assert_eq!(
            classify_target_tun(&bare, None, &[], false, none),
            TunCheck::Safe
        );
    }

    #[test]
    fn lenient_windows_gateway_outside_tunnel_is_safe() {
        let nets: Vec<IpNet> = vec!["10.8.0.0/24".parse().unwrap()];
        let outside = RouteTarget::Gateway("192.168.1.1".parse().unwrap());
        let inside = RouteTarget::Gateway("10.8.0.1".parse().unwrap());
        let none = |_| None;
        let check =
            |t: &RouteTarget, lenient| classify_target_tun(t, Some("tun0"), &nets, lenient, none);
        assert_eq!(check(&outside, true), TunCheck::Safe);
        assert_eq!(check(&inside, true), TunCheck::Unknown);
        assert_eq!(check(&outside, false), TunCheck::Unknown);
    }

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    #[test]
    fn probe_outcome_requires_bind_capability() {
        use super::{classify_probe, ProbeOutcome};
        assert_eq!(classify_probe("eth0", None, true), ProbeOutcome::Adopt);
        assert_eq!(
            classify_probe("eth0", Some("eth0"), true),
            ProbeOutcome::Agree
        );
        assert_eq!(
            classify_probe("eth1", Some("eth0"), true),
            ProbeOutcome::Differs
        );
        // CAP_NET_ADMIN-only: detection worked but binding is denied.
        assert_eq!(
            classify_probe("eth0", None, false),
            ProbeOutcome::BindDenied
        );
        assert!(ProbeOutcome::Adopt.protected() && ProbeOutcome::Agree.protected());
        assert!(!ProbeOutcome::Differs.protected() && !ProbeOutcome::BindDenied.protected());
    }

    #[test]
    fn protection_plan_follows_probe_results() {
        let v4: IpAddr = "192.0.2.10".parse().unwrap();
        let v6: IpAddr = "2001:db8::10".parse().unwrap();
        let captured = [v4, v6];
        // Both probes failed: both families get exclusion routes.
        let p = plan_protection(&[(v4, false), (v6, false)], &captured, true, true);
        assert_eq!(p.exclusion_ips, vec![v4, v6]);
        assert!(p.install_routes);
        // AAAA unreachable on an IPv4-only host: v4 stays protected, v6 excluded.
        let p = plan_protection(&[(v4, true), (v6, false)], &captured, true, true);
        assert_eq!(p.exclusion_ips, vec![v6]);
        // No probes at all (macOS sandbox): everything excluded.
        let p = plan_protection(&[], &captured, true, true);
        assert_eq!(p.exclusion_ips, vec![v4, v6]);
        // Windows: always excluded despite successful probes.
        let p = plan_protection(&[(v4, true), (v6, true)], &captured, false, true);
        assert_eq!(p.exclusion_ips, vec![v4, v6]);
        // OS VPN API: no host routes installed.
        let p = plan_protection(&[(v4, true)], &captured, true, false);
        assert!(!p.install_routes);
    }

    #[test]
    fn excluded_route_probe_avoids_unspecified_address() {
        let probe = |s: &str| excluded_route_probe_addr(s.parse().unwrap());
        assert_eq!(
            probe("10.1.0.0/16").unwrap(),
            "10.1.0.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            probe("0.0.0.0/1").unwrap(),
            "1.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(probe("::/2").unwrap(), "2000::1".parse::<IpAddr>().unwrap());
        for bad in [
            "0.0.0.0/0",
            "0.0.0.0/8",
            "0.0.0.0/24",
            "::/0",
            "::/3",
            "::/64",
        ] {
            assert!(probe(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn excluded_route_skipped_for_dropped_family_or_ipv6_less_host() {
        let v4: IpNet = "192.168.0.0/16".parse().unwrap();
        let v6: IpNet = "2001:db8::/32".parse().unwrap();
        assert!(excluded_route_skip_reason(v6, Some(IpFamily::Ipv6), false).is_some());
        assert!(excluded_route_skip_reason(v4, Some(IpFamily::Ipv6), false).is_none());
        assert!(excluded_route_skip_reason(v4, Some(IpFamily::Ipv4), false).is_some());
        assert!(excluded_route_skip_reason(v6, None, true).is_some());
        assert!(excluded_route_skip_reason(v4, None, true).is_none());
        assert!(excluded_route_skip_reason(v6, None, false).is_none());
    }

    #[test]
    fn excluded_route_gateway_missing_fails_closed_on_desktop_and_skips_on_mobile() {
        let excluded: IpNet = "10.20.0.0/16".parse().unwrap();
        let gw = RouteTarget::GatewayOnInterface("192.0.2.1".parse().unwrap(), "eth0".into());

        // Success returns Some(target) regardless of platform policy.
        assert_eq!(
            resolve_excluded_route_gateway(excluded, Ok(gw.clone()), true).unwrap(),
            Some(gw.clone())
        );
        assert_eq!(
            resolve_excluded_route_gateway(excluded, Ok(gw.clone()), false).unwrap(),
            Some(gw)
        );

        // Desktop (fail_closed = true) aborts connect on missing gateway.
        let err = resolve_excluded_route_gateway(
            excluded,
            Err(crate::TurboError::system("no route to host")),
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("10.20.0.0/16") && err.contains("no route to host"),
            "{err}"
        );

        // Mobile (fail_closed = false) warns and skips.
        assert_eq!(
            resolve_excluded_route_gateway(
                excluded,
                Err(crate::TurboError::system("not supported on iOS")),
                false,
            )
            .unwrap(),
            None
        );

        // Compile-time policy matches current target family.
        assert_eq!(
            EXCLUDED_ROUTE_GATEWAY_FAIL_CLOSED,
            !cfg!(any(target_os = "ios", target_os = "android"))
        );
    }
}

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::auth::server_auth::AuthServer;
use crate::config::CamouflageConfig;
use crate::config::ServerConfig;
use crate::network::packet::Packet;
use crate::server::address_pool::AddressPool;
use crate::server::handler::{self, ConnAuth};
use crate::transport::udp::QuicStream;
use crate::{Result, TurboError};

use bytes::Bytes;
use dashmap::DashMap;
use quinn::{Endpoint, ServerConfig as QuicServerConfig};
use tokio::sync::mpsc::Sender;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info, warn};

use super::{pre_auth_handshake_timeout, MAX_CONCURRENT_PRE_AUTH};
use crate::server::session::SessionContext;

/// Concurrent bidirectional streams a client may hold open on one QUIC
/// connection (each carries one tunnel). The client multiplexes all its tunnel
/// streams (`parallel_connections`, unbounded) over a single connection and
/// quinn's `open_bi` blocks at this limit, so it must be generous. Pre-auth is
/// separately limited to one live stream per unauthenticated connection, so the
/// larger value costs little.
const MAX_BIDI_STREAMS_PER_CONNECTION: u32 = 256;

type ConnectionQueues = Arc<DashMap<std::net::IpAddr, Sender<Bytes>>>;
type SessionQueues = Arc<DashMap<[u8; 8], SessionContext>>;

/// Counts one live stream on a connection. On drop (normal end or unwind from
/// a panicking handler) it first closes the connection when it is still
/// unauthenticated, and only then releases the slot and wakes the accept loop,
/// so the loop can never admit another unauthenticated stream in between.
struct LiveStream {
    counter: Arc<AtomicUsize>,
    state: Arc<ConnAuth>,
    close_if_unauthenticated: Box<dyn Fn() + Send + Sync>,
}

impl LiveStream {
    fn new(
        counter: Arc<AtomicUsize>,
        state: Arc<ConnAuth>,
        close_if_unauthenticated: Box<dyn Fn() + Send + Sync>,
    ) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            counter,
            state,
            close_if_unauthenticated,
        }
    }
}

impl Drop for LiveStream {
    fn drop(&mut self) {
        if should_close_after_stream_end(self.state.is_set()) {
            (self.close_if_unauthenticated)();
        }
        self.counter.fetch_sub(1, Ordering::AcqRel);
        self.state.wake();
    }
}

/// An extra stream arrived on an unauthenticated connection that still has a
/// live pre-auth stream. A legit client opens secondary streams right after
/// its primary's `Authenticated` reply, which can beat the server setting the
/// flag, so wait (bounded) for a state change and re-evaluate. Returns whether
/// the stream may be admitted. `Notified` is created and enabled before each
/// re-check and `notify_one` stores a permit, so no change is missed.
async fn wait_for_admission(
    state: &ConnAuth,
    live_streams: &AtomicUsize,
    timeout: std::time::Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let notified = state.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        // Load live before auth (see the accept loop).
        let live = live_streams.load(Ordering::Acquire);
        if admit_new_stream(state.is_set(), live) {
            return true;
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            return false;
        }
    }
}

/// Non-blocking pre-auth slot acquisition (`None` when the cap is reached).
fn try_pre_auth_permit(slots: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    slots.clone().try_acquire_owned().ok()
}

/// Deadline for the next `accept_bi()`: a connection that has never
/// authenticated and holds no live stream gets the pre-auth deadline, so a
/// peer cannot park it between streams. Authenticated connections are
/// unbounded (multiplexed tunnels are long-lived).
fn accept_deadline(
    authenticated: bool,
    live_streams: usize,
    pre_auth_timeout: std::time::Duration,
) -> Option<std::time::Duration> {
    (!authenticated && live_streams == 0).then_some(pre_auth_timeout)
}

/// Before authentication a connection may hold at most one live stream;
/// once authenticated it may multiplex (each extra stream takes its own
/// pre-auth permit).
fn admit_new_stream(authenticated: bool, live_streams: usize) -> bool {
    authenticated || live_streams == 0
}

/// A stream ended (Ok or Err) on a connection that never authenticated:
/// close the whole connection.
fn should_close_after_stream_end(authenticated: bool) -> bool {
    !authenticated
}

/// Awaits `fut` under `deadline` when one is given. `None` means the deadline
/// elapsed. Used to bound the time a connection may hold its pre-auth permit
/// before opening its first stream.
async fn within_deadline<F: std::future::Future>(
    deadline: Option<std::time::Duration>,
    fut: F,
) -> Option<F::Output> {
    match deadline {
        Some(d) => tokio::time::timeout(d, fut).await.ok(),
        None => Some(fut.await),
    }
}

/// Maximum concurrent QUIC connections accepted by the server endpoint.
const MAX_CONCURRENT_QUIC_CONNECTIONS: u32 = 4096;

/// Maximum concurrent streams in the pre-auth phase per QUIC connection so a
/// single authenticated connection cannot starve global `pre_auth_slots`.
const MAX_CONCURRENT_AUTH_STREAMS_PER_CONN: usize = 8;

/// Guard that closes the QUIC endpoint when the listener exits or is aborted.
struct EndpointCloseGuard(Endpoint);

impl Drop for EndpointCloseGuard {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"server shutting down");
    }
}

/// Configures QUIC server crypto using rustls
fn configure_server_crypto(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    camouflage: &CamouflageConfig,
) -> Result<rustls::ServerConfig> {
    let cert_file = std::fs::File::open(cert_path).map_err(|e| {
        TurboError::config_error(format!("Failed to open cert file {:?}: {}", cert_path, e))
    })?;
    let mut cert_reader = std::io::BufReader::new(cert_file);

    // Load certificates
    let certs = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| TurboError::config_error(format!("Failed to parse certificates: {}", e)))?;

    let key_file = std::fs::File::open(key_path).map_err(|e| {
        TurboError::config_error(format!("Failed to open key file {:?}: {}", key_path, e))
    })?;
    let mut key_reader = std::io::BufReader::new(key_file);

    // Load private key
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| TurboError::config_error(format!("Failed to parse private key: {}", e)))?
        .ok_or_else(|| TurboError::config_error("No private key found in file"))?;

    let mut server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| TurboError::config_error(format!("Invalid TLS configuration: {}", e)))?;

    // Set ALPN protocols (h3 for QUIC camouflage)
    server_config.alpn_protocols = crate::constants::QUIC_ALPN_PROTOCOLS
        .iter()
        .map(|p| p.to_vec())
        .collect();

    // JLS camouflage — forward unauthed connections to upstream, anti-active-probing
    if camouflage.is_jls() {
        let pwd = camouflage.jls_password.clone().ok_or_else(|| {
            TurboError::config_error("JLS camouflage requires jls_password to be set")
        })?;
        let iv = camouflage
            .jls_iv
            .clone()
            .ok_or_else(|| TurboError::config_error("JLS camouflage requires jls_iv to be set"))?;
        let upstream_addr = format!("{}:443", camouflage.target_sni);
        let upstream_sni = camouflage.target_sni.clone();
        server_config.jls_config = rustls::jls::JlsServerConfig::new(
            pwd,
            iv,
            Some(upstream_addr.clone()),
            Some(upstream_sni),
        )
        .enable(true)
        .into();
        info!("JLS camouflage enabled (upstream: {})", upstream_addr);
    }

    Ok(server_config)
}

/// Runs the QUIC listener
pub async fn run_quic_listener(
    config: ServerConfig,
    auth_server: Arc<AuthServer>,
    ingress_queue: Sender<Packet>,
    connection_queues: ConnectionQueues,
    session_queues: SessionQueues,
    address_pool: Arc<AddressPool>,
) -> Result<()> {
    let bind_addr = SocketAddr::new(config.bind_address, config.quic_bind_port);

    // Configure crypto
    let crypto_config = configure_server_crypto(
        &config.certificate_file,
        &config.certificate_key_file,
        &config.camouflage,
    )?;
    let server_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(crypto_config).map_err(|e| {
            TurboError::config_error(format!("Failed to create QUIC server crypto: {}", e))
        })?;
    let mut server_config = QuicServerConfig::with_crypto(Arc::new(server_crypto));

    // Bounded server-side receive windows & stream limits to prevent pre-auth
    // out-of-order stream frame memory exhaustion.
    let mut transport = crate::transport::udp::server_transport_config(
        config.connection.keep_alive_interval_s,
        config.connection.timeout_s,
        config.connection.outer_mtu,
    );
    transport.max_concurrent_bidi_streams(MAX_BIDI_STREAMS_PER_CONNECTION.into());
    transport.max_concurrent_uni_streams(0u32.into());
    server_config.transport_config(Arc::new(transport));

    let endpoint = Endpoint::server(server_config, bind_addr)
        .map_err(|e| TurboError::system(format!("Failed to bind QUIC socket: {}", e)))?;
    let _endpoint_guard = EndpointCloseGuard(endpoint.clone());

    info!("Starting QUIC server on: {}", bind_addr);

    // Pre-auth cap shared by every QUIC handshake and unauthenticated stream
    // (same bound as the TCP listener's pre-auth slots).
    let pre_auth_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_PRE_AUTH));
    // Hard cap on total live QUIC connections (authenticated + handshaking).
    let conn_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_QUIC_CONNECTIONS as usize));

    while let Some(connecting) = endpoint.accept().await {
        // Validate peer address via QUIC Retry token before allocating any
        // server-side handshake state or consuming pre-auth slots.
        if !connecting.remote_address_validated() && connecting.may_retry() {
            let _ = connecting.retry();
            continue;
        }
        let Ok(conn_permit) = conn_slots.clone().try_acquire_owned() else {
            warn!(
                "QUIC connection cap ({}) reached; refusing {}",
                MAX_CONCURRENT_QUIC_CONNECTIONS,
                connecting.remote_address()
            );
            connecting.refuse();
            continue;
        };
        // Fail closed: refuse new handshakes once the pre-auth cap is reached.
        let Some(handshake_permit) = try_pre_auth_permit(&pre_auth_slots) else {
            warn!(
                "QUIC pre-auth cap ({}) reached; refusing {}",
                MAX_CONCURRENT_PRE_AUTH,
                connecting.remote_address()
            );
            connecting.refuse();
            continue;
        };
        let pre_auth_slots = pre_auth_slots.clone();
        let first_stream_timeout = pre_auth_handshake_timeout(&config);
        // A pending second stream waits for the first stream's authentication,
        // which may legitimately take up to the full auth deadline.
        let auth_deadline = auth_server.authentication_deadline();
        let auth_server = auth_server.clone();
        let ingress_queue = ingress_queue.clone();
        let connection_queues = connection_queues.clone();
        let session_queues = session_queues.clone();
        let address_pool = address_pool.clone();
        let obfuscation = config.obfuscation.clone();
        let inner_key = config.camouflage.inner_key.clone();

        tokio::spawn(async move {
            let _conn_permit = conn_permit;
            let remote = connecting.remote_address();
            let connection = match tokio::time::timeout(first_stream_timeout, connecting).await {
                Ok(Ok(conn)) => conn,
                Err(_) => {
                    warn!(
                        "QUIC handshake from {} not completed within {:?}; dropping",
                        remote, first_stream_timeout
                    );
                    return;
                }
                Ok(Err(e)) => {
                    warn!(
                        "QUIC handshake failed from {} ({}): {:?}",
                        remote,
                        if remote.is_ipv4() { "IPv4" } else { "IPv6" },
                        e,
                    );
                    return;
                }
            };

            let remote_addr = connection.remote_address();
            debug!("QUIC connection established from {}", remote_addr);

            // The handshake permit travels with the connection's first
            // stream; later streams take their own.
            let mut first_permit = Some(handshake_permit);

            // Per-connection cap on simultaneously authenticating streams so one
            // authenticated QUIC connection cannot exhaust global `pre_auth_slots`.
            let conn_auth_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_AUTH_STREAMS_PER_CONN));

            // Set during auth, once every credential and join check has
            // passed (just before the `Authenticated` reply): the
            // handler's return value says nothing about authentication (the
            // relay returns Err on a normal disconnect).
            let authenticated = Arc::new(ConnAuth::default());
            let live_streams = Arc::new(AtomicUsize::new(0));

            // Accept bidirectional streams in a loop (Multiplexing)
            loop {
                let live = live_streams.load(Ordering::Acquire);
                let deadline = accept_deadline(authenticated.is_set(), live, first_stream_timeout);
                let accepted = match within_deadline(deadline, connection.accept_bi()).await {
                    Some(accepted) => accepted,
                    None => {
                        warn!(
                            "QUIC peer {} opened no stream within {:?}; closing",
                            remote_addr, first_stream_timeout
                        );
                        connection.close(0u32.into(), b"");
                        break; // `first_permit` drops here
                    }
                };
                match accepted {
                    Ok((send, recv)) => {
                        let stream = QuicStream::new(send, recv);

                        // Same load order as the deadline: live, then auth.
                        let live = live_streams.load(Ordering::Acquire);
                        if !admit_new_stream(authenticated.is_set(), live)
                            && !wait_for_admission(&authenticated, &live_streams, auth_deadline)
                                .await
                        {
                            warn!(
                                "QUIC peer {} opened a second stream before authenticating; \
                                 closing",
                                remote_addr
                            );
                            drop(stream);
                            connection.close(0u32.into(), b"");
                            break;
                        }

                        // The connection may have closed while we waited.
                        if connection.close_reason().is_some() {
                            drop(stream);
                            break;
                        }

                        let Ok(conn_auth_permit) = conn_auth_slots.clone().try_acquire_owned()
                        else {
                            warn!(
                                "QUIC peer {} exceeded per-connection concurrent auth stream limit ({}); dropping stream",
                                remote_addr, MAX_CONCURRENT_AUTH_STREAMS_PER_CONN
                            );
                            drop(stream);
                            continue;
                        };

                        let permit = match first_permit
                            .take()
                            .or_else(|| try_pre_auth_permit(&pre_auth_slots))
                        {
                            Some(permit) => permit,
                            None => {
                                warn!(
                                    "QUIC pre-auth cap reached; dropping stream from {}",
                                    remote_addr
                                );
                                drop(stream);
                                continue;
                            }
                        };

                        let auth_server = auth_server.clone();
                        let ingress_queue = ingress_queue.clone();
                        let connection_queues = connection_queues.clone();
                        let session_queues = session_queues.clone();
                        let address_pool = address_pool.clone();
                        let obfuscation = obfuscation.clone();
                        let inner_key = inner_key.clone();
                        let authenticated = authenticated.clone();
                        let connection = connection.clone();
                        let live_guard =
                            LiveStream::new(live_streams.clone(), authenticated.clone(), {
                                let connection = connection.clone();
                                Box::new(move || {
                                    warn!("QUIC peer {} never authenticated; closing", remote_addr);
                                    connection.close(0u32.into(), b"");
                                })
                            });

                        tokio::spawn(async move {
                            let result = handler::handle_authenticated_stream(
                                stream,
                                remote_addr,
                                "QUIC",
                                auth_server,
                                ingress_queue,
                                connection_queues,
                                session_queues,
                                address_pool,
                                obfuscation,
                                inner_key,
                                // Held through authentication, released by the
                                // handler on success or when it returns.
                                Some(handler::PreAuthPermit::paired(permit, conn_auth_permit)),
                                Some(authenticated.clone()),
                            )
                            .await;
                            match &result {
                                Ok(()) => debug!("QUIC stream finished: {}", remote_addr),
                                Err(e) => warn!("QUIC stream error {}: {}", remote_addr, e),
                            }
                            // The guard closes an unauthenticated connection
                            // before releasing its slot (also on panic).
                            drop(live_guard);
                        });
                    }
                    Err(e) => {
                        warn!(
                            "Connection closed or failed to accept stream from {}: {}",
                            remote_addr, e
                        );
                        break;
                    }
                }
            }
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unauthenticated_idle_connections_are_bounded_and_closed() {
        let t = std::time::Duration::from_secs(5);
        assert_eq!(accept_deadline(false, 0, t), Some(t));
        assert_eq!(accept_deadline(false, 1, t), None);
        assert_eq!(accept_deadline(true, 0, t), None);
        assert!(should_close_after_stream_end(false));
        assert!(!should_close_after_stream_end(true));
        assert!(admit_new_stream(false, 0));
        assert!(!admit_new_stream(false, 1));
        assert!(admit_new_stream(true, 5));
    }

    fn setup() -> (Arc<ConnAuth>, Arc<AtomicUsize>) {
        (Arc::new(ConnAuth::default()), Arc::new(AtomicUsize::new(1)))
    }

    #[tokio::test]
    async fn wait_admits_when_auth_set_during_wait() {
        let (st, live) = setup();
        let s2 = st.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            s2.set();
        });
        assert!(wait_for_admission(&st, &live, std::time::Duration::from_secs(5)).await);
    }

    #[tokio::test]
    async fn wait_admits_when_auth_already_set_or_live_drops() {
        let (st, live) = setup();
        st.set();
        assert!(wait_for_admission(&st, &live, std::time::Duration::from_secs(5)).await);
        let (st, live) = setup();
        live.store(0, Ordering::Release);
        let guard = LiveStream::new(live.clone(), st.clone(), Box::new(|| {}));
        assert_eq!(live.load(Ordering::Acquire), 1);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            drop(guard); // decrements `live` and wakes the waiter
        });
        assert!(wait_for_admission(&st, &live, std::time::Duration::from_secs(5)).await);
    }

    #[tokio::test]
    async fn wait_rejects_after_timeout() {
        let (st, live) = setup();
        let ok = wait_for_admission(&st, &live, std::time::Duration::from_millis(30)).await;
        assert!(!ok);
    }

    #[test]
    fn live_stream_guard_decrements_on_drop() {
        let c = Arc::new(AtomicUsize::new(0));
        let st = Arc::new(ConnAuth::default());
        st.set();
        let a = LiveStream::new(c.clone(), st.clone(), Box::new(|| {}));
        let b = LiveStream::new(c.clone(), st, Box::new(|| {}));
        assert_eq!(c.load(Ordering::Acquire), 2);
        drop(a);
        assert_eq!(c.load(Ordering::Acquire), 1);
        drop(b);
        assert_eq!(c.load(Ordering::Acquire), 0);
    }

    #[test]
    fn live_stream_guard_decrements_on_panic() {
        let c = Arc::new(AtomicUsize::new(0));
        let c2 = c.clone();
        let r = std::panic::catch_unwind(move || {
            let _g = LiveStream::new(c2, Arc::new(ConnAuth::default()), Box::new(|| {}));
            panic!("handler panic");
        });
        assert!(r.is_err());
        assert_eq!(c.load(Ordering::Acquire), 0);
    }

    fn panic_with_guard(authenticated: bool) -> (usize, usize) {
        let c = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let st = Arc::new(ConnAuth::default());
        if authenticated {
            st.set();
        }
        let (c2, closed2) = (c.clone(), closed.clone());
        let r = std::panic::catch_unwind(move || {
            let _g = LiveStream::new(
                c2,
                st,
                Box::new(move || {
                    // The slot must still be held when the close runs.
                    assert_eq!(closed2.fetch_add(1, Ordering::AcqRel), 0);
                }),
            );
            panic!("handler panic");
        });
        assert!(r.is_err());
        (c.load(Ordering::Acquire), closed.load(Ordering::Acquire))
    }

    #[test]
    fn panicking_unauthenticated_stream_closes_connection() {
        assert_eq!(panic_with_guard(false), (0, 1));
    }

    #[test]
    fn panicking_authenticated_stream_does_not_close_connection() {
        assert_eq!(panic_with_guard(true), (0, 0));
    }

    #[test]
    fn close_runs_before_slot_release() {
        let c = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(AtomicUsize::new(usize::MAX));
        let (c2, seen2) = (c.clone(), seen.clone());
        let g = LiveStream::new(
            c.clone(),
            Arc::new(ConnAuth::default()),
            Box::new(move || seen2.store(c2.load(Ordering::Acquire), Ordering::Release)),
        );
        drop(g);
        assert_eq!(seen.load(Ordering::Acquire), 1);
        assert_eq!(c.load(Ordering::Acquire), 0);
    }

    #[test]
    fn pre_auth_permits_are_capped_and_released() {
        let slots = Arc::new(Semaphore::new(2));
        let a = try_pre_auth_permit(&slots).expect("first permit");
        let _b = try_pre_auth_permit(&slots).expect("second permit");
        assert!(try_pre_auth_permit(&slots).is_none());
        drop(a);
        assert!(try_pre_auth_permit(&slots).is_some());
    }

    #[tokio::test]
    async fn within_deadline_bounds_a_stream_that_never_arrives() {
        let d = Some(std::time::Duration::from_millis(20));
        assert!(within_deadline(d, std::future::pending::<()>())
            .await
            .is_none());
        assert_eq!(within_deadline(d, async { 7 }).await, Some(7));
        assert_eq!(within_deadline(None, async { 8 }).await, Some(8));
    }
}

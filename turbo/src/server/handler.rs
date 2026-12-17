//! Unified client connection handler for TCP/TLS, QUIC, and other stream types.
//!
//! This module provides a generic `handle_authenticated_stream` function that
//! encapsulates the shared post-TLS-handshake logic: authentication, session
//! pooling, packet relay, and cleanup.

use std::net::SocketAddr;
use std::sync::Arc;

use crate::auth::server_auth::AuthServer;
use crate::server::address_pool::AddressPool;
use crate::server::session::{SessionContext, SessionDispatcher};

use crate::config::ObfuscationConfig;
use crate::network::packet::Packet;
use crate::Result;
use bytes::Bytes;
use ipnet::IpNet;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::{channel, Sender};
use tokio::sync::Notify;
use tokio::sync::OwnedSemaphorePermit;
use tracing::{debug, info, warn};

use super::connection;
use super::{ConnectionQueues, SessionQueues};

/// Per-connection authentication state shared between the QUIC accept loop and
/// stream handlers: the flag plus a wake-up for a loop waiting on it.
#[derive(Default)]
pub struct ConnAuth {
    flag: AtomicBool,
    notify: Notify,
}

impl ConnAuth {
    /// Marks the connection authenticated (Release) and wakes the accept loop.
    pub fn set(&self) {
        self.flag.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    pub fn is_set(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    /// Wakes the accept loop to re-evaluate (e.g. a stream ended). The permit
    /// is stored when nobody waits, so a wake-up is never lost.
    pub fn wake(&self) {
        self.notify.notify_one();
    }

    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}

/// Holds the semaphore permit(s) bounding the pre-authentication phase of a
/// stream (global pre-auth slot plus an optional per-connection slot for QUIC).
/// Dropped as soon as authentication completes or fails.
pub struct PreAuthPermit {
    _primary: OwnedSemaphorePermit,
    _secondary: Option<OwnedSemaphorePermit>,
}

impl PreAuthPermit {
    pub fn single(primary: OwnedSemaphorePermit) -> Self {
        Self {
            _primary: primary,
            _secondary: None,
        }
    }

    pub fn paired(primary: OwnedSemaphorePermit, secondary: OwnedSemaphorePermit) -> Self {
        Self {
            _primary: primary,
            _secondary: Some(secondary),
        }
    }
}

/// Handles a single client connection after the transport layer (TLS/QUIC) is established.
///
/// This unifies the duplicated logic from TCP `handle_client` and QUIC `handle_quic_client`.
/// It is generic over any stream type that implements `AsyncRead + AsyncWrite + Unpin + Send`.
///
/// ## Flow
/// 1. Split stream → authenticate
/// 2. Session pooling (primary vs secondary connection)
/// 3. Bidirectional packet relay
/// 4. Cleanup on disconnect
///
/// `pre_auth_permit` holds the pre-auth slot(s): released as soon as
/// authentication succeeds or fails. `on_authenticated` is set (Release) right
/// after successful authentication, before the relay starts.
#[allow(clippy::too_many_arguments)]
pub async fn handle_authenticated_stream<S>(
    stream: S,
    remote_addr: SocketAddr,
    protocol_label: &str,
    auth_server: Arc<AuthServer>,
    ingress_queue: Sender<Packet>,
    connection_queues: ConnectionQueues,
    session_queues: SessionQueues,
    address_pool: Arc<AddressPool>,
    obfuscation: ObfuscationConfig,
    inner_key: Option<String>,
    pre_auth_permit: Option<PreAuthPermit>,
    on_authenticated: Option<Arc<ConnAuth>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Split stream for authentication
    let (read_half, write_half) = tokio::io::split(stream);

    // Authenticate and retrieve streams back. Every peer await inside is
    // bounded by the auth timeout; the overall deadline is a backstop so
    // the pre-auth slot (F-01) can never be pinned by the peer.
    let lookup = |id: &[u8; 8], user: &str| {
        session_queues
            .get(id)
            .filter(|c| c.owner == user && c.connection_count.load(Ordering::Acquire) > 0)
            .map(|c| (c.client_address, c.client_address_v6))
    };
    // Flag the connection authenticated immediately BEFORE the Authenticated
    // reply is written, after all credential checks passed (never for a
    // rejected login), so the client can never observe a reply while the flag
    // is unset. It is deliberately NOT cleared if the reply write then fails
    // or the join re-check below finds the session gone: the credentials were
    // valid, and clearing could un-authenticate a connection whose other
    // stream already authenticated.
    let mark_authenticated = || {
        if let Some(state) = &on_authenticated {
            state.set();
        }
    };
    let outcome = match tokio::time::timeout(
        auth_server.authentication_deadline(),
        auth_server.authenticate_guarded_with(
            read_half,
            write_half,
            Some(&address_pool),
            Some(&lookup),
            Some(&mark_authenticated),
        ),
    )
    .await
    .unwrap_or_else(|_| Err(crate::error::AuthError::Timeout.into()))
    {
        Ok(result) => result,
        Err(e) => {
            warn!(
                "Authentication failed for '{}' ({}): {e}",
                remote_addr.ip(),
                protocol_label
            );
            return Err(e);
        }
    };
    let crate::auth::server_auth::AuthOutcome {
        username,
        client_address,
        client_address_v6,
        session_id,
        nonces: inner_nonces,
        reader: read_half,
        writer: write_half,
        reservation,
        is_join,
    } = outcome;

    // Authenticated: the connection leaves the bounded pre-auth phase and
    // frees its pre-auth slot (a failed auth returned above, dropping it).
    drop(pre_auth_permit);
    // Signal the caller (QUIC connection tracking) that authentication
    // succeeded, independent of how the relay later ends. Already set by the
    // pre-reply hook; repeat calls are harmless, so this is a backstop.
    if let Some(state) = &on_authenticated {
        state.set();
    }

    info!(
        "{} connection established: user = {}, client address = {}, remote address = {}, session_id = {:02x?}",
        protocol_label,
        username,
        client_address.addr(),
        remote_addr.ip(),
        session_id,
    );

    // Connection pooling logic: atomically claim a live slot while holding the
    // session_queues lookup guard so secondary join and last-connection
    // teardown are strictly ordered.
    let existing = try_claim_session(&session_queues, &session_id, &username);
    if is_join && existing.is_none() {
        // The session vanished, began tearing down (connection_count == 0), or
        // changed owner between the lookup right before the reply and now; the
        // client saw `Authenticated` and then sees the connection close (tiny
        // window, retryable).
        return Err(crate::error::AuthError::InvalidCredentials.into());
    }
    // A join uses the session's own addresses, not the placeholders.
    let (client_address, client_address_v6) = match &existing {
        Some((c, _)) => (c.client_address, c.client_address_v6),
        None => (client_address, client_address_v6),
    };
    let slot_guard: Option<SlotGuard>;
    let (connection_receiver, connection_count) = if let Some((context, prev)) = existing {
        info!(
            "Secondary {} connection joining session {:02x?}",
            protocol_label, session_id
        );
        debug!(
            "Session {:02x?} connection count: {} -> {}",
            session_id,
            prev,
            prev + 1
        );

        // The claimed slot is released by this guard on every exit path,
        // including cancellation of this future at the await below.
        let guard = SlotGuard {
            conn_count: context.connection_count.clone(),
            session_id,
            client_address,
            client_address_v6,
            connection_queues: connection_queues.clone(),
            session_queues: session_queues.clone(),
            address_pool: address_pool.clone(),
        };
        slot_guard = Some(guard);

        // Create a dedicated channel for this connection's downlink traffic
        let (conn_sender, conn_receiver) = channel::<Bytes>(crate::constants::PACKET_CHANNEL_SIZE);

        // Register this connection with the session dispatcher. If the
        // dispatcher has already exited, release the slot we just claimed
        // (running full cleanup if we were the last holder) and fail instead
        // of installing stale connection_queues entries.
        if let Err(e) = context.register_tx.send(conn_sender).await {
            warn!(
                "Failed to register secondary {} connection to session {:02x?}: {}",
                protocol_label, session_id, e
            );
            return Err(crate::TurboError::system(format!(
                "Failed to register secondary {protocol_label} connection to session: {e}"
            )));
        }

        // Update connection_queues to point to the main session packet_tx
        let client_ip = client_address.addr();
        connection_queues.insert(client_ip, context.packet_tx.clone());
        if let Some(v6) = client_address_v6 {
            connection_queues.insert(v6.addr(), context.packet_tx.clone());
        }

        (Some(conn_receiver), context.connection_count.clone())
    } else {
        // Primary connection: enforce active session caps before installing
        const MAX_ACTIVE_SESSIONS: usize = 4096;
        const MAX_SESSIONS_PER_USER: usize = 8;

        if session_queues.len() >= MAX_ACTIVE_SESSIONS {
            warn!(
                "Rejecting new {} session for '{}': global active session limit ({}) reached",
                protocol_label, username, MAX_ACTIVE_SESSIONS
            );
            return Err(crate::TurboError::system(
                "Server active session limit reached",
            ));
        }

        let user_sessions = session_queues
            .iter()
            .filter(|entry| entry.value().owner == username)
            .count();
        if user_sessions >= MAX_SESSIONS_PER_USER {
            warn!(
                "Rejecting new {} session for '{}': per-user session limit ({}) reached",
                protocol_label, username, MAX_SESSIONS_PER_USER
            );
            return Err(crate::TurboError::system(
                "Per-user active session limit reached",
            ));
        }

        // Create SessionDispatcher

        // 1. Channel for TUN -> Dispatcher
        let (packet_tx, packet_rx) = channel::<Bytes>(crate::constants::PACKET_CHANNEL_SIZE);

        // 2. Channel for Registering new connections
        let (register_tx, register_rx) = channel::<Sender<Bytes>>(16);

        // 3. Spawn Dispatcher
        let dispatcher = SessionDispatcher::new(packet_rx, register_rx);
        tokio::spawn(dispatcher.run());

        // 4. Create Channel for THIS primary connection
        let (conn_sender, conn_receiver) = channel::<Bytes>(crate::constants::PACKET_CHANNEL_SIZE);

        // 5. Register primary connection immediately (fail closed if dispatcher died)
        if let Err(e) = register_tx.send(conn_sender).await {
            warn!(
                "Failed to register primary {} connection: {}",
                protocol_label, e
            );
            return Err(crate::TurboError::system(format!(
                "Failed to register primary {protocol_label} connection: {e}"
            )));
        }

        // 6. Update global maps
        let connection_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let context = SessionContext {
            packet_tx: packet_tx.clone(),
            register_tx,
            connection_count: connection_count.clone(),
            owner: username.clone(),
            client_address,
            client_address_v6,
        };

        let client_ip = client_address.addr();
        connection_queues.insert(client_ip, packet_tx.clone());
        if let Some(v6) = client_address_v6 {
            connection_queues.insert(v6.addr(), packet_tx);
        }
        session_queues.insert(session_id, context);
        // No await between the insert and the guard: from here on the guard
        // owns the teardown (and thus the address release).
        slot_guard = Some(SlotGuard {
            conn_count: connection_count.clone(),
            session_id,
            client_address,
            client_address_v6,
            connection_queues: connection_queues.clone(),
            session_queues: session_queues.clone(),
            address_pool: address_pool.clone(),
        });
        // Session installed: its teardown now releases the addresses.
        if let Some(r) = reservation {
            r.commit();
        }

        (Some(conn_receiver), connection_count)
    };

    let client_ip = client_address.addr();
    let conn_count = connection_count.clone();
    info!(
        "Client {} authenticated via {}, ready for data relay (connections: {})",
        client_ip,
        protocol_label,
        conn_count.load(Ordering::Relaxed)
    );

    // Run bidirectional packet relay. `inner_nonces` carries the nonce pair
    // negotiated on THIS connection's auth exchange; the relay derives this
    // connection's inner-encryption keys from it (fail closed if missing).
    let relay_result = connection::run_connection_relay(
        read_half,
        write_half,
        remote_addr,
        username,
        client_address,
        client_address_v6,
        connection_receiver,
        ingress_queue,
        obfuscation,
        inner_key,
        inner_nonces,
    )
    .await;

    if let Err(e) = &relay_result {
        warn!(
            "{} connection relay error for {}: {}",
            protocol_label, client_ip, e
        );
    }

    // Release the slot (last connection tears the session down).
    drop(slot_guard);

    relay_result
}

/// Maximum concurrent parallel connections allowed to share a single session.
const MAX_CONNECTIONS_PER_SESSION: usize = 32;

/// Owns one claimed connection slot of a session. Dropping it (normal end,
/// early return, panic, or the handler future being cancelled at an await)
/// releases the slot and runs full teardown if it was the last one.
struct SlotGuard {
    conn_count: Arc<AtomicUsize>,
    session_id: [u8; 8],
    client_address: IpNet,
    client_address_v6: Option<IpNet>,
    connection_queues: ConnectionQueues,
    session_queues: SessionQueues,
    address_pool: Arc<AddressPool>,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        release_connection_slot(
            &self.conn_count,
            &self.session_id,
            self.client_address,
            self.client_address_v6,
            &self.connection_queues,
            &self.session_queues,
            &self.address_pool,
        );
    }
}

/// Atomically claims a live connection slot on an existing session owned by
/// `username` while holding the `session_queues` lookup guard.
///
/// If the session does not exist, belongs to another user, is at its per-session
/// connection cap, or is already tearing down (`connection_count == 0`), this
/// returns `None`.
fn try_claim_session(
    session_queues: &SessionQueues,
    session_id: &[u8; 8],
    username: &str,
) -> Option<(SessionContext, usize)> {
    let guard = session_queues.get(session_id)?;
    if guard.owner != username {
        return None;
    }
    let mut prev = guard.connection_count.load(Ordering::Acquire);
    loop {
        if prev == 0 || prev >= MAX_CONNECTIONS_PER_SESSION {
            return None;
        }
        match guard.connection_count.compare_exchange_weak(
            prev,
            prev + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(actual) => prev = actual,
        }
    }
    Some((guard.clone(), prev))
}

/// Decrements a session's connection count and performs full session teardown
/// when the last live connection exits (`remaining == 0`).
fn release_connection_slot(
    conn_count: &Arc<AtomicUsize>,
    session_id: &[u8; 8],
    client_address: IpNet,
    client_address_v6: Option<IpNet>,
    connection_queues: &ConnectionQueues,
    session_queues: &SessionQueues,
    address_pool: &AddressPool,
) {
    let client_ip = client_address.addr();
    // Cleanup on disconnect: decrement connection count
    // Only the LAST connection to exit performs full cleanup
    let remaining = conn_count.fetch_sub(1, Ordering::AcqRel) - 1;
    if remaining == 0 {
        // Remove the session entry first, and only if it is still OURS: a
        // fresh primary may have reused this session id after the count hit 0
        // (try_claim_session refuses count == 0), and must not be torn down.
        session_queues.remove_if(session_id, |_, v| {
            Arc::ptr_eq(&v.connection_count, conn_count)
        });

        // A replacement session may be using the same address; never remove
        // its queue or release its IP. Only addresses no other live session
        // claims are released.
        let held_by_other = |ip: &std::net::IpAddr| {
            session_queues.iter().any(|e| {
                !Arc::ptr_eq(&e.connection_count, conn_count)
                    && e.connection_count.load(Ordering::Acquire) > 0
                    && (e.client_address.addr() == *ip
                        || e.client_address_v6.is_some_and(|v| v.addr() == *ip))
            })
        };
        if !held_by_other(&client_ip) {
            connection_queues.remove(&client_ip);
            address_pool.release_address(&client_ip);
        }
        if let Some(v6) = client_address_v6 {
            if !held_by_other(&v6.addr()) {
                connection_queues.remove(&v6.addr());
                address_pool.release_address(&v6.addr());
            }
        }

        info!(
            "Last connection for {} disconnected, session {:02x?} cleaned up",
            client_ip, session_id
        );
    } else {
        debug!(
            "Connection for {} disconnected ({} remaining in session {:02x?})",
            client_ip, remaining, session_id
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::stream::{AuthMessage, AuthStream};
    use crate::auth::ServerAuthenticator;
    use crate::error::AuthError;
    use async_trait::async_trait;
    use dashmap::DashMap;
    use serde_json::Value;
    use std::time::Duration;

    struct StaticAuthenticator {
        username: String,
    }

    #[async_trait]
    impl ServerAuthenticator for StaticAuthenticator {
        async fn authenticate_user(
            &self,
            _authentication_payload: Value,
            _skip_ip_allocation: bool,
            _allow_v6_primary: bool,
        ) -> Result<(String, IpNet, Option<IpNet>)> {
            Ok((self.username.clone(), IpNet::default(), None))
        }
    }

    fn make_session(
        owner: &str,
        client_address: IpNet,
        count: usize,
    ) -> (
        SessionContext,
        tokio::sync::mpsc::Receiver<Bytes>,
        tokio::sync::mpsc::Receiver<Sender<Bytes>>,
    ) {
        let (packet_tx, packet_rx) = channel::<Bytes>(8);
        let (register_tx, register_rx) = channel::<Sender<Bytes>>(8);
        let ctx = SessionContext {
            packet_tx,
            register_tx,
            connection_count: Arc::new(AtomicUsize::new(count)),
            owner: owner.to_owned(),
            client_address,
            client_address_v6: None,
        };
        (ctx, packet_rx, register_rx)
    }

    #[test]
    fn try_claim_session_rejects_tearing_down_and_wrong_owner() {
        let session_queues: SessionQueues = Arc::new(DashMap::new());
        let session_id = [7u8; 8];
        let client_addr: IpNet = "10.0.0.2/24".parse().unwrap();

        // A session whose last connection has decremented connection_count to 0
        // (teardown in progress, entry not yet removed) must not be joinable.
        let (dying_ctx, _pkt_rx, _reg_rx) = make_session("alice", client_addr, 0);
        let dying_count = dying_ctx.connection_count.clone();
        session_queues.insert(session_id, dying_ctx);

        assert!(try_claim_session(&session_queues, &session_id, "alice").is_none());
        assert_eq!(dying_count.load(Ordering::Acquire), 0);

        // A live session (count > 0) can be claimed by its owner, but not by
        // another user.
        let live_id = [8u8; 8];
        let (live_ctx, _pkt_rx2, _reg_rx2) = make_session("alice", client_addr, 1);
        let live_count = live_ctx.connection_count.clone();
        session_queues.insert(live_id, live_ctx);

        assert!(try_claim_session(&session_queues, &live_id, "bob").is_none());
        assert_eq!(live_count.load(Ordering::Acquire), 1);

        let (_, prev) = try_claim_session(&session_queues, &live_id, "alice")
            .expect("live session owned by alice must be claimable");
        assert_eq!(prev, 1);
        assert_eq!(live_count.load(Ordering::Acquire), 2);
    }

    #[test]
    fn last_connection_teardown_does_not_remove_replacement_session() {
        let session_queues: SessionQueues = Arc::new(DashMap::new());
        let connection_queues: ConnectionQueues = Arc::new(DashMap::new());
        let pool = AddressPool::new("10.0.0.1/24".parse().unwrap(), None);
        let session_id = [11u8; 8];
        let addr: IpNet = "10.0.0.2/24".parse().unwrap();

        let (old_ctx, _p1, _r1) = make_session("alice", addr, 1);
        let old_count = old_ctx.connection_count.clone();
        // A replacement primary installed under the same id after the old
        // session's count reached zero but before its entry was removed.
        let (new_ctx, _p2, _r2) = make_session("alice", addr, 1);
        let new_count = new_ctx.connection_count.clone();
        session_queues.insert(session_id, new_ctx);

        release_connection_slot(
            &old_count,
            &session_id,
            addr,
            None,
            &connection_queues,
            &session_queues,
            &pool,
        );
        assert_eq!(old_count.load(Ordering::Acquire), 0);
        assert!(session_queues.contains_key(&session_id));
        assert_eq!(new_count.load(Ordering::Acquire), 1);
        drop(old_ctx);
    }

    #[test]
    fn non_owner_teardown_keeps_replacement_queue_and_address() {
        let session_queues: SessionQueues = Arc::new(DashMap::new());
        let connection_queues: ConnectionQueues = Arc::new(DashMap::new());
        let pool = AddressPool::new("10.0.0.1/24".parse().unwrap(), None);
        let session_id = [12u8; 8];
        let addr: IpNet = "10.0.0.2/24".parse().unwrap();
        assert!(pool.try_reserve(addr.addr()).is_some());

        let (old_ctx, _p1, _r1) = make_session("alice", addr, 1);
        let old_count = old_ctx.connection_count.clone();
        let (new_ctx, _p2, _r2) = make_session("alice", addr, 1);
        connection_queues.insert(addr.addr(), new_ctx.packet_tx.clone());
        session_queues.insert(session_id, new_ctx);

        release_connection_slot(
            &old_count,
            &session_id,
            addr,
            None,
            &connection_queues,
            &session_queues,
            &pool,
        );
        assert!(connection_queues.contains_key(&addr.addr()));
        assert!(
            pool.try_reserve(addr.addr()).is_none(),
            "replacement's address must stay reserved"
        );
        drop(old_ctx);
    }

    #[test]
    fn non_owner_teardown_keeps_replacement_v6_queue_and_address() {
        let session_queues: SessionQueues = Arc::new(DashMap::new());
        let connection_queues: ConnectionQueues = Arc::new(DashMap::new());
        let pool = AddressPool::new(
            "10.0.0.1/24".parse().unwrap(),
            Some("fd00::1/64".parse().unwrap()),
        );
        let session_id = [14u8; 8];
        let addr: IpNet = "10.0.0.2/24".parse().unwrap();
        let addr6: IpNet = "fd00::2/64".parse().unwrap();
        assert!(pool.try_reserve(addr6.addr()).is_some());

        let (mut old_ctx, _p1, _r1) = make_session("alice", addr, 1);
        old_ctx.client_address_v6 = Some(addr6);
        let old_count = old_ctx.connection_count.clone();
        // The replacement holds the same v6 address (different v4).
        let (mut new_ctx, _p2, _r2) = make_session("alice", "10.0.0.3/24".parse().unwrap(), 1);
        new_ctx.client_address_v6 = Some(addr6);
        connection_queues.insert(addr6.addr(), new_ctx.packet_tx.clone());
        session_queues.insert(session_id, new_ctx);

        release_connection_slot(
            &old_count,
            &session_id,
            addr,
            Some(addr6),
            &connection_queues,
            &session_queues,
            &pool,
        );
        assert!(connection_queues.contains_key(&addr6.addr()));
        assert!(
            pool.try_reserve(addr6.addr()).is_none(),
            "replacement's v6 address must stay reserved"
        );
        drop(old_ctx);
    }

    #[tokio::test]
    async fn cancelled_join_releases_claimed_slot() {
        let session_id = [13u8; 8];
        let client_addr: IpNet = "10.0.0.2/24".parse().unwrap();
        let address_pool = Arc::new(AddressPool::new("10.0.0.1/24".parse().unwrap(), None));
        let connection_queues: ConnectionQueues = Arc::new(DashMap::new());
        let session_queues: SessionQueues = Arc::new(DashMap::new());
        let (ctx, _pkt_rx, _reg_rx) = make_session("alice", client_addr, 1);
        let count = ctx.connection_count.clone();
        session_queues.insert(session_id, ctx);

        let auth_server = Arc::new(AuthServer::new(
            Box::new(StaticAuthenticator {
                username: "alice".to_owned(),
            }),
            "10.0.0.1/24".parse().unwrap(),
            None,
            Duration::from_secs(5),
            false,
            None,
        ));
        let (ingress_tx, _ingress_rx) = channel::<Packet>(8);
        let (client_io, server_io) = tokio::io::duplex(4096);
        let (cr, cw) = tokio::io::split(client_io);
        let mut client_auth = AuthStream::new(cr, cw);
        let client_task = tokio::spawn(async move {
            client_auth
                .send_message(AuthMessage::Authenticate {
                    payload: serde_json::json!({"username": "alice"}),
                    session_id: Some(session_id),
                    inner_nonce: None,
                    capabilities: 0,
                })
                .await
                .unwrap();
            let _ = client_auth.recv_message().await;
            std::future::pending::<()>().await;
        });

        let sq = session_queues.clone();
        let handler = tokio::spawn(handle_authenticated_stream(
            server_io,
            "127.0.0.1:40002".parse().unwrap(),
            "TCP",
            auth_server,
            ingress_tx,
            connection_queues,
            sq,
            address_pool,
            ObfuscationConfig::default(),
            None,
            None,
            None,
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            while count.load(Ordering::Acquire) != 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("join claimed a slot");
        handler.abort();
        let _ = handler.await;
        assert_eq!(count.load(Ordering::Acquire), 1, "slot leaked on cancel");
        assert!(session_queues.contains_key(&session_id));
        client_task.abort();
    }

    #[tokio::test]
    async fn handle_authenticated_stream_cannot_join_tearing_down_session() {
        let session_id = [9u8; 8];
        let client_addr: IpNet = "10.0.0.2/24".parse().unwrap();
        let address_pool = Arc::new(AddressPool::new("10.0.0.1/24".parse().unwrap(), None));
        let connection_queues: ConnectionQueues = Arc::new(DashMap::new());
        let session_queues: SessionQueues = Arc::new(DashMap::new());

        let (dying_ctx, _pkt_rx, _reg_rx) = make_session("alice", client_addr, 0);
        let dying_count = dying_ctx.connection_count.clone();
        session_queues.insert(session_id, dying_ctx);

        let auth_server = Arc::new(AuthServer::new(
            Box::new(StaticAuthenticator {
                username: "alice".to_owned(),
            }),
            "10.0.0.1/24".parse().unwrap(),
            None,
            Duration::from_secs(5),
            false,
            None,
        ));
        let (ingress_tx, _ingress_rx) = channel::<Packet>(8);

        let (client_io, server_io) = tokio::io::duplex(4096);
        let (cr, cw) = tokio::io::split(client_io);
        let mut client_auth = AuthStream::new(cr, cw);

        let client_task = tokio::spawn(async move {
            client_auth
                .send_message(AuthMessage::Authenticate {
                    payload: serde_json::json!({"username": "alice"}),
                    session_id: Some(session_id),
                    inner_nonce: None,
                    capabilities: 0,
                })
                .await
                .unwrap();
            client_auth.recv_message().await
        });

        let result = handle_authenticated_stream(
            server_io,
            "127.0.0.1:40000".parse().unwrap(),
            "TCP",
            auth_server,
            ingress_tx,
            connection_queues.clone(),
            session_queues,
            address_pool,
            ObfuscationConfig::default(),
            None,
            None,
            None,
        )
        .await;

        assert!(
            matches!(
                result,
                Err(crate::TurboError::Auth(AuthError::InvalidCredentials))
            ),
            "expected InvalidCredentials when joining a tearing-down session, got: {result:?}"
        );
        assert_eq!(dying_count.load(Ordering::Acquire), 0);
        assert!(connection_queues.is_empty());

        let _ = client_task.await;
    }

    #[tokio::test]
    async fn secondary_join_with_dead_dispatcher_rolls_back_and_errors() {
        let session_id = [10u8; 8];
        let client_addr: IpNet = "10.0.0.3/24".parse().unwrap();
        let address_pool = Arc::new(AddressPool::new("10.0.0.1/24".parse().unwrap(), None));
        let connection_queues: ConnectionQueues = Arc::new(DashMap::new());
        let session_queues: SessionQueues = Arc::new(DashMap::new());

        // Drop `reg_rx` so `register_tx.send` fails as if the dispatcher exited.
        let (ctx, _pkt_rx, reg_rx) = make_session("alice", client_addr, 1);
        drop(reg_rx);
        let conn_count = ctx.connection_count.clone();
        session_queues.insert(session_id, ctx);

        let auth_server = Arc::new(AuthServer::new(
            Box::new(StaticAuthenticator {
                username: "alice".to_owned(),
            }),
            "10.0.0.1/24".parse().unwrap(),
            None,
            Duration::from_secs(5),
            false,
            None,
        ));
        let (ingress_tx, _ingress_rx) = channel::<Packet>(8);

        let (client_io, server_io) = tokio::io::duplex(4096);
        let (cr, cw) = tokio::io::split(client_io);
        let mut client_auth = AuthStream::new(cr, cw);

        let client_task = tokio::spawn(async move {
            client_auth
                .send_message(AuthMessage::Authenticate {
                    payload: serde_json::json!({"username": "alice"}),
                    session_id: Some(session_id),
                    inner_nonce: None,
                    capabilities: 0,
                })
                .await
                .unwrap();
            let _ = client_auth.recv_message().await;
        });

        let result = handle_authenticated_stream(
            server_io,
            "127.0.0.1:40001".parse().unwrap(),
            "TCP",
            auth_server,
            ingress_tx,
            connection_queues.clone(),
            session_queues.clone(),
            address_pool,
            ObfuscationConfig::default(),
            None,
            None,
            None,
        )
        .await;

        assert!(result.is_err(), "join must fail when dispatcher is dead");
        assert_eq!(
            conn_count.load(Ordering::Acquire),
            1,
            "connection_count must be rolled back on register failure"
        );
        assert!(
            connection_queues.is_empty(),
            "failed join must not insert stale connection_queues entries"
        );
        assert!(
            session_queues.contains_key(&session_id),
            "existing session entry must stay intact while primary connection remains"
        );

        let _ = client_task.await;
    }
}

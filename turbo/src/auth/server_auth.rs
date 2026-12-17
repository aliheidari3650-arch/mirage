//! Server-side authentication handling for the Turbo VPN.
//!
//! This module provides the AuthServer which handles the authentication
//! handshake with clients over TLS streams.

use ipnet::IpNet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::server::address_pool::AddressPool;
use crate::users_file::HASH_QUEUE_WAIT;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::debug;

use crate::{
    auth::{
        stream::{AuthMessage, AuthStream, CAPABILITY_IPV6_PRIMARY},
        ServerAuthenticator,
    },
    error::AuthError,
    transport::crypto::{
        decode_inner_nonce, encode_inner_nonce, generate_inner_nonce, AuthReplayCache,
        ConnectionNonces, InnerNonce,
    },
    Result, TurboError,
};
use zeroize::Zeroizing;

/// Represents an authentication server handling initial authentication and session management.
pub struct AuthServer {
    authenticator: Box<dyn ServerAuthenticator>,
    server_address: IpNet,
    server_address_v6: Option<IpNet>,
    auth_timeout: Duration,
    /// Whether application-layer (inner) encryption is enabled. When true,
    /// every auth exchange is encrypted and authenticated under `inner_key`
    /// with fresh per-connection nonces and replay protection (fail closed).
    inner_encryption: bool,
    inner_key: Option<Zeroizing<String>>,
    replay_cache: Arc<AuthReplayCache>,
}

impl AuthServer {
    /// Creates a new `AuthServer` with a provided authenticator.
    ///
    /// # Arguments
    /// * `authenticator` - The user credential verifier
    /// * `server_address` - The server's primary tunnel network (either
    ///   address family; the field name predates IPv6-primary support)
    /// * `server_address_v6` - The server's secondary tunnel network, of
    ///   the opposite family to the primary (if dual-stack)
    /// * `auth_timeout` - Timeout for each auth message exchange
    /// * `inner_encryption` - Whether inner (application-layer) encryption is
    ///   enabled; controls encrypted auth envelope & per-connection nonce exchange
    /// * `inner_key` - Shared inner encryption key (required when `inner_encryption` is true)
    pub fn new(
        authenticator: Box<dyn ServerAuthenticator>,
        server_address: IpNet,
        server_address_v6: Option<IpNet>,
        auth_timeout: Duration,
        inner_encryption: bool,
        inner_key: Option<String>,
    ) -> Self {
        Self {
            authenticator,
            server_address,
            server_address_v6,
            auth_timeout,
            inner_encryption,
            inner_key: inner_key.map(Zeroizing::new),
            replay_cache: Arc::new(AuthReplayCache::new()),
        }
    }

    fn require_inner_key(&self) -> Result<&str> {
        self.inner_key
            .as_deref()
            .map(String::as_str)
            .ok_or_else(|| {
                TurboError::config_error("inner_encryption is enabled but inner_key is not set")
            })
    }

    async fn send_reply<R, W>(
        &self,
        auth_stream: &mut AuthStream<R, W>,
        message: AuthMessage,
        client_nonce: Option<InnerNonce>,
        server_nonce: Option<InnerNonce>,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        if self.inner_encryption {
            let key = self.require_inner_key()?;
            let c_nonce = client_nonce
                .ok_or_else(|| TurboError::system("missing client nonce for encrypted reply"))?;
            let s_nonce = server_nonce.unwrap_or_else(generate_inner_nonce);
            auth_stream
                .send_encrypted_server_message_timeout(
                    message,
                    key,
                    &c_nonce,
                    &s_nonce,
                    self.auth_timeout,
                )
                .await
        } else {
            auth_stream
                .send_message_timeout(message, self.auth_timeout)
                .await
        }
    }

    /// The per-message authentication timeout.
    pub fn auth_timeout(&self) -> Duration {
        self.auth_timeout
    }

    /// Upper bound for a whole [`Self::authenticate_guarded`] call.
    ///
    /// Callers hold a global pre-auth slot (F-01) for this long at most, so
    /// it must be tight: an unauthenticated peer can drip bytes just inside
    /// each per-message [`Self::auth_timeout`] (30 s by default) and would
    /// otherwise pin the slot for several of them. The bound is
    /// `2 x clamp(auth_timeout, 1 s, 10 s)` (the same clamp as the server's
    /// pre-auth TLS handshake timeout: one allowance for the client's
    /// `Authenticate` message, one for the reply write) plus
    /// [`HASH_QUEUE_WAIT`] (the longest a login waits for an Argon2 slot),
    /// i.e. at most 22 s. A legitimate login needs 1-2 round trips plus one
    /// Argon2 verification (well under a second), so it fits comfortably;
    /// the per-message `auth_timeout` still applies inside this bound.
    pub fn authentication_deadline(&self) -> Duration {
        self.auth_timeout
            .clamp(Duration::from_secs(1), Duration::from_secs(10))
            .saturating_mul(2)
            + HASH_QUEUE_WAIT
    }

    /// Handles authentication for a client over a TLS stream.
    ///
    /// Every send and receive on the peer is bounded by the auth timeout,
    /// failure replies included: a peer that never reads (for example a
    /// gRPC client advertising a zero HTTP/2 window) cannot hold the
    /// connection, or the server's pre-auth slot, beyond it.
    ///
    /// # Arguments
    /// * `reader` - The read half of the TLS stream
    /// * `writer` - The write half of the TLS stream
    ///
    /// # Returns
    /// A tuple containing the authenticated username, assigned client IP
    /// addresses, session_id, the negotiated per-connection nonce pair (for
    /// inner-encryption key derivation), and the stream halves
    ///
    /// # Errors
    /// Returns `AuthError` variants for authentication failures
    pub async fn handle_authentication<R, W>(
        &self,
        reader: R,
        writer: W,
    ) -> Result<(
        String,
        IpNet,
        Option<IpNet>,
        [u8; 8],
        Option<ConnectionNonces>,
        R,
        W,
    )>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let o = self
            .authenticate_guarded(reader, writer, None, None)
            .await?;
        Ok((
            o.username,
            o.client_address,
            o.client_address_v6,
            o.session_id,
            o.nonces,
            o.reader,
            o.writer,
        ))
    }

    /// Like [`Self::handle_authentication`], with two server-side safeguards.
    ///
    /// * `address_pool`: addresses reserved for a new session are returned in
    ///   [`AuthOutcome::reservation`], a guard that releases them on drop. If
    ///   this future is cancelled or the reply fails, they are not leaked;
    ///   the caller calls [`AddressReservation::commit`] once the session is
    ///   installed (session teardown then owns the release).
    /// * `session_lookup`: for a connection that asks to join an existing
    ///   session, called with the session id and authenticated username. It
    ///   returns the session's own addresses if the session exists and is
    ///   owned by that user, else `None`; both unknown-session and wrong-owner
    ///   get the same generic `Failed` reply.
    pub async fn authenticate_guarded<R, W>(
        &self,
        reader: R,
        writer: W,
        address_pool: Option<&Arc<AddressPool>>,
        session_lookup: Option<&SessionLookup<'_>>,
    ) -> Result<AuthOutcome<R, W>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        self.authenticate_guarded_with(reader, writer, address_pool, session_lookup, None)
            .await
    }

    /// [`Self::authenticate_guarded`] with a `before_reply` hook, called at
    /// most once, immediately BEFORE the `Authenticated` reply is written
    /// and only after every credential check (and the join lookup) has
    /// passed; it never runs for a rejected authentication. Callers use it
    /// to publish "this connection is authenticated" before the client can
    /// observe the reply, so there is no window where the client is
    /// authenticated but the flag is unset.
    ///
    /// The hook is NOT undone if the reply write then fails, or if the
    /// caller's later join re-check finds the session gone: the credentials
    /// were valid, and clearing could wrongly un-authenticate a connection
    /// whose other stream already authenticated. That is accepted by design.
    pub async fn authenticate_guarded_with<R, W>(
        &self,
        reader: R,
        writer: W,
        address_pool: Option<&Arc<AddressPool>>,
        session_lookup: Option<&SessionLookup<'_>>,
        before_reply: Option<&(dyn Fn() + Send + Sync)>,
    ) -> Result<AuthOutcome<R, W>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut auth_stream = AuthStream::new(reader, writer);

        let (message, wire_client_nonce) = if self.inner_encryption {
            let key = self.require_inner_key()?;
            let (msg, nonce) = auth_stream
                .recv_encrypted_client_message_timeout(key, &self.replay_cache, self.auth_timeout)
                .await?;
            (msg, Some(nonce))
        } else {
            let msg = auth_stream.recv_message_timeout(self.auth_timeout).await?;
            (msg, None)
        };

        let (username, client_address, client_address_v6, session_id, nonces, reservation, is_join) =
            match message {
                AuthMessage::Authenticate {
                    payload,
                    session_id: existing_session,
                    inner_nonce,
                    capabilities,
                } => {
                    // Scrubs the password strings from the payload on every
                    // early return; handed to the authenticator by move below.
                    let mut payload = ScrubbedPayload(payload);

                    // Fail closed: with inner encryption enabled the client MUST
                    // send a fresh per-connection nonce matching the encrypted
                    // envelope header.
                    let client_nonce = if self.inner_encryption {
                        let expected = wire_client_nonce.expect("set when inner_encryption");
                        match inner_nonce
                            .as_deref()
                            .and_then(decode_inner_nonce)
                            .filter(|n| *n == expected)
                        {
                            Some(nonce) => Some(nonce),
                            None => {
                                let _ = self
                                    .send_reply(
                                        &mut auth_stream,
                                        AuthMessage::Failed,
                                        Some(expected),
                                        None,
                                    )
                                    .await;
                                return Err(TurboError::system(
                                    "inner encryption is enabled but the client did not send a \
                                     valid per-connection nonce (the client may be an older Turbo \
                                     version); refusing the connection",
                                ));
                            }
                        }
                    } else {
                        None
                    };

                    // An IPv6-primary server can only hand a V6 tunnel address to
                    // a client that advertised it can install one. Older clients
                    // (no capability field) get the configured IPv4 secondary as
                    // their primary instead; without a V4 secondary there is no
                    // configuration they could use, so authentication is refused
                    // with a generic failure (the reason is logged at debug).
                    let supports_v6_primary = capabilities & CAPABILITY_IPV6_PRIMARY != 0;
                    let primary_is_v6 = matches!(self.server_address, IpNet::V6(_));
                    let v4_primary_fallback = primary_is_v6 && !supports_v6_primary;
                    if v4_primary_fallback && self.server_address_v6.is_none() {
                        debug!(
                            "Rejecting client without the IPv6-primary capability: the server has an \
                             IPv6 primary tunnel network but no IPv4 secondary network to assign"
                        );
                        let _ = self
                            .send_reply(&mut auth_stream, AuthMessage::Failed, client_nonce, None)
                            .await;
                        return Err(AuthError::InvalidCredentials.into());
                    }

                    // Fail closed: a join can only be validated (session exists and
                    // is owned by this user) with a lookup. Without one, refuse
                    // before spending any hashing work.
                    if existing_session.is_some() && session_lookup.is_none() {
                        debug!("Rejecting session join: no session lookup available");
                        let _ = self
                            .send_reply(&mut auth_stream, AuthMessage::Failed, client_nonce, None)
                            .await;
                        return Err(AuthError::InvalidCredentials.into());
                    }

                    let skip_ip_allocation = existing_session.is_some();
                    let (username, mut client_address_v4, mut client_address_v6) = match self
                        .authenticator
                        .authenticate_user(
                            std::mem::take(&mut payload.0),
                            skip_ip_allocation,
                            !v4_primary_fallback,
                        )
                        .await
                    {
                        Ok(result) => result,
                        Err(err) => {
                            let _ = self
                                .send_reply(
                                    &mut auth_stream,
                                    AuthMessage::Failed,
                                    client_nonce,
                                    None,
                                )
                                .await;
                            return Err(err);
                        }
                    };

                    // Armed guard for freshly reserved addresses (not for a join,
                    // whose addresses are placeholders).
                    let reservation = match (address_pool, skip_ip_allocation) {
                        (Some(pool), false) => Some(AddressReservation::new(
                            pool.clone(),
                            std::iter::once(client_address_v4.addr())
                                .chain(client_address_v6.map(|a| a.addr()))
                                .collect(),
                        )),
                        _ => None,
                    };

                    // Use existing session ID if parallel connection, else generate new one
                    let session_id = existing_session.unwrap_or_else(generate_session_id);

                    // For a legacy client on a V6-primary server the reply carries
                    // the V4 secondary network as the primary address (so both
                    // peers agree on a single-stack V4 session).
                    let (server_address, server_address_v6) = if v4_primary_fallback {
                        debug!(
                            "Client lacks the IPv6-primary capability; assigning the IPv4 secondary \
                             network as its primary tunnel network"
                        );
                        (
                            self.server_address_v6
                                .expect("checked above: V4 secondary is configured"),
                            None,
                        )
                    } else {
                        (self.server_address, self.server_address_v6)
                    };

                    // Fresh per-connection nonce for inner-encryption key derivation.
                    let server_nonce = self.inner_encryption.then(generate_inner_nonce);

                    // Done as late as possible (immediately before the reply) to keep the
                    // window for the session vanishing as small as we can.
                    if let (Some(id), Some(lookup)) = (existing_session, session_lookup) {
                        match lookup(&id, &username) {
                            Some((v4, v6)) => {
                                client_address_v4 = v4;
                                client_address_v6 = v6;
                            }
                            None => {
                                debug!("Rejecting session join: unknown session or owner mismatch");
                                let _ = self
                                    .send_reply(
                                        &mut auth_stream,
                                        AuthMessage::Failed,
                                        client_nonce,
                                        server_nonce,
                                    )
                                    .await;
                                return Err(AuthError::InvalidCredentials.into());
                            }
                        }
                    }

                    // Every check passed: publish "authenticated" before the
                    // client can see the reply (closes the reply/flag window).
                    if let Some(hook) = before_reply {
                        hook();
                    }
                    self.send_reply(
                        &mut auth_stream,
                        AuthMessage::Authenticated {
                            client_address: client_address_v4,
                            client_address_v6,
                            server_address,
                            server_address_v6,
                            session_id,
                            inner_nonce: server_nonce.map(|n| encode_inner_nonce(&n)),
                        },
                        client_nonce,
                        server_nonce,
                    )
                    .await?;

                    let nonces = match (client_nonce, server_nonce) {
                        (Some(client), Some(server)) => Some(ConnectionNonces { client, server }),
                        // Inner encryption disabled: no nonce exchange happened.
                        (None, None) => None,
                        // Unreachable: both nonces are gated on `inner_encryption`.
                        _ => unreachable!("nonce exchange must be symmetric"),
                    };

                    (
                        username,
                        client_address_v4,
                        client_address_v6,
                        session_id,
                        nonces,
                        reservation,
                        skip_ip_allocation,
                    )
                }
                _ => {
                    // Send failure message to client if authentication format is invalid
                    let _ = self
                        .send_reply(
                            &mut auth_stream,
                            AuthMessage::Failed,
                            wire_client_nonce,
                            None,
                        )
                        .await;
                    return Err(AuthError::InvalidPayload.into());
                }
            };

        let (reader, writer) = auth_stream.into_inner();
        Ok(AuthOutcome {
            username,
            client_address,
            client_address_v6,
            session_id,
            nonces,
            reader,
            writer,
            reservation,
            is_join,
        })
    }
}

/// Holds the raw authentication payload and zeroizes every string in it on
/// drop, so a password does not linger in a payload that never reaches (or
/// is not consumed by) the authenticator. The authenticator receives the
/// value by move via `std::mem::take`, leaving `Null` behind.
struct ScrubbedPayload(serde_json::Value);

impl Drop for ScrubbedPayload {
    fn drop(&mut self) {
        super::stream::scrub_value(&mut self.0);
        #[cfg(test)]
        tests::DROP_SCRUBS.with(|c| c.set(c.get() + 1));
    }
}

/// Looks up a session for a join: `(session_id, username)` -> the session's
/// addresses if it exists and is owned by `username`.
pub type SessionLookup<'a> =
    dyn Fn(&[u8; 8], &str) -> Option<(IpNet, Option<IpNet>)> + Send + Sync + 'a;

/// Result of a successful [`AuthServer::authenticate_guarded`].
pub struct AuthOutcome<R, W> {
    pub username: String,
    pub client_address: IpNet,
    pub client_address_v6: Option<IpNet>,
    pub session_id: [u8; 8],
    pub nonces: Option<ConnectionNonces>,
    pub reader: R,
    pub writer: W,
    /// Guard for newly reserved addresses (`None` for a join).
    pub reservation: Option<AddressReservation>,
    /// Whether this connection joins an existing session.
    pub is_join: bool,
}

/// RAII guard over tunnel addresses reserved during authentication. Dropping
/// it releases them to the pool unless [`Self::commit`] was called.
pub struct AddressReservation {
    pool: Arc<AddressPool>,
    addresses: Vec<IpAddr>,
    armed: bool,
}

impl AddressReservation {
    pub fn new(pool: Arc<AddressPool>, addresses: Vec<IpAddr>) -> Self {
        Self {
            pool,
            addresses,
            armed: true,
        }
    }

    /// The session is installed: its teardown now owns releasing the addresses.
    pub fn commit(mut self) {
        self.armed = false;
    }
}

impl Drop for AddressReservation {
    fn drop(&mut self) {
        if self.armed {
            for a in &self.addresses {
                self.pool.release_address(a);
            }
        }
    }
}

/// Generates a fresh session ID from the OS CSPRNG (`rand_core::OsRng`).
///
/// The OS entropy source (`/dev/urandom`, `getentropy`, …) is used instead of
/// a userspace PRNG so session IDs cannot be predicted from observing any other
/// output of the process's random generator.
fn generate_session_id() -> [u8; 8] {
    let mut id = [0u8; 8];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut id);
    id
}

#[cfg(test)]
mod tests {
    use super::{generate_session_id, AuthServer};
    use crate::auth::client_auth::AuthClient;
    use crate::auth::stream::{AuthMessage, AuthStream, CAPABILITY_IPV6_PRIMARY};
    use crate::auth::{ClientAuthenticator, ServerAuthenticator};
    use crate::error::AuthError;
    use crate::transport::crypto::derive_connection_keys;
    use crate::TurboError;
    use async_trait::async_trait;
    use serde_json::Value;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn generated_session_ids_are_unique() {
        let ids: HashSet<[u8; 8]> = std::iter::repeat_with(generate_session_id)
            .take(1000)
            .collect();
        assert_eq!(
            ids.len(),
            1000,
            "1000 generated session IDs must all be unique"
        );
    }

    /// Server authenticator that accepts any payload.
    struct AcceptingServerAuthenticator;

    #[async_trait]
    impl ServerAuthenticator for AcceptingServerAuthenticator {
        async fn authenticate_user(
            &self,
            _payload: Value,
            _skip_ip_allocation: bool,
            _allow_v6_primary: bool,
        ) -> crate::Result<(String, ipnet::IpNet, Option<ipnet::IpNet>)> {
            Ok((
                "test-user".to_string(),
                "10.0.0.2/32".parse().unwrap(),
                None,
            ))
        }
    }

    /// Accepts any payload and counts how often it was invoked.
    struct CountingAuthenticator(Arc<AtomicUsize>);

    #[async_trait]
    impl ServerAuthenticator for CountingAuthenticator {
        async fn authenticate_user(
            &self,
            _payload: Value,
            _skip_ip_allocation: bool,
            _allow_v6_primary: bool,
        ) -> crate::Result<(String, ipnet::IpNet, Option<ipnet::IpNet>)> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok((
                "test-user".to_string(),
                "10.0.0.2/32".parse().unwrap(),
                None,
            ))
        }
    }

    /// Authenticator used to exercise the IPv6-primary capability rule: it
    /// mirrors an IPv6-primary address pool, allocating a V6 primary (plus a
    /// V4 secondary) for capable clients and the V4 secondary as the primary
    /// for clients that lack the capability.
    struct FamilyAwareAuthenticator;

    #[async_trait]
    impl ServerAuthenticator for FamilyAwareAuthenticator {
        async fn authenticate_user(
            &self,
            _payload: Value,
            _skip_ip_allocation: bool,
            allow_v6_primary: bool,
        ) -> crate::Result<(String, ipnet::IpNet, Option<ipnet::IpNet>)> {
            if allow_v6_primary {
                Ok((
                    "test-user".to_string(),
                    "fd00::2/64".parse().unwrap(),
                    Some("10.11.12.2/24".parse().unwrap()),
                ))
            } else {
                Ok((
                    "test-user".to_string(),
                    "10.11.12.2/24".parse().unwrap(),
                    None,
                ))
            }
        }
    }

    /// Client authenticator producing a static payload.
    struct StaticClientAuthenticator;

    #[async_trait]
    impl ClientAuthenticator for StaticClientAuthenticator {
        async fn generate_payload(&self) -> crate::Result<Value> {
            Ok(serde_json::json!({"username": "test-user"}))
        }
    }

    fn auth_timeout() -> Duration {
        Duration::from_secs(5)
    }

    const TEST_INNER_KEY: &str = "shared-inner-key-for-tests-0123456789abcdef";

    fn make_server(inner_encryption: bool) -> AuthServer {
        AuthServer::new(
            Box::new(AcceptingServerAuthenticator),
            "10.0.0.1/32".parse().unwrap(),
            None,
            auth_timeout(),
            inner_encryption,
            inner_encryption.then(|| TEST_INNER_KEY.to_string()),
        )
    }

    /// Full handshake over an in-memory duplex stream with inner encryption
    /// enabled on both sides: the nonces must be exchanged, and both sides
    /// must derive EQUAL directional key pairs from the same negotiation.
    #[tokio::test]
    async fn inner_encryption_nonce_exchange_yields_equal_keys() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let client = AuthClient::new(
            Box::new(StaticClientAuthenticator),
            auth_timeout(),
            true,
            Some(TEST_INNER_KEY.to_string()),
        );
        let server = make_server(true);

        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let client_handle =
            tokio::spawn(async move { client.authenticate(client_read, client_write).await });
        let (username, _, _, _, nonces, _, _) = server
            .handle_authentication(server_read, server_write)
            .await
            .expect("server auth must succeed with inner encryption");

        let session = client_handle
            .await
            .expect("client task joinable")
            .expect("client auth must succeed with inner encryption");

        assert_eq!(username, "test-user");

        // Both sides must see the SAME nonce pair.
        let server_nonces = nonces.expect("server must return negotiated nonces");
        let client_nonces = session.inner_nonces.expect("client must get nonces");
        assert_eq!(client_nonces, server_nonces);

        // ... and therefore derive equal directional keys.
        let (client_c2s, client_s2c) =
            derive_connection_keys(TEST_INNER_KEY, &client_nonces.client, &client_nonces.server);
        let (server_c2s, server_s2c) =
            derive_connection_keys(TEST_INNER_KEY, &server_nonces.client, &server_nonces.server);
        assert_eq!(&client_c2s[..], &server_c2s[..]);
        assert_eq!(&client_s2c[..], &server_s2c[..]);

        // Sanity: the two negotiation directions differ (unique keys).
        assert_ne!(&client_c2s[..], &client_s2c[..]);
    }

    /// CRIT-01 regression: with inner encryption enabled, credentials must NOT
    /// appear in cleartext on the wire and a captured encrypted Authenticate
    /// envelope must be rejected if replayed by a CDN.
    #[tokio::test]
    async fn inner_encryption_hides_credentials_and_blocks_replay() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct SecretAuthenticator;
        #[async_trait]
        impl ClientAuthenticator for SecretAuthenticator {
            async fn generate_payload(&self) -> crate::Result<Value> {
                Ok(serde_json::json!({
                    "username": "alice-secret-user",
                    "password": "SuperSecretCdnPassword!99"
                }))
            }
        }

        let (client_stream, mut tap_stream) = tokio::io::duplex(4096);
        let client = AuthClient::new(
            Box::new(SecretAuthenticator),
            auth_timeout(),
            true,
            Some(TEST_INNER_KEY.to_string()),
        );
        let (cr, cw) = tokio::io::split(client_stream);
        let client_handle = tokio::spawn(async move { client.authenticate(cr, cw).await });

        // Capture the raw client->server bytes as a CDN would observe them.
        let mut captured = vec![0u8; 4096];
        let n = tap_stream.read(&mut captured).await.unwrap();
        captured.truncate(n);
        assert!(
            captured.starts_with(&crate::transport::crypto::AUTH_ENVELOPE_MAGIC),
            "wire bytes must start with encrypted envelope magic"
        );
        let wire_lossy = String::from_utf8_lossy(&captured);
        assert!(
            !wire_lossy.contains("alice-secret-user")
                && !wire_lossy.contains("SuperSecretCdnPassword"),
            "plaintext credentials must never appear on the wire"
        );
        drop(tap_stream);
        let _ = client_handle.await;

        // First submission to the server succeeds.
        let server = make_server(true);
        let (mut c1, s1) = tokio::io::duplex(4096);
        let (sr1, sw1) = tokio::io::split(s1);
        c1.write_all(&captured).await.unwrap();
        let ok1 = server.handle_authentication(sr1, sw1).await;
        assert!(
            ok1.is_ok(),
            "first submission must succeed: {:?}",
            ok1.err()
        );

        // Replaying the exact same captured bytes must be rejected by AuthReplayCache.
        let (mut c2, s2) = tokio::io::duplex(4096);
        let (sr2, sw2) = tokio::io::split(s2);
        c2.write_all(&captured).await.unwrap();
        let replay = server.handle_authentication(sr2, sw2).await;
        assert!(replay.is_err(), "replayed encrypted auth must fail closed");
    }

    /// A "legacy" server (inner encryption off) rejects encrypted auth envelopes
    /// and a client with inner encryption enabled fails closed.
    #[tokio::test]
    async fn missing_server_nonce_fails_closed_on_client() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let client = AuthClient::new(
            Box::new(StaticClientAuthenticator),
            auth_timeout(),
            true,
            Some(TEST_INNER_KEY.to_string()),
        );
        // Server with inner_encryption = false: cannot accept encrypted envelope.
        let server = make_server(false);

        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let client_handle =
            tokio::spawn(async move { client.authenticate(client_read, client_write).await });
        let server_result = server
            .handle_authentication(server_read, server_write)
            .await;

        assert!(
            server_result.is_err(),
            "plaintext server must reject encrypted auth envelope"
        );

        let client_result = client_handle.await.expect("client task joinable");
        assert!(
            client_result.is_err(),
            "client with inner_encryption=true must fail closed against plaintext server"
        );
    }

    /// Symmetric fail-closed on the server: with inner encryption enabled,
    /// a plaintext client is rejected outright before running Argon2.
    #[tokio::test]
    async fn missing_client_nonce_fails_closed_on_server() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        // Client with inner encryption off: sends plaintext JSON frame.
        let client = AuthClient::new(
            Box::new(StaticClientAuthenticator),
            auth_timeout(),
            false,
            None,
        );
        let server = make_server(true);

        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let client_handle =
            tokio::spawn(async move { client.authenticate(client_read, client_write).await });
        let server_result = server
            .handle_authentication(server_read, server_write)
            .await;

        assert!(
            server_result.is_err(),
            "server must fail closed on plaintext client when inner encryption is enabled"
        );

        let client_result = client_handle.await.expect("client task joinable");
        assert!(
            client_result.is_err(),
            "client must not authenticate against the refusing server"
        );
    }

    /// With inner encryption disabled everywhere the handshake must behave
    /// exactly as before: no nonce exchange, no negotiated nonces.
    #[tokio::test]
    async fn disabled_inner_encryption_negotiates_no_nonces() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let client = AuthClient::new(
            Box::new(StaticClientAuthenticator),
            auth_timeout(),
            false,
            None,
        );
        let server = make_server(false);

        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let client_handle =
            tokio::spawn(async move { client.authenticate(client_read, client_write).await });
        let (_, _, _, _, nonces, _, _) = server
            .handle_authentication(server_read, server_write)
            .await
            .expect("server auth must succeed without inner encryption");

        let session = client_handle
            .await
            .expect("client task joinable")
            .expect("client auth must succeed without inner encryption");

        assert!(nonces.is_none());
        assert!(session.inner_nonces.is_none());
    }

    /// Secondary (session-join) authentications also exchange fresh nonces
    /// and must never reuse the primary connection's nonce pair.
    #[tokio::test]
    async fn secondary_auth_uses_fresh_nonces() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let client = AuthClient::new(
            Box::new(StaticClientAuthenticator),
            auth_timeout(),
            true,
            Some(TEST_INNER_KEY.to_string()),
        );
        let server = make_server(true);

        let session_id = [0x42u8; 8];
        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let client_handle = tokio::spawn(async move {
            client
                .authenticate_secondary(client_read, client_write, session_id)
                .await
        });
        let lookup = |_: &[u8; 8], _: &str| Some(("10.0.0.9/24".parse().unwrap(), None));
        let nonces = server
            .authenticate_guarded(server_read, server_write, None, Some(&lookup))
            .await
            .expect("secondary auth must succeed with inner encryption")
            .nonces;

        let (_, _, secondary_nonces) = client_handle
            .await
            .expect("client task joinable")
            .expect("secondary auth must succeed with inner encryption");

        let server_nonces = nonces.expect("server must return negotiated nonces");
        let client_nonces = secondary_nonces.expect("client must get nonces");
        assert_eq!(client_nonces, server_nonces);
    }

    /// `handle_authentication` has no session lookup, so a join must fail
    /// closed instead of getting placeholder addresses.
    #[tokio::test]
    async fn join_without_session_lookup_fails_closed() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let client = AuthClient::new(
            Box::new(StaticClientAuthenticator),
            auth_timeout(),
            false,
            None,
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let server = AuthServer::new(
            Box::new(CountingAuthenticator(calls.clone())),
            "10.0.0.1/32".parse().unwrap(),
            None,
            auth_timeout(),
            false,
            None,
        );

        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let client_handle = tokio::spawn(async move {
            client
                .authenticate_secondary(client_read, client_write, [0x42u8; 8])
                .await
        });
        let res = server
            .handle_authentication(server_read, server_write)
            .await;
        match res {
            Err(TurboError::Auth(AuthError::InvalidCredentials)) => {}
            Err(other) => panic!("expected InvalidCredentials, got {other:?}"),
            Ok(_) => panic!("join without a lookup must be rejected"),
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "the authenticator (Argon2) must not run before the join is refused"
        );
        assert!(client_handle.await.unwrap().is_err());
    }

    fn make_family_server(primary: &str, secondary: Option<&str>) -> AuthServer {
        AuthServer::new(
            Box::new(FamilyAwareAuthenticator),
            primary.parse().unwrap(),
            secondary.map(|net| net.parse().unwrap()),
            auth_timeout(),
            false,
            None,
        )
    }

    /// Drives one authentication as a client with the given capability
    /// bitmask. Returns the server's view of the assigned addresses together
    /// with the client-visible reply.
    async fn authenticate_with_capabilities(
        server: &AuthServer,
        capabilities: u32,
    ) -> (
        crate::Result<(ipnet::IpNet, Option<ipnet::IpNet>)>,
        AuthMessage,
    ) {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);

        let client = tokio::spawn(async move {
            let mut stream = AuthStream::new(client_read, client_write);
            stream
                .send_message(AuthMessage::Authenticate {
                    payload: serde_json::json!({"username": "test-user"}),
                    session_id: None,
                    inner_nonce: None,
                    capabilities,
                })
                .await
                .expect("client Authenticate send");
            stream.recv_message().await.expect("client reply")
        });

        let server_result = server
            .handle_authentication(server_read, server_write)
            .await
            .map(|(_, primary, secondary, _, _, _, _)| (primary, secondary));
        let reply = client.await.expect("client task joinable");
        (server_result, reply)
    }

    /// A V4-primary server is unchanged for clients with no capabilities.
    #[tokio::test]
    async fn v4_primary_accepts_legacy_client_unchanged() {
        let server = make_server(false);
        let (result, reply) = authenticate_with_capabilities(&server, 0).await;

        let (primary, secondary) = result.expect("V4-primary auth must succeed");
        assert!(primary.addr().is_ipv4());
        assert!(secondary.is_none());
        match reply {
            AuthMessage::Authenticated {
                client_address,
                server_address,
                ..
            } => {
                assert!(client_address.addr().is_ipv4());
                assert!(server_address.addr().is_ipv4());
            }
            other => panic!("expected Authenticated, got {other:?}"),
        }
    }

    /// A capable client on a V6-primary server gets the V6 primary (and the
    /// V4 secondary when configured).
    #[tokio::test]
    async fn v6_primary_capable_client_gets_v6_primary() {
        let server = make_family_server("fd00::1/64", Some("10.11.12.1/24"));
        let (result, reply) =
            authenticate_with_capabilities(&server, CAPABILITY_IPV6_PRIMARY).await;

        let (primary, secondary) = result.expect("capable client must authenticate");
        assert!(primary.addr().is_ipv6());
        assert_eq!(
            secondary.unwrap().addr(),
            "10.11.12.2".parse::<std::net::IpAddr>().unwrap()
        );
        match reply {
            AuthMessage::Authenticated {
                client_address,
                client_address_v6,
                server_address,
                server_address_v6,
                ..
            } => {
                assert_eq!(
                    client_address,
                    "fd00::2/64".parse::<ipnet::IpNet>().unwrap()
                );
                assert_eq!(
                    client_address_v6,
                    Some("10.11.12.2/24".parse::<ipnet::IpNet>().unwrap())
                );
                assert_eq!(
                    server_address,
                    "fd00::1/64".parse::<ipnet::IpNet>().unwrap()
                );
                assert_eq!(
                    server_address_v6,
                    Some("10.11.12.1/24".parse::<ipnet::IpNet>().unwrap())
                );
            }
            other => panic!("expected Authenticated, got {other:?}"),
        }
    }

    /// A legacy client (no capability bit) on a V6-primary server is assigned
    /// the configured V4 secondary as its primary, single-stack address.
    #[tokio::test]
    async fn v6_primary_legacy_client_gets_v4_secondary_as_primary() {
        let server = make_family_server("fd00::1/64", Some("10.11.12.1/24"));
        let (result, reply) = authenticate_with_capabilities(&server, 0).await;

        let (primary, secondary) = result.expect("V4 fallback must authenticate");
        assert_eq!(primary, "10.11.12.2/24".parse::<ipnet::IpNet>().unwrap());
        assert!(secondary.is_none());
        match reply {
            AuthMessage::Authenticated {
                client_address,
                client_address_v6,
                server_address,
                server_address_v6,
                ..
            } => {
                assert_eq!(
                    client_address,
                    "10.11.12.2/24".parse::<ipnet::IpNet>().unwrap()
                );
                assert!(client_address_v6.is_none());
                assert_eq!(
                    server_address,
                    "10.11.12.1/24".parse::<ipnet::IpNet>().unwrap()
                );
                assert!(server_address_v6.is_none());
            }
            other => panic!("expected Authenticated, got {other:?}"),
        }
    }

    /// Without a V4 secondary there is no configuration a legacy client could
    /// install: authentication is refused with a generic failure.
    #[tokio::test]
    async fn v6_primary_without_v4_secondary_rejects_legacy_client() {
        let server = make_family_server("fd00::1/64", None);
        let (result, reply) = authenticate_with_capabilities(&server, 0).await;

        let err = result.expect_err("legacy client must be rejected");
        let message = err.to_string();
        // Generic: it must not disclose the tunnel family or the reason.
        assert!(
            !message.to_lowercase().contains("ipv6"),
            "rejection must stay generic: {message}"
        );
        assert!(
            matches!(reply, AuthMessage::Failed),
            "client must receive Failed, got {reply:?}"
        );

        // A capable client is still accepted on the same V6-only server.
        let (result, reply) =
            authenticate_with_capabilities(&server, CAPABILITY_IPV6_PRIMARY).await;
        assert!(result.is_ok());
        assert!(matches!(reply, AuthMessage::Authenticated { .. }));
    }

    /// Authenticator reserving a real address from a pool, like the users file one.
    struct PoolAuthenticator(std::sync::Arc<crate::server::address_pool::AddressPool>);

    #[async_trait]
    impl ServerAuthenticator for PoolAuthenticator {
        async fn authenticate_user(
            &self,
            _payload: Value,
            skip_ip_allocation: bool,
            _allow_v6_primary: bool,
        ) -> crate::Result<(String, ipnet::IpNet, Option<ipnet::IpNet>)> {
            let user = "bob".to_string();
            if skip_ip_allocation {
                return Ok((user, ipnet::IpNet::default(), None));
            }
            Ok((user, self.0.allocate_dynamic_primary().unwrap(), None))
        }
    }

    fn pool_server(
        timeout: Duration,
    ) -> (
        AuthServer,
        std::sync::Arc<crate::server::address_pool::AddressPool>,
    ) {
        let pool = std::sync::Arc::new(crate::server::address_pool::AddressPool::new(
            "10.9.0.1/24".parse().unwrap(),
            None,
        ));
        let server = AuthServer::new(
            Box::new(PoolAuthenticator(pool.clone())),
            "10.9.0.1/24".parse().unwrap(),
            None,
            timeout,
            false,
            None,
        );
        (server, pool)
    }

    fn authenticate_msg(session_id: Option<[u8; 8]>) -> AuthMessage {
        AuthMessage::Authenticate {
            payload: serde_json::json!({"username": "bob"}),
            session_id,
            inner_nonce: None,
            capabilities: CAPABILITY_IPV6_PRIMARY,
        }
    }

    /// Reply send fails (peer gone): the reserved address must be released.
    #[tokio::test]
    async fn failed_reply_releases_reserved_addresses() {
        let (server, pool) = pool_server(auth_timeout());
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let (cr, cw) = tokio::io::split(client_stream);
        let (sr, sw) = tokio::io::split(server_stream);
        let mut c = AuthStream::new(cr, cw);
        c.send_message(authenticate_msg(None)).await.unwrap();
        drop(c);

        let res = server.authenticate_guarded(sr, sw, Some(&pool), None).await;
        assert!(res.is_err(), "reply to a vanished peer must fail");
        assert_eq!(
            pool.allocate_dynamic_primary().unwrap(),
            "10.9.0.2/24".parse::<ipnet::IpNet>().unwrap(),
            "address leaked"
        );
    }

    /// The whole future is cancelled mid-reply: the guard still releases.
    #[tokio::test]
    async fn cancelled_authentication_releases_reserved_addresses() {
        let (server, pool) = pool_server(Duration::from_secs(30));
        // Tiny buffer and a peer that never reads: the reply blocks.
        let (client_stream, server_stream) = tokio::io::duplex(8);
        let (cr, cw) = tokio::io::split(client_stream);
        let (sr, sw) = tokio::io::split(server_stream);
        let client = tokio::spawn(async move {
            let mut c = AuthStream::new(cr, cw);
            c.send_message(authenticate_msg(None)).await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        // Wait until the server has read the request (so it can only be blocked on the reply).
        let res = tokio::time::timeout(
            Duration::from_millis(500),
            server.authenticate_guarded(sr, sw, Some(&pool), None),
        )
        .await;
        assert!(res.is_err(), "authentication should still be pending");
        assert_eq!(
            pool.allocate_dynamic_primary().unwrap(),
            "10.9.0.2/24".parse::<ipnet::IpNet>().unwrap(),
            "address leaked"
        );
        client.abort();
    }

    #[test]
    fn committed_reservation_is_not_released() {
        let (_, pool) = pool_server(auth_timeout());
        let addr = pool.allocate_dynamic_primary().unwrap();
        super::AddressReservation::new(pool.clone(), vec![addr.addr()]).commit();
        assert_eq!(
            pool.allocate_dynamic_primary().unwrap(),
            "10.9.0.3/24".parse::<ipnet::IpNet>().unwrap()
        );
    }

    /// Joining a session: owner mismatch and unknown session both get the
    /// same generic failure; the owner gets the session's own addresses.
    #[tokio::test]
    async fn session_join_requires_matching_owner() {
        let (server, pool) = pool_server(auth_timeout());
        let sid = [7u8; 8];
        let session_addr: ipnet::IpNet = "10.9.0.77/24".parse().unwrap();
        let lookup = move |id: &[u8; 8], user: &str| {
            (*id == sid && user == "alice").then_some((session_addr, None))
        };

        // authenticated as "bob" -> not the owner "alice"
        for id in [sid, [9u8; 8]] {
            let (client_stream, server_stream) = tokio::io::duplex(4096);
            let (cr, cw) = tokio::io::split(client_stream);
            let (sr, sw) = tokio::io::split(server_stream);
            let client = tokio::spawn(async move {
                let mut c = AuthStream::new(cr, cw);
                c.send_message(authenticate_msg(Some(id))).await.unwrap();
                c.recv_message().await.unwrap()
            });
            let res = server
                .authenticate_guarded(sr, sw, Some(&pool), Some(&lookup))
                .await;
            assert!(res.is_err());
            assert!(matches!(client.await.unwrap(), AuthMessage::Failed));
        }

        // the owner (same lookup closure, user name matched) succeeds
        let lookup_ok =
            move |id: &[u8; 8], _user: &str| (*id == sid).then_some((session_addr, None));
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let (cr, cw) = tokio::io::split(client_stream);
        let (sr, sw) = tokio::io::split(server_stream);
        let client = tokio::spawn(async move {
            let mut c = AuthStream::new(cr, cw);
            c.send_message(authenticate_msg(Some(sid))).await.unwrap();
            c.recv_message().await.unwrap()
        });
        let out = server
            .authenticate_guarded(sr, sw, Some(&pool), Some(&lookup_ok))
            .await
            .unwrap_or_else(|_| panic!("owner join must succeed"));
        assert!(out.is_join && out.reservation.is_none());
        assert_eq!(out.client_address, session_addr);
        assert!(matches!(
            client.await.unwrap(),
            AuthMessage::Authenticated { .. }
        ));
    }

    /// Runs one authentication with a counting `before_reply` hook and
    /// returns (result_ok, hook_calls, client_reply).
    async fn run_with_hook(
        server: &AuthServer,
        pool: &Arc<crate::server::address_pool::AddressPool>,
        msg: AuthMessage,
        lookup: Option<&super::SessionLookup<'_>>,
    ) -> (bool, usize, Option<AuthMessage>) {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let (cr, cw) = tokio::io::split(client_stream);
        let (sr, sw) = tokio::io::split(server_stream);
        let client = tokio::spawn(async move {
            let mut c = AuthStream::new(cr, cw);
            c.send_message(msg).await.unwrap();
            // `None` means EOF/no reply (e.g. a rejected credential check
            // closes without sending anything).
            c.recv_message().await.ok()
        });
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let hook = move || {
            h.fetch_add(1, Ordering::SeqCst);
        };
        let res = server
            .authenticate_guarded_with(sr, sw, Some(pool), lookup, Some(&hook))
            .await;
        let reply = client.await.unwrap();
        (res.is_ok(), hits.load(Ordering::SeqCst), reply)
    }

    thread_local! {
        pub(super) static DROP_SCRUBS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Authenticator that rejects (unknown user / wrong password).
    struct RejectingAuthenticator;

    #[async_trait]
    impl ServerAuthenticator for RejectingAuthenticator {
        async fn authenticate_user(
            &self,
            _payload: Value,
            _skip_ip_allocation: bool,
            _allow_v6_primary: bool,
        ) -> crate::Result<(String, ipnet::IpNet, Option<ipnet::IpNet>)> {
            Err(AuthError::InvalidCredentials.into())
        }
    }

    #[tokio::test]
    async fn before_reply_hook_fires_once_on_success_only() {
        let (server, pool) = pool_server(auth_timeout());

        // Success: exactly once.
        let (ok, hits, reply) = run_with_hook(&server, &pool, authenticate_msg(None), None).await;
        assert!(ok);
        assert_eq!(hits, 1);
        assert!(matches!(reply, Some(AuthMessage::Authenticated { .. })));

        // Join without a lookup: zero.
        let (ok, hits, _) =
            run_with_hook(&server, &pool, authenticate_msg(Some([1u8; 8])), None).await;
        assert!(!ok);
        assert_eq!(hits, 0);

        // Foreign-owner / unknown-session join: zero.
        let lookup = |_: &[u8; 8], _: &str| None;
        let (ok, hits, reply) = run_with_hook(
            &server,
            &pool,
            authenticate_msg(Some([1u8; 8])),
            Some(&lookup),
        )
        .await;
        assert!(!ok);
        assert_eq!(hits, 0);
        assert!(matches!(reply, Some(AuthMessage::Failed)));

        // Wrong password / unknown user: zero.
        let rejecting = AuthServer::new(
            Box::new(RejectingAuthenticator),
            "10.9.0.1/24".parse().unwrap(),
            None,
            auth_timeout(),
            false,
            None,
        );
        let (ok, hits, reply) =
            run_with_hook(&rejecting, &pool, authenticate_msg(None), None).await;
        assert!(!ok);
        assert_eq!(hits, 0);
        // Uniform rejection reply: avoids credential vs session-join oracle.
        assert!(
            matches!(reply, Some(AuthMessage::Failed)),
            "expected uniform AuthMessage::Failed, got {reply:?}"
        );
    }

    #[test]
    fn authentication_deadline_arithmetic() {
        let mk = |t: Duration| {
            AuthServer::new(
                Box::new(AcceptingServerAuthenticator),
                "10.0.0.1/32".parse().unwrap(),
                None,
                t,
                false,
                None,
            )
            .authentication_deadline()
        };
        assert_eq!(mk(Duration::from_secs(30)), Duration::from_secs(22));
        assert_eq!(mk(Duration::from_secs(1)), Duration::from_secs(4));
        assert_eq!(mk(Duration::ZERO), Duration::from_secs(4));
        assert_eq!(mk(Duration::from_secs(5)), Duration::from_secs(12));
        assert_eq!(mk(Duration::MAX), Duration::from_secs(22));
    }

    #[test]
    fn scrubbed_payload_drop_runs_scrub() {
        DROP_SCRUBS.with(|c| c.set(0));
        let sp = super::ScrubbedPayload(serde_json::json!({"p": "x"}));
        drop(sp);
        assert_eq!(DROP_SCRUBS.with(|c| c.get()), 1);
    }
}

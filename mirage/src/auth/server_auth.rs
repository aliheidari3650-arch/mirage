//! Server-side authentication handling for the Mirage VPN.
//!
//! This module provides the AuthServer which handles the authentication
//! handshake with clients over TLS streams.

use ipnet::IpNet;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::debug;

use crate::{
    auth::{
        stream::{AuthMessage, AuthStream, CAPABILITY_IPV6_PRIMARY},
        ServerAuthenticator,
    },
    error::AuthError,
    transport::crypto::{
        decode_inner_nonce, encode_inner_nonce, generate_inner_nonce, ConnectionNonces,
    },
    MirageError, Result,
};

/// Represents an authentication server handling initial authentication and session management.
pub struct AuthServer {
    authenticator: Box<dyn ServerAuthenticator>,
    server_address: IpNet,
    server_address_v6: Option<IpNet>,
    auth_timeout: Duration,
    /// Whether application-layer (inner) encryption is enabled. When true,
    /// every connection must present a fresh per-connection nonce and the
    /// server replies with its own; a missing client nonce is a hard error
    /// (fail closed).
    inner_encryption: bool,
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
    ///   enabled; controls the per-connection nonce exchange
    pub fn new(
        authenticator: Box<dyn ServerAuthenticator>,
        server_address: IpNet,
        server_address_v6: Option<IpNet>,
        auth_timeout: Duration,
        inner_encryption: bool,
    ) -> Self {
        Self {
            authenticator,
            server_address,
            server_address_v6,
            auth_timeout,
            inner_encryption,
        }
    }

    /// The per-message authentication timeout.
    pub fn auth_timeout(&self) -> Duration {
        self.auth_timeout
    }

    /// Upper bound for a whole [`Self::handle_authentication`] call.
    ///
    /// Every await on the peer inside it (one receive, one reply) is
    /// already bounded by [`Self::auth_timeout`]; this covers both plus the
    /// credential check, and is what callers that hold a pre-auth slot
    /// (F-01) use as a backstop deadline.
    pub fn authentication_deadline(&self) -> Duration {
        self.auth_timeout.saturating_mul(3)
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
        let mut auth_stream = AuthStream::new(reader, writer);

        let message = auth_stream.recv_message_timeout(self.auth_timeout).await?;

        let (username, client_address, client_address_v6, session_id, nonces) = match message {
            AuthMessage::Authenticate {
                payload,
                session_id: existing_session,
                inner_nonce,
                capabilities,
            } => {
                // Fail closed: with inner encryption enabled the client MUST
                // send a fresh per-connection nonce. A missing or malformed
                // nonce (an old client without per-connection keys) is a hard
                // error — never a silent plaintext fallback.
                let client_nonce = if self.inner_encryption {
                    match inner_nonce.as_deref().and_then(decode_inner_nonce) {
                        Some(nonce) => Some(nonce),
                        None => {
                            let _ = auth_stream
                                .send_message_timeout(AuthMessage::Failed, self.auth_timeout)
                                .await;
                            return Err(MirageError::system(
                                "inner encryption is enabled but the client did not send a \
                                 valid per-connection nonce (the client may be an older Mirage \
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
                    let _ = auth_stream
                        .send_message_timeout(AuthMessage::Failed, self.auth_timeout)
                        .await;
                    return Err(AuthError::InvalidCredentials.into());
                }

                let skip_ip_allocation = existing_session.is_some();
                let (username, client_address_v4, client_address_v6) = self
                    .authenticator
                    .authenticate_user(payload, skip_ip_allocation, !v4_primary_fallback)
                    .await?;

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

                auth_stream
                    .send_message_timeout(
                        AuthMessage::Authenticated {
                            client_address: client_address_v4,
                            client_address_v6,
                            server_address,
                            server_address_v6,
                            session_id,
                            inner_nonce: server_nonce.map(|n| encode_inner_nonce(&n)),
                        },
                        self.auth_timeout,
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
                )
            }
            _ => {
                // Send failure message to client if authentication format is invalid
                let _ = auth_stream
                    .send_message_timeout(AuthMessage::Failed, self.auth_timeout)
                    .await;
                return Err(AuthError::InvalidPayload.into());
            }
        };

        let (reader, writer) = auth_stream.into_inner();
        Ok((
            username,
            client_address,
            client_address_v6,
            session_id,
            nonces,
            reader,
            writer,
        ))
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
    use crate::transport::crypto::derive_connection_keys;
    use async_trait::async_trait;
    use serde_json::Value;
    use std::collections::HashSet;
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

    fn make_server(inner_encryption: bool) -> AuthServer {
        AuthServer::new(
            Box::new(AcceptingServerAuthenticator),
            "10.0.0.1/32".parse().unwrap(),
            None,
            auth_timeout(),
            inner_encryption,
        )
    }

    /// Full handshake over an in-memory duplex stream with inner encryption
    /// enabled on both sides: the nonces must be exchanged, and both sides
    /// must derive EQUAL directional key pairs from the same negotiation.
    #[tokio::test]
    async fn inner_encryption_nonce_exchange_yields_equal_keys() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let client = AuthClient::new(Box::new(StaticClientAuthenticator), auth_timeout(), true);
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
        let inner_key = "shared-inner-key-for-tests";
        let (client_c2s, client_s2c) =
            derive_connection_keys(inner_key, &client_nonces.client, &client_nonces.server);
        let (server_c2s, server_s2c) =
            derive_connection_keys(inner_key, &server_nonces.client, &server_nonces.server);
        assert_eq!(&client_c2s[..], &server_c2s[..]);
        assert_eq!(&client_s2c[..], &server_s2c[..]);

        // Sanity: the two negotiation directions differ (unique keys).
        assert_ne!(&client_c2s[..], &client_s2c[..]);
    }

    /// A "legacy" server (inner encryption off) never replies with a nonce:
    /// a client with inner encryption enabled must FAIL CLOSED instead of
    /// continuing in plaintext.
    #[tokio::test]
    async fn missing_server_nonce_fails_closed_on_client() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let client = AuthClient::new(Box::new(StaticClientAuthenticator), auth_timeout(), true);
        // Server with inner_encryption = false: replies without a nonce.
        let server = make_server(false);

        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let client_handle =
            tokio::spawn(async move { client.authenticate(client_read, client_write).await });
        let server_result = server
            .handle_authentication(server_read, server_write)
            .await;

        // The legacy server itself succeeds (it does not require a nonce).
        assert!(server_result.is_ok());

        // The client must refuse the nonce-less reply.
        let client_result = client_handle.await.expect("client task joinable");
        let err = match client_result {
            Ok(_) => panic!("client must fail closed when the server nonce is missing"),
            Err(err) => err,
        };
        let message = err.to_string();
        assert!(
            message.contains("nonce"),
            "error must explain the missing nonce: {message}"
        );
    }

    /// Symmetric fail-closed on the server: with inner encryption enabled,
    /// a client that does not send a nonce is rejected outright.
    #[tokio::test]
    async fn missing_client_nonce_fails_closed_on_server() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        // Client with inner encryption off: sends no nonce.
        let client = AuthClient::new(Box::new(StaticClientAuthenticator), auth_timeout(), false);
        let server = make_server(true);

        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let client_handle =
            tokio::spawn(async move { client.authenticate(client_read, client_write).await });
        let server_result = server
            .handle_authentication(server_read, server_write)
            .await;

        let err = server_result.expect_err("server must fail closed without a client nonce");
        let message = err.to_string();
        assert!(
            message.contains("nonce"),
            "error must explain the missing nonce: {message}"
        );

        // The client observes the Failed reply as invalid credentials.
        let client_err = match client_handle.await.expect("client task joinable") {
            Ok(_) => panic!("client must not authenticate against the refusing server"),
            Err(err) => err,
        };
        assert!(
            client_err.to_string().contains("Invalid credentials"),
            "client should see a failure reply: {client_err}"
        );
    }

    /// With inner encryption disabled everywhere the handshake must behave
    /// exactly as before: no nonce exchange, no negotiated nonces.
    #[tokio::test]
    async fn disabled_inner_encryption_negotiates_no_nonces() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let client = AuthClient::new(Box::new(StaticClientAuthenticator), auth_timeout(), false);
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
        let client = AuthClient::new(Box::new(StaticClientAuthenticator), auth_timeout(), true);
        let server = make_server(true);

        let session_id = [0x42u8; 8];
        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);
        let client_handle = tokio::spawn(async move {
            client
                .authenticate_secondary(client_read, client_write, session_id)
                .await
        });
        let (_, _, _, _, nonces, _, _) = server
            .handle_authentication(server_read, server_write)
            .await
            .expect("secondary auth must succeed with inner encryption");

        let (_, _, secondary_nonces) = client_handle
            .await
            .expect("client task joinable")
            .expect("secondary auth must succeed with inner encryption");

        let server_nonces = nonces.expect("server must return negotiated nonces");
        let client_nonces = secondary_nonces.expect("client must get nonces");
        assert_eq!(client_nonces, server_nonces);
    }

    fn make_family_server(primary: &str, secondary: Option<&str>) -> AuthServer {
        AuthServer::new(
            Box::new(FamilyAwareAuthenticator),
            primary.parse().unwrap(),
            secondary.map(|net| net.parse().unwrap()),
            auth_timeout(),
            false,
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
}

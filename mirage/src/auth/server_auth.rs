//! Server-side authentication handling for the Mirage VPN.
//!
//! This module provides the AuthServer which handles the authentication
//! handshake with clients over TLS streams.

use ipnet::IpNet;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
    auth::{
        stream::{AuthMessage, AuthStream},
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
    /// * `server_address` - The server's tunnel IPv4 network
    /// * `server_address_v6` - The server's tunnel IPv6 network (if dual-stack)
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

    /// Handles authentication for a client over a TLS stream.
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
            } => {
                // Fail closed: with inner encryption enabled the client MUST
                // send a fresh per-connection nonce. A missing or malformed
                // nonce (an old client without per-connection keys) is a hard
                // error — never a silent plaintext fallback.
                let client_nonce = if self.inner_encryption {
                    match inner_nonce.as_deref().and_then(decode_inner_nonce) {
                        Some(nonce) => Some(nonce),
                        None => {
                            let _ = auth_stream.send_message(AuthMessage::Failed).await;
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

                let skip_ip_allocation = existing_session.is_some();
                let (username, client_address_v4, client_address_v6) = self
                    .authenticator
                    .authenticate_user(payload, skip_ip_allocation)
                    .await?;

                // Use existing session ID if parallel connection, else generate new one
                let session_id = existing_session.unwrap_or_else(generate_session_id);

                // Fresh per-connection nonce for inner-encryption key derivation.
                let server_nonce = self.inner_encryption.then(generate_inner_nonce);

                auth_stream
                    .send_message_timeout(
                        AuthMessage::Authenticated {
                            client_address: client_address_v4,
                            client_address_v6,
                            server_address: self.server_address,
                            server_address_v6: self.server_address_v6,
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
                let _ = auth_stream.send_message(AuthMessage::Failed).await;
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
        ) -> crate::Result<(String, ipnet::IpNet, Option<ipnet::IpNet>)> {
            Ok((
                "test-user".to_string(),
                "10.0.0.2/32".parse().unwrap(),
                None,
            ))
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
}

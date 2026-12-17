//! Client-side authentication handling for the Turbo VPN.
//!
//! This module provides the AuthClient which handles the authentication
//! handshake with the Turbo server over TLS streams.

use std::time::Duration;

use ipnet::IpNet;
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

use crate::{
    auth::{
        stream::{AuthMessage, AuthStream, CAPABILITY_IPV6_PRIMARY},
        ClientAuthenticator,
    },
    error::AuthError,
    transport::crypto::{
        decode_inner_nonce, encode_inner_nonce, generate_inner_nonce, ConnectionNonces, InnerNonce,
    },
    Result, TurboError,
};

/// Result of a successful authentication, containing network configuration
/// and the reclaimed stream halves for packet relay.
pub struct AuthenticatedSession<R, W> {
    /// Client's assigned IPv4 address
    pub client_address: IpNet,
    /// Client's assigned IPv6 address (if dual-stack is enabled)
    pub client_address_v6: Option<IpNet>,
    /// Server's IPv4 address for routing
    pub server_address: IpNet,
    /// Server's IPv6 address for routing (if dual-stack is enabled)
    pub server_address_v6: Option<IpNet>,
    /// Session ID for connection pooling
    pub session_id: [u8; 8],
    /// Per-connection nonce pair negotiated with the server.
    ///
    /// `Some` when inner encryption is enabled: the client generated a fresh
    /// random nonce, sent it in the `Authenticate` message and received the
    /// server's fresh nonce in the `Authenticated` reply. The relay derives
    /// this connection's directional keys from it.
    pub inner_nonces: Option<ConnectionNonces>,
    /// Read half of the authenticated stream
    pub reader: R,
    /// Write half of the authenticated stream
    pub writer: W,
}

/// Represents an authentication client handling initial authentication and session management.
pub struct AuthClient {
    authenticator: Box<dyn ClientAuthenticator>,
    auth_timeout: Duration,
    /// Whether application-layer (inner) encryption is enabled. When true, the
    /// entire auth exchange is encrypted and authenticated under `inner_key`
    /// with fresh per-connection nonces so credentials and tunnel config are
    /// never exposed to a TLS-terminating CDN.
    inner_encryption: bool,
    inner_key: Option<Zeroizing<String>>,
}

impl AuthClient {
    /// Creates a new `AuthClient` with a provided authenticator.
    ///
    /// # Arguments
    /// * `authenticator` - The payload generator holding the user credentials
    /// * `auth_timeout` - Timeout for each auth message exchange
    /// * `inner_encryption` - Whether inner (application-layer) encryption is
    ///   enabled; controls encrypted auth envelope & per-connection nonce exchange
    /// * `inner_key` - Shared inner encryption key (required when `inner_encryption` is true)
    pub fn new(
        authenticator: Box<dyn ClientAuthenticator>,
        auth_timeout: Duration,
        inner_encryption: bool,
        inner_key: Option<String>,
    ) -> Self {
        Self {
            authenticator,
            auth_timeout,
            inner_encryption,
            inner_key: inner_key.map(Zeroizing::new),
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

    /// Establishes a session with the server over a TLS stream.
    ///
    /// # Arguments
    /// * `reader` - The read half of the TLS stream
    /// * `writer` - The write half of the TLS stream
    ///
    /// # Returns
    /// An `AuthenticatedSession` containing network configuration and stream halves
    ///
    /// # Errors
    /// Returns `AuthError` variants for authentication failures:
    /// - `InvalidCredentials` - When credentials are rejected by the server
    /// - `Timeout` - When authentication times out
    /// - `StreamError` - When communication with the server fails
    pub async fn authenticate<R, W>(
        &self,
        reader: R,
        writer: W,
    ) -> Result<AuthenticatedSession<R, W>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut auth_stream = AuthStream::new(reader, writer);

        let authentication_payload = self.authenticator.generate_payload().await?;
        let (auth_response, client_nonce, wire_server_nonce) = if self.inner_encryption {
            let key = self.require_inner_key()?;
            let client_nonce = generate_inner_nonce();
            auth_stream
                .send_encrypted_client_message_timeout(
                    AuthMessage::Authenticate {
                        payload: authentication_payload,
                        session_id: None, // Primary connection, no existing session
                        inner_nonce: Some(encode_inner_nonce(&client_nonce)),
                        capabilities: CAPABILITY_IPV6_PRIMARY,
                    },
                    key,
                    &client_nonce,
                    self.auth_timeout,
                )
                .await?;
            let (resp, server_nonce) = auth_stream
                .recv_encrypted_server_message_timeout(key, &client_nonce, self.auth_timeout)
                .await?;
            (resp, Some(client_nonce), Some(server_nonce))
        } else {
            auth_stream
                .send_message_timeout(
                    AuthMessage::Authenticate {
                        payload: authentication_payload,
                        session_id: None, // Primary connection, no existing session
                        inner_nonce: None,
                        // Clients built from this tree always advertise that they
                        // can use an IPv6-primary tunnel network.
                        capabilities: CAPABILITY_IPV6_PRIMARY,
                    },
                    self.auth_timeout,
                )
                .await?;
            let resp = auth_stream.recv_message_timeout(self.auth_timeout).await?;
            (resp, None, None)
        };

        // Retrieve the stream parts back to be reused
        let (reader, writer) = auth_stream.into_inner();

        match auth_response {
            AuthMessage::Authenticated {
                client_address,
                client_address_v6,
                server_address,
                server_address_v6,
                session_id,
                inner_nonce,
            } => {
                let inner_nonces =
                    self.negotiated_nonces(client_nonce, inner_nonce, wire_server_nonce)?;
                Ok(AuthenticatedSession {
                    client_address,
                    client_address_v6,
                    server_address,
                    server_address_v6,
                    session_id,
                    inner_nonces,
                    reader,
                    writer,
                })
            }
            AuthMessage::Failed => Err(AuthError::InvalidCredentials)?,
            _ => Err(AuthError::InvalidPayload)?,
        }
    }

    /// Establishes a secondary connection that joins an existing session.
    ///
    /// Returns the reclaimed stream halves together with the per-connection
    /// nonce pair negotiated on THIS connection (used to derive this
    /// connection's inner-encryption keys — never a shared pair).
    pub async fn authenticate_secondary<R, W>(
        &self,
        reader: R,
        writer: W,
        session_id: [u8; 8],
    ) -> Result<(R, W, Option<ConnectionNonces>)>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut auth_stream = AuthStream::new(reader, writer);

        // For secondary connections, we send the Session ID directly
        // The payload is still needed for signature verification
        let authentication_payload = self.authenticator.generate_payload().await?;

        let (auth_response, client_nonce, wire_server_nonce) = if self.inner_encryption {
            let key = self.require_inner_key()?;
            let client_nonce = generate_inner_nonce();
            auth_stream
                .send_encrypted_client_message_timeout(
                    AuthMessage::Authenticate {
                        payload: authentication_payload,
                        session_id: Some(session_id),
                        inner_nonce: Some(encode_inner_nonce(&client_nonce)),
                        capabilities: CAPABILITY_IPV6_PRIMARY,
                    },
                    key,
                    &client_nonce,
                    self.auth_timeout,
                )
                .await?;
            let (resp, server_nonce) = auth_stream
                .recv_encrypted_server_message_timeout(key, &client_nonce, self.auth_timeout)
                .await?;
            (resp, Some(client_nonce), Some(server_nonce))
        } else {
            auth_stream
                .send_message_timeout(
                    AuthMessage::Authenticate {
                        payload: authentication_payload,
                        session_id: Some(session_id),
                        inner_nonce: None,
                        capabilities: CAPABILITY_IPV6_PRIMARY,
                    },
                    self.auth_timeout,
                )
                .await?;
            let resp = auth_stream.recv_message_timeout(self.auth_timeout).await?;
            (resp, None, None)
        };

        // Retrieve the stream parts back
        let (reader, writer) = auth_stream.into_inner();

        match auth_response {
            AuthMessage::Authenticated { inner_nonce, .. } => {
                let inner_nonces =
                    self.negotiated_nonces(client_nonce, inner_nonce, wire_server_nonce)?;
                Ok((reader, writer, inner_nonces))
            }
            AuthMessage::Failed => Err(AuthError::InvalidCredentials)?,
            _ => Err(AuthError::InvalidPayload)?,
        }
    }

    /// Validates the server's nonce reply and assembles the negotiated pair.
    ///
    /// Fail closed: when inner encryption is enabled the server MUST reply
    /// with a fresh 16-byte nonce matching the encrypted envelope header.
    fn negotiated_nonces(
        &self,
        client_nonce: Option<InnerNonce>,
        server_nonce: Option<String>,
        wire_server_nonce: Option<InnerNonce>,
    ) -> Result<Option<ConnectionNonces>> {
        if !self.inner_encryption {
            return Ok(None);
        }
        let client = client_nonce.ok_or_else(|| {
            TurboError::system("inner encryption is enabled but no client nonce was generated")
        })?;
        let wire_server = wire_server_nonce.ok_or_else(|| {
            TurboError::system(
                "inner encryption is enabled but no encrypted server nonce was received",
            )
        })?;
        let server = server_nonce
            .as_deref()
            .and_then(decode_inner_nonce)
            .filter(|n| *n == wire_server)
            .ok_or_else(|| {
                TurboError::system(
                    "inner encryption is enabled but the server did not return a valid \
                     per-connection nonce (the server may be an older Turbo version); \
                     refusing plaintext fallback",
                )
            })?;
        Ok(Some(ConnectionNonces { client, server }))
    }
}

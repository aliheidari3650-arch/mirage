//! Authentication stream handling for the Mirage VPN system.
//!
//! This module provides authentication message exchange over any async
//! read/write stream (TCP/TLS).

use std::time::Duration;

use bytes::BytesMut;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::{
    constants::AUTH_MESSAGE_BUFFER_SIZE,
    error::{AuthError, Result},
};

/// Represents an authentication message sent between the client and the server.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AuthMessage {
    /// Authentication request containing user credentials
    /// If session_id is Some, this is a secondary connection joining an existing session
    Authenticate {
        payload: Value,
        #[serde(default)]
        session_id: Option<[u8; 8]>,
        /// Fresh client-side per-connection nonce for inner encryption
        /// (hex-encoded 16 bytes). Only present when inner encryption is
        /// enabled; absent in the JSON of older peers so the format stays
        /// backward compatible.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inner_nonce: Option<String>,
    },
    /// Successful authentication response with network configuration
    Authenticated {
        client_address: IpNet,
        client_address_v6: Option<IpNet>,
        server_address: IpNet,
        server_address_v6: Option<IpNet>,
        /// Session ID for connection pooling (identifies this client across multiple connections)
        session_id: [u8; 8],
        /// Fresh server-side per-connection nonce for inner encryption
        /// (hex-encoded 16 bytes). Only present when inner encryption is
        /// enabled; absent in the JSON of older peers so the format stays
        /// backward compatible.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inner_nonce: Option<String>,
    },
    /// Authentication failure response
    Failed,
}

/// Handles authentication communication over TCP/TLS streams
pub struct AuthStream<R, W> {
    reader: R,
    writer: W,
}

impl<R, W> AuthStream<R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    /// Creates a new authentication stream from reader and writer halves
    ///
    /// # Arguments
    /// * `reader` - The read half of the stream
    /// * `writer` - The write half of the stream
    pub fn new(reader: R, writer: W) -> Self {
        Self { reader, writer }
    }

    /// Consumes the AuthStream and returns the underlying reader and writer.
    pub fn into_inner(self) -> (R, W) {
        (self.reader, self.writer)
    }

    /// Sends an authentication message to the other side of the connection.
    ///
    /// Uses a simple length-prefixed protocol:
    /// - 4 bytes: message length (big-endian u32)
    /// - N bytes: JSON message
    ///
    /// # Arguments
    /// * `message` - The authentication message to send
    ///
    /// # Errors
    /// Returns `AuthError::InvalidPayload` if message serialization fails
    /// Returns `AuthError::StreamError` if network transmission fails
    pub async fn send_message(&mut self, message: AuthMessage) -> Result<()> {
        let serialized = serde_json::to_vec(&message).map_err(|_| AuthError::InvalidPayload)?;

        // Write length prefix
        let len = serialized.len() as u32;
        self.writer
            .write_all(&len.to_be_bytes())
            .await
            .map_err(|_| AuthError::StreamError)?;

        // Write message
        self.writer
            .write_all(&serialized)
            .await
            .map_err(|_| AuthError::StreamError)?;

        self.writer
            .flush()
            .await
            .map_err(|_| AuthError::StreamError)?;

        Ok(())
    }

    /// Receives an authentication message from the other side of the connection.
    ///
    /// # Errors
    /// Returns `AuthError::StreamError` if network reception fails
    /// Returns `AuthError::InvalidPayload` if message deserialization fails
    pub async fn recv_message(&mut self) -> Result<AuthMessage> {
        // Read length prefix
        let mut len_buf = [0u8; 4];
        self.reader
            .read_exact(&mut len_buf)
            .await
            .map_err(|_| AuthError::StreamError)?;

        let len = u32::from_be_bytes(len_buf) as usize;

        if len > AUTH_MESSAGE_BUFFER_SIZE {
            return Err(AuthError::InvalidPayload.into());
        }

        // Read message
        let mut buf = BytesMut::with_capacity(len);
        buf.resize(len, 0);
        self.reader
            .read_exact(&mut buf)
            .await
            .map_err(|_| AuthError::StreamError)?;

        serde_json::from_slice(&buf).map_err(|_| AuthError::InvalidPayload.into())
    }

    /// Receives an authentication message with a timeout.
    ///
    /// # Arguments
    /// * `connection_timeout` - Maximum time to wait for the message
    ///
    /// # Errors
    /// Returns `AuthError::Timeout` if the operation times out
    pub async fn recv_message_timeout(
        &mut self,
        connection_timeout: Duration,
    ) -> Result<AuthMessage> {
        match timeout(connection_timeout, self.recv_message()).await {
            Ok(result) => result,
            Err(_) => Err(AuthError::Timeout.into()),
        }
    }

    /// Sends an authentication message with a timeout.
    ///
    /// # Arguments
    /// * `message` - The authentication message to send
    /// * `connection_timeout` - Maximum time to wait for sending
    ///
    /// # Errors
    /// Returns `AuthError::Timeout` if the operation times out
    pub async fn send_message_timeout(
        &mut self,
        message: AuthMessage,
        connection_timeout: Duration,
    ) -> Result<()> {
        match timeout(connection_timeout, self.send_message(message)).await {
            Ok(result) => result,
            Err(_) => Err(AuthError::Timeout.into()),
        }
    }
}

/// Helper to create an AuthStream from a split TLS stream
pub fn create_auth_stream<S>(
    stream: S,
) -> AuthStream<tokio::io::ReadHalf<S>, tokio::io::WriteHalf<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, writer) = tokio::io::split(stream);
    AuthStream::new(reader, writer)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A nonce field is only serialized when present: the JSON of a client
    /// with inner encryption disabled must be byte-identical to the old
    /// (pre-nonce) wire format.
    #[test]
    fn authenticate_without_nonce_has_no_nonce_field() {
        let message = AuthMessage::Authenticate {
            payload: serde_json::json!({"username": "alice"}),
            session_id: None,
            inner_nonce: None,
        };
        let json = serde_json::to_string(&message).unwrap();
        assert!(!json.contains("inner_nonce"), "json: {json}");
        // Old-format JSON (no nonce field) must deserialize with None.
        let parsed: AuthMessage = serde_json::from_str(&json).unwrap();
        match parsed {
            AuthMessage::Authenticate {
                inner_nonce,
                session_id,
                ..
            } => {
                assert!(inner_nonce.is_none());
                assert!(session_id.is_none());
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn authenticate_with_nonce_roundtrips() {
        let nonce_hex = "00".repeat(16);
        let message = AuthMessage::Authenticate {
            payload: serde_json::json!({"username": "alice"}),
            session_id: Some([1, 2, 3, 4, 5, 6, 7, 8]),
            inner_nonce: Some(nonce_hex.clone()),
        };
        let json = serde_json::to_string(&message).unwrap();
        assert!(json.contains("inner_nonce"));

        let parsed: AuthMessage = serde_json::from_str(&json).unwrap();
        match parsed {
            AuthMessage::Authenticate {
                inner_nonce,
                session_id,
                ..
            } => {
                assert_eq!(inner_nonce.as_deref(), Some(nonce_hex.as_str()));
                assert_eq!(session_id, Some([1, 2, 3, 4, 5, 6, 7, 8]));
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    /// An `Authenticated` reply from an old server (no nonce field) must
    /// deserialize cleanly with `inner_nonce == None` so the client-side
    /// fail-closed check — not the parser — rejects it.
    #[test]
    fn authenticated_legacy_json_deserializes_with_none_nonce() {
        let legacy_json = r#"{"Authenticated":{"client_address":"10.0.0.2/32","client_address_v6":null,"server_address":"10.0.0.1/32","server_address_v6":null,"session_id":[1,2,3,4,5,6,7,8]}}"#;
        let parsed: AuthMessage = serde_json::from_str(legacy_json)
            .expect("legacy Authenticated JSON must stay parseable");
        match parsed {
            AuthMessage::Authenticated {
                session_id,
                inner_nonce,
                ..
            } => {
                assert_eq!(session_id, [1, 2, 3, 4, 5, 6, 7, 8]);
                assert!(inner_nonce.is_none());
            }
            other => panic!("wrong variant: {other:?}"),
        }

        // New-format reply with a nonce roundtrips.
        let message = AuthMessage::Authenticated {
            client_address: "10.0.0.2/32".parse().unwrap(),
            client_address_v6: None,
            server_address: "10.0.0.1/32".parse().unwrap(),
            server_address_v6: None,
            session_id: [1, 2, 3, 4, 5, 6, 7, 8],
            inner_nonce: Some("ab".repeat(16)),
        };
        let json = serde_json::to_string(&message).unwrap();
        assert!(json.contains("inner_nonce"));
        let parsed: AuthMessage = serde_json::from_str(&json).unwrap();
        match parsed {
            AuthMessage::Authenticated { inner_nonce, .. } => {
                assert_eq!(inner_nonce.as_deref(), Some("ab".repeat(16).as_str()));
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    /// End-to-end check over an in-memory duplex stream: the AuthStream
    /// length-prefixed transport carries the new messages unchanged.
    #[tokio::test]
    async fn auth_stream_carries_nonce_messages() {
        let (client, server) = tokio::io::duplex(4096);
        let (client_read, client_write) = tokio::io::split(client);
        let (server_read, server_write) = tokio::io::split(server);

        let mut client_stream = AuthStream::new(client_read, client_write);
        let mut server_stream = AuthStream::new(server_read, server_write);

        client_stream
            .send_message(AuthMessage::Authenticate {
                payload: serde_json::json!({"username": "alice"}),
                session_id: None,
                inner_nonce: Some("cd".repeat(16)),
            })
            .await
            .unwrap();

        match server_stream.recv_message().await.unwrap() {
            AuthMessage::Authenticate { inner_nonce, .. } => {
                assert_eq!(inner_nonce.as_deref(), Some("cd".repeat(16).as_str()));
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }
}

//! Authentication stream handling for the Turbo VPN system.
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
use zeroize::{Zeroize, Zeroizing};

use crate::{
    constants::AUTH_MESSAGE_BUFFER_SIZE,
    error::{AuthError, Result},
};

/// Client capability bit: the client can use an IPv6-primary tunnel network
/// (the `Authenticated` reply may carry an IPv6 address in its primary
/// address fields).
pub const CAPABILITY_IPV6_PRIMARY: u32 = 1 << 0;

/// Represents an authentication message sent between the client and the server.
#[derive(Clone, Serialize, Deserialize)]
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
        /// Bitmask of client capabilities ([`CAPABILITY_IPV6_PRIMARY`]).
        /// Absent in the JSON of older clients, which parse as `0` (no
        /// capabilities) and are therefore never handed an IPv6-primary
        /// tunnel address. Clients built from this tree always serialize
        /// the field (including `0`), so there is no
        /// `skip_serializing_if`: pre-capability peers simply ignore the
        /// unknown field.
        #[serde(default)]
        capabilities: u32,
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

/// Drop guard that wipes a `BytesMut` buffer on every exit path, including
/// async timeout or future cancellation while reading credentials.
struct ZeroizingBytesMut(BytesMut);

impl Drop for ZeroizingBytesMut {
    fn drop(&mut self) {
        self.0[..].zeroize();
    }
}

/// Manual `Debug` so logging a message can never print the credentials in an
/// `Authenticate` payload.
impl std::fmt::Debug for AuthMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authenticate {
                session_id,
                inner_nonce,
                capabilities,
                ..
            } => f
                .debug_struct("Authenticate")
                .field("payload", &"<redacted>")
                .field("session_id", session_id)
                .field("inner_nonce", &inner_nonce.as_ref().map(|_| "<redacted>"))
                .field("capabilities", capabilities)
                .finish(),
            Self::Authenticated {
                client_address,
                client_address_v6,
                server_address,
                server_address_v6,
                session_id,
                inner_nonce,
            } => f
                .debug_struct("Authenticated")
                .field("client_address", client_address)
                .field("client_address_v6", client_address_v6)
                .field("server_address", server_address)
                .field("server_address_v6", server_address_v6)
                .field("session_id", session_id)
                .field("inner_nonce", &inner_nonce.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::Failed => f.write_str("Failed"),
        }
    }
}

/// Zeroizes every string value inside a JSON value, recursively (object keys
/// are field names, not secrets, and are left as is).
pub(crate) fn scrub_value(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(scrub_value),
        Value::Object(map) => map.iter_mut().for_each(|(_, v)| scrub_value(v)),
        _ => {}
    }
}

/// Owns an outbound message and, on drop, zeroizes the credential strings of
/// an `Authenticate` payload on every exit path (success, I/O error, timeout
/// or future cancellation). The receive path hands the parsed message to the
/// caller, which scrubs it (see `ScrubbedPayload` in `server_auth.rs`).
struct ScrubbedMessage(AuthMessage);

impl Drop for ScrubbedMessage {
    fn drop(&mut self) {
        if let AuthMessage::Authenticate { payload, .. } = &mut self.0 {
            scrub_value(payload);
        }
    }
}

/// `io::Write` sink that only counts bytes, used to size the serialization
/// buffer exactly so `Vec` never reallocates (which would leave freed,
/// unwiped copies of the credentials behind).
struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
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
        // Outbound JSON may carry credentials; wipe the serialized bytes on
        // every exit path including I/O errors and async cancellation.
        //
        // The buffer is pre-sized from an exact counting pass so it never
        // reallocates. Residual copies we cannot wipe: the transient
        // formatting inside serde_json (none are heap-allocated for strings)
        // and whatever the underlying TLS/socket layer buffers.
        let message = ScrubbedMessage(message);
        let mut counter = CountingWriter(0);
        serde_json::to_writer(&mut counter, &message.0).map_err(|_| AuthError::InvalidPayload)?;
        let mut serialized = Zeroizing::new(Vec::with_capacity(counter.0));
        serde_json::to_writer(&mut *serialized, &message.0)
            .map_err(|_| AuthError::InvalidPayload)?;

        // Write length prefix
        let len = serialized.len() as u32;
        self.writer
            .write_all(&len.to_be_bytes())
            .await
            .map_err(|_| AuthError::StreamError)?;

        // Write message
        self.writer
            .write_all(serialized.as_slice())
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

        // Read message into a guard that zeroizes the raw bytes on drop,
        // covering I/O errors, parse failures, and async timeout/cancellation.
        let mut raw = BytesMut::with_capacity(len);
        raw.resize(len, 0);
        let mut buf = ZeroizingBytesMut(raw);
        self.reader
            .read_exact(&mut buf.0)
            .await
            .map_err(|_| AuthError::StreamError)?;

        // Parse into a generic tree first so the tree we own can always be
        // scrubbed. Residual copies we cannot wipe: `deserialize(&tree)`
        // clones strings into the message, and on a structural mismatch those
        // partial clones are dropped unwiped by serde; likewise a JSON
        // *syntax* error aborts inside serde_json, which frees any strings it
        // had already built without wiping them.
        let mut tree: Value =
            serde_json::from_slice(&buf.0).map_err(|_| AuthError::InvalidPayload)?;
        let parsed = AuthMessage::deserialize(&tree);
        scrub_value(&mut tree);
        parsed.map_err(|_| AuthError::InvalidPayload.into())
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
        let mut message = ScrubbedMessage(message);
        let msg = std::mem::replace(&mut message.0, AuthMessage::Failed);
        match timeout(connection_timeout, self.send_message(msg)).await {
            Ok(result) => result,
            Err(_) => Err(AuthError::Timeout.into()),
        }
    }

    /// Sends an authenticated & encrypted client `AuthMessage` envelope bound
    /// to `inner_key` and `client_nonce`.
    ///
    /// Wire format: `[TAE1 (4B)][client_nonce (16B)][ct_len u32 BE (4B)][AEAD(JSON)]`
    /// where `JSON` wraps `{ "ts": unix_secs, "msg": AuthMessage }` and AAD is
    /// `TAE1 || client_nonce`.
    pub async fn send_encrypted_client_message(
        &mut self,
        message: AuthMessage,
        inner_key: &str,
        client_nonce: &crate::transport::crypto::InnerNonce,
    ) -> Result<()> {
        use crate::transport::crypto::{
            derive_auth_c2s_key, encrypt_auth_payload, AUTH_ENVELOPE_MAGIC,
        };

        let message = ScrubbedMessage(message);
        let envelope = EncryptedAuthEnvelope {
            ts: unix_now_secs(),
            msg: &message.0,
        };

        let mut counter = CountingWriter(0);
        serde_json::to_writer(&mut counter, &envelope).map_err(|_| AuthError::InvalidPayload)?;
        let mut serialized = Zeroizing::new(Vec::with_capacity(counter.0));
        serde_json::to_writer(&mut *serialized, &envelope)
            .map_err(|_| AuthError::InvalidPayload)?;

        let key = derive_auth_c2s_key(inner_key, client_nonce);
        let mut aad = [0u8; 4 + crate::transport::crypto::INNER_NONCE_SIZE];
        aad[..4].copy_from_slice(&AUTH_ENVELOPE_MAGIC);
        aad[4..].copy_from_slice(client_nonce);

        let ciphertext = encrypt_auth_payload(&key, &aad, serialized.as_slice())
            .map_err(|_| AuthError::InvalidPayload)?;
        let len = u32::try_from(ciphertext.len()).map_err(|_| AuthError::InvalidPayload)?;

        self.writer
            .write_all(&AUTH_ENVELOPE_MAGIC)
            .await
            .map_err(|_| AuthError::StreamError)?;
        self.writer
            .write_all(client_nonce)
            .await
            .map_err(|_| AuthError::StreamError)?;
        self.writer
            .write_all(&len.to_be_bytes())
            .await
            .map_err(|_| AuthError::StreamError)?;
        self.writer
            .write_all(&ciphertext)
            .await
            .map_err(|_| AuthError::StreamError)?;
        self.writer
            .flush()
            .await
            .map_err(|_| AuthError::StreamError)?;

        Ok(())
    }

    /// Receives, authenticates, decrypts, and replay-checks a client
    /// `AuthMessage` envelope bound to `inner_key`.
    pub async fn recv_encrypted_client_message(
        &mut self,
        inner_key: &str,
        replay_cache: &crate::transport::crypto::AuthReplayCache,
    ) -> Result<(AuthMessage, crate::transport::crypto::InnerNonce)> {
        use crate::transport::crypto::{
            decrypt_auth_payload, derive_auth_c2s_key, AUTH_ENVELOPE_MAGIC, INNER_NONCE_SIZE,
            TAG_SIZE,
        };

        let mut header = [0u8; 4 + INNER_NONCE_SIZE + 4];
        self.reader
            .read_exact(&mut header)
            .await
            .map_err(|_| AuthError::StreamError)?;

        if header[..4] != AUTH_ENVELOPE_MAGIC {
            return Err(AuthError::InvalidPayload.into());
        }

        let mut client_nonce = [0u8; INNER_NONCE_SIZE];
        client_nonce.copy_from_slice(&header[4..4 + INNER_NONCE_SIZE]);
        let len = u32::from_be_bytes([
            header[4 + INNER_NONCE_SIZE],
            header[5 + INNER_NONCE_SIZE],
            header[6 + INNER_NONCE_SIZE],
            header[7 + INNER_NONCE_SIZE],
        ]) as usize;

        if !(TAG_SIZE..=AUTH_MESSAGE_BUFFER_SIZE + TAG_SIZE + 64).contains(&len) {
            return Err(AuthError::InvalidPayload.into());
        }

        let mut raw = BytesMut::with_capacity(len);
        raw.resize(len, 0);
        let mut buf = ZeroizingBytesMut(raw);
        self.reader
            .read_exact(&mut buf.0)
            .await
            .map_err(|_| AuthError::StreamError)?;

        let key = derive_auth_c2s_key(inner_key, &client_nonce);
        let mut aad = [0u8; 4 + INNER_NONCE_SIZE];
        aad[..4].copy_from_slice(&AUTH_ENVELOPE_MAGIC);
        aad[4..].copy_from_slice(&client_nonce);

        let plaintext =
            decrypt_auth_payload(&key, &aad, &buf.0).map_err(|_| AuthError::InvalidCredentials)?;

        let mut tree: Value =
            serde_json::from_slice(plaintext.as_slice()).map_err(|_| AuthError::InvalidPayload)?;
        let parsed = OwnedEncryptedAuthEnvelope::deserialize(&tree);
        scrub_value(&mut tree);
        let envelope = parsed.map_err(|_| AuthError::InvalidPayload)?;

        if !replay_cache.check_and_insert(client_nonce, envelope.ts, unix_now_secs()) {
            let _scrub = ScrubbedMessage(envelope.msg);
            return Err(AuthError::InvalidCredentials.into());
        }

        Ok((envelope.msg, client_nonce))
    }

    /// Sends an authenticated & encrypted server `AuthMessage` reply bound to
    /// `inner_key`, `client_nonce`, and `server_nonce`.
    pub async fn send_encrypted_server_message(
        &mut self,
        message: AuthMessage,
        inner_key: &str,
        client_nonce: &crate::transport::crypto::InnerNonce,
        server_nonce: &crate::transport::crypto::InnerNonce,
    ) -> Result<()> {
        use crate::transport::crypto::{
            derive_auth_s2c_key, encrypt_auth_payload, AUTH_ENVELOPE_MAGIC, INNER_NONCE_SIZE,
        };

        let message = ScrubbedMessage(message);
        let mut counter = CountingWriter(0);
        serde_json::to_writer(&mut counter, &message.0).map_err(|_| AuthError::InvalidPayload)?;
        let mut serialized = Zeroizing::new(Vec::with_capacity(counter.0));
        serde_json::to_writer(&mut *serialized, &message.0)
            .map_err(|_| AuthError::InvalidPayload)?;

        let key = derive_auth_s2c_key(inner_key, client_nonce, server_nonce);
        let mut aad = [0u8; 4 + 2 * INNER_NONCE_SIZE];
        aad[..4].copy_from_slice(&AUTH_ENVELOPE_MAGIC);
        aad[4..4 + INNER_NONCE_SIZE].copy_from_slice(client_nonce);
        aad[4 + INNER_NONCE_SIZE..].copy_from_slice(server_nonce);

        let ciphertext = encrypt_auth_payload(&key, &aad, serialized.as_slice())
            .map_err(|_| AuthError::InvalidPayload)?;
        let len = u32::try_from(ciphertext.len()).map_err(|_| AuthError::InvalidPayload)?;

        self.writer
            .write_all(&AUTH_ENVELOPE_MAGIC)
            .await
            .map_err(|_| AuthError::StreamError)?;
        self.writer
            .write_all(server_nonce)
            .await
            .map_err(|_| AuthError::StreamError)?;
        self.writer
            .write_all(&len.to_be_bytes())
            .await
            .map_err(|_| AuthError::StreamError)?;
        self.writer
            .write_all(&ciphertext)
            .await
            .map_err(|_| AuthError::StreamError)?;
        self.writer
            .flush()
            .await
            .map_err(|_| AuthError::StreamError)?;

        Ok(())
    }

    /// Receives, authenticates, and decrypts a server `AuthMessage` reply bound
    /// to `inner_key` and the `client_nonce` sent by this client.
    pub async fn recv_encrypted_server_message(
        &mut self,
        inner_key: &str,
        client_nonce: &crate::transport::crypto::InnerNonce,
    ) -> Result<(AuthMessage, crate::transport::crypto::InnerNonce)> {
        use crate::transport::crypto::{
            decrypt_auth_payload, derive_auth_s2c_key, AUTH_ENVELOPE_MAGIC, INNER_NONCE_SIZE,
            TAG_SIZE,
        };

        let mut header = [0u8; 4 + INNER_NONCE_SIZE + 4];
        self.reader
            .read_exact(&mut header)
            .await
            .map_err(|_| AuthError::StreamError)?;

        if header[..4] != AUTH_ENVELOPE_MAGIC {
            return Err(AuthError::InvalidPayload.into());
        }

        let mut server_nonce = [0u8; INNER_NONCE_SIZE];
        server_nonce.copy_from_slice(&header[4..4 + INNER_NONCE_SIZE]);
        let len = u32::from_be_bytes([
            header[4 + INNER_NONCE_SIZE],
            header[5 + INNER_NONCE_SIZE],
            header[6 + INNER_NONCE_SIZE],
            header[7 + INNER_NONCE_SIZE],
        ]) as usize;

        if !(TAG_SIZE..=AUTH_MESSAGE_BUFFER_SIZE + TAG_SIZE + 64).contains(&len) {
            return Err(AuthError::InvalidPayload.into());
        }

        let mut raw = BytesMut::with_capacity(len);
        raw.resize(len, 0);
        let mut buf = ZeroizingBytesMut(raw);
        self.reader
            .read_exact(&mut buf.0)
            .await
            .map_err(|_| AuthError::StreamError)?;

        let key = derive_auth_s2c_key(inner_key, client_nonce, &server_nonce);
        let mut aad = [0u8; 4 + 2 * INNER_NONCE_SIZE];
        aad[..4].copy_from_slice(&AUTH_ENVELOPE_MAGIC);
        aad[4..4 + INNER_NONCE_SIZE].copy_from_slice(client_nonce);
        aad[4 + INNER_NONCE_SIZE..].copy_from_slice(&server_nonce);

        let plaintext =
            decrypt_auth_payload(&key, &aad, &buf.0).map_err(|_| AuthError::InvalidCredentials)?;

        let mut tree: Value =
            serde_json::from_slice(plaintext.as_slice()).map_err(|_| AuthError::InvalidPayload)?;
        let parsed = AuthMessage::deserialize(&tree);
        scrub_value(&mut tree);
        let msg = parsed.map_err(|_| AuthError::InvalidPayload)?;
        Ok((msg, server_nonce))
    }

    pub async fn send_encrypted_client_message_timeout(
        &mut self,
        message: AuthMessage,
        inner_key: &str,
        client_nonce: &crate::transport::crypto::InnerNonce,
        connection_timeout: Duration,
    ) -> Result<()> {
        let mut message = ScrubbedMessage(message);
        let msg = std::mem::replace(&mut message.0, AuthMessage::Failed);
        match timeout(
            connection_timeout,
            self.send_encrypted_client_message(msg, inner_key, client_nonce),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(AuthError::Timeout.into()),
        }
    }

    pub async fn recv_encrypted_client_message_timeout(
        &mut self,
        inner_key: &str,
        replay_cache: &crate::transport::crypto::AuthReplayCache,
        connection_timeout: Duration,
    ) -> Result<(AuthMessage, crate::transport::crypto::InnerNonce)> {
        match timeout(
            connection_timeout,
            self.recv_encrypted_client_message(inner_key, replay_cache),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(AuthError::Timeout.into()),
        }
    }

    pub async fn send_encrypted_server_message_timeout(
        &mut self,
        message: AuthMessage,
        inner_key: &str,
        client_nonce: &crate::transport::crypto::InnerNonce,
        server_nonce: &crate::transport::crypto::InnerNonce,
        connection_timeout: Duration,
    ) -> Result<()> {
        let mut message = ScrubbedMessage(message);
        let msg = std::mem::replace(&mut message.0, AuthMessage::Failed);
        match timeout(
            connection_timeout,
            self.send_encrypted_server_message(msg, inner_key, client_nonce, server_nonce),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(AuthError::Timeout.into()),
        }
    }

    pub async fn recv_encrypted_server_message_timeout(
        &mut self,
        inner_key: &str,
        client_nonce: &crate::transport::crypto::InnerNonce,
        connection_timeout: Duration,
    ) -> Result<(AuthMessage, crate::transport::crypto::InnerNonce)> {
        match timeout(
            connection_timeout,
            self.recv_encrypted_server_message(inner_key, client_nonce),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(AuthError::Timeout.into()),
        }
    }
}

#[derive(Serialize)]
struct EncryptedAuthEnvelope<'a> {
    ts: u64,
    msg: &'a AuthMessage,
}

#[derive(Deserialize)]
struct OwnedEncryptedAuthEnvelope {
    ts: u64,
    msg: AuthMessage,
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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

    #[test]
    fn scrub_value_zeroizes_nested_strings() {
        let mut v = serde_json::json!({
            "username": "alice",
            "password": "hunter2",
            "nested": {"list": ["secret-a", {"deep": "secret-b"}], "n": 5, "b": true}
        });
        scrub_value(&mut v);
        let mut strings = Vec::new();
        fn collect(v: &Value, out: &mut Vec<String>) {
            match v {
                Value::String(s) => out.push(s.clone()),
                Value::Array(a) => a.iter().for_each(|x| collect(x, out)),
                Value::Object(m) => m.values().for_each(|x| collect(x, out)),
                _ => {}
            }
        }
        collect(&v, &mut strings);
        // alice, hunter2, secret-a, secret-b (object keys are not values).
        assert_eq!(strings.len(), 4);
        // `String::zeroize` wipes the bytes and clears the string.
        assert!(strings.iter().all(String::is_empty));
        assert_eq!(v["nested"]["n"], 5);
    }

    #[test]
    fn counting_writer_matches_serialized_len() {
        let m = AuthMessage::Failed;
        let mut c = CountingWriter(0);
        serde_json::to_writer(&mut c, &m).unwrap();
        assert_eq!(c.0, serde_json::to_vec(&m).unwrap().len());
    }

    /// A nonce field is only serialized when present: the JSON of a client
    /// with inner encryption disabled carries no `inner_nonce` field. (It
    /// is not byte-identical to the pre-nonce wire format overall, because
    /// `capabilities` is always serialized, even when `0`; older peers
    /// ignore that unknown field.)
    #[test]
    fn authenticate_without_nonce_has_no_nonce_field() {
        let message = AuthMessage::Authenticate {
            payload: serde_json::json!({"username": "alice"}),
            session_id: None,
            inner_nonce: None,
            capabilities: 0,
        };
        let json = serde_json::to_string(&message).unwrap();
        assert!(!json.contains("inner_nonce"), "json: {json}");
        // Old-format JSON (no nonce field) must deserialize with None.
        let parsed: AuthMessage = serde_json::from_str(&json).unwrap();
        match parsed {
            AuthMessage::Authenticate {
                inner_nonce,
                session_id,
                capabilities,
                ..
            } => {
                assert!(inner_nonce.is_none());
                assert!(session_id.is_none());
                assert_eq!(capabilities, 0);
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    /// An old client (no `capabilities` field at all) must parse unchanged
    /// and be treated as having no capabilities.
    #[test]
    fn legacy_authenticate_json_defaults_capabilities_to_zero() {
        let legacy = r#"{"Authenticate":{"payload":{"username":"alice","password":"secret"},"session_id":null}}"#;
        match serde_json::from_str::<AuthMessage>(legacy).expect("legacy JSON must parse") {
            AuthMessage::Authenticate { capabilities, .. } => assert_eq!(capabilities, 0),
            other => panic!("wrong variant: {other:?}"),
        }

        // New clients always advertise the IPv6-primary capability.
        let message = AuthMessage::Authenticate {
            payload: serde_json::json!({"username": "alice"}),
            session_id: None,
            inner_nonce: None,
            capabilities: CAPABILITY_IPV6_PRIMARY,
        };
        let json = serde_json::to_string(&message).unwrap();
        assert!(json.contains("\"capabilities\":1"), "json: {json}");
        match serde_json::from_str::<AuthMessage>(&json).unwrap() {
            AuthMessage::Authenticate { capabilities, .. } => {
                assert_eq!(
                    capabilities & CAPABILITY_IPV6_PRIMARY,
                    CAPABILITY_IPV6_PRIMARY
                );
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
            capabilities: CAPABILITY_IPV6_PRIMARY,
        };
        let json = serde_json::to_string(&message).unwrap();
        assert!(json.contains("inner_nonce"));

        let parsed: AuthMessage = serde_json::from_str(&json).unwrap();
        match parsed {
            AuthMessage::Authenticate {
                inner_nonce,
                session_id,
                capabilities,
                ..
            } => {
                assert_eq!(inner_nonce.as_deref(), Some(nonce_hex.as_str()));
                assert_eq!(session_id, Some([1, 2, 3, 4, 5, 6, 7, 8]));
                assert_eq!(capabilities, CAPABILITY_IPV6_PRIMARY);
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
                capabilities: CAPABILITY_IPV6_PRIMARY,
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

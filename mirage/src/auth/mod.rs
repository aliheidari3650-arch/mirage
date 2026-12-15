pub mod client_auth;
pub mod server_auth;
pub mod stream;
pub mod users_file;

use async_trait::async_trait;
use ipnet::IpNet;
use serde_json::Value;

use crate::error::Result;

/// Represents a user authenticator for the server.
///
/// `async_trait` is used to allow usage with dynamic dispatch.
#[async_trait]
pub trait ServerAuthenticator: Send + Sync {
    /// Authenticates a user based on the provided authentication payload.
    ///
    /// # Arguments
    /// * `authentication_payload` - The authentication data submitted by the client
    /// * `skip_ip_allocation` - True for a session-join connection: the
    ///   returned addresses are placeholders and the session's existing
    ///   addresses are used instead
    /// * `allow_v6_primary` - Whether the client can use an IPv6-primary
    ///   tunnel address. When false and the pool's primary network is IPv6,
    ///   the authenticator allocates the IPv4 secondary network as the
    ///   client's primary (and only) address, so legacy clients receive a
    ///   configuration they can install.
    ///
    /// # Returns
    /// A tuple containing the authenticated username, the assigned primary
    /// client address and the optional opposite-family secondary address
    ///
    /// # Errors
    /// Returns `AuthError` variants for authentication failures, including:
    /// - `InvalidCredentials` - When provided credentials are invalid
    /// - `UserNotFound` - When the username doesn't exist
    /// - `InvalidPayload` - When the payload format is malformed
    async fn authenticate_user(
        &self,
        authentication_payload: Value,
        skip_ip_allocation: bool,
        allow_v6_primary: bool,
    ) -> Result<(String, IpNet, Option<IpNet>)>;
}

/// Represents a user authentication payload generator for the client.
///
/// `async_trait` is used to allow usage with dynamic dispatch.
#[async_trait]
pub trait ClientAuthenticator: Send + Sync {
    /// Generates the authentication payload to send to the server.
    ///
    /// # Returns
    /// A JSON value containing the authentication credentials
    ///
    /// # Errors
    /// Returns `AuthError::InvalidPayload` if payload generation fails
    async fn generate_payload(&self) -> Result<Value>;
}

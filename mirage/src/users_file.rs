use std::{
    fs::{self, File},
    io::{BufRead, BufReader, BufWriter, Write},
    path::Path,
    sync::Arc,
};

use argon2::{Argon2, PasswordHash, PasswordVerifier};
use async_trait::async_trait;
use dashmap::DashMap;
use ipnet::IpNet;
use serde_json::Value;

use crate::server::address_pool::AddressPool;
use crate::{
    auth::{users_file::UsersFilePayload, ServerAuthenticator},
    config::ServerAuthenticationConfig,
    error::AuthError,
    Result,
};

pub struct UsersFileServerAuthenticator {
    user_database: UserDatabase,
    address_pool: Arc<AddressPool>,
}

// UsersFilePayload and UsersFileClientAuthenticator are now in crate::auth::users_file

/// Represents a user database for authentication
pub struct UserDatabase {
    users: DashMap<String, User>,
    hasher: Argon2<'static>,
}

/// Represents a user with authentication information
pub struct User {
    pub username: String,
    pub password_hash: String,
}

impl UsersFileServerAuthenticator {
    /// Creates a new users file server authenticator
    ///
    /// # Arguments
    /// * `config` - Server authentication configuration
    /// * `address_pool` - Pool of available client IP addresses
    ///
    /// # Errors
    /// Returns `AuthError::StoreUnavailable` if the users file cannot be loaded
    pub fn new(
        config: &ServerAuthenticationConfig,
        address_pool: Arc<AddressPool>,
    ) -> Result<Self> {
        let users_file =
            load_users_file(&config.users_file).map_err(|_| AuthError::StoreUnavailable)?;
        let user_database = UserDatabase::new(users_file);

        Ok(Self {
            user_database,
            address_pool,
        })
    }
}

#[async_trait]
impl ServerAuthenticator for UsersFileServerAuthenticator {
    async fn authenticate_user(
        &self,
        authentication_payload: Value,
        skip_ip_allocation: bool,
        allow_v6_primary: bool,
    ) -> Result<(String, IpNet, Option<IpNet>)> {
        let payload: UsersFilePayload = serde_json::from_value(authentication_payload)
            .map_err(|_| AuthError::InvalidPayload)?;

        self.user_database
            .authenticate(&payload.username, payload.password.clone())
            .await?;

        // If we are just verifying authentication for a parallel connection,
        // we can skip IP allocation to avoid "Address in use" errors.
        if skip_ip_allocation {
            // Return placeholder IPs (they won't be used as the connection joins an existing session)
            // The actual IPs are already assigned to the session.
            return Ok((
                payload.username.clone(),
                IpNet::default(), // 0.0.0.0/0
                None,
            ));
        }

        // Allocate the primary address from whichever family the tunnel uses.
        // A client that cannot install an IPv6-primary tunnel gets the IPv4
        // secondary network as its primary (and only) address.
        let primary_is_v4 = matches!(self.address_pool.primary_network(), IpNet::V4(_));
        let v4_primary_fallback = !primary_is_v4 && !allow_v6_primary;
        let primary_is_v4 = primary_is_v4 || v4_primary_fallback;
        let static_primary = if primary_is_v4 {
            payload
                .static_client_ip
                .filter(|ip| ip.is_ipv4())
                .or_else(|| payload.static_client_ip_v6.filter(|ip| ip.is_ipv4()))
        } else {
            payload
                .static_client_ip_v6
                .filter(|ip| ip.is_ipv6())
                .or_else(|| payload.static_client_ip.filter(|ip| ip.is_ipv6()))
        };
        let static_secondary = if v4_primary_fallback {
            // Single-stack V4 session: the V4 address IS the primary.
            None
        } else if primary_is_v4 {
            payload
                .static_client_ip_v6
                .filter(|ip| ip.is_ipv6())
                .or_else(|| payload.static_client_ip.filter(|ip| ip.is_ipv6()))
        } else {
            payload
                .static_client_ip
                .filter(|ip| ip.is_ipv4())
                .or_else(|| payload.static_client_ip_v6.filter(|ip| ip.is_ipv4()))
        };

        let client_address_primary = match static_primary {
            Some(static_ip) => self
                .address_pool
                .try_reserve(static_ip)
                .ok_or(AuthError::IpUnavailable)?,
            None => {
                let allocated = if v4_primary_fallback {
                    self.address_pool.allocate_dynamic_secondary()
                } else {
                    self.address_pool.allocate_dynamic_primary()
                };
                allocated.ok_or(AuthError::StoreUnavailable)?
            }
        };

        // Reserve the secondary in a fallible step. If it fails, the primary
        // reserved above must be released: no successful session means no
        // disconnect cleanup will ever release it, so every failed attempt
        // would otherwise leak one primary address (authenticated pool DoS).
        let reserve_secondary = || -> Result<Option<IpNet>> {
            match static_secondary {
                Some(static_ip) => self
                    .address_pool
                    .try_reserve(static_ip)
                    .map(Some)
                    .ok_or_else(|| AuthError::IpUnavailable.into()),
                // No secondary configured is valid: single-stack session. A
                // V4-primary-fallback session is single-stack by design.
                None => Ok(if v4_primary_fallback {
                    None
                } else {
                    self.address_pool.allocate_dynamic_secondary()
                }),
            }
        };

        let client_address_secondary = match reserve_secondary() {
            Ok(address) => address,
            Err(e) => {
                self.address_pool
                    .release_address(&client_address_primary.addr());
                return Err(e);
            }
        };

        Ok((
            payload.username.clone(),
            client_address_primary,
            client_address_secondary,
        ))
    }
}

impl User {
    /// Creates a new `User` instance given the username and password hash.
    ///
    /// ### Arguments
    /// - `username` - the username
    /// - `password_hash` - a password hash representing the user's password
    pub fn new(username: String, password_hash: String) -> Self {
        Self {
            username,
            password_hash,
        }
    }
}

impl TryFrom<String> for User {
    type Error = crate::MirageError;

    fn try_from(user_string: String) -> Result<Self> {
        let split: Vec<String> = user_string.split(':').map(|str| str.to_owned()).collect();
        let name = split.first().ok_or(AuthError::InvalidPayload)?.clone();
        let password_hash_string = split.get(1).ok_or(AuthError::InvalidPayload)?.clone();

        Ok(User::new(name, password_hash_string))
    }
}

impl UserDatabase {
    /// Creates a new instance of the authentication module.
    ///
    /// ### Arguments
    /// - `users` - a map of users (username -> `User`)
    pub fn new(users: DashMap<String, User>) -> Self {
        Self {
            users,
            hasher: Argon2::default(),
        }
    }

    /// Authenticates the given user credentials.
    ///
    /// # Arguments
    /// * `username` - The username to authenticate
    /// * `password` - The password to verify
    ///
    /// # Errors
    /// Returns `AuthError::UserNotFound` if the user doesn't exist
    /// Returns `AuthError::InvalidCredentials` if the password is incorrect
    /// Returns `AuthError::PasswordHashingFailed` if password verification fails
    pub async fn authenticate(&self, username: &str, password: String) -> Result<()> {
        let user = self.users.get(username).ok_or(AuthError::UserNotFound)?;

        let password_hash =
            PasswordHash::new(&user.password_hash).map_err(|_| AuthError::PasswordHashingFailed)?;

        self.hasher
            .verify_password(password.as_bytes(), &password_hash)
            .map_err(|_| AuthError::InvalidCredentials)?;

        Ok(())
    }
}

/// Loads the contents of a file with users and their password hashes into a map.
///
/// # Arguments
/// * `users_file` - Path to the users file
///
/// # Returns
/// A `DashMap` containing all loaded users
///
/// # Errors
/// Returns `AuthError::StoreUnavailable` if the file cannot be read or parsed
pub fn load_users_file(users_file: &Path) -> Result<DashMap<String, User>> {
    let file = File::open(users_file).map_err(|_| AuthError::StoreUnavailable)?;
    let lines = BufReader::new(file).lines();

    let result: DashMap<String, User> = DashMap::new();

    for line in lines {
        let line_content = line.map_err(|_| AuthError::StoreUnavailable)?;
        let user: User = line_content.try_into()?;
        result.insert(user.username.clone(), user);
    }

    Ok(result)
}

/// Writes the users and their password hashes into the specified file
///
/// # Arguments
/// * `users_file` - Path to the users file
/// * `users` - A map of users (username -> `User`)
///
/// # Errors
/// Returns `AuthError::StoreUnavailable` if the file cannot be written
pub fn save_users_file(users_file: &Path, users: DashMap<String, User>) -> Result<()> {
    if users_file.exists() {
        fs::remove_file(users_file).map_err(|_| AuthError::StoreUnavailable)?;
    }

    let file = File::create(users_file).map_err(|_| AuthError::StoreUnavailable)?;
    let mut writer = BufWriter::new(file);

    for (username, user) in users {
        writer
            .write_all(format!("{username}:{}\n", user.password_hash).as_bytes())
            .map_err(|_| AuthError::StoreUnavailable)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::auth::ServerAuthenticator;
    use crate::config::{AuthType, ServerAuthenticationConfig};
    use crate::server::address_pool::AddressPool;
    use crate::users_file::{User, UserDatabase, UsersFileServerAuthenticator};
    use argon2::password_hash::SaltString;
    use argon2::{Argon2, PasswordHasher};
    use dashmap::DashMap;
    use ipnet::IpNet;
    use rand_core::OsRng;
    use serde_json::json;
    use std::sync::Arc;

    #[tokio::test]
    async fn test_authentication() {
        let users: DashMap<String, User> = DashMap::new();

        let argon = Argon2::default();
        let username = "test".to_owned();
        let password = "password".to_owned();
        let salt = SaltString::generate(&mut OsRng);

        let password_hash = argon.hash_password(password.as_bytes(), &salt).unwrap();

        let test_user = User::new(username.clone(), password_hash.to_string());
        users.insert(username.clone(), test_user);

        let user_db = UserDatabase::new(users);
        user_db
            .authenticate(&username, password)
            .await
            .expect("Credentials are valid");
    }

    fn authenticator_for(
        primary: IpNet,
        secondary: Option<IpNet>,
    ) -> (tempfile::TempDir, UsersFileServerAuthenticator) {
        let dir = tempfile::tempdir().expect("tempdir");
        let users_file = dir.path().join("users");
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default()
            .hash_password(b"password", &salt)
            .unwrap()
            .to_string();
        std::fs::write(&users_file, format!("user:{hash}\n")).unwrap();
        let config = ServerAuthenticationConfig {
            auth_type: AuthType::UsersFile,
            users_file,
        };
        let pool = Arc::new(AddressPool::new(primary, secondary));
        let auth = UsersFileServerAuthenticator::new(&config, pool).unwrap();
        (dir, auth)
    }

    #[tokio::test]
    async fn v6_primary_allocates_static_and_dynamic_ips_by_family() {
        let (_dir, auth) = authenticator_for(
            "fd00::1/64".parse().unwrap(),
            Some("10.11.12.1/24".parse().unwrap()),
        );

        // Static requests are honoured by family even when placed in the
        // legacy field names: V4 -> primary's opposite (secondary), V6 -> primary.
        let (user, primary, secondary) = auth
            .authenticate_user(
                json!({
                    "username": "user",
                    "password": "password",
                    "static_client_ip": "10.11.12.9",
                    "static_client_ip_v6": "fd00::9",
                }),
                false,
                true,
            )
            .await
            .unwrap();
        assert_eq!(user, "user");
        assert_eq!(
            primary.addr(),
            "fd00::9".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(
            secondary.unwrap().addr(),
            "10.11.12.9".parse::<std::net::IpAddr>().unwrap()
        );

        // With no static request, each family is drawn from its own slot.
        let (_, primary, secondary) = auth
            .authenticate_user(
                json!({ "username": "user", "password": "password" }),
                false,
                true,
            )
            .await
            .unwrap();
        assert!(primary.addr().is_ipv6());
        assert!(secondary.unwrap().addr().is_ipv4());
    }

    /// A failed static-secondary reservation must roll back the just-reserved
    /// primary, so repeated failures cannot exhaust the pool.
    #[tokio::test]
    async fn failed_static_secondary_does_not_leak_the_primary() {
        let (_dir, auth) = authenticator_for(
            "fd00::1/64".parse().unwrap(),
            Some("10.11.12.1/24".parse().unwrap()),
        );

        for _ in 0..8 {
            // Valid credentials, no static primary, but a secondary address
            // outside the configured V4 network: try_reserve must refuse it.
            assert!(auth
                .authenticate_user(
                    json!({
                        "username": "user",
                        "password": "password",
                        "static_client_ip": "192.168.0.9",
                    }),
                    false,
                    true,
                )
                .await
                .is_err());
        }

        // The first dynamic address is still free: nothing was leaked by the
        // eight failed attempts.
        let (_, primary, _) = auth
            .authenticate_user(
                json!({ "username": "user", "password": "password" }),
                false,
                true,
            )
            .await
            .unwrap();
        assert_eq!(primary, "fd00::2/64".parse::<IpNet>().unwrap());
    }

    /// A client without the IPv6-primary capability on a V6-primary server
    /// receives the V4 secondary network as its primary and no secondary
    /// address (a configuration an older client can install).
    #[tokio::test]
    async fn legacy_client_on_v6_primary_gets_the_v4_secondary_as_primary() {
        let (_dir, auth) = authenticator_for(
            "fd00::1/64".parse().unwrap(),
            Some("10.11.12.1/24".parse().unwrap()),
        );

        // Dynamic allocation: V4 primary, no secondary, no V6 address.
        let (_, primary, secondary) = auth
            .authenticate_user(
                json!({ "username": "user", "password": "password" }),
                false,
                false,
            )
            .await
            .unwrap();
        assert_eq!(primary, "10.11.12.2/24".parse::<IpNet>().unwrap());
        assert!(secondary.is_none());

        // A static V4 request is honoured as the primary address.
        let (_, primary, secondary) = auth
            .authenticate_user(
                json!({
                    "username": "user",
                    "password": "password",
                    "static_client_ip": "10.11.12.9",
                }),
                false,
                false,
            )
            .await
            .unwrap();
        assert_eq!(primary, "10.11.12.9/24".parse::<IpNet>().unwrap());
        assert!(secondary.is_none());

        // A static V6 request cannot be honoured by a legacy client: each
        // session is single-stack V4.
        let (_, primary, secondary) = auth
            .authenticate_user(
                json!({
                    "username": "user",
                    "password": "password",
                    "static_client_ip_v6": "fd00::9",
                }),
                false,
                false,
            )
            .await
            .unwrap();
        assert!(primary.addr().is_ipv4());
        assert!(secondary.is_none());
    }
}

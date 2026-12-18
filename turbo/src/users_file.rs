use std::{
    fs::{self, File},
    io::{BufRead, BufReader, BufWriter, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, RwLock},
    time::{Duration, SystemTime},
};

use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use async_trait::async_trait;
use dashmap::DashMap;
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Semaphore;
use tracing::warn;
use zeroize::Zeroizing;

use crate::server::address_pool::AddressPool;
use crate::{
    auth::{users_file::UsersFilePayload, ServerAuthenticator},
    config::ServerAuthenticationConfig,
    error::AuthError,
    Result,
};

/// File identity fingerprint used to detect atomic replacements or edits of
/// the users file without re-reading it on every authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
    inode: u64,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    #[cfg(not(unix))]
    let inode = 0;
    Some(FileStamp {
        modified: meta.modified().ok(),
        len: meta.len(),
        inode,
    })
}

pub struct UsersFileServerAuthenticator {
    users_file_path: PathBuf,
    last_stamp: Mutex<Option<FileStamp>>,
    user_database: UserDatabase,
    address_pool: Arc<AddressPool>,
}

// UsersFilePayload and UsersFileClientAuthenticator are now in crate::auth::users_file

/// Represents a user database for authentication
pub struct UserDatabase {
    users: RwLock<Arc<DashMap<String, User>>>,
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
        let stamp = file_stamp(&config.users_file);
        let users_file =
            load_users_file(&config.users_file).map_err(|_| AuthError::StoreUnavailable)?;
        let user_database = UserDatabase::new(users_file);

        Ok(Self {
            users_file_path: config.users_file.clone(),
            last_stamp: Mutex::new(stamp),
            user_database,
            address_pool,
        })
    }

    /// Atomically reloads the users file when its mtime, size, or inode changes
    /// on disk so user additions, password rotations, suspensions, and deletions
    /// take effect immediately without restarting the VPN core.
    fn maybe_reload_users(&self) {
        let current = file_stamp(&self.users_file_path);
        let mut guard = self.last_stamp.lock().unwrap_or_else(|e| e.into_inner());
        if current == *guard {
            return;
        }
        match load_users_file(&self.users_file_path) {
            Ok(fresh) => {
                self.user_database.replace_all(fresh);
                *guard = current;
            }
            Err(e) => {
                warn!(
                    "Failed to live-reload users file {}: {} (retaining previous user snapshot)",
                    self.users_file_path.display(),
                    e
                );
            }
        }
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
        self.maybe_reload_users();

        // Deserialize by reference (no cloned JSON Value left unwiped), then
        // zero all plaintext strings inside `authentication_payload`.
        let mut authentication_payload = authentication_payload;
        let payload_res = UsersFilePayload::deserialize(&authentication_payload);
        scrub_json_strings(&mut authentication_payload);
        let mut payload = payload_res.map_err(|_| AuthError::InvalidPayload)?;

        // Move (not clone) the password out of the payload into a
        // zeroizing wrapper: no second plaintext copy is created.
        let password = Zeroizing::new(std::mem::take(&mut payload.password));
        self.user_database
            .authenticate(&payload.username, password)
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
    type Error = crate::TurboError;

    fn try_from(user_string: String) -> Result<Self> {
        let (name, password_hash) = user_string
            .split_once(':')
            .ok_or(AuthError::InvalidPayload)?;
        if name.is_empty()
            || password_hash.is_empty()
            || name.chars().any(|c| c == ':' || c.is_control())
            || password_hash.chars().any(|c| c.is_control())
        {
            return Err(AuthError::InvalidPayload.into());
        }

        Ok(User::new(name.to_owned(), password_hash.to_owned()))
    }
}

/// Recursively zeroes all JSON string contents in place so failed payload
/// deserialization does not leave plaintext credentials in heap memory.
fn scrub_json_strings(value: &mut Value) {
    use zeroize::Zeroize;
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => {
            for item in items {
                scrub_json_strings(item);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                scrub_json_strings(v);
            }
        }
        _ => {}
    }
}

impl UserDatabase {
    /// Creates a new instance of the authentication module.
    ///
    /// ### Arguments
    /// - `users` - a map of users (username -> `User`)
    pub fn new(users: DashMap<String, User>) -> Self {
        Self {
            users: RwLock::new(Arc::new(users)),
        }
    }

    /// Atomically replaces the in-memory user map with a freshly loaded snapshot.
    pub fn replace_all(&self, users: DashMap<String, User>) {
        let mut guard = self.users.write().unwrap_or_else(|e| e.into_inner());
        *guard = Arc::new(users);
    }

    /// Authenticates the given user credentials.
    ///
    /// # Arguments
    /// * `username` - The username to authenticate
    /// * `password` - The password to verify
    ///
    /// # Errors
    /// Returns `AuthError::InvalidCredentials` if the user doesn't exist or the
    /// password is incorrect (indistinguishable by design)
    /// Returns `AuthError::PasswordHashingFailed` if password verification fails
    pub async fn authenticate(&self, username: &str, password: Zeroizing<String>) -> Result<()> {
        // The password is wiped when this guard drops, wherever it ends up.
        // An unknown user is verified against a fixed dummy hash so the miss
        // path costs the same Argon2 work as a wrong password, and returns
        // the same error: neither timing nor the error reveals which
        // usernames exist.
        let snapshot = Arc::clone(&self.users.read().unwrap_or_else(|e| e.into_inner()));
        let stored = snapshot.get(username).map(|u| u.password_hash.clone());

        // Argon2 is deliberately expensive: keep it off the async workers, and
        // bound how many run at once (see `run_hash_job`).
        run_hash_job(hash_limiter(), HASH_QUEUE_WAIT, move || {
            let hash_str: &str = match stored.as_deref() {
                Some(h) => h,
                None => dummy_hash(),
            };
            let hash = match PasswordHash::new(hash_str) {
                Ok(h) => h,
                Err(_) => {
                    // Misconfigured stored hash: burn the same work, fail generically.
                    let _ = verify_dummy(password.as_bytes());
                    return Err(AuthError::InvalidCredentials);
                }
            };
            let ok = Argon2::default()
                .verify_password(password.as_bytes(), &hash)
                .is_ok();
            if ok && stored.is_some() {
                Ok(())
            } else {
                Err(AuthError::InvalidCredentials)
            }
        })
        .await?
        .map_err(Into::into)
    }
}

/// How long a login waits for a free hashing slot before failing. Part of the
/// bound on the unauthenticated auth exchange (see
/// `AuthServer::authentication_deadline`).
pub const HASH_QUEUE_WAIT: Duration = Duration::from_secs(2);

/// Process-wide cap on concurrent Argon2 verifications (each uses ~19 MiB and
/// a blocking thread).
fn hash_limiter() -> &'static Arc<Semaphore> {
    static LIMITER: OnceLock<Arc<Semaphore>> = OnceLock::new();
    LIMITER.get_or_init(|| {
        let n = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(1, 8);
        Arc::new(Semaphore::new(n))
    })
}

/// Runs `job` on the blocking pool under a permit from `limiter`.
///
/// The owned permit is acquired before spawning and moved into the closure, so
/// it is held until the hash work really finishes, even if the awaiting
/// future (e.g. on an auth timeout) is dropped. Callers therefore cannot
/// queue unbounded blocking jobs. If no slot frees within `wait`, fails fast
/// with `AuthError::Timeout`, independent of the username or password.
async fn run_hash_job<T, F>(
    limiter: &Arc<Semaphore>,
    wait: Duration,
    job: F,
) -> std::result::Result<T, AuthError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = match tokio::time::timeout(wait, limiter.clone().acquire_owned()).await {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => return Err(AuthError::PasswordHashingFailed),
        Err(_) => return Err(AuthError::Timeout),
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await
    .map_err(|_| AuthError::PasswordHashingFailed)
}

/// A valid Argon2id hash (default params) of an unguessable constant, used to
/// equalise the unknown-user path. Computed once.
fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        let salt = SaltString::encode_b64(b"turbo-dummy-salt").expect("valid salt");
        Argon2::default()
            .hash_password(b"turbo-dummy-password-not-a-secret", &salt)
            .expect("dummy hash")
            .to_string()
    })
}

fn verify_dummy(password: &[u8]) -> bool {
    PasswordHash::new(dummy_hash())
        .map(|h| Argon2::default().verify_password(password, &h).is_ok())
        .unwrap_or(false)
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
        let trimmed = line_content.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let user: User = trimmed.to_owned().try_into()?;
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
/// If `users_file` is a symlink the save is refused (`StoreUnavailable`)
/// instead of silently replacing the link with a regular file; point the
/// configuration at the real path. Stale `.<name>.tmp.<32 hex>` temp files left
/// by a crashed save are removed first.
///
/// # Errors
/// Returns `AuthError::StoreUnavailable` if the file cannot be written
pub fn save_users_file(users_file: &Path, users: DashMap<String, User>) -> Result<()> {
    fn write_entries(file: &File, users: &DashMap<String, User>) -> std::io::Result<()> {
        let mut writer = BufWriter::new(file);
        for entry in users.iter() {
            let username = entry.key();
            let password_hash = &entry.value().password_hash;
            if username.is_empty()
                || password_hash.is_empty()
                || username.chars().any(|c| c == ':' || c.is_control())
                || password_hash.chars().any(|c| c.is_control())
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid username or password hash characters",
                ));
            }
            writer.write_all(format!("{username}:{password_hash}\n").as_bytes())?;
        }
        writer.flush()?;
        drop(writer);
        file.sync_all()
    }

    let unavailable = |_| AuthError::StoreUnavailable;
    let dir = match users_file.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    // Unpredictable suffix (128 random bits) so the temp path cannot be guessed
    // or pre-planted by another local user.
    let mut rnd = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut rnd);
    let name = users_file.file_name().ok_or(AuthError::StoreUnavailable)?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".tmp.{}", hex::encode(rnd)));
    let tmp = dir.join(tmp_name);

    // Serialize concurrent saves in-process and (on Unix) across processes via
    // an advisory flock on the containing directory so two writers never race
    // on temp files or delete each other's active temp file.
    static SAVE_MUTEX: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
    let _in_proc_guard = SAVE_MUTEX
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    #[cfg(unix)]
    let _dir_lock = {
        use std::os::fd::AsRawFd;
        let dir_fd = File::open(&dir).map_err(unavailable)?;
        // SAFETY: dir_fd is an open file descriptor owned by this scope.
        let rc = unsafe { libc::flock(dir_fd.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(AuthError::StoreUnavailable.into());
        }
        dir_fd
    };

    if fs::symlink_metadata(users_file).is_ok_and(|m| m.file_type().is_symlink()) {
        tracing::error!(
            "refusing to save users file {}: it is a symlink",
            users_file.display()
        );
        return Err(AuthError::StoreUnavailable.into());
    }
    remove_stale_temp_files(&dir, name);

    // create_new (O_EXCL) refuses to follow a symlink or reuse an existing file.
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&tmp).map_err(unavailable)?;

    let write_res = write_entries(&file, &users);
    // Close the file handle before rename/remove_file (required on Windows
    // and strict filesystems).
    drop(file);

    if write_res.is_err() || fs::rename(&tmp, users_file).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(AuthError::StoreUnavailable.into());
    }
    // Persist the rename itself: fsync the containing directory (Unix).
    #[cfg(unix)]
    if let Err(e) = _dir_lock.sync_all() {
        tracing::warn!("users file saved but directory fsync failed: {e}");
    }
    Ok(())
}

/// Removes crash-leftover `.<name>.tmp.<32 hex>` files (regular files only,
/// never following links) from `dir`. Caller must hold the directory save lock.
fn remove_stale_temp_files(dir: &Path, name: &std::ffi::OsStr) {
    let mut prefix = std::ffi::OsString::from(".");
    prefix.push(name);
    prefix.push(".tmp.");
    let Some(prefix) = prefix.to_str() else {
        return;
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        let Some(suffix) = file_name.strip_prefix(prefix) else {
            continue;
        };
        if suffix.len() != 32 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let path = entry.path();
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
            let _ = fs::remove_file(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::run_hash_job;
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Semaphore;
    use zeroize::Zeroizing;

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
            .authenticate(&username, Zeroizing::new(password))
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

    #[tokio::test]
    async fn unknown_user_and_wrong_password_return_the_same_error() {
        let users: DashMap<String, User> = DashMap::new();
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default().hash_password(b"pw", &salt).unwrap();
        users.insert("u".into(), User::new("u".into(), hash.to_string()));
        let db = UserDatabase::new(users);
        let e1 = db
            .authenticate("nobody", Zeroizing::new("pw".to_string()))
            .await
            .unwrap_err();
        let e2 = db
            .authenticate("u", Zeroizing::new("wrong".to_string()))
            .await
            .unwrap_err();
        assert_eq!(e1.to_string(), e2.to_string());
        assert!(db
            .authenticate("u", Zeroizing::new("pw".to_string()))
            .await
            .is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn save_users_file_is_private_atomic_and_replaces() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users");
        std::fs::write(&path, "old:x\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let users: DashMap<String, User> = DashMap::new();
        users.insert("a".into(), User::new("a".into(), "h".into()));
        super::save_users_file(&path, users).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "a:h\n");
        // No temp files left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn save_users_file_refuses_symlink_and_cleans_stale_temp() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::write(&real, "x:y\n").unwrap();
        let link = dir.path().join("users");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let users: DashMap<String, User> = DashMap::new();
        assert!(super::save_users_file(&link, users).is_err());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "x:y\n");
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());

        let path = dir.path().join("db");
        let stale = dir.path().join(format!(".db.tmp.{}", "ab".repeat(16)));
        let other = dir.path().join(".db.tmp.notahexsuffix");
        std::fs::write(&stale, "secret").unwrap();
        std::fs::write(&other, "keep").unwrap();
        let users: DashMap<String, User> = DashMap::new();
        users.insert("a".into(), User::new("a".into(), "h".into()));
        super::save_users_file(&path, users).unwrap();
        assert!(!stale.exists());
        assert!(other.exists());
    }

    #[tokio::test]
    async fn hash_limiter_caps_concurrency_and_holds_permit_after_drop() {
        let limiter = Arc::new(Semaphore::new(1));
        let running = Arc::new(AtomicUsize::new(0));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let r = running.clone();
        // Start a job, then drop the awaiting future: the permit must stay held.
        let first = tokio::spawn({
            let limiter = limiter.clone();
            async move {
                run_hash_job(&limiter, Duration::from_secs(1), move || {
                    r.fetch_add(1, Ordering::SeqCst);
                    let _ = release_rx.recv();
                })
                .await
            }
        });
        while running.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        first.abort();
        let _ = first.await;
        assert_eq!(limiter.available_permits(), 0, "permit held by the closure");

        // Saturated: a new job fails fast instead of queueing.
        let second = run_hash_job(&limiter, Duration::from_millis(50), || ()).await;
        assert!(matches!(second, Err(crate::error::AuthError::Timeout)));

        // Once the work finishes the permit is returned.
        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while limiter.available_permits() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("permit released after job completes");
        assert!(run_hash_job(&limiter, Duration::from_millis(50), || 7)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn users_file_authenticator_live_reloads_add_and_revoke() {
        use argon2::password_hash::SaltString;
        use argon2::{Argon2, PasswordHasher};
        use rand_core::OsRng;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users");
        std::fs::write(&path, "").unwrap();

        let pool = Arc::new(AddressPool::new("10.55.0.1/24".parse().unwrap(), None));
        let cfg = ServerAuthenticationConfig {
            auth_type: crate::config::AuthType::UsersFile,
            users_file: path.clone(),
        };
        let auth = UsersFileServerAuthenticator::new(&cfg, pool).unwrap();

        let payload = serde_json::json!({
            "username": "alice",
            "password": "StrongPassword123!"
        });
        assert!(auth
            .authenticate_user(payload.clone(), true, true)
            .await
            .is_err());

        // Add alice on disk -> live reload must accept her without restarting.
        let users: DashMap<String, User> = DashMap::new();
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default()
            .hash_password(b"StrongPassword123!", &salt)
            .unwrap()
            .to_string();
        users.insert("alice".into(), User::new("alice".into(), hash));
        super::save_users_file(&path, users).unwrap();

        assert!(auth
            .authenticate_user(payload.clone(), true, true)
            .await
            .is_ok());

        // Revoke alice on disk -> live reload must immediately reject her.
        super::save_users_file(&path, DashMap::new()).unwrap();
        assert!(auth.authenticate_user(payload, true, true).await.is_err());
    }
}

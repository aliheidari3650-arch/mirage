//! Hardened built-in Web Management Panel for Turbo VPN (`turbo panel`).
//!
//! Security design invariants:
//! - Anti-probing stealth secret URL path (`/p/<random>/`) verified in constant time;
//!   all other paths receive a plain `404 Not Found` with zero server fingerprint.
//! - Admin credentials hashed with Argon2id; username & password verification is
//!   timing-balanced (dummy Argon2 verify on unknown usernames).
//! - Per-IP login rate limiting (5 failures -> 15-minute lockout) with bounded map.
//! - Cryptographic 32-byte CSPRNG sessions stored in memory (`HttpOnly; SameSite=Strict`,
//!   plus `Secure` when TLS is active) and constant-time `X-CSRF-Token` verification on
//!   all state-changing requests (`POST`, `DELETE`).
//! - Atomic `0600` file writes (temp file + `sync_all` + `rename`) for panel config,
//!   users file, users metadata, and validated `server.toml`.
//! - Zero shell invocation: `systemctl` and `journalctl` are invoked directly with
//!   strictly validated fixed argument vectors.

mod qr;

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use boring::ssl::{SslAcceptor, SslFiletype, SslMethod, SslVersion};
use dashmap::DashMap;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};
use zeroize::Zeroizing;

use crate::config::{user_safe_config_error, ConfigErrorOrigin, FromPath, ServerConfig};
use crate::protocol::camouflage::spki_pin_from_pem;
use crate::users_file::{load_users_file, save_users_file, User};
use crate::{Result, TurboError};

const PANEL_HTML: &str = include_str!("../../resources/panel.html");
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_CONCURRENT_CONNS: usize = 64;
const MAX_CONCURRENT_ARGON2: usize = 4;
const ARGON2_WAIT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PASSWORD_BYTES: usize = 256;
const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const MAX_SESSIONS: usize = 128;
const MAX_LOGIN_FAILURES: u32 = 5;
const LOCKOUT_DURATION: Duration = Duration::from_secs(15 * 60);
const MAX_RATE_LIMIT_IPS: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Persistent configuration for `turbo panel` (stored at `/etc/turbo/panel.json`, mode `0600`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PanelConfig {
    pub bind_address: String,
    pub secret_path: String,
    pub admin_username: String,
    pub admin_password_hash: String,
    pub public_host: String,
    pub server_config_path: PathBuf,
    pub users_meta_path: PathBuf,
    #[serde(default)]
    pub tls_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub tls_key_file: Option<PathBuf>,
    #[serde(default = "default_service_name")]
    pub service_name: String,
}

fn default_service_name() -> String {
    "turbo-server".to_string()
}

/// Optional per-user metadata persisted alongside the Turbo `users` file.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct UsersMetaStore {
    #[serde(default)]
    users: HashMap<String, UserMeta>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct UserMeta {
    enabled: bool,
    #[serde(default)]
    quota_gb: u64,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    created_unix: u64,
    /// When a user is suspended, their Argon2id hash is parked here and removed
    /// from the live `users` file so active auth rejects them immediately.
    #[serde(default)]
    suspended_hash: Option<String>,
}

#[derive(Clone)]
struct SessionRecord {
    csrf_token: String,
    expires_at: Instant,
}

struct PanelState {
    config_path: PathBuf,
    config: RwLock<PanelConfig>,
    tls_enabled: bool,
    dummy_hash: String,
    sessions: DashMap<String, SessionRecord>,
    login_failures: DashMap<IpAddr, (u32, Instant)>,
    file_lock: tokio::sync::Mutex<()>,
    hash_limiter: Arc<Semaphore>,
}

// ─── Public CLI Entrypoints ──────────────────────────────────────────────────

/// Parameters for `turbo panel init`.
pub struct PanelInitParams {
    pub config_path: PathBuf,
    pub server_config_path: PathBuf,
    pub bind_address: String,
    pub public_host: String,
    pub admin_username: String,
    pub admin_password: Option<String>,
    pub tls_cert_file: Option<PathBuf>,
    pub tls_key_file: Option<PathBuf>,
    pub service_name: String,
}

/// Result returned by `turbo panel init` so the installer can display the credentials once.
#[derive(Debug, Serialize)]
pub struct PanelInitOutput {
    pub panel_url: String,
    pub bind_address: String,
    pub secret_path: String,
    pub admin_username: String,
    pub admin_password: String,
    pub tls_enabled: bool,
}

/// Initializes `/etc/turbo/panel.json` with an Argon2id-hashed admin password and random secret path.
pub fn init_panel_config(params: PanelInitParams) -> Result<PanelInitOutput> {
    validate_username(&params.admin_username)?;
    validate_service_name(&params.service_name)?;

    let password = match params.admin_password {
        Some(p) if !p.is_empty() => {
            if p.len() < 8 {
                return Err(TurboError::config_error(
                    "Admin password must be at least 8 characters",
                ));
            }
            Zeroizing::new(p)
        }
        _ => Zeroizing::new(generate_strong_password(18)),
    };

    let password_hash = hash_password(&password)?;
    let secret_path = generate_secret_path();
    let users_meta_path = params
        .server_config_path
        .parent()
        .unwrap_or_else(|| Path::new("/etc/turbo"))
        .join("users-meta.json");

    let tls_enabled = params.tls_cert_file.is_some() && params.tls_key_file.is_some();
    let cfg = PanelConfig {
        bind_address: params.bind_address.clone(),
        secret_path: secret_path.clone(),
        admin_username: params.admin_username.clone(),
        admin_password_hash: password_hash,
        public_host: params.public_host.clone(),
        server_config_path: params.server_config_path,
        users_meta_path,
        tls_cert_file: params.tls_cert_file,
        tls_key_file: params.tls_key_file,
        service_name: params.service_name,
    };

    save_panel_config(&params.config_path, &cfg)?;

    let panel_url = build_panel_url(&cfg);
    Ok(PanelInitOutput {
        panel_url,
        bind_address: cfg.bind_address,
        secret_path: cfg.secret_path,
        admin_username: cfg.admin_username,
        admin_password: (*password).clone(),
        tls_enabled,
    })
}

/// Resets the panel admin password and/or rotates the stealth secret URL path.
pub fn update_panel_credentials(
    config_path: &Path,
    new_username: Option<String>,
    new_password: Option<String>,
    rotate_path: bool,
) -> Result<PanelInitOutput> {
    let mut cfg = load_panel_config(config_path)?;
    if let Some(u) = new_username {
        validate_username(&u)?;
        cfg.admin_username = u;
    }
    let display_pw = if let Some(p) = new_password {
        if p.len() < 8 {
            return Err(TurboError::config_error(
                "Admin password must be at least 8 characters",
            ));
        }
        let zp = Zeroizing::new(p);
        cfg.admin_password_hash = hash_password(&zp)?;
        (*zp).clone()
    } else if !rotate_path {
        let zp = Zeroizing::new(generate_strong_password(18));
        cfg.admin_password_hash = hash_password(&zp)?;
        (*zp).clone()
    } else {
        "(unchanged)".to_string()
    };

    if rotate_path {
        cfg.secret_path = generate_secret_path();
    }

    save_panel_config(config_path, &cfg)?;
    let tls_enabled = cfg.tls_cert_file.is_some() && cfg.tls_key_file.is_some();
    Ok(PanelInitOutput {
        panel_url: build_panel_url(&cfg),
        bind_address: cfg.bind_address,
        secret_path: cfg.secret_path,
        admin_username: cfg.admin_username,
        admin_password: display_pw,
        tls_enabled,
    })
}

/// Loads `PanelConfig` from disk.
pub fn load_panel_config(path: &Path) -> Result<PanelConfig> {
    let raw = fs::read_to_string(path).map_err(|e| {
        TurboError::config_error(format!(
            "Failed to read panel config {}: {}",
            path.display(),
            e
        ))
    })?;
    serde_json::from_str(&raw)
        .map_err(|e| TurboError::config_error(format!("Invalid panel config JSON: {}", e)))
}

/// Computes the displayable browser URL for the panel.
pub fn build_panel_url(cfg: &PanelConfig) -> String {
    let tls = cfg.tls_cert_file.is_some() && cfg.tls_key_file.is_some();
    let scheme = if tls { "https" } else { "http" };
    let port = cfg
        .bind_address
        .rsplit_once(':')
        .map(|(_, p)| p)
        .unwrap_or("8443");
    let host = if cfg.bind_address.starts_with("127.0.0.1") || cfg.bind_address.starts_with("[::1]")
    {
        "127.0.0.1"
    } else {
        cfg.public_host.as_str()
    };
    let host_fmt = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    format!("{scheme}://{host_fmt}:{port}{}/", cfg.secret_path)
}

/// Runs the Turbo Web Management Panel HTTP/HTTPS server until `shutdown` resolves.
pub async fn serve_panel<F>(config_path: PathBuf, shutdown: F) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send,
{
    let cfg = load_panel_config(&config_path)?;
    validate_service_name(&cfg.service_name)?;
    let addr: SocketAddr = cfg.bind_address.parse().map_err(|e| {
        TurboError::config_error(format!(
            "Invalid panel bind_address {:?}: {}",
            cfg.bind_address, e
        ))
    })?;

    let tls_acceptor = match (&cfg.tls_cert_file, &cfg.tls_key_file) {
        (Some(cert), Some(key)) => Some(build_tls_acceptor(cert, key)?),
        (None, None) => None,
        _ => {
            return Err(TurboError::config_error(
                "Both tls_cert_file and tls_key_file must be set together",
            ));
        }
    };

    let tls_enabled = tls_acceptor.is_some();
    let dummy_hash = hash_password(&Zeroizing::new("dummy-timing-balance-secret".to_string()))?;
    let listener = TcpListener::bind(addr).await?;
    let bound_addr = listener.local_addr()?;

    info!(
        "Turbo Web Panel listening on {} ({}, secret_path configured)",
        bound_addr,
        if tls_enabled { "HTTPS TLS" } else { "HTTP" }
    );

    let state = Arc::new(PanelState {
        config_path,
        config: RwLock::new(cfg),
        tls_enabled,
        dummy_hash,
        sessions: DashMap::new(),
        login_failures: DashMap::new(),
        file_lock: tokio::sync::Mutex::new(()),
        hash_limiter: Arc::new(Semaphore::new(MAX_CONCURRENT_ARGON2)),
    });
    let conn_limiter = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!("Turbo Web Panel shutting down gracefully.");
                return Ok(());
            }
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("Panel accept error: {}", e);
                        continue;
                    }
                };
                let Ok(conn_permit) = conn_limiter.clone().try_acquire_owned() else {
                    debug!("Panel connection limit ({}) reached; dropping {}", MAX_CONCURRENT_CONNS, peer.ip());
                    continue;
                };
                let state = Arc::clone(&state);
                let acceptor = tls_acceptor.clone();
                tokio::spawn(async move {
                    let _permit = conn_permit;
                    if let Some(acc) = acceptor {
                        match tokio::time::timeout(IO_TIMEOUT, tokio_boring::accept(&acc, tcp)).await {
                            Ok(Ok(tls_stream)) => {
                                let _ = handle_connection(tls_stream, peer.ip(), state).await;
                            }
                            Ok(Err(e)) => debug!("Panel TLS handshake failed from {}: {}", peer.ip(), e),
                            Err(_) => debug!("Panel TLS handshake timed out from {}", peer.ip()),
                        }
                    } else {
                        let _ = handle_connection(tcp, peer.ip(), state).await;
                    }
                });
            }
        }
    }
}

async fn run_panel_hash_job<T, F>(limiter: &Arc<Semaphore>, job: F) -> std::result::Result<T, ()>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = tokio::time::timeout(ARGON2_WAIT_TIMEOUT, limiter.clone().acquire_owned())
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await
    .map_err(|_| ())
}

fn build_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<Arc<SslAcceptor>> {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
        .map_err(|e| TurboError::config_error(format!("TLS init failed: {}", e)))?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|e| TurboError::config_error(format!("TLS min version error: {}", e)))?;
    builder
        .set_certificate_chain_file(cert_path)
        .map_err(|e| TurboError::config_error(format!("Panel cert error: {}", e)))?;
    builder
        .set_private_key_file(key_path, SslFiletype::PEM)
        .map_err(|e| TurboError::config_error(format!("Panel key error: {}", e)))?;
    builder
        .check_private_key()
        .map_err(|e| TurboError::config_error(format!("Panel cert/key mismatch: {}", e)))?;
    Ok(Arc::new(builder.build()))
}

// ─── Minimal Hardened HTTP/1.1 Server ────────────────────────────────────────

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    status_text: &'static str,
    content_type: &'static str,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, status_text: &'static str, value: &serde_json::Value) -> Self {
        Self {
            status,
            status_text,
            content_type: "application/json; charset=utf-8",
            extra_headers: Vec::new(),
            body: serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    fn err(status: u16, status_text: &'static str, msg: impl Into<String>) -> Self {
        Self::json(
            status,
            status_text,
            &serde_json::json!({ "error": msg.into() }),
        )
    }

    fn stealth_404() -> Self {
        Self {
            status: 404,
            status_text: "Not Found",
            content_type: "text/plain; charset=utf-8",
            extra_headers: Vec::new(),
            body: b"404 Not Found\n".to_vec(),
        }
    }
}

async fn handle_connection<S>(mut stream: S, peer_ip: IpAddr, state: Arc<PanelState>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = match tokio::time::timeout(IO_TIMEOUT, read_http_request(&mut stream)).await {
        Ok(Ok(Some(r))) => r,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(resp)) => {
            let _ = write_http_response(&mut stream, resp, false).await;
            return Ok(());
        }
        Err(_) => return Ok(()),
    };

    let (resp, include_security_headers) = route_request(req, peer_ip, &state).await;
    let _ = tokio::time::timeout(
        IO_TIMEOUT,
        write_http_response(&mut stream, resp, include_security_headers),
    )
    .await;
    Ok(())
}

async fn read_http_request<S>(
    stream: &mut S,
) -> std::result::Result<Option<HttpRequest>, HttpResponse>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| HttpResponse::err(400, "Bad Request", "Read error"))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(HttpResponse::err(400, "Bad Request", "Incomplete request"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HttpResponse::err(
                431,
                "Request Header Fields Too Large",
                "Headers too large",
            ));
        }
    };

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| HttpResponse::err(400, "Bad Request", "Invalid UTF-8 headers"))?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| HttpResponse::err(400, "Bad Request", "Empty request"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HttpResponse::err(400, "Bad Request", "Missing method"))?
        .to_string();
    let raw_target = parts
        .next()
        .ok_or_else(|| HttpResponse::err(400, "Bad Request", "Missing target"))?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        return Err(HttpResponse::err(
            413,
            "Payload Too Large",
            "Request body exceeds 256 KB limit",
        ));
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let to_read = (content_len - body.len()).min(tmp.len());
        let n = stream
            .read(&mut tmp[..to_read])
            .await
            .map_err(|_| HttpResponse::err(400, "Bad Request", "Body read failed"))?;
        if n == 0 {
            return Err(HttpResponse::err(400, "Bad Request", "Truncated body"));
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    Ok(Some(HttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn write_http_response<S>(
    stream: &mut S,
    resp: HttpResponse,
    security_headers: bool,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut out = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.status_text,
        resp.content_type,
        resp.body.len()
    );
    if security_headers {
        out.push_str(
            "X-Frame-Options: DENY\r\n\
             X-Content-Type-Options: nosniff\r\n\
             Referrer-Policy: no-referrer\r\n\
             Cache-Control: no-store\r\n\
             Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'\r\n",
        );
    }
    for (k, v) in resp.extra_headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes()).await?;
    stream.write_all(&resp.body).await?;
    stream.flush().await
}

// ─── Router & Handlers ───────────────────────────────────────────────────────

async fn route_request(
    req: HttpRequest,
    peer_ip: IpAddr,
    state: &Arc<PanelState>,
) -> (HttpResponse, bool) {
    let secret_path = {
        let cfg = state.config.read().expect("panel config lock");
        cfg.secret_path.clone()
    };

    // Constant-time secret prefix check: anything outside secret_path gets plain stealth 404.
    let sub_path = match strip_secret_prefix(&req.path, &secret_path) {
        Some(p) => p,
        None => return (HttpResponse::stealth_404(), false),
    };

    // Static embedded web UI at <secret_path> or <secret_path>/
    if req.method == "GET" && (sub_path.is_empty() || sub_path == "/") {
        return (
            HttpResponse {
                status: 200,
                status_text: "OK",
                content_type: "text/html; charset=utf-8",
                extra_headers: Vec::new(),
                body: PANEL_HTML.as_bytes().to_vec(),
            },
            true,
        );
    }

    // Unauthenticated login endpoint
    if req.method == "POST" && sub_path == "/api/login" {
        return (handle_login(&req, peer_ip, state).await, true);
    }

    // All remaining endpoints require a valid session cookie
    let (session_id, session) = match authenticate_session(&req, state) {
        Some(s) => s,
        None => {
            return (
                HttpResponse::err(401, "Unauthorized", "Authentication required"),
                true,
            )
        }
    };

    // CSRF enforcement for all mutating endpoints
    if req.method != "GET" {
        let provided = req
            .headers
            .get("x-csrf-token")
            .map(String::as_str)
            .unwrap_or("");
        if !ct_str_eq(provided, &session.csrf_token) {
            return (
                HttpResponse::err(403, "Forbidden", "Invalid CSRF token"),
                true,
            );
        }
    }

    let resp = match (req.method.as_str(), sub_path) {
        ("POST", "/api/logout") => handle_logout(&session_id, &secret_path, state),
        ("GET", "/api/status") => handle_status(&session.csrf_token, state).await,
        ("GET", "/api/users") => handle_list_users(state).await,
        ("POST", "/api/users") => handle_create_user(&req.body, state).await,
        ("POST", "/api/users/rotate-config") => handle_rotate_user_config(&req.body, state).await,
        ("POST", "/api/users/toggle") => handle_toggle_user(&req.body, state).await,
        ("DELETE", "/api/users") => handle_delete_user(&req.body, state).await,
        ("GET", "/api/config") => handle_get_config(state).await,
        ("POST", "/api/config") => handle_save_config(&req.body, state).await,
        ("POST", "/api/service/reload") => handle_reload_service(state).await,
        ("GET", "/api/logs") => handle_get_logs(state).await,
        ("POST", "/api/admin/password") => handle_change_admin_password(&req.body, state).await,
        ("POST", "/api/panel/rotate-path") => handle_rotate_path(state).await,
        _ => HttpResponse::err(404, "Not Found", "Unknown endpoint"),
    };
    (resp, true)
}

fn strip_secret_prefix<'a>(path: &'a str, secret_prefix: &str) -> Option<&'a str> {
    let p_bytes = path.as_bytes();
    let s_bytes = secret_prefix.as_bytes();
    if p_bytes.len() < s_bytes.len() {
        return None;
    }
    if p_bytes[..s_bytes.len()].ct_eq(s_bytes).unwrap_u8() != 1 {
        return None;
    }
    let rest = &path[s_bytes.len()..];
    if rest.is_empty() || rest.starts_with('/') {
        Some(rest)
    } else {
        None
    }
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && ab.ct_eq(bb).unwrap_u8() == 1
}

fn extract_session_cookie(req: &HttpRequest) -> Option<String> {
    let raw = req.headers.get("cookie")?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("turbo_session=") {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn authenticate_session(req: &HttpRequest, state: &PanelState) -> Option<(String, SessionRecord)> {
    let sid = extract_session_cookie(req)?;
    let now = Instant::now();
    let rec = state.sessions.get(&sid)?.clone();
    if rec.expires_at <= now {
        state.sessions.remove(&sid);
        return None;
    }
    Some((sid, rec))
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

fn load_users_or_empty(path: &Path) -> Result<DashMap<String, User>> {
    match load_users_file(path) {
        Ok(map) => Ok(map),
        Err(TurboError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(DashMap::new())
        }
        Err(e) => Err(e),
    }
}

fn validate_user_password(password: &str) -> std::result::Result<(), &'static str> {
    if password.len() < 8 || password.len() > 128 {
        return Err("User password must be 8..=128 bytes");
    }
    if password.chars().any(char::is_control) {
        return Err("User password cannot contain control characters");
    }
    Ok(())
}

async fn handle_login(req: &HttpRequest, peer_ip: IpAddr, state: &Arc<PanelState>) -> HttpResponse {
    let payload: LoginReq = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(_) => return HttpResponse::err(400, "Bad Request", "Invalid login payload"),
    };
    if payload.password.len() > MAX_PASSWORD_BYTES || payload.username.len() > 128 {
        return HttpResponse::err(400, "Bad Request", "Credentials exceed maximum length");
    }

    // Reserve an attempt BEFORE spawning Argon2id so concurrent bursts from the
    // same IP cannot bypass MAX_LOGIN_FAILURES before the first hash completes.
    let now = Instant::now();
    if state.login_failures.len() >= MAX_RATE_LIMIT_IPS
        && !state.login_failures.contains_key(&peer_ip)
    {
        state
            .login_failures
            .retain(|_, (_, ts)| now.duration_since(*ts) < LOCKOUT_DURATION);
        if state.login_failures.len() >= MAX_RATE_LIMIT_IPS {
            let mut resp = HttpResponse::err(
                429,
                "Too Many Requests",
                "Authentication rate limit busy. Try again later.",
            );
            resp.extra_headers
                .push(("Retry-After".to_string(), "60".to_string()));
            return resp;
        }
    }

    let mut locked_out = false;
    state
        .login_failures
        .entry(peer_ip)
        .and_modify(|(c, ts)| {
            if now.duration_since(*ts) >= LOCKOUT_DURATION {
                *c = 1;
                *ts = now;
            } else if *c >= MAX_LOGIN_FAILURES {
                locked_out = true;
            } else {
                *c = c.saturating_add(1);
                *ts = now;
            }
        })
        .or_insert((1, now));

    if locked_out {
        let mut resp = HttpResponse::err(
            429,
            "Too Many Requests",
            "Too many failed login attempts. Try again later.",
        );
        resp.extra_headers
            .push(("Retry-After".to_string(), "900".to_string()));
        return resp;
    }

    let (expected_user, expected_hash, secret_path) = {
        let cfg = state.config.read().expect("panel config lock");
        (
            cfg.admin_username.clone(),
            cfg.admin_password_hash.clone(),
            cfg.secret_path.clone(),
        )
    };

    let user_matches = ct_str_eq(&payload.username, &expected_user);
    let verify_target = if user_matches {
        expected_hash
    } else {
        state.dummy_hash.clone()
    };
    let password = Zeroizing::new(payload.password);

    let pass_ok = match run_panel_hash_job(&state.hash_limiter, move || {
        verify_password(&password, &verify_target)
    })
    .await
    {
        Ok(ok) => ok,
        Err(()) => {
            return HttpResponse::err(
                503,
                "Service Unavailable",
                "Authentication service busy. Please retry.",
            );
        }
    };

    if !(user_matches && pass_ok) {
        return HttpResponse::err(401, "Unauthorized", "Invalid username or password");
    }

    state.login_failures.remove(&peer_ip);

    // Prune expired sessions and cap table size (evict earliest-expiring)
    state.sessions.retain(|_, v| v.expires_at > now);
    if state.sessions.len() >= MAX_SESSIONS {
        if let Some(oldest_key) = state
            .sessions
            .iter()
            .min_by_key(|e| e.value().expires_at)
            .map(|e| e.key().clone())
        {
            state.sessions.remove(&oldest_key);
        }
    }

    let session_id = random_hex(32);
    let csrf_token = random_hex(32);
    state.sessions.insert(
        session_id.clone(),
        SessionRecord {
            csrf_token: csrf_token.clone(),
            expires_at: now + SESSION_TTL,
        },
    );

    let secure_attr = if state.tls_enabled { "; Secure" } else { "" };
    let cookie = format!(
        "turbo_session={session_id}; Path={secret_path}; HttpOnly; SameSite=Strict; Max-Age=43200{secure_attr}"
    );
    let mut resp = HttpResponse::json(
        200,
        "OK",
        &serde_json::json!({ "ok": true, "csrf_token": csrf_token }),
    );
    resp.extra_headers.push(("Set-Cookie".to_string(), cookie));
    resp
}

fn handle_logout(session_id: &str, secret_path: &str, state: &PanelState) -> HttpResponse {
    state.sessions.remove(session_id);
    let secure_attr = if state.tls_enabled { "; Secure" } else { "" };
    let cookie = format!(
        "turbo_session=; Path={secret_path}; HttpOnly; SameSite=Strict; Max-Age=0{secure_attr}"
    );
    let mut resp = HttpResponse::json(200, "OK", &serde_json::json!({ "ok": true }));
    resp.extra_headers.push(("Set-Cookie".to_string(), cookie));
    resp
}

async fn handle_status(csrf_token: &str, state: &Arc<PanelState>) -> HttpResponse {
    let cfg = state.config.read().expect("panel config lock").clone();
    let srv_res = ServerConfig::from_path(&cfg.server_config_path, "TURBO_");
    let (bind_port, target_sni, inner_enc, tunnel_net, protocols, spki_pin, user_count) =
        match srv_res {
            Ok(srv) => {
                let mut protos = vec![format!("TCP+BoringSSL :{}", srv.bind_port)];
                if srv.quic_enabled {
                    protos.push(format!("QUIC/JLS :{}", srv.quic_bind_port));
                }
                if srv.websocket.enabled {
                    protos.push(format!("WebSocket ({})", srv.websocket.path));
                }
                if srv.grpc.enabled {
                    protos.push(format!("gRPC ({})", srv.grpc.path));
                }
                let pin = fs::read(&srv.certificate_file)
                    .ok()
                    .and_then(|pem| spki_pin_from_pem(&pem).ok())
                    .unwrap_or_default();
                let ucnt = load_users_file(&srv.authentication.users_file)
                    .map(|m| m.len())
                    .unwrap_or(0);
                (
                    srv.bind_port,
                    srv.camouflage.target_sni.clone(),
                    srv.obfuscation.inner_encryption,
                    srv.tunnel_network.to_string(),
                    protos,
                    pin,
                    ucnt,
                )
            }
            Err(_) => (
                443,
                "—".to_string(),
                false,
                "—".to_string(),
                vec!["Config unreadable".to_string()],
                String::new(),
                0,
            ),
        };

    let service_name = cfg.service_name.clone();
    let (uptime, load_avg, memory, service_status) = tokio::task::spawn_blocking(move || {
        (
            read_uptime_human(),
            read_load_avg(),
            read_memory_usage(),
            query_service_status(&service_name),
        )
    })
    .await
    .unwrap_or_else(|_| {
        (
            "—".to_string(),
            "—".to_string(),
            "—".to_string(),
            "unknown".to_string(),
        )
    });

    HttpResponse::json(
        200,
        "OK",
        &serde_json::json!({
            "csrf_token": csrf_token,
            "public_host": cfg.public_host,
            "bind_port": bind_port,
            "secret_path": cfg.secret_path,
            "target_sni": target_sni,
            "inner_encryption": inner_enc,
            "tunnel_network": tunnel_net,
            "protocols": protocols,
            "spki_pin": spki_pin,
            "user_count": user_count,
            "uptime": uptime,
            "load_avg": load_avg,
            "memory": memory,
            "service_status": service_status,
        }),
    )
}

async fn handle_list_users(state: &Arc<PanelState>) -> HttpResponse {
    let _guard = state.file_lock.lock().await;
    let cfg = state.config.read().expect("panel config lock").clone();
    let srv = match ServerConfig::from_path(&cfg.server_config_path, "TURBO_") {
        Ok(s) => s,
        Err(e) => {
            return HttpResponse::err(
                500,
                "Internal Server Error",
                user_safe_config_error(&ConfigErrorOrigin::Loaded(e)),
            )
        }
    };

    let active_users = match load_users_or_empty(&srv.authentication.users_file) {
        Ok(m) => m,
        Err(e) => return HttpResponse::err(500, "Internal Server Error", e.to_string()),
    };
    let meta = load_users_meta(&cfg.users_meta_path);

    let mut names: Vec<String> = active_users.iter().map(|e| e.key().clone()).collect();
    for (k, v) in &meta.users {
        if !v.enabled && v.suspended_hash.is_some() && !names.contains(k) {
            names.push(k.clone());
        }
    }
    names.sort();

    let items: Vec<serde_json::Value> = names
        .into_iter()
        .map(|name| {
            let is_active = active_users.contains_key(&name);
            let m = meta.users.get(&name);
            serde_json::json!({
                "username": name,
                "enabled": is_active,
                "quota_gb": m.map(|x| x.quota_gb).unwrap_or(0),
                "expires_at": m.and_then(|x| x.expires_at.clone()),
                "note": m.and_then(|x| x.note.clone()),
            })
        })
        .collect();

    HttpResponse::json(200, "OK", &serde_json::json!({ "users": items }))
}

#[derive(Deserialize)]
struct CreateUserReq {
    username: String,
    password: Option<String>,
    #[serde(default)]
    quota_gb: u64,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

async fn handle_create_user(body: &[u8], state: &Arc<PanelState>) -> HttpResponse {
    let req: CreateUserReq = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return HttpResponse::err(400, "Bad Request", "Invalid JSON payload"),
    };
    if let Err(e) = validate_username(&req.username) {
        return HttpResponse::err(400, "Bad Request", e.to_string());
    }

    let password = match req.password {
        Some(p) if !p.is_empty() => {
            if let Err(msg) = validate_user_password(&p) {
                return HttpResponse::err(400, "Bad Request", msg);
            }
            Zeroizing::new(p)
        }
        _ => Zeroizing::new(generate_strong_password(20)),
    };
    let password_clone = password.clone();
    let password_hash =
        match run_panel_hash_job(&state.hash_limiter, move || hash_password(&password_clone)).await
        {
            Ok(Ok(h)) => h,
            Err(()) => {
                return HttpResponse::err(
                    503,
                    "Service Unavailable",
                    "Password hashing queue busy. Retry shortly.",
                )
            }
            Ok(Err(_)) => {
                return HttpResponse::err(500, "Internal Server Error", "Password hashing failed")
            }
        };

    let _guard = state.file_lock.lock().await;
    let cfg = state.config.read().expect("panel config lock").clone();
    let srv = match ServerConfig::from_path(&cfg.server_config_path, "TURBO_") {
        Ok(s) => s,
        Err(e) => {
            return HttpResponse::err(
                500,
                "Internal Server Error",
                user_safe_config_error(&ConfigErrorOrigin::Loaded(e)),
            )
        }
    };

    let users_map = match load_users_or_empty(&srv.authentication.users_file) {
        Ok(m) => m,
        Err(e) => return HttpResponse::err(500, "Internal Server Error", e.to_string()),
    };
    let mut meta = load_users_meta(&cfg.users_meta_path);
    if users_map.contains_key(&req.username)
        || meta
            .users
            .get(&req.username)
            .is_some_and(|m| m.suspended_hash.is_some())
    {
        return HttpResponse::err(409, "Conflict", "User already exists (or is suspended)");
    }
    users_map.insert(
        req.username.clone(),
        User {
            username: req.username.clone(),
            password_hash,
        },
    );
    if let Err(e) = save_users_file(&srv.authentication.users_file, users_map) {
        return HttpResponse::err(500, "Internal Server Error", e.to_string());
    }

    meta.users.insert(
        req.username.clone(),
        UserMeta {
            enabled: true,
            quota_gb: req.quota_gb,
            expires_at: req.expires_at,
            note: req.note,
            created_unix: now_unix(),
            suspended_hash: None,
        },
    );
    if let Err(e) = save_users_meta(&cfg.users_meta_path, &meta) {
        warn!("Failed to persist users metadata after create: {}", e);
    }

    build_client_delivery_response(&cfg, &srv, &req.username, &password)
}

#[derive(Deserialize)]
struct UsernameReq {
    username: String,
}

async fn handle_rotate_user_config(body: &[u8], state: &Arc<PanelState>) -> HttpResponse {
    let req: UsernameReq = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return HttpResponse::err(400, "Bad Request", "Invalid JSON payload"),
    };
    if let Err(e) = validate_username(&req.username) {
        return HttpResponse::err(400, "Bad Request", e.to_string());
    }

    let new_pass = Zeroizing::new(generate_strong_password(20));
    let pass_for_hash = new_pass.clone();
    let password_hash = match run_panel_hash_job(&state.hash_limiter, move || {
        hash_password(&pass_for_hash)
    })
    .await
    {
        Ok(Ok(h)) => h,
        Err(()) => {
            return HttpResponse::err(
                503,
                "Service Unavailable",
                "Password hashing queue busy. Retry shortly.",
            )
        }
        Ok(Err(_)) => {
            return HttpResponse::err(500, "Internal Server Error", "Password hashing failed")
        }
    };

    let _guard = state.file_lock.lock().await;
    let cfg = state.config.read().expect("panel config lock").clone();
    let srv = match ServerConfig::from_path(&cfg.server_config_path, "TURBO_") {
        Ok(s) => s,
        Err(e) => {
            return HttpResponse::err(
                500,
                "Internal Server Error",
                user_safe_config_error(&ConfigErrorOrigin::Loaded(e)),
            )
        }
    };

    let users_map = match load_users_or_empty(&srv.authentication.users_file) {
        Ok(m) => m,
        Err(e) => return HttpResponse::err(500, "Internal Server Error", e.to_string()),
    };
    if !users_map.contains_key(&req.username) {
        return HttpResponse::err(404, "Not Found", "Active user not found (enable first)");
    }
    users_map.insert(
        req.username.clone(),
        User {
            username: req.username.clone(),
            password_hash,
        },
    );
    if let Err(e) = save_users_file(&srv.authentication.users_file, users_map) {
        return HttpResponse::err(500, "Internal Server Error", e.to_string());
    }

    build_client_delivery_response(&cfg, &srv, &req.username, &new_pass)
}

async fn handle_toggle_user(body: &[u8], state: &Arc<PanelState>) -> HttpResponse {
    let req: UsernameReq = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return HttpResponse::err(400, "Bad Request", "Invalid JSON"),
    };

    let _guard = state.file_lock.lock().await;
    let cfg = state.config.read().expect("panel config lock").clone();
    let srv = match ServerConfig::from_path(&cfg.server_config_path, "TURBO_") {
        Ok(s) => s,
        Err(e) => {
            return HttpResponse::err(
                500,
                "Internal Server Error",
                user_safe_config_error(&ConfigErrorOrigin::Loaded(e)),
            )
        }
    };

    let users_map = match load_users_or_empty(&srv.authentication.users_file) {
        Ok(m) => m,
        Err(e) => return HttpResponse::err(500, "Internal Server Error", e.to_string()),
    };
    let mut meta = load_users_meta(&cfg.users_meta_path);

    if let Some((_, active_user)) = users_map.remove(&req.username) {
        // Suspend: park hash in meta FIRST so a metadata write failure never
        // drops the user's parked hash, then remove from the live users file.
        let entry = meta.users.entry(req.username.clone()).or_insert(UserMeta {
            enabled: false,
            quota_gb: 0,
            expires_at: None,
            note: None,
            created_unix: now_unix(),
            suspended_hash: None,
        });
        entry.enabled = false;
        entry.suspended_hash = Some(active_user.password_hash);
        if let Err(e) = save_users_meta(&cfg.users_meta_path, &meta) {
            return HttpResponse::err(500, "Internal Server Error", e.to_string());
        }
        if let Err(e) = save_users_file(&srv.authentication.users_file, users_map) {
            return HttpResponse::err(500, "Internal Server Error", e.to_string());
        }
    } else if let Some(entry) = meta.users.get_mut(&req.username) {
        // Re-enable from parked hash: write users file first, then clear meta.
        if let Some(hash) = entry.suspended_hash.take() {
            users_map.insert(
                req.username.clone(),
                User {
                    username: req.username.clone(),
                    password_hash: hash,
                },
            );
            entry.enabled = true;
            if let Err(e) = save_users_file(&srv.authentication.users_file, users_map) {
                return HttpResponse::err(500, "Internal Server Error", e.to_string());
            }
            if let Err(e) = save_users_meta(&cfg.users_meta_path, &meta) {
                return HttpResponse::err(500, "Internal Server Error", e.to_string());
            }
        } else {
            return HttpResponse::err(404, "Not Found", "User not found");
        }
    } else {
        return HttpResponse::err(404, "Not Found", "User not found");
    }

    HttpResponse::json(200, "OK", &serde_json::json!({ "ok": true }))
}

async fn handle_delete_user(body: &[u8], state: &Arc<PanelState>) -> HttpResponse {
    let req: UsernameReq = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return HttpResponse::err(400, "Bad Request", "Invalid JSON"),
    };

    let _guard = state.file_lock.lock().await;
    let cfg = state.config.read().expect("panel config lock").clone();
    let srv = match ServerConfig::from_path(&cfg.server_config_path, "TURBO_") {
        Ok(s) => s,
        Err(e) => {
            return HttpResponse::err(
                500,
                "Internal Server Error",
                user_safe_config_error(&ConfigErrorOrigin::Loaded(e)),
            )
        }
    };

    let users_map = match load_users_or_empty(&srv.authentication.users_file) {
        Ok(m) => m,
        Err(e) => return HttpResponse::err(500, "Internal Server Error", e.to_string()),
    };
    users_map.remove(&req.username);
    if let Err(e) = save_users_file(&srv.authentication.users_file, users_map) {
        return HttpResponse::err(500, "Internal Server Error", e.to_string());
    }
    let mut meta = load_users_meta(&cfg.users_meta_path);
    meta.users.remove(&req.username);
    if let Err(e) = save_users_meta(&cfg.users_meta_path, &meta) {
        warn!("Failed to persist users metadata after delete: {}", e);
    }

    HttpResponse::json(200, "OK", &serde_json::json!({ "ok": true }))
}

async fn handle_get_config(state: &Arc<PanelState>) -> HttpResponse {
    let cfg = state.config.read().expect("panel config lock").clone();
    match fs::read_to_string(&cfg.server_config_path) {
        Ok(raw_toml) => HttpResponse::json(200, "OK", &serde_json::json!({ "raw_toml": raw_toml })),
        Err(e) => HttpResponse::err(500, "Internal Server Error", e.to_string()),
    }
}

#[derive(Deserialize)]
struct SaveConfigReq {
    raw_toml: String,
}

async fn handle_save_config(body: &[u8], state: &Arc<PanelState>) -> HttpResponse {
    let req: SaveConfigReq = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return HttpResponse::err(400, "Bad Request", "Invalid JSON"),
    };

    let _guard = state.file_lock.lock().await;
    let cfg = state.config.read().expect("panel config lock").clone();

    // Validate on a temp file BEFORE touching the live server.toml
    let tmp_validate = cfg
        .server_config_path
        .with_extension(format!("validate.{}.toml", random_hex(6)));
    if let Err(e) = write_file_0600(&tmp_validate, req.raw_toml.as_bytes()) {
        return HttpResponse::err(500, "Internal Server Error", e.to_string());
    }
    let validation = ServerConfig::from_path(&tmp_validate, "TURBO_").and_then(|c| c.validate());
    let _ = fs::remove_file(&tmp_validate);

    if let Err(e) = validation {
        return HttpResponse::err(
            400,
            "Bad Request",
            format!(
                "Config validation failed: {}",
                user_safe_config_error(&ConfigErrorOrigin::Loaded(e))
            ),
        );
    }

    if let Err(e) = atomic_write_0600(&cfg.server_config_path, req.raw_toml.as_bytes()) {
        return HttpResponse::err(500, "Internal Server Error", e.to_string());
    }

    HttpResponse::json(
        200,
        "OK",
        &serde_json::json!({
            "ok": true,
            "message": "Validated and saved server.toml. Click 'Restart VPN Core' to apply."
        }),
    )
}

async fn handle_reload_service(state: &Arc<PanelState>) -> HttpResponse {
    let service_name = state
        .config
        .read()
        .expect("panel config lock")
        .service_name
        .clone();
    if let Err(e) = validate_service_name(&service_name) {
        return HttpResponse::err(400, "Bad Request", e.to_string());
    }

    let res = tokio::task::spawn_blocking(move || {
        std::process::Command::new("systemctl")
            .args(["restart", "--", &service_name])
            .output()
    })
    .await;

    match res {
        Ok(Ok(out)) if out.status.success() => HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({ "ok": true, "message": "turbo-server restarted cleanly" }),
        ),
        Ok(Ok(out)) => HttpResponse::err(
            500,
            "Internal Server Error",
            format!(
                "systemctl restart failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ),
        _ => HttpResponse::err(
            500,
            "Internal Server Error",
            "systemctl unavailable in this environment",
        ),
    }
}

async fn handle_get_logs(state: &Arc<PanelState>) -> HttpResponse {
    let service_name = state
        .config
        .read()
        .expect("panel config lock")
        .service_name
        .clone();
    if let Err(e) = validate_service_name(&service_name) {
        return HttpResponse::err(400, "Bad Request", e.to_string());
    }

    let logs = tokio::task::spawn_blocking(move || {
        match std::process::Command::new("journalctl")
            .args(["-u", &service_name, "--no-pager", "-n", "120"])
            .output()
        {
            Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).to_string(),
            Ok(out) => format!(
                "journalctl exited {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ),
            Err(e) => format!("journalctl unavailable: {e}"),
        }
    })
    .await
    .unwrap_or_else(|_| "Failed to read logs".to_string());

    HttpResponse::json(200, "OK", &serde_json::json!({ "logs": logs }))
}

#[derive(Deserialize)]
struct ChangeAdminPassReq {
    current_password: String,
    new_password: String,
}

async fn handle_change_admin_password(body: &[u8], state: &Arc<PanelState>) -> HttpResponse {
    let req: ChangeAdminPassReq = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return HttpResponse::err(400, "Bad Request", "Invalid JSON"),
    };
    if req.current_password.len() > MAX_PASSWORD_BYTES
        || req.new_password.len() < 12
        || req.new_password.len() > 128
    {
        return HttpResponse::err(
            400,
            "Bad Request",
            "New admin password must be 12..=128 characters",
        );
    }

    let current_hash = state
        .config
        .read()
        .expect("panel config lock")
        .admin_password_hash
        .clone();
    let cur_pw = Zeroizing::new(req.current_password);
    let new_pw = Zeroizing::new(req.new_password);

    let verified = run_panel_hash_job(&state.hash_limiter, move || {
        if !verify_password(&cur_pw, &current_hash) {
            return Ok(None);
        }
        hash_password(&new_pw).map(Some)
    })
    .await;

    let new_hash = match verified {
        Ok(Ok(Some(h))) => h,
        Ok(Ok(None)) => {
            return HttpResponse::err(401, "Unauthorized", "Current password incorrect")
        }
        Err(()) => {
            return HttpResponse::err(
                503,
                "Service Unavailable",
                "Password hashing queue busy. Retry shortly.",
            )
        }
        Ok(Err(_)) => {
            return HttpResponse::err(500, "Internal Server Error", "Password hashing failed")
        }
    };

    let _guard = state.file_lock.lock().await;
    let mut candidate = state.config.read().expect("panel config lock").clone();
    candidate.admin_password_hash = new_hash;
    if let Err(e) = save_panel_config(&state.config_path, &candidate) {
        error!("Failed to save rotated admin password: {}", e);
        return HttpResponse::err(500, "Internal Server Error", "Failed to persist config");
    }
    *state.config.write().expect("panel config lock") = candidate;

    // Revoke all sessions so admin re-authenticates with the new password
    state.sessions.clear();
    HttpResponse::json(200, "OK", &serde_json::json!({ "ok": true }))
}

async fn handle_rotate_path(state: &Arc<PanelState>) -> HttpResponse {
    let _guard = state.file_lock.lock().await;
    let new_path = generate_secret_path();
    let mut candidate = state.config.read().expect("panel config lock").clone();
    candidate.secret_path = new_path.clone();
    if let Err(e) = save_panel_config(&state.config_path, &candidate) {
        return HttpResponse::err(500, "Internal Server Error", e.to_string());
    }
    *state.config.write().expect("panel config lock") = candidate;
    state.sessions.clear();
    HttpResponse::json(
        200,
        "OK",
        &serde_json::json!({ "ok": true, "secret_path": format!("{new_path}/") }),
    )
}

// ─── Client Config Generator ─────────────────────────────────────────────────

fn build_client_delivery_response(
    panel_cfg: &PanelConfig,
    srv: &ServerConfig,
    username: &str,
    password: &str,
) -> HttpResponse {
    let pin = fs::read(&srv.certificate_file)
        .ok()
        .and_then(|pem| spki_pin_from_pem(&pem).ok())
        .unwrap_or_default();

    let client_toml = render_client_toml(panel_cfg, srv, username, password, &pin);
    let mut proto_list = Vec::new();
    if srv.quic_enabled {
        proto_list.push("udp");
    }
    if srv.websocket.enabled {
        proto_list.push("websocket");
    }
    if srv.grpc.enabled {
        proto_list.push("grpc");
    }
    proto_list.push("tcp");
    let protos_csv = proto_list.join(",");

    let host_uri = if panel_cfg.public_host.contains(':') && !panel_cfg.public_host.starts_with('[')
    {
        format!("[{}]", panel_cfg.public_host)
    } else {
        panel_cfg.public_host.clone()
    };

    let mut uri = format!(
        "turbo://{}:{}@{}:{}?mode={}&sni={}&proto={}&pin={}",
        pct_encode(username),
        pct_encode(password),
        host_uri,
        srv.bind_port,
        if srv.camouflage.is_turbo() {
            "turbo"
        } else {
            "none"
        },
        pct_encode(&srv.camouflage.target_sni),
        protos_csv,
        pct_encode(&pin),
    );
    if let Some(secret) = &srv.camouflage.secret {
        uri.push_str("&secret=");
        uri.push_str(&pct_encode(secret));
    }
    if let Some(inner_key) = &srv.camouflage.inner_key {
        uri.push_str("&inner_key=");
        uri.push_str(&pct_encode(inner_key));
    }
    if srv.websocket.enabled {
        uri.push_str("&ws_path=");
        uri.push_str(&pct_encode(&srv.websocket.path));
    }
    if srv.grpc.enabled {
        uri.push_str("&grpc_path=");
        uri.push_str(&pct_encode(&srv.grpc.path));
    }
    uri.push('#');
    uri.push_str(&pct_encode(username));

    let qr_svg = qr::encode_qr_svg(&uri);

    HttpResponse::json(
        200,
        "OK",
        &serde_json::json!({
            "username": username,
            "password": password,
            "uri": uri,
            "qr_svg": qr_svg,
            "spki_pin": pin,
            "client_toml": client_toml,
        }),
    )
}

/// Escapes a string for inclusion inside a TOML basic string (`"..."`),
/// including quotes, backslashes, newlines, tabs, and all control characters.
fn toml_escape(s: &str) -> String {
    let json = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
    json[1..json.len() - 1].to_string()
}

/// Generates a complete, schema-valid `client.toml` pre-filled with the server's
/// SPKI pin, camouflage secret, JLS parameters, and inner encryption key.
pub fn render_client_toml(
    panel_cfg: &PanelConfig,
    srv: &ServerConfig,
    username: &str,
    password: &str,
    spki_pin: &str,
) -> String {
    let mut protocols = Vec::new();
    if srv.quic_enabled {
        protocols.push("\"udp\"");
    }
    if srv.websocket.enabled {
        protocols.push("\"websocket\"");
    }
    if srv.grpc.enabled {
        protocols.push("\"grpc\"");
    }
    protocols.push("\"tcp\"");

    let mut out = format!(
        "# Turbo VPN Client Configuration (auto-generated for {username})\n\n\
[server]\n\
host = \"{}\"\n\
port = {}\n\n\
[authentication]\n\
username = \"{}\"\n\
password = \"{}\"\n\n\
[transport]\n\
protocols = [{}]\n\
tcp_nodelay = true\n",
        toml_escape(&panel_cfg.public_host),
        srv.bind_port,
        toml_escape(username),
        toml_escape(password),
        protocols.join(", "),
    );

    if srv.websocket.enabled {
        out.push_str(&format!(
            "\n[transport.websocket]\npath = \"{}\"\n",
            toml_escape(&srv.websocket.path)
        ));
    }
    if srv.grpc.enabled {
        out.push_str(&format!(
            "\n[transport.grpc]\npath = \"{}\"\n",
            toml_escape(&srv.grpc.path)
        ));
    }

    out.push_str(&format!(
        "\n[camouflage]\nmode = \"{}\"\ntarget_sni = \"{}\"\n",
        if srv.camouflage.is_turbo() {
            "turbo"
        } else {
            "none"
        },
        toml_escape(&srv.camouflage.target_sni),
    ));
    if let Some(secret) = &srv.camouflage.secret {
        out.push_str(&format!("secret = \"{}\"\n", toml_escape(secret)));
    }
    if !spki_pin.is_empty() {
        out.push_str(&format!("server_pins = [\"{}\"]\n", toml_escape(spki_pin)));
    }
    if let Some(jls_pw) = &srv.camouflage.jls_password {
        out.push_str(&format!("jls_password = \"{}\"\n", toml_escape(jls_pw)));
    }
    if let Some(jls_iv) = &srv.camouflage.jls_iv {
        out.push_str(&format!("jls_iv = \"{}\"\n", toml_escape(jls_iv)));
    }
    if let Some(inner_key) = &srv.camouflage.inner_key {
        out.push_str(&format!("inner_key = \"{}\"\n", toml_escape(inner_key)));
    }

    out.push_str(&format!(
        "\n[network]\nroutes = [\"0.0.0.0/0\", \"::/0\"]\ndns_servers = [\"1.1.1.1\", \"8.8.8.8\"]\n\n\
[connection]\nmtu = {}\nouter_mtu = {}\ntimeout_s = 30\n\n\
[obfuscation]\nenabled = {}\npadding_probability = {}\ntls_record_padding = {}\ninner_encryption = {}\n\n\
[log]\nlevel = \"info\"\n",
        srv.connection.mtu,
        srv.connection.outer_mtu,
        srv.obfuscation.enabled,
        srv.obfuscation.padding_probability,
        srv.obfuscation.tls_record_padding,
        srv.obfuscation.inner_encryption,
    ));

    out
}

// ─── Crypto, Filesystem & System Helpers ─────────────────────────────────────

fn validate_username(username: &str) -> Result<()> {
    if username.is_empty() || username.len() > 64 {
        return Err(TurboError::config_error(
            "Username must be between 1 and 64 characters",
        ));
    }
    if !username
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(TurboError::config_error(
            "Username may contain only letters, digits, '_', '-', and '.'",
        ));
    }
    Ok(())
}

fn validate_service_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(TurboError::config_error("Invalid systemd service name"));
    }
    Ok(())
}

fn hash_password(password: &Zeroizing<String>) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| TurboError::config_error(format!("Argon2 hash failed: {}", e)))
}

fn verify_password(password: &Zeroizing<String>, phc_hash: &str) -> bool {
    let parsed = match PasswordHash::new(phc_hash) {
        Ok(h) => h,
        Err(_) => return false,
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn random_hex(num_bytes: usize) -> String {
    let mut b = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn generate_secret_path() -> String {
    format!("/p/{}", random_hex(10))
}

fn generate_strong_password(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#%+=_-";
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 32];
    while out.len() < len {
        OsRng.fill_bytes(&mut buf);
        for &byte in &buf {
            if out.len() >= len {
                break;
            }
            // Rejection sampling avoids modulo bias
            let limit = (256 / ALPHABET.len()) * ALPHABET.len();
            if (byte as usize) < limit {
                out.push(ALPHABET[(byte as usize) % ALPHABET.len()] as char);
            }
        }
    }
    out
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn save_panel_config(path: &Path, cfg: &PanelConfig) -> Result<()> {
    let data = serde_json::to_vec_pretty(cfg)
        .map_err(|e| TurboError::config_error(format!("Serialize panel config: {}", e)))?;
    atomic_write_0600(path, &data)
}

fn load_users_meta(path: &Path) -> UsersMetaStore {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_users_meta(path: &Path, meta: &UsersMetaStore) -> Result<()> {
    let data = serde_json::to_vec_pretty(meta)
        .map_err(|e| TurboError::config_error(format!("Serialize users meta: {}", e)))?;
    atomic_write_0600(path, &data)
}

fn write_file_0600(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn atomic_write_0600(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp.{}", random_hex(6)));
    write_file_0600(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn read_uptime_human() -> String {
    let Ok(s) = fs::read_to_string("/proc/uptime") else {
        return "—".to_string();
    };
    let secs: u64 = s
        .split_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0) as u64;
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else {
        format!("{hours}h {mins}m")
    }
}

fn read_load_avg() -> String {
    fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(String::from))
        .unwrap_or_else(|| "—".to_string())
}

fn read_memory_usage() -> String {
    let Ok(s) = fs::read_to_string("/proc/meminfo") else {
        return "—".to_string();
    };
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    if total_kb == 0 {
        return "—".to_string();
    }
    let used_mb = total_kb.saturating_sub(avail_kb) / 1024;
    let total_mb = total_kb / 1024;
    format!("{used_mb} / {total_mb} MB")
}

fn query_service_status(service_name: &str) -> String {
    match std::process::Command::new("systemctl")
        .args(["is-active", service_name])
        .output()
    {
        Ok(out) => {
            let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if txt.is_empty() {
                "inactive".to_string()
            } else {
                txt
            }
        }
        Err(_) => "standalone".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ClientConfig;
    use tempfile::tempdir;

    #[test]
    fn stealth_prefix_rejects_wrong_or_partial_paths() {
        assert_eq!(strip_secret_prefix("/p/abc123", "/p/abc123"), Some(""));
        assert_eq!(
            strip_secret_prefix("/p/abc123/api/login", "/p/abc123"),
            Some("/api/login")
        );
        assert_eq!(strip_secret_prefix("/p/abc1234", "/p/abc123"), None);
        assert_eq!(strip_secret_prefix("/", "/p/abc123"), None);
        assert_eq!(strip_secret_prefix("/admin", "/p/abc123"), None);
    }

    #[tokio::test]
    async fn panel_end_to_end_login_csrf_and_client_config_generation() {
        let dir = tempdir().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        let users_path = dir.path().join("users");
        let server_toml_path = dir.path().join("server.toml");
        let panel_json_path = dir.path().join("panel.json");

        // Generate a real ECDSA self-signed cert via BoringSSL
        let ec_group =
            boring::ec::EcGroup::from_curve_name(boring::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = boring::ec::EcKey::generate(&ec_group).unwrap();
        let pkey = boring::pkey::PKey::from_ec_key(ec_key).unwrap();
        let mut x509_builder = boring::x509::X509::builder().unwrap();
        x509_builder.set_version(2).unwrap();
        x509_builder.set_pubkey(&pkey).unwrap();
        let nb = boring::asn1::Asn1Time::days_from_now(0).unwrap();
        let na = boring::asn1::Asn1Time::days_from_now(365).unwrap();
        x509_builder.set_not_before(&nb).unwrap();
        x509_builder.set_not_after(&na).unwrap();
        x509_builder
            .sign(&pkey, boring::hash::MessageDigest::sha256())
            .unwrap();
        let cert = x509_builder.build();
        fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
        fs::write(&key_path, pkey.private_key_to_pem_pkcs8().unwrap()).unwrap();
        fs::write(&users_path, "").unwrap();

        let toml_path = |p: &Path| {
            serde_json::to_string(&p.to_string_lossy().as_ref()).expect("valid utf-8 path")
        };
        let server_toml = format!(
            r#"name = "tun0"
certificate_file = {}
certificate_key_file = {}
bind_address = "0.0.0.0"
bind_port = 443
quic_enabled = false
tunnel_network = "10.11.12.1/24"

[authentication]
users_file = {}

[camouflage]
mode = "turbo"
target_sni = "www.microsoft.com"
secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

[obfuscation]
enabled = true
inner_encryption = false

[log]
level = "info"
"#,
            toml_path(&cert_path),
            toml_path(&key_path),
            toml_path(&users_path)
        );
        fs::write(&server_toml_path, server_toml).unwrap();

        let init = init_panel_config(PanelInitParams {
            config_path: panel_json_path.clone(),
            server_config_path: server_toml_path.clone(),
            bind_address: "127.0.0.1:0".to_string(),
            public_host: "vpn.example.com".to_string(),
            admin_username: "admin".to_string(),
            admin_password: Some("SuperStrongPass123!".to_string()),
            tls_cert_file: None,
            tls_key_file: None,
            service_name: "turbo-server".to_string(),
        })
        .unwrap();

        let cfg = load_panel_config(&panel_json_path).unwrap();
        let state = Arc::new(PanelState {
            config_path: panel_json_path,
            config: RwLock::new(cfg.clone()),
            tls_enabled: false,
            dummy_hash: hash_password(&Zeroizing::new("dummy".to_string())).unwrap(),
            sessions: DashMap::new(),
            login_failures: DashMap::new(),
            file_lock: tokio::sync::Mutex::new(()),
            hash_limiter: Arc::new(Semaphore::new(MAX_CONCURRENT_ARGON2)),
        });
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // 1. Stealth 404 on root path
        let (r404, sec_hdrs) = route_request(
            HttpRequest {
                method: "GET".into(),
                path: "/".into(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            ip,
            &state,
        )
        .await;
        assert_eq!(r404.status, 404);
        assert!(!sec_hdrs);

        // 2. Login succeeds and returns cookie + CSRF token
        let (rlogin, _) = route_request(
            HttpRequest {
                method: "POST".into(),
                path: format!("{}/api/login", init.secret_path),
                headers: HashMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "SuperStrongPass123!"
                }))
                .unwrap(),
            },
            ip,
            &state,
        )
        .await;
        assert_eq!(rlogin.status, 200);
        let login_json: serde_json::Value = serde_json::from_slice(&rlogin.body).unwrap();
        let csrf = login_json["csrf_token"].as_str().unwrap().to_string();
        let cookie_hdr = rlogin
            .extra_headers
            .iter()
            .find(|(k, _)| k == "Set-Cookie")
            .unwrap()
            .1
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // 3. Mutating request WITHOUT CSRF token is rejected with 403
        let mut h_no_csrf = HashMap::new();
        h_no_csrf.insert("cookie".into(), cookie_hdr.clone());
        let (r403, _) = route_request(
            HttpRequest {
                method: "POST".into(),
                path: format!("{}/api/users", init.secret_path),
                headers: h_no_csrf,
                body: b"{\"username\":\"alice\"}".to_vec(),
            },
            ip,
            &state,
        )
        .await;
        assert_eq!(r403.status, 403);

        // 4. Create user WITH CSRF token generates a schema-valid client.toml
        let mut h_auth = HashMap::new();
        h_auth.insert("cookie".into(), cookie_hdr.clone());
        h_auth.insert("x-csrf-token".into(), csrf.clone());
        let (ruser, _) = route_request(
            HttpRequest {
                method: "POST".into(),
                path: format!("{}/api/users", init.secret_path),
                headers: h_auth.clone(),
                body: b"{\"username\":\"alice\",\"quota_gb\":50}".to_vec(),
            },
            ip,
            &state,
        )
        .await;
        assert_eq!(ruser.status, 200);
        let user_json: serde_json::Value = serde_json::from_slice(&ruser.body).unwrap();
        let generated_client_toml = user_json["client_toml"].as_str().unwrap();
        let client_path = dir.path().join("alice.toml");
        fs::write(&client_path, generated_client_toml).unwrap();
        let parsed_client = ClientConfig::from_path(&client_path, "TURBO_").unwrap();
        parsed_client.validate().unwrap();
        assert_eq!(parsed_client.server.host, "vpn.example.com");
        assert_eq!(parsed_client.authentication.username, "alice");
        assert!(!parsed_client.camouflage.server_pins.is_empty());

        // 5. Suspend and re-enable user cleanly
        let (rtog1, _) = route_request(
            HttpRequest {
                method: "POST".into(),
                path: format!("{}/api/users/toggle", init.secret_path),
                headers: h_auth.clone(),
                body: b"{\"username\":\"alice\"}".to_vec(),
            },
            ip,
            &state,
        )
        .await;
        assert_eq!(rtog1.status, 200);
        assert!(load_users_file(&users_path).unwrap().is_empty());

        let (rtog2, _) = route_request(
            HttpRequest {
                method: "POST".into(),
                path: format!("{}/api/users/toggle", init.secret_path),
                headers: h_auth,
                body: b"{\"username\":\"alice\"}".to_vec(),
            },
            ip,
            &state,
        )
        .await;
        assert_eq!(rtog2.status, 200);
        assert!(load_users_file(&users_path).unwrap().contains_key("alice"));
    }
}

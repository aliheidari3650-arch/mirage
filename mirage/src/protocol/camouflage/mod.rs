//! Mirage camouflage protocol support.
//!
//! Camouflage is an SNI-impersonation protocol that makes TLS connections appear
//! as legitimate traffic to a target website (e.g., www.microsoft.com).
//! It works by using the target's SNI in the ClientHello while applying
//! Chrome-like TLS fingerprinting via BoringSSL.
//!
//! Client authentication does NOT use the wire protocol: the client proves
//! knowledge of the shared `camouflage.secret` with an HMAC-SHA256 tag carried
//! in the TLS ClientHello `legacy_session_id` (see [`auth`]), a field ordinary
//! TLS 1.3 clients already fill with 32 random bytes. No non-standard ALPN
//! token is sent.
//!
//! The server's own certificate is verified by public-key pinning (see
//! [`pin`]): the SNI claims the impersonated site while the Mirage server
//! presents its own certificate, so chain/hostname checks cannot pass — the
//! client pins the real server's public key instead.

pub mod auth;
pub mod pin;

pub use pin::spki_pin_from_pem;

use crate::config::ClientConfig;
use crate::constants::TLS_ALPN_PROTOCOLS;
use crate::error::{MirageError, Result};

use boring::ssl::{ConnectConfiguration, SslConnectorBuilder, SslSession, SslVerifyMode};
use boring::x509::X509StoreContextRef;
use tracing::{debug, warn};

/// Configures an SSL connector builder for Mirage camouflage.
///
/// This applies:
/// - Server certificate verification by public-key pinning
///   (`camouflage.server_pins`): chain and hostname errors are ignored and the
///   handshake succeeds iff the leaf's public key matches one of the pins
///   (see [`pin`]). With `transport.insecure = true` no verification happens
///   at all, which is loudly warned about.
/// - Chrome TLS fingerprint for camouflage
/// - Target SNI configuration
/// - Standard TLS ALPN protocols only (h2, http/1.1)
///
/// The authentication token is NOT part of the ALPN list: it is carried in the
/// ClientHello `legacy_session_id` by [`apply_session_auth`], keeping the wire
/// format indistinguishable from ordinary browser traffic.
///
/// Returns the SNI string to use for the TLS connection.
pub fn configure(
    connector_builder: &mut SslConnectorBuilder,
    config: &ClientConfig,
) -> Result<String> {
    // Camouflage mode: the server presents its own certificate while the SNI
    // claims the impersonated site, so chain/hostname verification cannot
    // apply. Instead of accepting anything, pin the server's public key: a
    // man-in-the-middle without the pinned key then cannot terminate TLS and
    // capture the credentials sent in the auth message. `transport.insecure`
    // keeps the old, unverified behaviour.
    if config.transport.insecure {
        warn!(
            "Camouflage mode: TLS certificate verification is DISABLED \
             (transport.insecure = true); the connection is vulnerable to \
             active man-in-the-middle attacks"
        );
        connector_builder.set_verify(SslVerifyMode::NONE);
    } else {
        let pins = pin::parse_pins(&config.camouflage.server_pins)?;
        if pins.is_empty() {
            // Fail closed. `ClientConfig::validate` enforces this at load
            // time; reaching here means validation was skipped.
            return Err(MirageError::config_error(
                "camouflage.server_pins is required for mirage camouflage \
                 connections when transport.insecure is false: without a pin \
                 an active man-in-the-middle could impersonate the server \
                 (generate one with `mirage pin --cert <server_cert.pem>`)",
            ));
        }
        let pin_count = pins.len();
        set_pin_verification(connector_builder, pins);
        debug!(
            "Camouflage mode: server certificate pinned (SPKI SHA-256, {} pin(s))",
            pin_count
        );
    }

    // SNI must never carry brackets: strip them defensively so the name
    // handed to BoringSSL (and used for session auth) is the bare host.
    let sni = crate::config::ServerEndpoint::strip_brackets(&config.camouflage.target_sni);
    debug!("Using SNI (camouflage): {}", sni);

    crate::crypto::impersonate::apply_chrome_fingerprint(connector_builder)?;

    // Exactly the standard browser ALPN list (h2, http/1.1). The deprecated
    // ShortID ALPN token was passively fingerprintable and is no longer sent.
    let alpn_protocols: Vec<u8> = TLS_ALPN_PROTOCOLS
        .iter()
        .flat_map(|p| {
            let mut v = vec![p.len() as u8];
            v.extend_from_slice(p);
            v
        })
        .collect();

    connector_builder
        .set_alpn_protos(&alpn_protocols)
        .map_err(|e| MirageError::system(format!("Failed to set ALPN: {e}")))?;

    Ok(sni.to_owned())
}

/// Installs the pinning verify callback on the connector.
///
/// BoringSSL calls the classic verify callback during default chain
/// verification; with `SslVerifyMode::PEER` the callback's return value
/// decides the handshake (it runs even though the chain does not validate,
/// receiving `preverify_ok = false`). The callback:
///
/// - ignores chain and hostname errors (the SNI is the impersonated site, so
///   they can never pass; the pin is the real check);
/// - accepts intermediate certificates (`error_depth != 0`) — the pin is on
///   the leaf;
/// - at depth 0 accepts the leaf iff its SPKI SHA-256 matches one of the
///   configured pins (constant-time compare), and rejects otherwise.
fn set_pin_verification(
    connector_builder: &mut SslConnectorBuilder,
    pins: Vec<[u8; pin::PIN_LEN]>,
) {
    let verify = move |_preverify_ok: bool, ctx: &mut X509StoreContextRef| -> bool {
        if ctx.error_depth() != 0 {
            // Intermediate certificate: the pin is on the leaf.
            return true;
        }
        match ctx.current_cert() {
            Some(cert) => match pin::spki_digest(cert) {
                Ok(digest) => pin::matches_any_pin(&digest, &pins),
                Err(_) => false,
            },
            None => false,
        }
    };
    connector_builder.set_verify_callback(SslVerifyMode::PEER, verify);
}

/// Applies camouflage session authentication to a configured TLS connection.
///
/// Derives the camouflage key from `camouflage.secret`, builds a fresh
/// HMAC-authenticated 32-byte session ID for `sni`, and loads it into the
/// ClientHello `legacy_session_id` via a synthetic BoringSSL session (BoringSSL
/// has no direct API for the session ID; see [`auth::build_synthetic_session_der`]).
///
/// Must be called AFTER `SslConnector::configure()` and BEFORE
/// `tokio_boring::connect`, on the same [`ConnectConfiguration`].
///
/// No-op when camouflage mode is not "mirage". Returns an error when mirage
/// mode is enabled but no `camouflage.secret` is configured.
pub fn apply_session_auth(
    ssl: &mut ConnectConfiguration,
    config: &ClientConfig,
    sni: &str,
) -> Result<()> {
    if !config.camouflage.is_mirage() {
        return Ok(());
    }

    let secret = config.camouflage.secret.as_deref().ok_or_else(|| {
        MirageError::config_error("camouflage.secret is required for mirage camouflage connections")
    })?;

    let key = auth::CamouflageKey::derive(secret);
    let now = auth::unix_now_secs();
    let session_id = key.make_session_id(sni, now);

    let der = auth::build_synthetic_session_der(&session_id, now as u64);
    let session = SslSession::from_der(&der)
        .map_err(|e| MirageError::system(format!("Failed to load synthetic TLS session: {e}")))?;

    // SAFETY: `session` was deserialized from DER bytes generated by our own
    // code (`build_synthetic_session_der` — fixed structure, no network input),
    // so it is a valid `SSL_SESSION` owned exclusively by us. `ssl` wraps a
    // freshly configured `Ssl` that has not started a handshake. `SSL_set_session`
    // only takes a reference to the session (BoringSSL up-refcounts it); the
    // worst outcome of a version/cipher mismatch is that BoringSSL silently
    // drops the session, never memory unsafety.
    unsafe {
        ssl.set_session(&session)
            .map_err(|e| MirageError::system(format!("Failed to set TLS session: {e}")))?;
    }

    debug!("Camouflage session auth applied (SNI: {})", sni);
    Ok(())
}

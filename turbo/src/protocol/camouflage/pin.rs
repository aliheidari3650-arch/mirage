//! Server certificate public-key pinning for turbo camouflage mode.
//!
//! In camouflage (turbo) mode the client sends the impersonated site's SNI
//! while the Turbo server presents its *own* certificate, so ordinary
//! chain-and-hostname verification cannot succeed. Without another check
//! the TLS layer would have to accept any certificate, and an active
//! man-in-the-middle could terminate TLS and capture the credentials sent in
//! the auth message. Instead the client pins the server's *public key*.
//!
//! A pin is an HPKP-style string `sha256/<base64>`, where the base64 part
//! encodes the SHA-256 of the leaf certificate's DER SubjectPublicKeyInfo
//! (SPKI). Pinning the SPKI (not the whole certificate) keeps the pin valid
//! across certificate renewals that reuse the same key, and several pins can
//! be configured to cover key rotation.
//!
//! Server operators print a pin with `turbo pin --cert <server_cert.pem>`
//! and copy it into the client's `camouflage.server_pins`; clients can also
//! fetch it from a running server with `turbo pin --fetch host:port` (see
//! [`fetch_server_pin`]), which is trust-on-first-use and must be compared
//! with the operator's pin.
//!
//! Digest comparisons are constant time ([`subtle`]), and error messages
//! never echo pin entries: a misconfigured entry could be any text (including
//! a secret pasted in by mistake), so only the *reason* is reported.

use super::apply_session_auth;
use crate::config::CamouflageConfig;
use crate::constants::TLS_ALPN_PROTOCOLS;
use crate::error::{Result, TurboError};
use crate::network::socket_protect::ProtectHook;
use boring::ssl::{SslConnector, SslMethod, SslVerifyMode};
use boring::x509::X509Ref;
use sha2::{Digest, Sha256};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;

/// Maximum characters kept from one certificate subject entry.
const MAX_SUBJECT_ENTRY_CHARS: usize = 128;
/// Maximum characters kept from the whole certificate subject.
const MAX_SUBJECT_CHARS: usize = 512;

/// Prefix of a pin string (HPKP style).
pub const PIN_PREFIX: &str = "sha256/";
/// Length in bytes of a pin digest (SHA-256 output).
pub const PIN_LEN: usize = 32;
/// Length of the base64 part of a pin: 43 base64 digits plus one `=`.
const PIN_B64_LEN: usize = 44;

/// Computes the pin string of the leaf certificate inside a PEM certificate.
///
/// This is the helper behind `turbo pin --cert <path.pem>`; server
/// operators run it on their `server_cert.pem` and hand the printed pin to
/// clients.
pub fn spki_pin_from_pem(pem: &[u8]) -> Result<String> {
    let cert = boring::x509::X509::from_pem(pem).map_err(|e| {
        TurboError::config_error(format!(
            "failed to parse PEM certificate (it must be a certificate, not a key): {e}"
        ))
    })?;
    spki_pin_from_x509(&cert)
}

/// Computes the pin string of a certificate's public key.
pub fn spki_pin_from_x509(cert: &X509Ref) -> Result<String> {
    let digest = spki_digest(cert)?;
    Ok(format!(
        "{PIN_PREFIX}{}",
        boring::base64::encode_block(&digest)
    ))
}

/// SHA-256 of a certificate's DER SubjectPublicKeyInfo.
///
/// The SPKI is used (rather than the whole certificate) so the pin survives
/// certificate renewal with the same key.
pub fn spki_digest(cert: &X509Ref) -> Result<[u8; PIN_LEN]> {
    let spki_der = cert
        .public_key()
        .and_then(|pkey| pkey.public_key_to_der())
        .map_err(|e| TurboError::system(format!("failed to read certificate public key: {e}")))?;
    let digest = Sha256::digest(&spki_der);
    let mut out = [0u8; PIN_LEN];
    out.copy_from_slice(digest.as_slice());
    Ok(out)
}

/// Fetches the public-key pin of a server's leaf certificate over TCP+TLS.
///
/// Opens a TLS connection to `host:port` (SNI `sni`, or `host` when `sni` is
/// `None`), with certificate verification disabled *only* so the leaf
/// certificate can be read; the certificate is not trusted, its public key is
/// reported as a pin. No Turbo application data is ever sent and the
/// connection is closed immediately after the handshake. The returned pin is
/// trust-on-first-use (TOFU) and should be compared with the pin the server
/// operator prints with `turbo pin --cert <server_cert.pem>`.
///
/// `camouflage` selects the trust mode:
/// - `None` (or `mode = "none"`): a plain, unauthenticated fetch. This is all
///   a standard-TLS server needs.
/// - `mode = "turbo"` (or legacy `"mirage"`): the same HMAC session-id camouflage auth (and ALPN
///   list) as a real client is applied, using `camouflage.secret`, so the
///   Turbo dispatcher accepts the connection and returns *its* certificate
///   instead of proxying the fetch to `target_sni`. The SNI is
///   `camouflage.target_sni` (the server only authenticates that name). A
///   missing secret is refused: an unauthenticated fetch would return the
///   impersonated website's pin, not Turbo's.
///
/// Returns the pin and a human-readable certificate summary (sanitised,
/// length-capped subject plus the SHA-256 fingerprint of the DER
/// certificate). Neither contains secrets.
pub async fn fetch_server_pin(
    host: &str,
    port: u16,
    sni: Option<&str>,
    camouflage: Option<&CamouflageConfig>,
    timeout: Duration,
) -> Result<(String, String)> {
    fetch_server_pin_with_protect(host, port, sni, camouflage, timeout, None).await
}

/// [`fetch_server_pin`] with an optional outbound-socket protect hook.
///
/// Android passes its `VpnService.protect(fd)` hook here so the fetch's TCP
/// socket bypasses the VPN exactly like every other outbound socket. Desktop
/// callers pass `None` and keep the plain dial. The hook is applied before
/// `connect()`, and a hook that refuses the socket aborts the fetch (fail
/// closed) instead of dialing unprotected.
pub async fn fetch_server_pin_with_protect(
    host: &str,
    port: u16,
    sni: Option<&str>,
    camouflage: Option<&CamouflageConfig>,
    timeout: Duration,
    protect: Option<&ProtectHook>,
) -> Result<(String, String)> {
    // `[::1]` is only a display form: TCP connect and SNI both need the bare
    // host, and BoringSSL must never receive an IP literal as SNI.
    let host = crate::config::ServerEndpoint::strip_brackets(host);
    validate_fetch_name(host, "host")?;

    let turbo_mode = camouflage.is_some_and(CamouflageConfig::is_turbo);

    // In turbo mode the dispatcher only authenticates its own target SNI;
    // any other name (and an unauthenticated hello) is proxied upstream.
    let domain = if turbo_mode {
        camouflage
            .map(|c| c.target_sni.as_str())
            .filter(|name| !name.is_empty())
            .or(sni)
            .unwrap_or(host)
    } else {
        sni.filter(|name| !name.is_empty()).unwrap_or(host)
    };
    let domain = crate::config::ServerEndpoint::strip_brackets(domain);
    validate_fetch_name(domain, "SNI")?;

    let target = display_target(host, port);

    // Verification is disabled ONLY to read the leaf certificate.
    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|e| TurboError::system(format!("failed to create TLS client: {e}")))?;
    builder.set_verify(SslVerifyMode::NONE);

    // A turbo-mode fetch must look like the real client's hello: same ALPN
    // list and the same camouflage session-id auth.
    let camouflage_client = if turbo_mode {
        let camouflage = camouflage.expect("turbo_mode implies camouflage");
        if camouflage.secret.is_none() {
            return Err(TurboError::config_error(
                "camouflage.secret is required to fetch a pin from a turbo server: without it \
                 the server treats the fetch as an unauthenticated probe and proxies it to \
                 camouflage.target_sni, returning that site's pin instead of Turbo's \
                 (configure camouflage.secret, or use `turbo pin --cert` on the server)",
            ));
        }

        let alpn: Vec<u8> = TLS_ALPN_PROTOCOLS
            .iter()
            .flat_map(|protocol| {
                let mut wire = vec![protocol.len() as u8];
                wire.extend_from_slice(protocol);
                wire
            })
            .collect();
        builder
            .set_alpn_protos(&alpn)
            .map_err(|e| TurboError::system(format!("failed to set ALPN for pin fetch: {e}")))?;

        Some(camouflage_client_config(camouflage))
    } else {
        None
    };

    let connector = builder.build();
    let mut ssl_config = connector
        .configure()
        .map_err(|e| TurboError::system(format!("failed to configure TLS client: {e}")))?;
    ssl_config.set_verify_hostname(false);
    if domain.parse::<std::net::IpAddr>().is_ok() {
        // Never send an IP literal as SNI (RFC 6066 requires a DNS name).
        ssl_config.set_use_server_name_indication(false);
    }

    if let Some(client) = &camouflage_client {
        apply_session_auth(&mut ssl_config, client, domain)?;
    }

    // Connect only after the settings were validated: a turbo-mode fetch
    // without a secret is refused without opening a socket.
    let tcp = connect_fetch_socket(host, port, timeout, protect).await?;

    let tls = tokio::time::timeout(timeout, tokio_boring::connect(ssl_config, domain, tcp))
        .await
        .map_err(|_| {
            TurboError::connection_failed(format!("TLS handshake with {target} timed out"))
        })?
        .map_err(|e| {
            TurboError::connection_failed(format!("TLS handshake with {target} failed: {e}"))
        })?;

    let cert = tls.ssl().peer_certificate().ok_or_else(|| {
        TurboError::connection_failed(format!("{target} presented no certificate"))
    })?;
    let pin = spki_pin_from_x509(&cert)?;
    let summary = certificate_summary(&cert)?;

    // Close the connection without sending any application data.
    drop(tls);

    Ok((pin, summary))
}

/// Rejects empty, whitespace-bearing or control-bearing host/SNI names.
///
/// The value itself is never echoed: it can come from a config file or a CLI
/// argument and may contain terminal escapes or newlines.
fn validate_fetch_name(value: &str, field: &str) -> Result<()> {
    if value.trim().is_empty()
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(TurboError::config_error(format!(
            "pin fetch {field} must be non-empty and contain no whitespace or control characters"
        )));
    }
    Ok(())
}

/// Formats `host:port`, bracketing IPv6 literals.
fn display_target(host: &str, port: u16) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Opens the pin fetch's TCP socket, optionally through a protect hook.
///
/// Without a hook this is the historical `TcpStream::connect`. With one the
/// address is resolved first, then each candidate gets a fresh socket whose
/// descriptor is protected *before* `connect()`; a refused socket is skipped
/// and never dialed unprotected.
async fn connect_fetch_socket(
    host: &str,
    port: u16,
    timeout: Duration,
    protect: Option<&ProtectHook>,
) -> Result<TcpStream> {
    let target = display_target(host, port);

    let Some(hook) = protect else {
        // Unbound on purpose: a pre-session CLI pin fetch, not a tunnel dial.
        return tokio::time::timeout(timeout, TcpStream::connect((host, port)))
            .await
            .map_err(|_| {
                TurboError::connection_failed(format!("connection to {target} timed out"))
            })?
            .map_err(|e| {
                TurboError::connection_failed(format!("failed to connect to {target}: {e}"))
            });
    };

    // Protect hooks are an Android/unix mechanism. Refuse rather than dial
    // unprotected on a platform which cannot apply the hook.
    #[cfg(not(unix))]
    {
        let _ = hook;
        Err(TurboError::config_error(format!(
            "socket protect hooks are not supported on this platform (fetch to {target})"
        )))
    }

    #[cfg(unix)]
    {
        let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| TurboError::connection_failed(format!("resolving {target} timed out")))?
            .map_err(|e| {
                TurboError::connection_failed(format!("failed to resolve {target}: {e}"))
            })?;

        let mut last_error = None;
        for addr in addrs {
            let socket = if addr.is_ipv4() {
                tokio::net::TcpSocket::new_v4()
            } else {
                tokio::net::TcpSocket::new_v6()
            }
            .map_err(|e| {
                TurboError::connection_failed(format!(
                    "failed to create TCP socket for {addr}: {e}"
                ))
            })?;

            {
                use std::os::fd::AsRawFd;
                if !hook(socket.as_raw_fd()) {
                    last_error = Some(TurboError::connection_failed(format!(
                        "socket protect failed for {addr}"
                    )));
                    continue;
                }
            }

            match tokio::time::timeout(timeout, socket.connect(addr)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => {
                    last_error = Some(TurboError::connection_failed(format!(
                        "failed to connect to {addr}: {e}"
                    )))
                }
                Err(_) => {
                    last_error = Some(TurboError::connection_failed(format!(
                        "connection to {addr} timed out"
                    )))
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            TurboError::connection_failed(format!("no address available for {target}"))
        }))
    }
}

/// Builds the minimal client config needed by [`apply_session_auth`].
fn camouflage_client_config(camouflage: &CamouflageConfig) -> crate::config::ClientConfig {
    use crate::config::{AuthType, ClientAuthenticationConfig, LogConfig, ServerEndpoint};

    crate::config::ClientConfig {
        server: ServerEndpoint {
            host: String::new(),
            port: 0,
        },
        authentication: ClientAuthenticationConfig {
            auth_type: AuthType::UsersFile,
            username: String::new(),
            password: String::new(),
            trusted_certificate_paths: Vec::new(),
            trusted_certificates: Vec::new(),
        },
        transport: Default::default(),
        connection: Default::default(),
        obfuscation: Default::default(),
        network: Default::default(),
        camouflage: camouflage.clone(),
        log: LogConfig {
            level: "info".to_string(),
        },
        static_client_ip: None,
        static_client_ip_v6: None,
    }
}

/// Builds a short, secret-free description of a certificate: its sanitised
/// subject and the SHA-256 fingerprint of its DER encoding.
///
/// The subject is attacker-controlled (a MITM can put anything in it), so it
/// is rendered inside the trust dialog only after neutralising control,
/// newline and Unicode bidi/format characters and capping every entry and the
/// total length.
fn certificate_summary(cert: &X509Ref) -> Result<String> {
    let entries = cert
        .subject_name()
        .entries()
        .filter_map(|entry| {
            let value = entry.data().as_utf8().ok()?;
            let name = truncate_chars(&sanitize_untrusted(&entry.object().to_string()), 80);
            let value = truncate_chars(&sanitize_untrusted(&value), MAX_SUBJECT_ENTRY_CHARS);
            Some(format!("{name}={value}"))
        })
        .collect::<Vec<_>>()
        .join(", ");
    let subject = truncate_chars(&entries, MAX_SUBJECT_CHARS);

    let der = cert
        .to_der()
        .map_err(|e| TurboError::system(format!("failed to read certificate DER: {e}")))?;
    let fingerprint = Sha256::digest(&der);
    let fingerprint = fingerprint
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":");

    Ok(format!(
        "subject={subject}; sha256 fingerprint={fingerprint}"
    ))
}

/// Replaces control characters, line separators and Unicode bidi/format
/// controls with `?`, so attacker-controlled text cannot forge dialog lines,
/// emit terminal escapes or visually reorder the surrounding warning.
fn sanitize_untrusted(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if is_untrusted_format_char(ch) {
                '?'
            } else {
                ch
            }
        })
        .collect()
}

/// True for characters that can hide, reorder or reinterpret displayed text:
/// C0/C1 controls (ESC, CR, LF, TAB…), line/paragraph separators, and the
/// Unicode bidi/format controls commonly used for spoofing.
fn is_untrusted_format_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'            // soft hyphen
                | '\u{061C}'      // arabic letter mark
                | '\u{200B}'..='\u{200F}' // zero-width + bidi marks
                | '\u{2028}' | '\u{2029}' // line/paragraph separator
                | '\u{202A}'..='\u{202E}' // bidi embeddings/override
                | '\u{2060}'..='\u{2064}' // invisible operators
                | '\u{2066}'..='\u{206F}' // bidi isolates + directional marks
                | '\u{FEFF}'      // zero-width no-break space / BOM
        )
}

/// Truncates to at most `max` characters, appending `...` when shortened.
fn truncate_chars(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_string();
    }
    let mut out: String = value.chars().take(max).collect();
    out.push_str("...");
    out
}

/// Validates and decodes one configured pin into its raw digest.
///
/// The entry must be exactly `sha256/<44-character base64>` decoding to 32
/// bytes. The offending entry is never echoed in the error message (it could
/// be a secret pasted in by mistake); only the reason is reported.
pub fn parse_pin(pin: &str) -> Result<[u8; PIN_LEN]> {
    let Some(b64) = pin.strip_prefix(PIN_PREFIX) else {
        return Err(pin_error("it is missing the \"sha256/\" prefix"));
    };

    let bytes = b64.as_bytes();
    if bytes.len() != PIN_B64_LEN
        || bytes[PIN_B64_LEN - 1] != b'='
        || !bytes[..PIN_B64_LEN - 1].iter().all(|b| is_base64_byte(*b))
    {
        return Err(pin_error(
            "its base64 part must be 44 characters: 43 base64 digits followed by one '='",
        ));
    }

    let decoded = boring::base64::decode_block(b64)
        .map_err(|_| pin_error("its base64 part contains invalid characters"))?;

    let digest: [u8; PIN_LEN] = decoded
        .try_into()
        .map_err(|_| pin_error("its base64 part does not encode a 32-byte SHA-256 digest"))?;

    // Reject non-canonical base64 (non-zero unused trailing padding bits in the
    // 43rd character) so each SHA-256 digest has a unique string representation.
    if boring::base64::encode_block(&digest) != b64 {
        return Err(pin_error("its base64 part is not canonically encoded"));
    }

    Ok(digest)
}

/// Validates and decodes every configured pin.
pub fn parse_pins(pins: &[String]) -> Result<Vec<[u8; PIN_LEN]>> {
    pins.iter().map(|pin| parse_pin(pin)).collect()
}

/// Returns true iff the leaf digest equals one of the pins.
///
/// Every comparison runs in constant time without short-circuiting, so a MITM
/// cannot learn which pin matched or how close its key was to a configured pin.
pub fn matches_any_pin(digest: &[u8; PIN_LEN], pins: &[[u8; PIN_LEN]]) -> bool {
    let mut matched = subtle::Choice::from(0u8);
    for pin in pins {
        matched |= pin.ct_eq(digest);
    }
    bool::from(matched)
}

fn is_base64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
}

/// Builds a pin validation error. Never includes the entry itself.
fn pin_error(reason: &str) -> TurboError {
    TurboError::config_error(format!(
        "invalid camouflage.server_pins entry: {reason}; a pin looks like \
         \"sha256/<base64 of the SHA-256 of the server certificate's public key>\" \
         (generate one with `turbo pin --cert <server_cert.pem>`)"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_CERT_PEM: &[u8] = include_bytes!("../../../tests/fixtures/server_cert.pem");
    const TEST_CERT_KEY: &[u8] = include_bytes!("../../../tests/fixtures/server_key.pem");

    /// Pin of `turbo/tests/fixtures/server_cert.pem`, computed once with
    /// `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der |
    ///  openssl dgst -sha256 -binary | base64`.
    const TEST_CERT_PIN: &str = "sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=";

    // ─── Pin computation and parsing ────────────────────────────────────────

    #[test]
    fn spki_pin_from_pem_matches_openssl_reference() {
        let pin = spki_pin_from_pem(TEST_CERT_PEM).expect("test cert should parse");
        assert_eq!(pin, TEST_CERT_PIN);
    }

    #[test]
    fn parse_pin_roundtrips_the_computed_pin() {
        let digest = parse_pin(TEST_CERT_PIN).expect("reference pin must parse");
        let cert = boring::x509::X509::from_pem(TEST_CERT_PEM).unwrap();
        assert_eq!(digest, spki_digest(&cert).unwrap());
    }

    #[test]
    fn matches_any_pin_compares_including_multiple_pins() {
        let digest = parse_pin(TEST_CERT_PIN).unwrap();
        let wrong = parse_pin("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();

        assert!(matches_any_pin(&digest, &[wrong, wrong, digest, wrong]));
        assert!(!matches_any_pin(&digest, &[wrong]));
        assert!(!matches_any_pin(&digest, &[]));
    }

    #[test]
    fn parse_pin_rejects_malformed_entries_without_echoing_them() {
        // A secret-looking sentinel proves the error never echoes the entry.
        let sentinel = "super-secret-value-pasted-by-mistake-0123456";
        let bad = [
            "",
            "sha256/",
            "XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=",
            "sha512/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=",
            // Missing the trailing '='.
            "sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA",
            // One character too long.
            "sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA==",
            // '=' in the middle of the base64 part.
            "sha256/X=vYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=",
            // Characters outside the standard alphabet.
            "sha256/X?vYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXG-=",
            // A base64 part that is too short (decodes to fewer than 32
            // bytes even with its '=' padding).
            "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            // Whitespace is not part of the canonical form.
            "sha256/ mvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=",
            sentinel,
        ];

        for entry in bad {
            let err = parse_pin(entry)
                .expect_err("malformed pin entry must be rejected")
                .to_string();
            assert!(
                err.contains("camouflage.server_pins"),
                "error must name the field: {err}"
            );
            assert!(
                err.contains("turbo pin --cert"),
                "error must explain how to get a pin: {err}"
            );
            // Every entry is rejected without its value ever appearing in
            // the message. ("" is trivially contained in any string, and
            // the fixed template itself mentions the "sha256/" prefix, so
            // those two are excluded from the echo check.)
            if !entry.is_empty() && entry != "sha256/" {
                assert!(
                    !err.contains(entry),
                    "error must not echo the rejected entry"
                );
            }
        }
        // The security property that matters: a secret-looking value pasted
        // into the pins field is never echoed back.
        assert!(!parse_pin(sentinel)
            .expect_err("sentinel must be rejected")
            .to_string()
            .contains(sentinel));
    }

    #[test]
    fn spki_pin_from_pem_rejects_non_certificate_pem() {
        let err = spki_pin_from_pem(TEST_CERT_KEY).expect_err("a key is not a certificate");
        assert!(err.to_string().contains("certificate"));
    }

    // ─── Loopback TLS handshake: pin decides, MITM keys fail ────────────────

    use crate::config::{
        AuthType, CamouflageConfig, ClientAuthenticationConfig, ClientConfig, LogConfig,
        ServerEndpoint, TransportConfig,
    };
    use boring::asn1::{Asn1Integer, Asn1Time};
    use boring::bn::BigNum;
    use boring::ec::{EcGroup, EcKey};
    use boring::hash::MessageDigest;
    use boring::nid::Nid;
    use boring::pkey::{PKey, Private};
    use boring::ssl::{SslAcceptor, SslMethod};
    use boring::x509::{X509Builder, X509NameBuilder, X509};
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    const TARGET_SNI: &str = "www.microsoft.com";
    const TEST_SECRET: &str = "pin-loopback-secret-0123456789abcdef";
    /// A well-formed pin whose digest matches nothing.
    const UNRELATED_PIN: &str = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn test_client_config(pins: Vec<String>, insecure: bool) -> ClientConfig {
        ClientConfig {
            server: ServerEndpoint {
                host: "127.0.0.1".to_string(),
                port: 0,
            },
            authentication: ClientAuthenticationConfig {
                auth_type: AuthType::UsersFile,
                username: "test".to_string(),
                password: "test".to_string(),
                trusted_certificate_paths: Vec::new(),
                trusted_certificates: Vec::new(),
            },
            transport: TransportConfig {
                insecure,
                ..Default::default()
            },
            connection: Default::default(),
            obfuscation: Default::default(),
            network: Default::default(),
            camouflage: CamouflageConfig {
                mode: "turbo".to_string(),
                target_sni: TARGET_SNI.to_string(),
                short_ids: Vec::new(),
                secret: Some(TEST_SECRET.to_string()),
                jls_password: None,
                jls_iv: None,
                inner_key: None,
                server_pins: pins,
            },
            log: LogConfig {
                level: "info".to_string(),
            },
            static_client_ip: None,
            static_client_ip_v6: None,
        }
    }

    /// Generates a key and self-signed certificate unrelated to the pinned
    /// one: what a man-in-the-middle would present.
    fn generate_unrelated_cert() -> (X509, PKey<Private>) {
        generate_cert_with_cn("unrelated.example.com")
    }

    /// Generates a self-signed certificate with the given common name.
    fn generate_cert_with_cn(cn: &str) -> (X509, PKey<Private>) {
        generate_cert_with_subject(&[("CN", cn.to_string())])
    }

    /// Generates a self-signed certificate with the given subject entries.
    fn generate_cert_with_subject(entries: &[(&str, String)]) -> (X509, PKey<Private>) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec_key).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        for (field, value) in entries {
            name.append_entry_by_text(field, value).unwrap();
        }
        let name = name.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let serial = BigNum::from_u32(0x5EED_CAFE).unwrap();
        let serial = Asn1Integer::from_bn(&serial).unwrap();
        builder.set_serial_number(serial.as_ref()).unwrap();
        let not_before = Asn1Time::days_from_now(0).unwrap();
        builder.set_not_before(not_before.as_ref()).unwrap();
        let not_after = Asn1Time::days_from_now(365).unwrap();
        builder.set_not_after(not_after.as_ref()).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        (builder.build(), pkey)
    }

    /// Runs a one-connection TLS server presenting `cert`. When the handshake
    /// succeeds it must also receive the "ping" the client sends.
    async fn spawn_tls_acceptor(
        cert: X509,
        pkey: PKey<Private>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            let mut builder =
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
            builder.set_certificate(&cert).unwrap();
            builder.set_private_key(&pkey).unwrap();
            let acceptor = builder.build();

            let (stream, _) = listener.accept().await.unwrap();
            // A client that rejects our certificate aborts the handshake;
            // that is the expected outcome in the failure tests.
            if let Ok(mut tls) = tokio_boring::accept(&acceptor, stream).await {
                let mut ping = [0u8; 4];
                tls.read_exact(&mut ping).await.unwrap();
                assert_eq!(&ping, b"ping");
            }
        });

        (addr, handle)
    }

    /// The production client path: build_connector + camouflage::configure.
    async fn client_connect(
        config: &ClientConfig,
        addr: SocketAddr,
    ) -> crate::Result<tokio_boring::SslStream<TcpStream>> {
        let tcp = TcpStream::connect(addr).await?;
        let mut builder = crate::protocol::tcp::build_connector(config)?;
        let sni = crate::protocol::camouflage::configure(&mut builder, config)?;
        let connector = builder.build();
        let mut ssl_config = connector.configure()?;
        // Hostname verification stays disabled: the SNI is the impersonated
        // site, and the pin is the real check.
        ssl_config.set_verify_hostname(false);
        tokio_boring::connect(ssl_config, &sni, tcp)
            .await
            .map_err(|e| TurboError::system(format!("TLS handshake failed: {e}")))
    }

    #[tokio::test]
    async fn fetch_server_pin_reads_the_leaf_certificate_without_sending_data() {
        let cert = X509::from_pem(TEST_CERT_PEM).unwrap();
        let pkey = PKey::private_key_from_pem(TEST_CERT_KEY).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut builder =
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
            builder.set_certificate(&cert).unwrap();
            builder.set_private_key(&pkey).unwrap();
            let acceptor = builder.build();

            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = tokio_boring::accept(&acceptor, stream).await.unwrap();

            // The pin fetch must not send any application data (and no
            // camouflage session id, which is part of the TLS handshake
            // only when explicitly configured).
            let mut buf = [0u8; 16];
            match tls.read(&mut buf).await {
                Ok(0) => {}
                Ok(n) => panic!("fetch_server_pin sent {n} application byte(s)"),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
                Err(e) => panic!("unexpected read error: {e}"),
            }
        });

        let (pin, summary) = fetch_server_pin(
            "127.0.0.1",
            addr.port(),
            Some("localhost"),
            None,
            Duration::from_secs(5),
        )
        .await
        .expect("fetching the pin from the loopback TLS server must succeed");

        assert_eq!(pin, TEST_CERT_PIN);
        assert!(summary.contains("localhost"), "summary: {summary}");
        assert!(
            summary.contains("sha256 fingerprint="),
            "summary: {summary}"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn fetch_server_pin_uses_the_protect_hook_for_its_dial() {
        use std::sync::atomic::{AtomicI32, Ordering};
        use std::sync::Arc;

        let cert = X509::from_pem(TEST_CERT_PEM).unwrap();
        let pkey = PKey::private_key_from_pem(TEST_CERT_KEY).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut builder =
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
            builder.set_certificate(&cert).unwrap();
            builder.set_private_key(&pkey).unwrap();
            let acceptor = builder.build();
            let (stream, _) = listener.accept().await.unwrap();
            let _ = tokio_boring::accept(&acceptor, stream).await;
        });

        let seen_fd = Arc::new(AtomicI32::new(-1));
        let seen_hook = seen_fd.clone();
        let hook: ProtectHook = Arc::new(move |fd| {
            seen_hook.store(fd, Ordering::SeqCst);
            true
        });

        let (pin, _) = fetch_server_pin_with_protect(
            "127.0.0.1",
            addr.port(),
            Some("localhost"),
            None,
            Duration::from_secs(5),
            Some(&hook),
        )
        .await
        .expect("fetch through a protecting hook must succeed");

        assert_eq!(pin, TEST_CERT_PIN);
        assert!(
            seen_fd.load(Ordering::SeqCst) >= 0,
            "the hook must see the dialed socket fd"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn fetch_server_pin_refuses_a_socket_the_hook_rejects() {
        use std::sync::Arc;

        // Fail closed: a refusing hook aborts the dial before connecting.
        let hook: ProtectHook = Arc::new(|_fd| false);
        let err = fetch_server_pin_with_protect(
            "127.0.0.1",
            1,
            None,
            None,
            Duration::from_secs(1),
            Some(&hook),
        )
        .await
        .expect_err("an unprotected socket must not be dialed");
        assert!(err.to_string().contains("protect"), "{err}");
    }

    #[tokio::test]
    async fn fetch_server_pin_accepts_a_bracketed_ipv6_host() {
        // `[::1]` must be stripped before connect and must never reach
        // BoringSSL as an SNI literal.
        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
            eprintln!("skipping: IPv6 loopback is unavailable");
            return;
        };
        let addr = listener.local_addr().unwrap();

        let cert = X509::from_pem(TEST_CERT_PEM).unwrap();
        let pkey = PKey::private_key_from_pem(TEST_CERT_KEY).unwrap();
        let server = tokio::spawn(async move {
            let mut builder =
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
            builder.set_certificate(&cert).unwrap();
            builder.set_private_key(&pkey).unwrap();
            let acceptor = builder.build();
            let (stream, _) = listener.accept().await.unwrap();
            let _ = tokio_boring::accept(&acceptor, stream).await;
        });

        let (pin, _) = fetch_server_pin("[::1]", addr.port(), None, None, Duration::from_secs(5))
            .await
            .expect("a bracketed IPv6 host must be accepted");
        assert_eq!(pin, TEST_CERT_PIN);
        server.await.unwrap();
    }

    #[test]
    fn certificate_summary_sanitizes_and_caps_hostile_subjects() {
        // Newlines, ESC (terminal clear), bidi/format controls and a subject
        // far longer than the caps: all attacker-controlled. X.509 limits one
        // name entry to 64 bytes, so the total length is driven by many
        // entries.
        let hostile = format!(
            "evil\n\r\t\u{1b}[2J\u{202e}\u{2066}\u{feff}{}",
            "A".repeat(40)
        );
        let mut entries: Vec<(&str, String)> = vec![("CN", hostile)];
        for _ in 0..12 {
            entries.push(("OU", "B".repeat(60)));
        }
        let (cert, _) = generate_cert_with_subject(&entries);

        let summary = certificate_summary(&cert).unwrap();

        for bad in [
            '\n', '\r', '\t', '\u{1b}', '\u{202e}', '\u{2066}', '\u{feff}',
        ] {
            assert!(
                !summary.contains(bad),
                "{bad:?} survived sanitising: {summary}"
            );
        }
        assert!(
            summary.contains("..."),
            "long subject must be truncated: {summary}"
        );
        assert!(summary.contains("sha256 fingerprint="), "{summary}");
        // 512 subject chars + "..." + the fixed fingerprint suffix.
        assert!(
            summary.chars().count() < 700,
            "summary is not capped: {} chars",
            summary.chars().count()
        );
    }

    #[tokio::test]
    async fn fetch_in_turbo_mode_without_a_secret_is_refused_before_connecting() {
        let mut camouflage = CamouflageConfig::default();
        camouflage.mode = "turbo".to_string();
        camouflage.target_sni = "localhost".to_string();
        camouflage.secret = None;

        // Port 1 would fail to connect; the refusal must come first.
        let err = fetch_server_pin(
            "127.0.0.1",
            1,
            None,
            Some(&camouflage),
            Duration::from_secs(1),
        )
        .await
        .expect_err("turbo mode without a secret must be refused");

        let message = err.to_string();
        assert!(message.contains("camouflage.secret"), "{message}");
        assert!(message.contains("target_sni"), "{message}");
    }

    /// Minimal interface for running a real server in a unit test: the pin
    /// fetch only needs the TLS front door, so no packets are exchanged.
    struct TestInterface;

    impl crate::network::interface::InterfaceIO for TestInterface {
        fn create_interface(
            _interface_address: ipnet::IpNet,
            _interface_address_v6: Option<ipnet::IpNet>,
            _mtu: u16,
            _tunnel_gateway: Option<std::net::IpAddr>,
            _tunnel_gateway_v6: Option<std::net::IpAddr>,
            _interface_name: Option<&str>,
            _routes: Option<&[ipnet::IpNet]>,
            _dns_servers: Option<&[std::net::IpAddr]>,
        ) -> crate::Result<Self> {
            Ok(Self)
        }

        fn configure_routes(
            &self,
            _routes: &[ipnet::IpNet],
            _gateway_v4: Option<std::net::IpAddr>,
            _gateway_v6: Option<std::net::IpAddr>,
        ) -> crate::Result<()> {
            Ok(())
        }

        fn configure_dns(&self, _dns_servers: &[std::net::IpAddr]) -> crate::Result<()> {
            Ok(())
        }

        fn cleanup_routes(&self, _routes: &[ipnet::IpNet]) -> crate::Result<()> {
            Ok(())
        }

        fn cleanup_dns(&self, _dns_servers: &[std::net::IpAddr]) -> crate::Result<()> {
            Ok(())
        }

        fn down(&self) -> crate::Result<()> {
            Ok(())
        }

        fn mtu(&self) -> u16 {
            1280
        }

        fn name(&self) -> Option<String> {
            Some("test".to_string())
        }

        async fn read_packet(&self) -> crate::Result<crate::network::packet::Packet> {
            std::future::pending().await
        }

        async fn write_packet(&self, _packet: crate::network::packet::Packet) -> crate::Result<()> {
            Ok(())
        }
    }

    /// End-to-end: an authenticated fetch reaches the real Turbo endpoint and
    /// returns the Turbo certificate pin; a session-less fetch is proxied to
    /// the impersonated target (a different certificate) instead.
    #[tokio::test]
    async fn fetch_server_pin_authenticates_to_a_real_turbo_server() {
        use crate::config::{FromPath, ServerConfig};
        use crate::server::TurboServer;

        let dir = std::env::temp_dir().join(format!(
            "turbo-pin-fetch-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("server_cert.pem");
        let key_path = dir.join("server_key.pem");
        let users_path = dir.join("users");
        std::fs::write(&cert_path, TEST_CERT_PEM).unwrap();
        std::fs::write(&key_path, TEST_CERT_KEY).unwrap();
        std::fs::write(&users_path, "").unwrap();

        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };

        let toml = format!(
            r#"
name = "test"
certificate_file = {cert_path:?}
certificate_key_file = {key_path:?}
bind_address = "127.0.0.1"
bind_port = {port}
tunnel_network = "10.11.12.1/24"

[authentication]
users_file = {users_path:?}

[camouflage]
mode = "turbo"
target_sni = "localhost"
secret = "{TEST_SECRET}"

[log]
level = "info"
"#
        );
        let config_path = dir.join("server.toml");
        std::fs::write(&config_path, toml).unwrap();
        let server_config = ServerConfig::from_path(&config_path, "TURBO_").unwrap();
        let server = TurboServer::new(server_config).unwrap();
        let server_task = tokio::spawn(async move { server.run::<TestInterface>().await });

        // Wait for the server listener.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            match TcpStream::connect(("127.0.0.1", port)).await {
                Ok(_) => break,
                Err(e) => {
                    if tokio::time::Instant::now() >= deadline {
                        panic!("server never listened on 127.0.0.1:{port}: {e}");
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }

        // The impersonated target sits on the fixed upstream port (443).
        // Best effort: if it cannot be bound, the session-less control simply
        // fails instead of returning a different pin.
        let target_task = match tokio::net::TcpListener::bind("127.0.0.1:443").await {
            Ok(listener) => {
                let (cert, pkey) = generate_unrelated_cert();
                let mut builder =
                    SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
                builder.set_certificate(&cert).unwrap();
                builder.set_private_key(&pkey).unwrap();
                let acceptor = std::sync::Arc::new(builder.build());
                Some(tokio::spawn(async move {
                    loop {
                        let Ok((stream, _)) = listener.accept().await else {
                            break;
                        };
                        let acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            if let Ok(mut tls) = tokio_boring::accept(&acceptor, stream).await {
                                let mut buf = [0u8; 1];
                                let _ = tls.read(&mut buf).await;
                            }
                        });
                    }
                }))
            }
            Err(e) => {
                eprintln!(
                    "note: could not bind 127.0.0.1:443, skipping the proxy-target control: {e}"
                );
                None
            }
        };

        let mut camouflage = CamouflageConfig::default();
        camouflage.mode = "turbo".to_string();
        camouflage.target_sni = "localhost".to_string();
        camouflage.secret = Some(TEST_SECRET.to_string());

        let (pin, summary) = fetch_server_pin(
            "127.0.0.1",
            port,
            Some("localhost"),
            Some(&camouflage),
            Duration::from_secs(10),
        )
        .await
        .expect("the authenticated fetch must reach the Turbo endpoint");

        assert_eq!(pin, TEST_CERT_PIN, "must be the Turbo server certificate");
        assert!(summary.contains("localhost"), "summary: {summary}");

        // Without session auth the dispatcher proxies the fetch to
        // target_sni, so it can never return the Turbo pin.
        let plain = fetch_server_pin(
            "127.0.0.1",
            port,
            Some("localhost"),
            None,
            Duration::from_secs(10),
        )
        .await;
        match plain {
            Ok((plain_pin, _)) => assert_ne!(plain_pin, TEST_CERT_PIN),
            Err(e) => eprintln!("session-less fetch failed as expected: {e}"),
        }

        server_task.abort();
        let _ = server_task.await;
        if let Some(target) = target_task {
            target.abort();
            let _ = target.await;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn loopback_handshake_succeeds_with_correct_pin() {
        let cert = X509::from_pem(TEST_CERT_PEM).unwrap();
        let pkey = PKey::private_key_from_pem(TEST_CERT_KEY).unwrap();
        let (addr, server) = spawn_tls_acceptor(cert, pkey).await;

        let config = test_client_config(vec![spki_pin_from_pem(TEST_CERT_PEM).unwrap()], false);
        let mut tls = client_connect(&config, addr)
            .await
            .expect("handshake with the correct pin must succeed");
        tls.write_all(b"ping").await.unwrap();
        tls.flush().await.unwrap();
        drop(tls);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn loopback_handshake_fails_with_wrong_pin() {
        let cert = X509::from_pem(TEST_CERT_PEM).unwrap();
        let pkey = PKey::private_key_from_pem(TEST_CERT_KEY).unwrap();
        let (addr, server) = spawn_tls_acceptor(cert, pkey).await;

        let config = test_client_config(vec![UNRELATED_PIN.to_string()], false);
        let err = client_connect(&config, addr)
            .await
            .expect_err("handshake with a wrong pin must fail");
        assert!(
            !err.to_string().is_empty(),
            "the handshake failure must be reported"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn loopback_handshake_fails_with_unrelated_certificate() {
        // The MITM presents its own freshly generated self-signed
        // certificate; the client pins the real server's key and must reject.
        let (cert, pkey) = generate_unrelated_cert();
        let (addr, server) = spawn_tls_acceptor(cert, pkey).await;

        let config = test_client_config(vec![spki_pin_from_pem(TEST_CERT_PEM).unwrap()], false);
        client_connect(&config, addr)
            .await
            .expect_err("handshake with an unpinned certificate must fail");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn loopback_insecure_mode_keeps_no_verification_behaviour() {
        // transport.insecure = true keeps today's behaviour: no pins
        // configured, and even a completely unrelated certificate is
        // accepted. The loud warning lives in the connection log.
        let (cert, pkey) = generate_unrelated_cert();
        let (addr, server) = spawn_tls_acceptor(cert, pkey).await;

        let config = test_client_config(Vec::new(), true);
        let mut tls = client_connect(&config, addr)
            .await
            .expect("insecure mode must not verify certificates");
        tls.write_all(b"ping").await.unwrap();
        tls.flush().await.unwrap();
        drop(tls);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn loopback_handshake_accepts_any_of_the_configured_pins() {
        // Key rotation: the old and new server keys are both pinned, and the
        // new (unrelated to the test PEM) key is accepted.
        let (cert, pkey) = generate_unrelated_cert();
        let new_pin = spki_pin_from_x509(&cert).unwrap();
        let (addr, server) = spawn_tls_acceptor(cert, pkey).await;

        let config = test_client_config(vec![UNRELATED_PIN.to_string(), new_pin], false);
        let mut tls = client_connect(&config, addr)
            .await
            .expect("any one matching pin must accept the handshake");
        tls.write_all(b"ping").await.unwrap();
        tls.flush().await.unwrap();
        drop(tls);
        server.await.unwrap();
    }
}

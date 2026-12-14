//! Server certificate public-key pinning for mirage camouflage mode.
//!
//! In camouflage (mirage) mode the client sends the impersonated site's SNI
//! while the Mirage server presents its *own* certificate, so ordinary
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
//! Server operators print a pin with `mirage pin --cert <server_cert.pem>`
//! and copy it into the client's `camouflage.server_pins`.
//!
//! Digest comparisons are constant time ([`subtle`]), and error messages
//! never echo pin entries: a misconfigured entry could be any text (including
//! a secret pasted in by mistake), so only the *reason* is reported.

use crate::error::{MirageError, Result};
use boring::x509::X509Ref;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Prefix of a pin string (HPKP style).
pub const PIN_PREFIX: &str = "sha256/";
/// Length in bytes of a pin digest (SHA-256 output).
pub const PIN_LEN: usize = 32;
/// Length of the base64 part of a pin: 43 base64 digits plus one `=`.
const PIN_B64_LEN: usize = 44;

/// Computes the pin string of the leaf certificate inside a PEM certificate.
///
/// This is the helper behind `mirage pin --cert <path.pem>`; server
/// operators run it on their `server_cert.pem` and hand the printed pin to
/// clients.
pub fn spki_pin_from_pem(pem: &[u8]) -> Result<String> {
    let cert = boring::x509::X509::from_pem(pem).map_err(|e| {
        MirageError::config_error(format!(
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
        .map_err(|e| MirageError::system(format!("failed to read certificate public key: {e}")))?;
    let digest = Sha256::digest(&spki_der);
    let mut out = [0u8; PIN_LEN];
    out.copy_from_slice(digest.as_slice());
    Ok(out)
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

    decoded
        .try_into()
        .map_err(|_| pin_error("its base64 part does not encode a 32-byte SHA-256 digest"))
}

/// Validates and decodes every configured pin.
pub fn parse_pins(pins: &[String]) -> Result<Vec<[u8; PIN_LEN]>> {
    pins.iter().map(|pin| parse_pin(pin)).collect()
}

/// Returns true iff the leaf digest equals one of the pins.
///
/// Every comparison runs in constant time, so a MITM cannot learn how close
/// its (wrong) key was to a configured pin.
pub fn matches_any_pin(digest: &[u8; PIN_LEN], pins: &[[u8; PIN_LEN]]) -> bool {
    pins.iter().any(|pin| bool::from(pin.ct_eq(digest)))
}

fn is_base64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
}

/// Builds a pin validation error. Never includes the entry itself.
fn pin_error(reason: &str) -> MirageError {
    MirageError::config_error(format!(
        "invalid camouflage.server_pins entry: {reason}; a pin looks like \
         \"sha256/<base64 of the SHA-256 of the server certificate's public key>\" \
         (generate one with `mirage pin --cert <server_cert.pem>`)"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_CERT_PEM: &[u8] =
        include_bytes!("../../../../mirage-tests/tests/static/server_cert.pem");
    const TEST_CERT_KEY: &[u8] =
        include_bytes!("../../../../mirage-tests/tests/static/server_key.pem");

    /// Pin of `mirage-tests/tests/static/server_cert.pem`, computed once with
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
                err.contains("mirage pin --cert"),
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
                mode: "mirage".to_string(),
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
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec_key).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "unrelated.example.com")
            .unwrap();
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
            .map_err(|e| MirageError::system(format!("TLS handshake failed: {e}")))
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

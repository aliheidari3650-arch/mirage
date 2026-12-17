//! One-shot configuration helpers for the Apple app UI.
//!
//! These exports are independent of any tunnel instance: they parse a TOML
//! configuration string, validate it, fetch a server certificate pin, or
//! insert a pin while preserving comments. They never claim the process-wide
//! Apple tunnel slots (see [`crate::interface::try_acquire_apple_instance`]),
//! so they are safe to call while a tunnel is running in this process —
//! and on iOS/macOS the tunnel runs in a separate extension process anyway.
//!
//! - [`turbo_validate_config`] — parse + `ClientConfig::validate`; the
//!   error text never contains secret values.
//! - [`turbo_fetch_server_pin`] — reads host/port/SNI/camouflage from the
//!   config and calls `turbo::protocol::camouflage::pin::fetch_server_pin`
//!   on a short-lived Tokio runtime. It never touches a running tunnel.
//! - [`turbo_insert_pin`] — comment-preserving insertion into
//!   `camouflage.server_pins` (see [`crate::toml_pins`]), validated with
//!   turbo's `parse_pin` and re-validated as a whole config.
//!
//! All output buffers are NUL-terminated on success. A buffer that is too
//! small for its result is an error — results are never truncated.

use std::ffi::{c_char, CStr};
use std::time::Duration;

use crate::types::TurboError;

use crate::parse_config_from_toml;

/// Default fetch timeout when the caller passes `timeout_ms = 0`.
const DEFAULT_FETCH_TIMEOUT_MS: u32 = 10_000;

/// Bytes a pin string always needs, including the NUL terminator:
/// `"sha256/"` (7) + 43 base64 digits + one `=` (44) + NUL.
const PIN_BUFFER_MIN: usize = 7 + 44 + 1;

/// Error code: a required pointer argument was NULL.
const ERR_NULL: i32 = 1;
/// Error code: an input string was not valid UTF-8.
const ERR_UTF8: i32 = 2;
/// Error code: the configuration is invalid.
const ERR_CONFIG: i32 = 3;
/// Error code: the operation failed (runtime, network, TLS).
const ERR_OPERATION: i32 = 4;
/// Error code: an output buffer is too small.
const ERR_BUFFER: i32 = 5;

// ═══════════════════════════════════════════════════════════════════════════════
//  Validation
// ═══════════════════════════════════════════════════════════════════════════════

/// Validates a TOML client configuration without creating a tunnel instance.
///
/// Parses the string and runs `ClientConfig::validate()`, exactly like
/// `turbo_create()` would. Returns `true` when the configuration loads and
/// validates; on failure returns `false` and fills `err` with the reason.
///
/// The error text is safe to show in the UI and to log: it is rendered by
/// turbo's `user_safe_config_error` from structured error data only and
/// never contains TOML source text or secret values (a secret pasted into
/// any field, in any TOML shape, is never echoed back).
///
/// # Safety
/// - `toml` must be a valid null-terminated UTF-8 string, or `NULL`.
/// - `err` may be `NULL` (the error is then dropped).
#[no_mangle]
pub unsafe extern "C" fn turbo_validate_config(toml: *const c_char, err: *mut TurboError) -> bool {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(toml_str) = input_string(toml, err, ERR_NULL, "config_toml") else {
            return false;
        };

        // parse_config_from_toml renders both its parse and its validation
        // errors through `user_safe_config_error`.
        match parse_config_from_toml(toml_str) {
            Ok(_) => succeed(err),
            Err(e) => fail(err, ERR_CONFIG, &e),
        }
    })) {
        Ok(result) => result,
        Err(_) => fail(
            err,
            ERR_OPERATION,
            "internal panic in turbo_validate_config",
        ),
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Server pin fetch
// ═══════════════════════════════════════════════════════════════════════════════

/// Fetches the server's public-key pin over TLS, without a tunnel instance.
///
/// Reads `server.host`/`server.port`, the SNI and the camouflage settings
/// from the configuration and performs the same pin fetch as
/// `turbo pin --fetch host:port`: it opens a TLS connection to the server,
/// reads the leaf certificate, and returns its SPKI SHA-256 pin plus a
/// sanitised certificate summary. No Turbo application data is sent and no
/// tunnel state is touched — the fetch runs on its own short-lived Tokio
/// runtime and can be used while a tunnel is running.
///
/// The configuration is parsed but NOT validated: a turbo-mode config
/// without pins is exactly the one that needs this feature. In turbo mode
/// `camouflage.secret` must be set (the fetch authenticates like a real
/// client); a secret-less fetch is refused before any connection is opened.
///
/// - `timeout_ms`: connect + handshake timeout; `0` selects a 10 s default.
/// - `out_pin`: receives the pin (`sha256/<base64>`, always 51 chars);
///   provide at least 52 bytes.
/// - `out_summary`: receives the sanitised subject + SHA-256 fingerprint of
///   the certificate (attacker-controlled text, already sanitised and
///   length-capped by the library); provide at least 4096 bytes.
///
/// The returned pin is trust-on-first-use: compare it with the pin the
/// server operator prints via `turbo pin --cert <server_cert.pem>` before
/// trusting it. Buffers are NUL-terminated on success; a too-small buffer is
/// an error (the pin is never truncated).
///
/// # Safety
/// - `toml` must be a valid null-terminated UTF-8 string, or `NULL`.
/// - `out_pin` must point to `pin_len` writable bytes; `pin_len` must be at
///   least 52.
/// - `out_summary` must point to `summary_len` writable bytes.
/// - `err` may be `NULL`.
/// - This call blocks for up to `timeout_ms`; call it off the main thread.
#[no_mangle]
pub unsafe extern "C" fn turbo_fetch_server_pin(
    toml: *const c_char,
    timeout_ms: u32,
    out_pin: *mut c_char,
    pin_len: usize,
    out_summary: *mut c_char,
    summary_len: usize,
    err: *mut TurboError,
) -> bool {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(toml_str) = input_string(toml, err, ERR_NULL, "config_toml") else {
            return false;
        };
        if out_pin.is_null() {
            return fail(err, ERR_NULL, "out_pin is NULL");
        }
        if pin_len < PIN_BUFFER_MIN {
            return fail(
                err,
                ERR_BUFFER,
                &format!(
                    "out_pin buffer too small: a pin string needs {PIN_BUFFER_MIN} bytes \
                     including the NUL terminator, got {pin_len}"
                ),
            );
        }
        if out_summary.is_null() {
            return fail(err, ERR_NULL, "out_summary is NULL");
        }
        if summary_len == 0 {
            return fail(err, ERR_BUFFER, "out_summary buffer too small: got 0 bytes");
        }

        // Parse only (no validate): a config without pins is exactly the one
        // that needs this feature. Mirrors the desktop GUI's fetch handler.
        // parse_toml_only renders parse errors via `user_safe_config_error`.
        let config = match parse_toml_only(toml_str) {
            Ok(config) => config,
            Err(e) => return fail(err, ERR_CONFIG, &e),
        };

        // Bare host for the fetch (turbo's fetch strips brackets itself, but
        // SNI resolution mirrors the GUI: turbo mode authenticates the target
        // SNI; plain mode follows the connection SNI, then the host).
        let host = config.server.bare_host().to_string();
        let port = config.server.port;
        let sni = if config.camouflage.is_turbo() {
            Some(config.camouflage.target_sni.clone())
        } else {
            config.transport.sni.clone()
        };
        // Carries mode, secret and target_sni: in turbo mode the fetch must
        // authenticate exactly like a real client.
        let camouflage = config.camouflage.clone();

        let timeout_ms = if timeout_ms == 0 {
            DEFAULT_FETCH_TIMEOUT_MS
        } else {
            timeout_ms
        };

        // Short-lived single-threaded runtime: the fetch is one TCP + TLS
        // handshake, and this must work inside the memory-tight iOS app.
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(e) => {
                return fail(
                    err,
                    ERR_OPERATION,
                    &format!("failed to create a runtime: {e}"),
                )
            }
        };

        let result = runtime.block_on(turbo::protocol::camouflage::pin::fetch_server_pin(
            &host,
            port,
            sni.as_deref(),
            Some(&camouflage),
            Duration::from_millis(timeout_ms as u64),
        ));

        // The library sanitises its errors itself: fetch errors name the target
        // (host:port), never a secret value and never the fetched pin.
        let (pin, summary) = match result {
            Ok((pin, summary)) => (pin, summary),
            Err(e) => return fail(err, ERR_OPERATION, &e.to_string()),
        };

        if let Err(e) = copy_string_exact(&pin, out_pin, pin_len, "out_pin") {
            return fail(err, ERR_BUFFER, &e);
        }
        if let Err(e) = copy_string_exact(&summary, out_summary, summary_len, "out_summary") {
            return fail(err, ERR_BUFFER, &e);
        }

        succeed(err)
    })) {
        Ok(result) => result,
        Err(_) => fail(
            err,
            ERR_OPERATION,
            "internal panic in turbo_fetch_server_pin",
        ),
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Server pin insertion
// ═══════════════════════════════════════════════════════════════════════════════

/// Inserts a pin into `camouflage.server_pins`, preserving comments.
///
/// The pin is validated with turbo's `parse_pin` (a malformed pin is
/// rejected without its value ever appearing in the error). The insertion
/// edits the TOML with a comment/formatting-preserving parser, and the
/// result is re-parsed and re-validated as a whole configuration, so an
/// edit that would leave the config unusable fails instead.
///
/// `out_toml` receives the edited configuration (NUL-terminated). The
/// buffer is never truncated: if the result does not fit, the call fails
/// with an error naming the required size and nothing is written. The
/// caller needs roughly the input size plus 80 bytes; allocating the input
/// size plus 256 is always sufficient.
///
/// # Safety
/// - `toml` and `pin` must be valid null-terminated UTF-8 strings, or `NULL`.
/// - `out_toml` must point to `out_len` writable bytes.
/// - `err` may be `NULL`.
#[no_mangle]
pub unsafe extern "C" fn turbo_insert_pin(
    toml: *const c_char,
    pin: *const c_char,
    out_toml: *mut c_char,
    out_len: usize,
    err: *mut TurboError,
) -> bool {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(toml_str) = input_string(toml, err, ERR_NULL, "config_toml") else {
            return false;
        };
        let Some(pin_str) = input_string(pin, err, ERR_NULL, "pin") else {
            return false;
        };
        if out_toml.is_null() {
            return fail(err, ERR_NULL, "out_toml is NULL");
        }
        if out_len == 0 {
            return fail(err, ERR_BUFFER, "out_toml buffer too small: got 0 bytes");
        }

        // parse_pin + comment-preserving toml_edit insertion. A duplicate pin
        // leaves the document unchanged (the call still succeeds). Both the pin
        // errors (turbo's parse_pin) and the TOML parse errors (rendered from
        // toml_edit's message + span, never the echoed line) are source-free.
        let updated = match crate::toml_pins::insert_server_pin(toml_str, pin_str) {
            Ok(updated) => updated,
            Err(e) => return fail(err, ERR_CONFIG, &e),
        };

        // Re-validate the result exactly like turbo_create() would, so an edit
        // that leaves the config unusable is refused. parse_config_from_toml
        // renders the error via `user_safe_config_error` (no source text).
        if let Err(e) = parse_config_from_toml(&updated) {
            return fail(
                err,
                ERR_CONFIG,
                &format!("the edited configuration is invalid: {e}"),
            );
        }

        if let Err(e) = copy_string_exact(&updated, out_toml, out_len, "out_toml") {
            return fail(err, ERR_BUFFER, &e);
        }

        succeed(err)
    })) {
        Ok(result) => result,
        Err(_) => fail(err, ERR_OPERATION, "internal panic in turbo_insert_pin"),
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Internal helpers
// ═══════════════════════════════════════════════════════════════════════════════

/// Reads a NUL-terminated UTF-8 C string, reporting `code` on failure.
///
/// `None` means the input was invalid (NULL or not UTF-8) and `err` was set.
unsafe fn input_string<'a>(
    ptr: *const c_char,
    err: *mut TurboError,
    code: i32,
    name: &str,
) -> Option<&'a str> {
    if ptr.is_null() {
        fail(err, code, &format!("{name} is NULL"));
        return None;
    }
    match CStr::from_ptr(ptr).to_str() {
        Ok(s) => Some(s),
        Err(_) => {
            fail(err, ERR_UTF8, &format!("{name} is not valid UTF-8"));
            None
        }
    }
}

/// Marks the operation as failed with a (already safe) message.
unsafe fn fail(err: *mut TurboError, code: i32, msg: &str) -> bool {
    if !err.is_null() {
        unsafe { *err = TurboError::new(code, msg) };
    }
    false
}

/// Marks the operation as successful and clears `err`.
unsafe fn succeed(err: *mut TurboError) -> bool {
    if !err.is_null() {
        unsafe { *err = TurboError::ok() };
    }
    true
}

/// Copies `s` into a caller-provided NUL-terminated buffer.
///
/// Errors (without writing anything) when the string including the NUL
/// terminator does not fit — results are never truncated.
unsafe fn copy_string_exact(
    s: &str,
    buf: *mut c_char,
    len: usize,
    field: &str,
) -> Result<(), String> {
    let bytes = s.as_bytes();
    let needed = bytes.len() + 1;
    if needed > len {
        return Err(format!(
            "{field} buffer too small: needs {needed} bytes including the NUL terminator, \
             got {len} (nothing was written)"
        ));
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, buf, bytes.len());
        *buf.add(bytes.len()) = 0;
    }
    Ok(())
}

/// Parses a TOML string into a `ClientConfig` without validating it.
///
/// Parse errors are rendered via turbo's `user_safe_config_error`: key
/// path, position and error kind only — never the offending source line or
/// a configured value.
fn parse_toml_only(toml_str: &str) -> Result<turbo::config::ClientConfig, String> {
    use figment::providers::{Format, Toml};
    use figment::Figment;
    use turbo::config::error_display::{user_safe_config_error, ConfigErrorOrigin};

    let mut config: turbo::config::ClientConfig = Figment::new()
        .merge(Toml::string(toml_str))
        .extract()
        .map_err(|e| user_safe_config_error(&ConfigErrorOrigin::Parse(e)))?;
    config.connection.timeout_s =
        turbo::config::clamp_connection_timeout_s(config.connection.timeout_s);

    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    /// Pin of `turbo-tests/tests/static/server_cert.pem` (the reference pin
    /// used across the turbo test-suite).
    const TEST_CERT_PIN: &str = "sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=";
    const TEST_CERT_PEM: &[u8] = include_bytes!("../../turbo-tests/tests/static/server_cert.pem");
    const TEST_CERT_KEY: &[u8] = include_bytes!("../../turbo-tests/tests/static/server_key.pem");
    /// A well-formed pin whose digest matches nothing.
    const OTHER_PIN: &str = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const TEST_SECRET: &str = "pin-loopback-secret-0123456789abcdef";

    // ─── Test helpers ──────────────────────────────────────────────────────

    /// Decodes the NUL-terminated message of a `TurboError`.
    fn err_message(err: &TurboError) -> String {
        let bytes: Vec<u8> = err
            .message
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Decodes a NUL-terminated C buffer as a string.
    fn buf_string(buf: &[c_char]) -> String {
        let bytes: Vec<u8> = buf
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// A minimal valid client config pointing at `host:port`.
    fn client_toml(host: &str, port: u16) -> String {
        format!(
            "[server]\nhost = \"{host}\"\nport = {port}\n\n\
             [authentication]\nusername = \"user\"\npassword = \"pass\"\n\n\
             [camouflage]\nmode = \"none\"\n\n\
             [log]\nlevel = \"info\"\n"
        )
    }

    /// Runs a one-connection TLS server presenting the test certificate on a
    /// plain OS thread (the FFI call under test blocks on its own runtime on
    /// the test thread, so the server needs a separate one).
    ///
    /// When the handshake succeeds the server asserts that the pin fetch
    /// sends no application data.
    fn spawn_test_tls_server() -> (u16, std::thread::JoinHandle<()>) {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        // `TcpListener::from_std` requires a non-blocking socket on current
        // tokio versions.
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let port = listener.local_addr().expect("local addr").port();

        let handle = std::thread::spawn(move || {
            use tokio::io::AsyncReadExt;

            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test runtime");
            runtime.block_on(async move {
                let listener =
                    tokio::net::TcpListener::from_std(listener).expect("register listener");

                let cert = boring::x509::X509::from_pem(TEST_CERT_PEM).unwrap();
                let pkey = boring::pkey::PKey::private_key_from_pem(TEST_CERT_KEY).unwrap();
                let mut builder = boring::ssl::SslAcceptor::mozilla_intermediate_v5(
                    boring::ssl::SslMethod::tls_server(),
                )
                .unwrap();
                builder.set_certificate(&cert).unwrap();
                builder.set_private_key(&pkey).unwrap();
                let acceptor = builder.build();

                let (stream, _) = listener.accept().await.expect("one connection");
                // A client that rejects our certificate aborts the handshake;
                // that is the expected outcome in the failure tests.
                if let Ok(mut tls) = tokio_boring::accept(&acceptor, stream).await {
                    let mut buf = [0u8; 16];
                    match tls.read(&mut buf).await {
                        Ok(0) => {}
                        Ok(n) => panic!("fetch_server_pin sent {n} application byte(s)"),
                        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
                        Err(e) => panic!("unexpected read error: {e}"),
                    }
                }
            });
        });

        (port, handle)
    }

    /// Calls `turbo_fetch_server_pin` with properly sized buffers.
    fn call_fetch(toml: &str, timeout_ms: u32) -> (bool, TurboError, String, String) {
        let c_toml = CString::new(toml).unwrap();
        let mut pin_buf = [0 as c_char; 64];
        let mut summary_buf = [0 as c_char; 4096];
        let mut err = TurboError::ok();
        let ok = unsafe {
            turbo_fetch_server_pin(
                c_toml.as_ptr(),
                timeout_ms,
                pin_buf.as_mut_ptr(),
                pin_buf.len(),
                summary_buf.as_mut_ptr(),
                summary_buf.len(),
                &mut err,
            )
        };
        (ok, err, buf_string(&pin_buf), buf_string(&summary_buf))
    }

    /// Calls `turbo_insert_pin` with a generously sized output buffer.
    fn call_insert(toml: &str, pin: &str) -> (bool, TurboError, String) {
        let c_toml = CString::new(toml).unwrap();
        let c_pin = CString::new(pin).unwrap();
        let mut out = vec![0x7f as c_char; toml.len() + pin.len() + 256];
        let mut err = TurboError::ok();
        let ok = unsafe {
            turbo_insert_pin(
                c_toml.as_ptr(),
                c_pin.as_ptr(),
                out.as_mut_ptr(),
                out.len(),
                &mut err,
            )
        };
        (ok, err, buf_string(&out))
    }

    // ─── turbo_validate_config ────────────────────────────────────────────

    #[test]
    fn validate_accepts_a_valid_config() {
        let c_toml = CString::new(client_toml("example.com", 443)).unwrap();
        let mut err = TurboError::ok();
        let ok = unsafe { turbo_validate_config(c_toml.as_ptr(), &mut err) };
        assert!(ok, "validation error: {}", err_message(&err));
        assert_eq!(err.code, 0);
    }

    #[test]
    fn validate_rejects_a_config_missing_required_pins() {
        // Default camouflage mode is "turbo": a secret and pins are required.
        let toml = client_toml("example.com", 443).replace(
            "[camouflage]\nmode = \"none\"\n",
            &format!("[camouflage]\nmode = \"turbo\"\nsecret = \"{TEST_SECRET}\"\n"),
        );
        let c_toml = CString::new(toml).unwrap();
        let mut err = TurboError::ok();
        let ok = unsafe { turbo_validate_config(c_toml.as_ptr(), &mut err) };
        assert!(!ok);
        assert_eq!(err.code, ERR_CONFIG);
        let message = err_message(&err);
        assert!(message.contains("camouflage.server_pins"), "{message}");
        // The configured secret never appears in the error.
        assert!(!message.contains(TEST_SECRET), "{message}");
    }

    #[test]
    fn validate_rejects_a_config_missing_the_secret() {
        let toml = client_toml("example.com", 443).replace(
            "[camouflage]\nmode = \"none\"\n",
            "[camouflage]\nmode = \"turbo\"\n",
        );
        let c_toml = CString::new(toml).unwrap();
        let mut err = TurboError::ok();
        let ok = unsafe { turbo_validate_config(c_toml.as_ptr(), &mut err) };
        assert!(!ok);
        let message = err_message(&err);
        assert!(message.contains("camouflage.secret"), "{message}");
    }

    #[test]
    fn validate_never_echoes_secret_values() {
        // A string where serde expects a number: the parser's structured
        // error names the *type* ("a string"), never the value.
        let sentinel = "hunter2-super-secret-value-0123456789";
        let toml = format!(
            "[server]\nhost = \"example.com\"\n\n\
             [authentication]\nusername = \"user\"\npassword = \"pass\"\n\n\
             [transport]\nparallel_connections = \"{sentinel}\"\n\n\
             [log]\nlevel = \"info\"\n"
        );
        let c_toml = CString::new(toml).unwrap();
        let mut err = TurboError::ok();
        let ok = unsafe { turbo_validate_config(c_toml.as_ptr(), &mut err) };
        assert!(!ok);
        let message = err_message(&err);
        assert!(!message.contains(sentinel), "secret echoed: {message}");
        assert!(message.contains("invalid type"), "{message}");
        assert!(message.contains("a string"), "{message}");
        assert!(
            message.contains("for key `transport.parallel_connections`"),
            "{message}"
        );
    }

    #[test]
    fn validate_never_echoes_a_secret_from_a_syntax_error_line() {
        // Unterminated secret string: the TOML parser echoes the raw line in
        // its error rendering — the safe renderer keeps only the location
        // header and the parser's kind message.
        let sentinel = "unterminated-secret-value-0123456789";
        let toml = format!(
            "[server]\nhost = \"example.com\"\n\n\
             [authentication]\nusername = \"user\"\n\n\
             [camouflage]\nsecret = \"{sentinel}\n\n\
             [log]\nlevel = \"info\"\n"
        );
        let c_toml = CString::new(toml).unwrap();
        let mut err = TurboError::ok();
        let ok = unsafe { turbo_validate_config(c_toml.as_ptr(), &mut err) };
        assert!(!ok);
        assert_eq!(err.code, ERR_CONFIG);
        let message = err_message(&err);
        assert!(!message.contains(sentinel), "secret echoed: {message}");
        assert!(
            message.starts_with("TOML parse error at line 8,"),
            "location missing: {message}"
        );
        assert!(message.contains("invalid basic string"), "{message}");
        // The multi-line excerpt (echoed line + caret markers) is gone.
        assert!(!message.contains('\n'), "excerpt survived: {message}");
    }

    #[test]
    fn validate_never_echoes_secrets_in_any_supported_toml_shape() {
        // The shapes the stage's own parsers support: dotted keys, inline
        // tables, case variants (figment keys are uncased), multiline
        // strings, escaped quotes and short bare values. A secret pasted
        // into any of them must never appear in the error text.
        let sentinel = "hunter2-secret-value-0123456789";
        let shapes: [(&str, String); 7] = [
            (
                "dotted key",
                format!(
                    "[server]\nhost = \"example.com\"\n\n\
                     authentication.password = \"{sentinel}\n\n\
                     [log]\nlevel = \"info\"\n"
                ),
            ),
            (
                "inline table",
                format!(
                    "[server]\nhost = \"example.com\"\n\n\
                     authentication = {{ password = \"{sentinel} }}\n\n\
                     [log]\nlevel = \"info\"\n"
                ),
            ),
            (
                "case variant",
                format!(
                    "[server]\nhost = \"example.com\"\n\n\
                     [authentication]\nusername = \"user\"\n\n\
                     Password = \"{sentinel}\n\n\
                     [log]\nlevel = \"info\"\n"
                ),
            ),
            (
                "multiline string",
                format!(
                    "[server]\nhost = \"example.com\"\n\n\
                     [camouflage]\nsecret = \"\"\"{sentinel}\n\n\
                     [log]\nlevel = \"info\"\n"
                ),
            ),
            (
                "escaped quote",
                format!(
                    "[server]\nhost = \"example.com\"\n\n\
                     [camouflage]\nsecret = \"{sentinel}\\\n\n\
                     [log]\nlevel = \"info\"\n"
                ),
            ),
            (
                "short bare value",
                "[server]\nhost = \"example.com\"\n\n\
                 [authentication]\nusername = \"user\"\n\n\
                 [camouflage]\nsecret = ab\n\n\
                 [log]\nlevel = \"info\"\n"
                    .to_string(),
            ),
            (
                "enum value",
                format!(
                    "[server]\nhost = \"example.com\"\n\n\
                     [authentication]\nauth_type = \"{sentinel}\"\n\n\
                     [log]\nlevel = \"info\"\n"
                ),
            ),
        ];

        for (name, toml) in shapes {
            let c_toml = CString::new(toml).unwrap();
            let mut err = TurboError::ok();
            let ok = unsafe { turbo_validate_config(c_toml.as_ptr(), &mut err) };
            assert!(!ok, "{name}: config unexpectedly parsed");
            let message = err_message(&err);
            assert!(
                !message.contains(sentinel),
                "{name}: secret echoed: {message}"
            );
            assert!(!message.contains("hunter2"), "{name}: {message}");
            // The error is still diagnostic: kind plus location or key path.
            assert!(
                message.starts_with("TOML parse error")
                    || message.contains("invalid type")
                    || message.contains("unknown variant")
                    || message.contains("missing field"),
                "{name}: no diagnostics: {message}"
            );
        }
    }

    #[test]
    fn validate_rejects_null_and_non_utf8_input() {
        let mut err = TurboError::ok();
        assert!(!unsafe { turbo_validate_config(std::ptr::null(), &mut err) });
        assert_eq!(err.code, ERR_NULL);

        // Invalid UTF-8 byte inside the C string.
        let bad = CString::new(vec![0x61, 0xff, 0x62]).unwrap();
        let mut err = TurboError::ok();
        assert!(!unsafe { turbo_validate_config(bad.as_ptr(), &mut err) });
        assert_eq!(err.code, ERR_UTF8);
    }

    // ─── turbo_fetch_server_pin ────────────────────────────────────────────

    #[test]
    fn fetch_pin_returns_the_loopback_cert_pin_without_sending_data() {
        let (port, server) = spawn_test_tls_server();
        let (ok, err, pin, summary) = call_fetch(&client_toml("127.0.0.1", port), 5_000);
        assert!(ok, "fetch error: {}", err_message(&err));
        assert_eq!(err.code, 0);
        assert_eq!(pin, TEST_CERT_PIN);
        // Summary is sanitised subject + fingerprint, no secrets.
        assert!(summary.contains("sha256 fingerprint="), "{summary}");
        server.join().unwrap();
    }

    #[test]
    fn fetch_pin_in_turbo_mode_authenticates_with_the_configured_secret() {
        // Turbo mode: the fetch must carry the camouflage session id and
        // the standard ALPN list. The test acceptor ignores both, so the
        // handshake succeeds and the Turbo (test) certificate pin returns.
        let (port, server) = spawn_test_tls_server();
        let toml = client_toml("127.0.0.1", port).replace(
            "[camouflage]\nmode = \"none\"\n",
            &format!(
                "[camouflage]\nmode = \"turbo\"\ntarget_sni = \"localhost\"\nsecret = \"{TEST_SECRET}\"\n"
            ),
        );
        let (ok, err, pin, summary) = call_fetch(&toml, 0);
        // timeout_ms = 0 selects the documented 10 s default.
        assert!(ok, "fetch error: {}", err_message(&err));
        assert_eq!(pin, TEST_CERT_PIN);
        assert!(summary.contains("localhost"), "{summary}");
        server.join().unwrap();
    }

    #[test]
    fn fetch_pin_in_turbo_mode_without_a_secret_is_refused_before_connecting() {
        // Port 1 would fail to connect; the refusal must come first.
        let toml = client_toml("127.0.0.1", 1).replace(
            "[camouflage]\nmode = \"none\"\n",
            "[camouflage]\nmode = \"turbo\"\ntarget_sni = \"localhost\"\n",
        );
        let (ok, err, _, _) = call_fetch(&toml, 1_000);
        assert!(!ok);
        assert_eq!(err.code, ERR_OPERATION);
        let message = err_message(&err);
        assert!(message.contains("camouflage.secret"), "{message}");
    }

    #[test]
    fn fetch_pin_reports_a_connection_failure_sanitised() {
        // Nothing listens on this port (reserved port 9/discard is closed in
        // CI): the fetch fails with a connection error naming the target.
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let (ok, err, _, _) = call_fetch(&client_toml("127.0.0.1", port), 500);
        assert!(!ok);
        assert_eq!(err.code, ERR_OPERATION);
        let message = err_message(&err);
        assert!(message.contains("127.0.0.1"), "{message}");
        assert!(!message.contains("pass"), "password echoed: {message}");
    }

    #[test]
    fn fetch_pin_rejects_null_args_and_a_too_small_pin_buffer() {
        // NULL config.
        let mut pin_buf = [0 as c_char; 64];
        let mut summary_buf = [0 as c_char; 4096];
        let mut err = TurboError::ok();
        assert!(!unsafe {
            turbo_fetch_server_pin(
                std::ptr::null(),
                5_000,
                pin_buf.as_mut_ptr(),
                pin_buf.len(),
                summary_buf.as_mut_ptr(),
                summary_buf.len(),
                &mut err,
            )
        });
        assert_eq!(err.code, ERR_NULL);

        // NULL output buffers (valid config, refused before any I/O).
        let c_toml = CString::new(client_toml("127.0.0.1", 1)).unwrap();
        let mut err = TurboError::ok();
        assert!(!unsafe {
            turbo_fetch_server_pin(
                c_toml.as_ptr(),
                5_000,
                std::ptr::null_mut(),
                64,
                summary_buf.as_mut_ptr(),
                summary_buf.len(),
                &mut err,
            )
        });
        assert_eq!(err.code, ERR_NULL);

        // Pin buffer below the documented 52-byte minimum: refused before
        // any network activity (no server needed).
        let mut err = TurboError::ok();
        assert!(!unsafe {
            turbo_fetch_server_pin(
                c_toml.as_ptr(),
                5_000,
                pin_buf.as_mut_ptr(),
                8,
                summary_buf.as_mut_ptr(),
                summary_buf.len(),
                &mut err,
            )
        });
        assert_eq!(err.code, ERR_BUFFER);
        assert!(err_message(&err).contains("52"), "{}", err_message(&err));
    }

    #[test]
    fn fetch_pin_never_truncates_a_too_small_summary_buffer() {
        let (port, server) = spawn_test_tls_server();
        let c_toml = CString::new(client_toml("127.0.0.1", port)).unwrap();
        let mut pin_buf = [0 as c_char; 64];
        let mut summary_buf = [0x7f as c_char; 4];
        let mut err = TurboError::ok();
        let ok = unsafe {
            turbo_fetch_server_pin(
                c_toml.as_ptr(),
                5_000,
                pin_buf.as_mut_ptr(),
                pin_buf.len(),
                summary_buf.as_mut_ptr(),
                summary_buf.len(),
                &mut err,
            )
        };
        assert!(!ok);
        assert_eq!(err.code, ERR_BUFFER);
        assert!(
            err_message(&err).contains("out_summary"),
            "{}",
            err_message(&err)
        );
        // Nothing was written to the too-small buffer.
        assert_eq!(summary_buf[0], 0x7f as c_char);
        server.join().unwrap();
    }

    #[test]
    fn fetch_pin_rejects_an_unparseable_config_without_touching_the_network() {
        let (ok, err, _, _) = call_fetch("this is not TOML at all", 5_000);
        assert!(!ok);
        assert_eq!(err.code, ERR_CONFIG);
        let message = err_message(&err);
        assert!(
            message.starts_with("TOML parse error at line"),
            "sanitised location missing: {message}"
        );
        // The error is rendered without the echoed source line.
        assert!(!message.contains("this is not TOML"), "{message}");
    }

    // ─── turbo_insert_pin ─────────────────────────────────────────────────

    #[test]
    fn insert_pin_returns_a_valid_edited_config() {
        let toml = format!(
            "[server]\nhost = \"example.com\"\n\n\
             [authentication]\nusername = \"user\"\npassword = \"pass\"\n\n\
             # keep this comment\n\
             [camouflage]\nmode = \"turbo\"\ntarget_sni = \"www.microsoft.com\"\nsecret = \"{TEST_SECRET}\"\n\n\
             [log]\nlevel = \"info\"\n"
        );
        let (ok, err, out) = call_insert(&toml, TEST_CERT_PIN);
        assert!(ok, "insert error: {}", err_message(&err));
        // Comments and surrounding keys survive.
        assert!(out.contains("# keep this comment"), "{out}");
        assert!(out.contains("mode = \"turbo\""), "{out}");
        assert!(out.contains(TEST_CERT_PIN), "{out}");

        // The result is a fully valid client config carrying the pin.
        let config = parse_config_from_toml(&out).expect("edited config must validate");
        assert_eq!(
            config.camouflage.server_pins,
            vec![TEST_CERT_PIN.to_string()]
        );
    }

    #[test]
    fn insert_pin_appends_to_existing_pins_without_duplicates() {
        let toml = format!(
            "[server]\nhost = \"example.com\"\n\n\
             [authentication]\nusername = \"user\"\npassword = \"pass\"\n\n\
             [camouflage]\nmode = \"turbo\"\ntarget_sni = \"www.microsoft.com\"\nsecret = \"{TEST_SECRET}\"\n\
             server_pins = [\"{OTHER_PIN}\"]\n\n\
             [log]\nlevel = \"info\"\n"
        );
        let (ok, _, out) = call_insert(&toml, TEST_CERT_PIN);
        assert!(ok);
        let config = parse_config_from_toml(&out).unwrap();
        assert_eq!(
            config.camouflage.server_pins,
            vec![OTHER_PIN.to_string(), TEST_CERT_PIN.to_string()]
        );

        // Inserting the same pin again leaves the config unchanged.
        let (ok, _, out2) = call_insert(&out, TEST_CERT_PIN);
        assert!(ok);
        assert_eq!(out2, out);
    }

    #[test]
    fn insert_pin_rejects_a_malformed_pin_without_echoing_it() {
        let sentinel = "super-secret-value-pasted-by-mistake";
        let (ok, err, out) = call_insert(&client_toml("example.com", 443), sentinel);
        assert!(!ok);
        assert_eq!(err.code, ERR_CONFIG);
        let message = err_message(&err);
        assert!(message.contains("camouflage.server_pins"), "{message}");
        assert!(
            !message.contains(sentinel),
            "pasted value echoed: {message}"
        );
        // Out buffer was left untouched.
        assert!(!out.contains(sentinel));
    }

    #[test]
    fn insert_pin_refuses_an_edit_that_leaves_the_config_invalid() {
        // Turbo mode without a secret: inserting a pin cannot fix that, so
        // the re-validation must refuse the edit.
        let toml = client_toml("example.com", 443).replace(
            "[camouflage]\nmode = \"none\"\n",
            "[camouflage]\nmode = \"turbo\"\n",
        );
        let (ok, err, _) = call_insert(&toml, TEST_CERT_PIN);
        assert!(!ok);
        assert_eq!(err.code, ERR_CONFIG);
        let message = err_message(&err);
        assert!(
            message.contains("the edited configuration is invalid"),
            "{message}"
        );
        assert!(message.contains("camouflage.secret"), "{message}");
    }

    #[test]
    fn insert_pin_never_truncates_a_too_small_output_buffer() {
        let toml = client_toml("example.com", 443);
        let c_toml = CString::new(toml.as_str()).unwrap();
        let c_pin = CString::new(TEST_CERT_PIN).unwrap();
        let mut out = [0x7f as c_char; 8];
        let mut err = TurboError::ok();
        let ok = unsafe {
            turbo_insert_pin(
                c_toml.as_ptr(),
                c_pin.as_ptr(),
                out.as_mut_ptr(),
                out.len(),
                &mut err,
            )
        };
        assert!(!ok);
        assert_eq!(err.code, ERR_BUFFER);
        assert!(
            err_message(&err).contains("out_toml"),
            "{}",
            err_message(&err)
        );
        // Nothing was written.
        assert_eq!(out[0], 0x7f as c_char);
    }

    #[test]
    fn insert_pin_rejects_null_args() {
        let c_pin = CString::new(TEST_CERT_PIN).unwrap();
        let mut out = [0 as c_char; 512];
        let mut err = TurboError::ok();
        // NULL config.
        assert!(!unsafe {
            turbo_insert_pin(
                std::ptr::null(),
                c_pin.as_ptr(),
                out.as_mut_ptr(),
                out.len(),
                &mut err,
            )
        });
        assert_eq!(err.code, ERR_NULL);
        // NULL pin.
        let c_toml = CString::new(client_toml("example.com", 443)).unwrap();
        assert!(!unsafe {
            turbo_insert_pin(
                c_toml.as_ptr(),
                std::ptr::null(),
                out.as_mut_ptr(),
                out.len(),
                &mut err,
            )
        });
        assert_eq!(err.code, ERR_NULL);
        // NULL output.
        assert!(!unsafe {
            turbo_insert_pin(
                c_toml.as_ptr(),
                c_pin.as_ptr(),
                std::ptr::null_mut(),
                out.len(),
                &mut err,
            )
        });
        assert_eq!(err.code, ERR_NULL);
    }
}

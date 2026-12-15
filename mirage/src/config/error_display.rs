//! Secret-safe rendering of client configuration errors.
//!
//! Configuration errors are shown in UIs (GUI status text, Apple alerts)
//! and written to logs. A raw figment/TOML error message can echo the
//! offending source *line* — including secret values pasted by mistake into
//! `authentication.password`, `camouflage.secret` and friends — so raw error
//! `Display` output must never reach a user or a log.
//!
//! [`user_safe_config_error`] therefore renders errors from *structured*
//! data only:
//!
//! - **TOML syntax errors** (figment flattens them into a message string
//!   whose `toml` rendering echoes the source line) keep only the location
//!   header and the parser's kind message, dropping the echoed line and the
//!   caret markers in between.
//! - **figment/serde errors** (wrong type, missing field, unknown variant…)
//!   keep the key path and the error kind, with actual *values* replaced by
//!   their type ("a string", "an unsigned integer").
//! - **validation errors** are the messages from `config/*.rs`, which name
//!   the field and the reason and are written to be secret-free.
//!
//! Everything else (a custom message of unknown provenance, for instance)
//! is replaced by a generic sentence: fail closed, never echo.

use crate::error::MirageError;
use figment::error::{Actual, Error as FigmentError, Kind};

/// A configuration error plus where it came from — the origin decides how
/// it can be rendered safely.
#[derive(Debug)]
pub enum ConfigErrorOrigin {
    /// A raw parse error from a figment extract (string configs). Nothing
    /// has been sanitised yet: the figment `Display` output echoes source
    /// text and must never be shown directly.
    Parse(FigmentError),
    /// An error from a full config load (`ClientConfig::from_path`).
    /// `From<figment::Error> for MirageError` already sanitises the
    /// structured kinds, but its parse branch embeds figment's `Display`
    /// (including the echoed source line) and is re-sanitised here.
    Loaded(MirageError),
    /// A validation error from `ClientConfig::validate()`: messages from
    /// `config/*.rs` naming the field and the reason, no values.
    Validation(MirageError),
}

/// Renders a configuration error for display to users or in logs.
///
/// The result never contains TOML source text or configured values:
/// - **parse errors** report the key path, the position (for TOML syntax
///   errors: "TOML parse error at line 3, column 8") and the error kind
///   ("invalid type: found a string, expected an unsigned integer");
/// - **validation errors** report their message (field + reason).
///
/// Unknown error content is replaced with a generic description instead of
/// being echoed.
pub fn user_safe_config_error(err: &ConfigErrorOrigin) -> String {
    match err {
        ConfigErrorOrigin::Parse(err) => render_figment_error(err),
        ConfigErrorOrigin::Loaded(err) => match err {
            MirageError::Config(crate::error::ConfigError::ParseError { message }) => {
                toml_syntax_error_summary(message)
                    .unwrap_or_else(|| "invalid configuration value".to_string())
            }
            // Everything else was already sanitised on conversion (field
            // paths and fixed reasons) or never carried source text
            // (missing files, unreadable files).
            other => other.to_string(),
        },
        ConfigErrorOrigin::Validation(err) => err.to_string(),
    }
}

/// Renders a raw figment error: kind plus key path, values replaced by
/// their type.
fn render_figment_error(err: &FigmentError) -> String {
    let kind = render_kind(&err.kind);
    if err.path.is_empty() {
        kind
    } else {
        format!("{kind} for key `{}`", err.path.join("."))
    }
}

/// Renders a figment error kind without any value or source text.
fn render_kind(kind: &Kind) -> String {
    match kind {
        // The TOML provider stringifies the `toml` crate's parse error,
        // whose Display echoes the offending source line between the
        // location header and the parser's kind message. Salvage the two;
        // any other custom message is replaced wholesale: it can embed the
        // rejected value (serde's `unknown variant` does).
        Kind::Message(message) => toml_syntax_error_summary(message)
            .unwrap_or_else(|| "invalid configuration value".to_string()),

        Kind::InvalidType(actual, expected) => format!(
            "invalid type: found {}, expected {expected}",
            describe_actual(actual)
        ),
        Kind::InvalidValue(actual, expected) => format!(
            "invalid value: found {}, expected {expected}",
            describe_actual(actual)
        ),
        // A count of items, never source text.
        Kind::InvalidLength(length, expected) => {
            format!("invalid length: {length} items, expected {expected}")
        }
        // The actual variant *is* a configured value: keep only the
        // expected list (static strings from serde).
        Kind::UnknownVariant(_, expected) => {
            format!("unknown variant, expected one of {}", one_of(expected))
        }
        // A key name, not a value; the expected list is static.
        Kind::UnknownField(field, expected) => {
            format!(
                "unknown field `{field}`, expected one of {}",
                one_of(expected)
            )
        }
        Kind::MissingField(field) => format!("missing field `{field}`"),
        Kind::DuplicateField(field) => format!("duplicate field `{field}`"),
        // The numbers themselves are dropped: a digit-only secret pasted
        // into a numeric field is still a configured value.
        Kind::ISizeOutOfRange(_) | Kind::USizeOutOfRange(_) => {
            "an integer is out of range".to_string()
        }
        Kind::Unsupported(actual) => {
            format!("unsupported value: {}", describe_actual(actual))
        }
        Kind::UnsupportedKey(actual, note) => {
            format!("unsupported key: {} ({note})", describe_actual(actual))
        }
    }
}

/// Names an [`Actual`] value by type only — the value itself is never
/// rendered, because a secret pasted into any field is an `Actual`.
fn describe_actual(actual: &Actual) -> &'static str {
    match actual {
        Actual::Bool(_) => "a boolean",
        Actual::Unsigned(_) => "an unsigned integer",
        Actual::Signed(_) => "a signed integer",
        Actual::Float(_) => "a floating point number",
        Actual::Char(_) => "a character",
        Actual::Str(_) => "a string",
        Actual::Bytes(_) => "bytes",
        Actual::Unit => "a unit value",
        Actual::Option => "an optional value",
        Actual::NewtypeStruct => "a newtype struct",
        Actual::Seq => "an array",
        Actual::Map => "a table",
        Actual::Enum => "an enum",
        Actual::UnitVariant => "a unit variant",
        Actual::NewtypeVariant => "a newtype variant",
        Actual::TupleVariant => "a tuple variant",
        Actual::StructVariant => "a struct variant",
        Actual::Other(_) => "an unrecognized value",
    }
}

/// Renders a static expected-list as "`a`, `b` or `c`".
fn one_of(expected: &[&str]) -> String {
    match expected {
        [] => "no valid value".to_string(),
        [only] => format!("`{only}`"),
        [head @ .., last] => {
            let head = head
                .iter()
                .map(|name| format!("`{name}`"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{head} or `{last}`")
        }
    }
}

/// The location header of a `toml` parse error: "TOML parse error at line
/// L, column C". Always source-free (numbers only).
const TOML_ERROR_HEADER: &str = "TOML parse error at line ";

/// Salvages the location and the parser's kind message from a `toml`
/// parse-error rendering, whose `Display` is:
///
/// ```text
/// TOML parse error at line 2, column 10
///   |
/// 2 | password = "unterminated    ← the echoed source line (dropped)
///   |          ^
/// invalid basic string                       ← the parser's kind message
/// ```
///
/// Returns `None` when the message is not a TOML parse-error rendering, so
/// callers fall back to a generic description. When the rendering does not
/// match the expected caret-block shape exactly, only the location header is
/// kept: fail closed, never echo.
fn toml_syntax_error_summary(message: &str) -> Option<String> {
    if !message.starts_with(TOML_ERROR_HEADER) {
        return None;
    }

    let mut lines = message.lines();
    let header = lines.next()?;
    let gutter = lines.next()?;
    let echoed = lines.next()?;
    let caret = lines.next()?;
    let kind: Vec<&str> = lines.collect();

    // The echoed line must go; if the block does not have the expected
    // shape, keep the (source-free) location header alone.
    let well_formed = gutter.trim() == "|"
        && echoed.contains(" | ")
        && caret
            .trim_start()
            .strip_prefix('|')
            .is_some_and(|body| body.chars().all(|c| c == '^' || c == ' '));
    if !well_formed || kind.is_empty() {
        return Some(header.to_string());
    }

    Some(format!("{header}: {}", kind.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use figment::providers::{Format, Toml};
    use figment::Figment;
    use serde::Deserialize;

    /// A stand-in with the client config's secret-bearing fields. The
    /// fields exist only so serde can produce errors against them.
    #[allow(dead_code)]
    #[derive(Deserialize)]
    struct Client {
        authentication: Authentication,
    }

    #[allow(dead_code)]
    #[derive(Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum AuthType {
        UsersFile,
        Psk,
    }

    #[allow(dead_code)]
    #[derive(Deserialize)]
    struct Authentication {
        #[serde(default)]
        password: String,
        #[serde(default)]
        auth_type: Option<AuthType>,
        #[serde(default)]
        retries: u16,
    }

    /// Extracts `T` from `toml` and renders the failure safely.
    fn safe_error(toml: &str) -> String {
        match Figment::new().merge(Toml::string(toml)).extract::<Client>() {
            Ok(_) => panic!("config parsed: {toml}"),
            Err(e) => user_safe_config_error(&ConfigErrorOrigin::Parse(e)),
        }
    }

    const SENTINEL: &str = "hunter2-secret-value-0123456789";

    #[test]
    fn syntax_error_reports_location_and_kind_but_no_source_line() {
        let toml = format!("authentication.password = \"{SENTINEL}\n");
        let safe = safe_error(&toml);
        assert!(!safe.contains(SENTINEL), "secret echoed: {safe}");
        assert!(
            safe.starts_with("TOML parse error at line 1,"),
            "location missing: {safe}"
        );
        assert!(
            safe.contains("invalid basic string"),
            "kind missing: {safe}"
        );
        assert!(!safe.contains('\n'), "rendered excerpt survived: {safe}");
    }

    #[test]
    fn dotted_key_syntax_error_never_echoes_the_secret() {
        let toml = format!("authentication.password = \"{SENTINEL}\n");
        let safe = safe_error(&toml);
        assert!(!safe.contains(SENTINEL), "secret echoed: {safe}");
    }

    #[test]
    fn inline_table_syntax_error_never_echoes_the_secret() {
        let toml = format!("authentication = {{ password = \"{SENTINEL}\n");
        let safe = safe_error(&toml);
        assert!(!safe.contains(SENTINEL), "secret echoed: {safe}");
    }

    #[test]
    fn multiline_string_syntax_error_never_echoes_the_secret() {
        let toml = format!("authentication.password = \"\"\"{SENTINEL}\n");
        let safe = safe_error(&toml);
        assert!(!safe.contains(SENTINEL), "secret echoed: {safe}");
    }

    #[test]
    fn escaped_quote_syntax_error_never_echoes_the_secret() {
        let toml = format!("authentication.password = \"{SENTINEL}\\\n");
        let safe = safe_error(&toml);
        assert!(!safe.contains(SENTINEL), "secret echoed: {safe}");
    }

    #[test]
    fn short_bare_value_is_never_echoed() {
        let toml = "authentication.password = ab\n";
        let safe = safe_error(toml);
        assert!(!safe.contains("ab\n") && !safe.contains("= ab"), "{safe}");
        assert!(safe.starts_with("TOML parse error at line"), "{safe}");
    }

    #[test]
    fn case_variant_secret_is_never_echoed() {
        // figment keys are uncased: `Password` fills the same field, so the
        // secret is a value here too.
        let toml = format!("Password = \"{SENTINEL}\n");
        let safe = safe_error(&toml);
        assert!(!safe.contains(SENTINEL), "secret echoed: {safe}");
    }

    #[test]
    fn type_mismatch_reports_the_type_but_not_the_value() {
        let toml = format!("authentication.retries = \"{SENTINEL}\"\n");
        let safe = safe_error(&toml);
        assert!(!safe.contains(SENTINEL), "secret echoed: {safe}");
        assert!(
            safe.contains("invalid type") && safe.contains("a string"),
            "type missing: {safe}"
        );
    }

    #[test]
    fn unknown_variant_drops_the_actual_value_and_keeps_the_expected_list() {
        let toml = format!("authentication.auth_type = \"{SENTINEL}\"\n");
        let safe = safe_error(&toml);
        assert!(!safe.contains(SENTINEL), "secret echoed: {safe}");
        assert!(
            safe.contains("unknown variant") && safe.contains("for key `authentication.auth_type`"),
            "{safe}"
        );
    }

    #[test]
    fn missing_and_duplicate_fields_render_without_source() {
        let safe = safe_error("");
        assert!(safe.contains("missing field `authentication`"), "{safe}");

        let toml = "[authentication]\npassword = \"a\"\npassword = \"b\"\n";
        let safe = safe_error(toml);
        assert!(safe.starts_with("TOML parse error at line"), "{safe}");
        assert!(safe.contains("duplicate key `password`"), "{safe}");
        assert!(!safe.contains("\"b\""), "duplicate value echoed: {safe}");
    }

    #[test]
    fn validation_errors_render_the_field_and_reason() {
        let err = MirageError::config_error(
            "camouflage.secret is required when camouflage mode is \"mirage\" and the tcp \
             transport is used (generate one with `openssl rand -hex 32`; it must match on \
             client and server)",
        );
        let safe = user_safe_config_error(&ConfigErrorOrigin::Validation(err));
        assert!(safe.contains("camouflage.secret"), "{safe}");
    }

    #[test]
    fn loaded_errors_resanitize_the_parse_branch_and_pass_the_rest_through() {
        // The leaky shape produced by `From<figment::Error>` for syntax
        // errors: figment's full Display embedded in a ParseError.
        let embedded = format!(
            "TOML parse error at line 2, column 10\n  |\n2 | password = \"{SENTINEL}\n  | \
             ^\ninvalid basic string\n"
        );
        let err = MirageError::config_error(embedded);
        let safe = user_safe_config_error(&ConfigErrorOrigin::Loaded(err));
        assert!(!safe.contains(SENTINEL), "secret echoed: {safe}");
        assert!(
            safe.starts_with("TOML parse error at line 2, column 10"),
            "{safe}"
        );

        // An already-sanitised structured conversion passes through.
        let err = MirageError::Config(crate::error::ConfigError::MissingField {
            field: "server".to_string(),
        });
        let safe = user_safe_config_error(&ConfigErrorOrigin::Loaded(err));
        assert!(
            safe.contains("Missing required configuration field: server"),
            "{safe}"
        );

        // A plain `config_error` string is treated as untrusted source text
        // by the Loaded arm (it cannot know where the string came from).
        let err = MirageError::config_error("missing field `server`");
        let safe = user_safe_config_error(&ConfigErrorOrigin::Loaded(err));
        assert_eq!(safe, "invalid configuration value");

        // A non-config error passes through (file paths are not secrets).
        let err = MirageError::Config(crate::error::ConfigError::FileNotFound {
            path: "/etc/mirage/client.toml".into(),
        });
        let safe = user_safe_config_error(&ConfigErrorOrigin::Loaded(err));
        assert!(safe.contains("Configuration file not found"), "{safe}");
    }

    #[test]
    fn a_non_toml_custom_message_is_replaced_not_echoed() {
        // serde custom messages can embed the rejected value; the renderer
        // must not trust them.
        let err = figment::Error::from(format!("unknown variant `{SENTINEL}`"));
        let safe = user_safe_config_error(&ConfigErrorOrigin::Parse(err));
        assert!(!safe.contains(SENTINEL), "secret echoed: {safe}");
        assert_eq!(safe, "invalid configuration value");
    }
}

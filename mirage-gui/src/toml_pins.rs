//! Comment-preserving edits of `camouflage.server_pins` in a TOML config.
//!
//! The GUI edits whole TOML files as text, so a full TOML re-serialization
//! would lose comments and formatting. [`insert_server_pin`] therefore edits a
//! `toml_edit` document, which keeps every key, comment and layout while
//! understanding all TOML shapes: quoted keys and headers, inline tables,
//! dotted keys, and multiline strings (which cannot be mistaken for sections).

use mirage::protocol::camouflage::pin::parse_pin;
use toml_edit::{Array, DocumentMut, InlineTable, Item, Table, Value};

/// Renders a `toml_edit` parse error without the echoed source line: the
/// parser's kind message plus the line/column computed from `source`.
///
/// `toml_edit`'s `Display` embeds the offending line (which can carry a
/// secret pasted by mistake); this renders from `message()` + `span()`
/// instead, so no source text is ever included.
fn safe_parse_error(err: &toml_edit::TomlError, source: &str) -> String {
    match err.span() {
        Some(span) => {
            let (line, column) = line_column(source, span.start);
            format!(
                "configuration is not valid TOML: {} (line {}, column {})",
                err.message(),
                line + 1,
                column + 1
            )
        }
        None => format!("configuration is not valid TOML: {}", err.message()),
    }
}

/// 0-based (line, column) of the character at `offset` in `source`.
fn line_column(source: &str, offset: usize) -> (usize, usize) {
    let mut line = 0;
    let mut column = 0;
    for (index, ch) in source.char_indices() {
        if index >= offset {
            break;
        }
        if ch == '\n' {
            line += 1;
            column = 0;
        } else {
            column += 1;
        }
    }
    (line, column)
}

/// Inserts `pin` into `camouflage.server_pins` in `toml`, preserving comments
/// and formatting. The pin is validated first with mirage's [`parse_pin`].
///
/// Returns the (possibly unchanged) document. An already-present pin is not
/// duplicated. Errors never echo source text or the pin value.
pub fn insert_server_pin(toml: &str, pin: &str) -> Result<String, String> {
    parse_pin(pin).map_err(|e| e.to_string())?;

    let mut doc: DocumentMut = match toml.parse::<DocumentMut>() {
        Ok(doc) => doc,
        Err(e) => return Err(safe_parse_error(&e, toml)),
    };

    let camouflage = doc.entry("camouflage").or_insert(Item::Table(Table::new()));

    match camouflage {
        Item::Table(table) => insert_into_table(table, pin)?,
        Item::Value(Value::InlineTable(table)) => insert_into_inline_table(table, pin)?,
        Item::ArrayOfTables(_) => {
            return Err(
                "camouflage is defined as an array of tables; expected a table or inline table"
                    .to_string(),
            )
        }
        Item::Value(_) => {
            return Err(
                "camouflage is not a table; expected [camouflage] or camouflage = { ... }"
                    .to_string(),
            )
        }
        // `entry().or_insert()` always stores a concrete item; returning an
        // error instead of panicking keeps the host process alive.
        Item::None => {
            return Err("camouflage could not be created in the document".to_string());
        }
    }

    Ok(doc.to_string())
}

/// Inserts `pin` into a `[camouflage]` table.
fn insert_into_table(table: &mut Table, pin: &str) -> Result<(), String> {
    match table.get_mut("server_pins") {
        Some(Item::Value(Value::Array(array))) => insert_into_array(array, pin),
        Some(Item::Value(_)) | Some(Item::ArrayOfTables(_)) | Some(Item::Table(_)) => Err(
            "camouflage.server_pins must be an array of strings, e.g. [\"sha256/...\"]".to_string(),
        ),
        Some(Item::None) | None => {
            table.insert("server_pins", Item::Value(Value::Array(array_with(pin))));
            Ok(())
        }
    }
}

/// Inserts `pin` into an inline `camouflage = { ... }` table.
fn insert_into_inline_table(table: &mut InlineTable, pin: &str) -> Result<(), String> {
    match table.get_mut("server_pins") {
        Some(Value::Array(array)) => insert_into_array(array, pin),
        Some(_) => Err(
            "camouflage.server_pins must be an array of strings, e.g. [\"sha256/...\"]".to_string(),
        ),
        None => {
            table.insert("server_pins", Value::Array(array_with(pin)));
            Ok(())
        }
    }
}

/// Appends `pin` to the array unless it is already present.
fn insert_into_array(array: &mut Array, pin: &str) -> Result<(), String> {
    if array.iter().any(|value| value.as_str() == Some(pin)) {
        return Ok(());
    }
    array.push(pin);
    Ok(())
}

/// A one-element string array.
fn array_with(pin: &str) -> Array {
    let mut array = Array::new();
    array.push(pin);
    array
}

#[cfg(test)]
mod tests {
    use super::*;
    use toml_edit::Value;

    const PIN: &str = "sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=";
    const OTHER_PIN: &str = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    /// Reads `camouflage.server_pins` back from an edited document, for every
    /// shape camouflage can take.
    fn pins(doc: &DocumentMut) -> Vec<String> {
        let array = match &doc["camouflage"] {
            Item::Table(table) => table.get("server_pins").and_then(Item::as_array),
            Item::Value(Value::InlineTable(table)) => {
                table.get("server_pins").and_then(Value::as_array)
            }
            other => panic!("unexpected camouflage item: {other:?}"),
        }
        .expect("camouflage.server_pins must be an array");

        array
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    }

    fn edited(toml: &str) -> (String, Vec<String>) {
        let out = insert_server_pin(toml, PIN).expect("insertion must succeed");
        let doc: DocumentMut = out.parse().expect("edited output must stay valid TOML");
        let pins = pins(&doc);
        (out, pins)
    }

    fn assert_inserted_once(toml: &str) {
        let (out, pins) = edited(toml);
        assert_eq!(
            pins.iter().filter(|entry| entry.as_str() == PIN).count(),
            1,
            "pin must be present exactly once in:\n{out}"
        );
    }

    #[test]
    fn inserts_pin_and_keeps_all_comments() {
        let toml = format!(
            r#"# top comment
[camouflage]
# mode comment
mode = "mirage"
# pin comment
server_pins = ["{OTHER_PIN}"] # keep me
target_sni = "www.microsoft.com"

[log]
level = "info"
"#
        );

        let (out, pins) = edited(&toml);
        assert!(out.contains("# top comment"));
        assert!(out.contains("# mode comment"));
        assert!(out.contains("# pin comment"));
        assert!(out.contains("# keep me"));
        assert_eq!(pins, vec![OTHER_PIN.to_string(), PIN.to_string()]);
        assert!(out.contains("mode = \"mirage\""));
        assert!(out.contains("target_sni = \"www.microsoft.com\""));
    }

    #[test]
    fn creates_the_key_in_an_existing_section() {
        let toml = "[camouflage]\nmode = \"mirage\"\n\n[log]\nlevel = \"info\"\n";
        let (_, pins) = edited(toml);
        assert_eq!(pins, vec![PIN.to_string()]);
    }

    #[test]
    fn creates_the_section_when_missing() {
        let toml = "[server]\nhost = \"example.com\"\n";
        let (out, pins) = edited(toml);
        assert!(out.starts_with(toml));
        assert_eq!(pins, vec![PIN.to_string()]);
    }

    #[test]
    fn rejects_invalid_pins_without_echoing_them() {
        let sentinel = "super-secret-value-pasted-by-mistake";
        let err = insert_server_pin("[camouflage]\n", sentinel).unwrap_err();
        assert!(err.contains("camouflage.server_pins"), "{err}");
        assert!(!err.contains(sentinel), "error must not echo the value");
    }

    #[test]
    fn does_not_insert_duplicates() {
        let toml = format!("[camouflage]\nserver_pins = [\"{PIN}\"]\n");
        let out = insert_server_pin(&toml, PIN).unwrap();
        assert!(out.contains(PIN));
        let doc: DocumentMut = out.parse().unwrap();
        assert_eq!(pins(&doc), vec![PIN.to_string()]);
    }

    #[test]
    fn inserts_into_a_multiline_array() {
        let toml =
            format!("[camouflage]\nserver_pins = [\n    # old key\n    \"{OTHER_PIN}\",\n]\n");
        let (out, pins) = edited(&toml);
        assert!(out.contains("# old key"), "{out}");
        assert_eq!(pins, vec![OTHER_PIN.to_string(), PIN.to_string()]);
    }

    #[test]
    fn ignores_a_commented_out_server_pins_key() {
        let toml = "[camouflage]\n# server_pins = [\"old\"]\nmode = \"mirage\"\n";
        let (out, pins) = edited(toml);
        assert!(out.contains("# server_pins = [\"old\"]"));
        assert_eq!(pins, vec![PIN.to_string()]);
    }

    #[test]
    fn handles_a_double_quoted_key() {
        let toml = format!("[camouflage]\n\"server_pins\" = [\"{OTHER_PIN}\"]\n");
        let (out, pins) = edited(&toml);
        assert!(out.contains("\"server_pins\""), "key decor kept: {out}");
        assert_eq!(pins, vec![OTHER_PIN.to_string(), PIN.to_string()]);
    }

    #[test]
    fn handles_a_single_quoted_key() {
        let toml = format!("[camouflage]\n'server_pins' = ['{OTHER_PIN}']\n");
        let (_, pins) = edited(&toml);
        assert_eq!(pins, vec![OTHER_PIN.to_string(), PIN.to_string()]);
    }

    #[test]
    fn handles_a_quoted_section_header() {
        let toml = format!("[\"camouflage\"]\nserver_pins = [\"{OTHER_PIN}\"]\n");
        let (_, pins) = edited(&toml);
        assert_eq!(pins, vec![OTHER_PIN.to_string(), PIN.to_string()]);
    }

    #[test]
    fn handles_an_inline_table_camouflage() {
        let toml =
            format!("camouflage = {{ mode = \"mirage\", server_pins = [\"{OTHER_PIN}\"] }}\n");
        let (out, pins) = edited(&toml);
        assert!(out.contains("mode = \"mirage\""));
        assert_eq!(pins, vec![OTHER_PIN.to_string(), PIN.to_string()]);
    }

    #[test]
    fn handles_dotted_camouflage_keys() {
        let toml =
            format!("camouflage.mode = \"mirage\"\ncamouflage.server_pins = [\"{OTHER_PIN}\"]\n");
        let (_, pins) = edited(&toml);
        assert_eq!(pins, vec![OTHER_PIN.to_string(), PIN.to_string()]);
    }

    #[test]
    fn handles_dotted_camouflage_without_pins() {
        let toml = "camouflage.mode = \"mirage\"\n";
        let (_, pins) = edited(toml);
        assert_eq!(pins, vec![PIN.to_string()]);
    }

    #[test]
    fn ignores_a_fake_camouflage_section_inside_a_multiline_string() {
        let toml = format!(
            r#"certificate = """
[camouflage]
server_pins = ["fake"]
"""

[camouflage]
mode = "mirage"
server_pins = ["{OTHER_PIN}"]
"#
        );

        let (out, pins) = edited(&toml);
        assert_eq!(pins, vec![OTHER_PIN.to_string(), PIN.to_string()]);
        // The multiline string value is untouched.
        assert!(
            out.contains("[camouflage]\nserver_pins = [\"fake\"]\n"),
            "{out}"
        );
    }

    #[test]
    fn ignores_a_fake_section_inside_a_multiline_string_within_camouflage() {
        let toml = format!(
            r#"[camouflage]
note = '''
[log]
'''
server_pins = ["{OTHER_PIN}"]
"#
        );

        let (out, pins) = edited(&toml);
        assert_eq!(pins, vec![OTHER_PIN.to_string(), PIN.to_string()]);
        assert!(out.contains("[log]\n'''"), "string value changed: {out}");
    }

    #[test]
    fn accepts_crlf_input_without_losing_content() {
        // toml_edit normalises line endings to LF on output; comments and
        // values must survive that.
        let toml =
            "[camouflage]\r\nmode = \"mirage\"\r\n# keep me\r\n\r\n[log]\r\nlevel = \"info\"\r\n";
        let (out, pins) = edited(toml);
        assert_eq!(pins, vec![PIN.to_string()]);
        assert!(out.contains("mode = \"mirage\""));
        assert!(out.contains("# keep me"));
        assert!(out.contains("[log]"));
    }

    #[test]
    fn rejects_a_non_array_server_pins_value() {
        let toml = "[camouflage]\nserver_pins = \"sha256/abc\"\n";
        let err = insert_server_pin(toml, PIN).unwrap_err();
        assert!(err.contains("array of strings"), "{err}");
    }

    #[test]
    fn parse_errors_report_location_without_echoing_the_line() {
        // A secret pasted into a broken line: toml_edit's Display echoes the
        // whole line; the safe rendering keeps only kind + location.
        let sentinel = "hunter2-secret-value-0123456789";
        let toml =
            format!("[server]\nhost = \"example.com\"\n\n[camouflage]\nmode = \"{sentinel}\n");
        let err = insert_server_pin(&toml, PIN).unwrap_err();
        assert!(!err.contains(sentinel), "secret echoed: {err}");
        assert!(!err.contains("example.com"), "source line echoed: {err}");
        assert!(
            err.contains("configuration is not valid TOML") && err.contains("line 5"),
            "{err}"
        );
    }

    #[test]
    fn the_result_is_still_a_parseable_mirage_config() {
        use mirage::config::{ClientConfig, FromPath};

        let toml = r#"[server]
host = "example.com"

[authentication]
username = "user"
password = "pass"

[transport]
protocols = ["tcp"]
insecure = true

[camouflage]
mode = "none"
target_sni = "www.example.com"
# keep this comment

[log]
level = "info"
"#;
        let out = insert_server_pin(toml, PIN).unwrap();

        let path = std::env::temp_dir().join(format!(
            "mirage-gui-toml-pins-{}-{:?}.toml",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, out).unwrap();
        let config = ClientConfig::from_path(&path, "MIRAGE_").expect("edited TOML must parse");
        let _ = std::fs::remove_file(&path);

        assert_eq!(config.camouflage.server_pins, vec![PIN.to_string()]);
    }

    #[test]
    fn all_review_shapes_insert_exactly_once() {
        for toml in [
            format!("[camouflage]\n\"server_pins\" = [\"{OTHER_PIN}\"]\n"),
            format!("[camouflage]\n'server_pins' = ['{OTHER_PIN}']\n"),
            format!("[\"camouflage\"]\nserver_pins = [\"{OTHER_PIN}\"]\n"),
            format!("camouflage = {{ server_pins = [\"{OTHER_PIN}\"] }}\n"),
            format!("camouflage.server_pins = [\"{OTHER_PIN}\"]\n"),
        ] {
            assert_inserted_once(&toml);
        }
    }
}

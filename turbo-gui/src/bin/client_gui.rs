#![windows_subsystem = "windows"]

use clap::Parser;
use iced::application;
use std::fs;
use std::path::{Path, PathBuf};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use turbo::{Result, TurboError};
use turbo_gui::gui::{expand_path, TurboGui};

/// The default configuration directory for Turbo, based on the operating system.
#[cfg(target_os = "windows")]
const DEFAULT_CONFIG_DIR: &str = "%AppData%/turbo";
#[cfg(unix)]
const DEFAULT_CONFIG_DIR: &str = "~/.config/turbo";

/// Legacy Mirage configuration directory checked for migration back-compat.
#[cfg(target_os = "windows")]
const LEGACY_CONFIG_DIR: &str = "%AppData%/mirage";
#[cfg(unix)]
const LEGACY_CONFIG_DIR: &str = "~/.config/mirage";

/// Command line arguments for the Turbo GUI client.
#[derive(Parser)]
#[command(name = "turbo-client-gui")]
pub struct Args {
    /// Configuration directory path (default: ~/.config/turbo on Unix, %AppData%/turbo on Windows)
    #[arg(long)]
    pub config_dir: Option<PathBuf>,
    /// Environment variable prefix
    #[arg(long, default_value = "TURBO_")]
    pub env_prefix: String,
    /// Log level (trace, debug, info, warn, error)
    #[arg(long, default_value = "info")]
    pub log_level: String,
}

fn dir_has_toml_files(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries
        .flatten()
        .any(|entry| entry.path().extension().is_some_and(|ext| ext == "toml"))
}

/// Resolves the GUI configuration directory, falling back to `legacy_dir`
/// when `--config-dir` was not explicitly passed, `new_dir` is missing or
/// contains no `.toml` files, and `legacy_dir` contains at least one `.toml` file.
fn resolve_config_dir(
    explicit_config_dir: Option<&Path>,
    new_dir: &Path,
    legacy_dir: &Path,
) -> (PathBuf, Option<String>) {
    if let Some(explicit) = explicit_config_dir {
        return (expand_path(explicit), None);
    }

    if !dir_has_toml_files(new_dir) && dir_has_toml_files(legacy_dir) {
        let warning = format!(
            "Using legacy configuration directory '{}' because '{}' is missing or empty. Move your *.toml files to '{}' (fallback to '{}' will be removed in Turbo 1.0.0).",
            legacy_dir.display(),
            new_dir.display(),
            new_dir.display(),
            legacy_dir.display(),
        );
        return (legacy_dir.to_path_buf(), Some(warning));
    }

    (new_dir.to_path_buf(), None)
}

/// Main entry point for the Turbo GUI application.
///
/// This function initializes logging, parses command line arguments, configures
/// the window settings, and starts the Iced GUI framework with the TurboGui application.
///
/// # Returns
/// * `Ok(())` on successful application completion
/// * `Err` if the GUI framework fails to initialize or run
///
/// # Errors
/// Returns an error if:
/// - Logging initialization fails
/// - Window creation fails
/// - The GUI event loop encounters a fatal error
fn main() -> Result<()> {
    let args = Args::parse();

    // Initialize logging: prefer RUST_LOG env var, fall back to CLI arg
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&args.log_level));

    // Enable ANSI color support on Windows
    #[cfg(windows)]
    let with_ansi = nu_ansi_term::enable_ansi_support().is_ok();
    #[cfg(not(windows))]
    let with_ansi = true;

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(with_ansi)
        .init();

    info!("Starting Turbo GUI client");

    let default_dir = expand_path(Path::new(DEFAULT_CONFIG_DIR));
    let legacy_dir = expand_path(Path::new(LEGACY_CONFIG_DIR));
    let (config_dir, legacy_warning) =
        resolve_config_dir(args.config_dir.as_deref(), &default_dir, &legacy_dir);
    if let Some(warning) = legacy_warning {
        warn!("{warning}");
    }

    application(
        move || TurboGui::new(config_dir.clone()),
        TurboGui::update,
        TurboGui::view,
    )
    .window(TurboGui::window_settings())
    .title(TurboGui::title)
    .theme(TurboGui::theme)
    .subscription(TurboGui::subscription)
    .run()
    .map_err(|e| TurboError::system(format!("GUI framework error: {e}")))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_test_root(label: &str) -> PathBuf {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "turbo-gui-config-dir-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn explicit_config_dir_never_falls_back_to_legacy() {
        let root = temp_test_root("explicit");
        let new_dir = root.join("turbo");
        let legacy_dir = root.join("mirage");
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(legacy_dir.join("work.toml"), "").unwrap();

        let custom = root.join("custom");
        let (chosen, warning) = resolve_config_dir(Some(&custom), &new_dir, &legacy_dir);
        assert_eq!(chosen, custom);
        assert!(warning.is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn falls_back_to_legacy_dir_when_new_dir_is_missing() {
        let root = temp_test_root("missing-new");
        let new_dir = root.join("turbo");
        let legacy_dir = root.join("mirage");
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(legacy_dir.join("home.toml"), "").unwrap();

        let (chosen, warning) = resolve_config_dir(None, &new_dir, &legacy_dir);
        assert_eq!(chosen, legacy_dir);
        let warning = warning.expect("deprecation warning must be emitted");
        assert_eq!(
            warning,
            format!(
                "Using legacy configuration directory '{}' because '{}' is missing or empty. Move your *.toml files to '{}' (fallback to '{}' will be removed in Turbo 1.0.0).",
                legacy_dir.display(),
                new_dir.display(),
                new_dir.display(),
                legacy_dir.display(),
            )
        );
        assert!(
            !new_dir.exists(),
            "must not create empty new dir on fallback"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn falls_back_to_legacy_dir_when_new_dir_has_no_toml_files() {
        let root = temp_test_root("empty-new");
        let new_dir = root.join("turbo");
        let legacy_dir = root.join("mirage");
        fs::create_dir_all(&new_dir).unwrap();
        fs::write(new_dir.join("README.txt"), "not a toml").unwrap();
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(legacy_dir.join("office.toml"), "").unwrap();

        let (chosen, warning) = resolve_config_dir(None, &new_dir, &legacy_dir);
        assert_eq!(chosen, legacy_dir);
        assert!(warning.is_some());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn prefers_new_dir_when_new_dir_contains_toml_files() {
        let root = temp_test_root("prefer-new");
        let new_dir = root.join("turbo");
        let legacy_dir = root.join("mirage");
        fs::create_dir_all(&new_dir).unwrap();
        fs::write(new_dir.join("new.toml"), "").unwrap();
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(legacy_dir.join("old.toml"), "").unwrap();

        let (chosen, warning) = resolve_config_dir(None, &new_dir, &legacy_dir);
        assert_eq!(chosen, new_dir);
        assert!(warning.is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn uses_new_dir_when_both_are_missing_or_empty() {
        let root = temp_test_root("fresh-install");
        let new_dir = root.join("turbo");
        let legacy_dir = root.join("mirage");
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(legacy_dir.join("notes.txt"), "ignored").unwrap();

        let (chosen, warning) = resolve_config_dir(None, &new_dir, &legacy_dir);
        assert_eq!(chosen, new_dir);
        assert!(warning.is_none());

        let _ = fs::remove_dir_all(&root);
    }
}

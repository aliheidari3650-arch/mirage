use iced::widget::text_editor;
use iced::Task;
use std::fs;
use std::path::Path;
use std::process;
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};
use turbo::config::error_display::user_safe_config_error;
use turbo::config::{ClientConfig, FromPath};

use super::app::TurboGui;
use super::error::GuiError;
use super::types::{
    ConfigEntry, ConfigState, ConfirmAction, ConfirmMsg, ConfirmationState, EditorState,
    InstanceMsg, Message, PinMsg, PinPasteState, SystemMsg, TurboConfig, TurboInstance,
};
use crate::ipc::{ConnectionMetrics, ConnectionStatus, IpcMessage};
use crate::validation;
use turbo::config::error_display::ConfigErrorOrigin;
use turbo::error::Result;

/// Default client configuration written when the user adds a new config.
/// Kept inside the crate (not `../examples`) so the packaged crate builds.
const CLIENT_CONFIG_TEMPLATE: &str = include_str!("../../resources/client.toml");

/// Loads a config file with Turbo's real `ClientConfig` loader (no validation).
fn load_config(path: &Path) -> Result<ClientConfig> {
    ClientConfig::from_path(path, "TURBO_")
}

/// Renders a config *load* error (from `from_path`) for display and logs.
///
/// `From<figment::Error>` sanitises the structured kinds, but its parse
/// branch embeds figment's Display — including the echoed source line, which
/// can carry a secret. `user_safe_config_error` re-sanitises that branch.
fn safe_load_error(err: turbo::error::TurboError) -> String {
    user_safe_config_error(&ConfigErrorOrigin::Loaded(err))
}

/// Loads an entry's config file into the entry, optionally validating it.
///
/// A TOML/parse error clears `parsed`; a validation error keeps the parsed
/// config so the details view can still show its fields next to the exact
/// error message. All displayed/logged texts are rendered through
/// `user_safe_config_error` and never echo source text or secret values.
pub(super) fn load_entry_config(entry: &mut ConfigEntry, validate: bool) {
    match load_config(&entry.config.path) {
        Ok(cfg) => {
            let validation_error = if validate { cfg.validate().err() } else { None };
            entry.parsed = Some(cfg);
            entry.parse_error = validation_error.map(|e| {
                // Validation messages name the field and reason only.
                let safe = user_safe_config_error(&ConfigErrorOrigin::Validation(e));
                error!("Invalid config file {}: {}", entry.config.name, safe);
                safe
            });
        }
        Err(e) => {
            let safe = safe_load_error(e);
            error!(
                "Failed to parse config file {}: {}",
                entry.config.name, safe
            );
            entry.parsed = None;
            entry.parse_error = Some(safe);
        }
    }
}

/// Atomically writes a configuration file with private permissions (`0600` on
/// Unix, refusing symlinks via `create_new`) so credentials are never exposed
/// with default `0644` umask or left half-written on crash.
fn write_config_file_secure(path: &Path, content: &str) -> std::io::Result<()> {
    use std::io::Write;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.toml");

    // Refuse to overwrite a symlink target directly.
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing to write symlink config path {}", path.display()),
            ));
        }
    }

    let mut rand_bytes = [0u8; 12];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut rand_bytes);
    let suffix = hex::encode(rand_bytes);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{suffix}"));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    Ok(())
}

/// Writes `updated` to `path`, runs `verify`, and restores `original` when
/// verification fails.
///
/// Used for the pin insertion: an edit that cannot be re-loaded must never
/// leave the user's config broken on disk.
fn write_and_verify(
    path: &Path,
    original: &str,
    updated: &str,
    verify: impl FnOnce(&Path) -> std::result::Result<(), String>,
) -> std::result::Result<(), String> {
    write_config_file_secure(path, updated)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;

    match verify(path) {
        Ok(()) => Ok(()),
        Err(e) => {
            write_config_file_secure(path, original).map_err(|restore| {
                format!(
                    "{e}; additionally failed to restore {}: {restore}",
                    path.display()
                )
            })?;
            Err(format!("{e}; the original file was restored"))
        }
    }
}

impl TurboGui {
    // ========== Configuration Selection Handlers ==========

    /// Handles selection of a configuration from the list.
    pub fn handle_config_selected(&mut self, name: String) -> Task<Message> {
        // Don't allow selection changes while editor is open
        if self.editor_state.is_some() {
            return Task::none();
        }

        // Don't allow selection changes while any config is in an active state
        // (Connecting, Connected, or Disconnecting) to avoid confusion about which config is running
        if self
            .configs
            .values()
            .any(|entry| entry.state.has_active_instance())
        {
            return Task::none();
        }

        let Some(entry) = self.configs.get_mut(&name) else {
            error!("Configuration not found: {name}");
            return Task::none();
        };

        // Re-read the config from disk. Validation happens on save/start
        // (and in the daemon), so an incomplete config can still be displayed
        // and edited here.
        load_entry_config(entry, false);

        self.selected_config = Some(name.clone());
        info!("Config selected: {name}");
        Task::none()
    }

    // ========== Configuration Editing Handlers ==========

    /// Handles changes to the configuration name.
    /// Note: This updates the name in-place; the actual rename happens on NameSaved.
    pub fn handle_config_name_changed(&mut self, new_name: String) -> Task<Message> {
        if self.editor_state.is_some() {
            return Task::none();
        }

        let Some(ref selected_key) = self.selected_config else {
            error!("No configuration selected");
            return Task::none();
        };

        if let Some(entry) = self.configs.get_mut(selected_key) {
            entry.config.name = new_name;
        }
        Task::none()
    }

    /// Handles saving of a renamed configuration.
    pub fn handle_config_name_saved(&mut self) -> Task<Message> {
        if self.editor_state.is_some() {
            return Task::none();
        }

        let Some(old_key) = self.selected_config.take() else {
            error!("No configuration selected");
            return Task::none();
        };

        let Some(mut entry) = self.configs.remove(&old_key) else {
            error!("Configuration not found: {}", old_key);
            return Task::none();
        };

        let new_name = entry.config.name.clone();

        // If name hasn't changed, just put it back
        if new_name == old_key {
            self.configs.insert(old_key.clone(), entry);
            self.selected_config = Some(old_key);
            return Task::none();
        }

        // Validate the new name
        if let Err(e) = validation::validate_config_name(&new_name) {
            entry.config.name = old_key.clone();
            entry.state = ConfigState::Error { error: e.into() };
            self.configs.insert(old_key.clone(), entry);
            self.selected_config = Some(old_key);
            return Task::none();
        }

        // Reject overwriting another existing config (case-insensitive check for
        // non-case-only renames so we don't clobber another profile).
        let is_case_only = new_name.eq_ignore_ascii_case(&old_key);
        if !is_case_only
            && self
                .configs
                .keys()
                .any(|k| k.eq_ignore_ascii_case(&new_name))
        {
            entry.config.name = old_key.clone();
            entry.state = ConfigState::Error {
                error: turbo::TurboError::config_error(format!(
                    "Configuration '{}' already exists",
                    new_name
                ))
                .into(),
            };
            self.configs.insert(old_key.clone(), entry);
            self.selected_config = Some(old_key);
            return Task::none();
        }

        // Perform atomic filesystem rename (preserves permissions and handles
        // case-only renames on case-insensitive macOS/Windows filesystems safely).
        let old_path = entry.config.path.clone();
        let new_path = self.config_dir.join(format!("{}.toml", new_name));

        if !is_case_only && new_path.exists() {
            entry.config.name = old_key.clone();
            entry.state = ConfigState::Error {
                error: turbo::TurboError::config_error(format!(
                    "Config file already exists: {}",
                    new_path.display()
                ))
                .into(),
            };
            self.configs.insert(old_key.clone(), entry);
            self.selected_config = Some(old_key);
            return Task::none();
        }

        if let Err(e) = fs::rename(&old_path, &new_path) {
            error!("Failed to rename config file: {}", e);
            entry.config.name = old_key.clone();
            self.configs.insert(old_key.clone(), entry);
            self.selected_config = Some(old_key);
            return Task::none();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&new_path, fs::Permissions::from_mode(0o600));
        }
        info!("Config file renamed to: {}", new_path.display());

        // Update the entry with new path
        entry.config.path = new_path;

        // Validate the renamed config like any other save.
        load_entry_config(&mut entry, true);

        // Insert under new key
        self.configs.insert(new_name.clone(), entry);
        self.selected_config = Some(new_name);
        Task::none()
    }

    /// Handles deletion of the current configuration.
    /// Shows a confirmation modal instead of deleting immediately.
    pub fn handle_config_delete(&mut self) -> Task<Message> {
        if self.editor_state.is_some() || self.confirmation_state.is_some() {
            return Task::none();
        }

        let Some(ref config_name) = self.selected_config else {
            error!("No configuration selected");
            return Task::none();
        };

        let confirmation_state = ConfirmationState {
            title: "Delete Configuration".to_string(),
            message: format!("Are you sure you want to delete '{}'?", config_name),
            confirm_action: ConfirmAction::DeleteConfig(config_name.clone()),
        };

        Task::done(Message::Confirm(ConfirmMsg::Show(confirmation_state)))
    }

    /// Handles creation of a new configuration.
    pub fn handle_new_config(&mut self) -> Task<Message> {
        if self.editor_state.is_some() {
            return Task::none();
        }

        // Generate unique config name
        let mut config_idx = 0;
        let mut new_config_name = "client_config".to_string();
        while self.configs.contains_key(&new_config_name) {
            config_idx += 1;
            new_config_name = format!("client_config_{config_idx}");
        }

        // The template ships inside this crate so the packaged crate
        // (cargo package / cargo publish) compiles; a unit test keeps it
        // identical to examples/client.toml.
        let template_content = CLIENT_CONFIG_TEMPLATE;
        let config_path = self.config_dir.join(format!("{}.toml", new_config_name));

        // Save to disk atomically with 0600 permissions
        match write_config_file_secure(&config_path, template_content) {
            Ok(_) => {
                info!("Config file saved: {}", config_path.display());
            }
            Err(e) => {
                error!("Failed to save config file: {}", e);
                return Task::none();
            }
        }

        // Create new config entry
        let config = TurboConfig {
            name: new_config_name.clone(),
            path: config_path,
        };

        let mut entry = ConfigEntry {
            config,
            state: ConfigState::default(),
            parsed: None,
            parse_error: None,
        };

        // The template is written to disk: load and validate it like any
        // other save so the exact missing/invalid fields are visible at once.
        load_entry_config(&mut entry, true);

        self.configs.insert(new_config_name.clone(), entry);
        self.selected_config = Some(new_config_name);

        Task::none()
    }

    // ========== Editor Modal Handlers ==========

    /// Opens the editor modal with the current configuration content.
    /// Reads the file fresh from disk to create the editor buffer.
    pub fn handle_open_editor(&mut self) -> Task<Message> {
        let Some(ref config_name) = self.selected_config else {
            error!("No configuration selected");
            return Task::none();
        };

        let Some(entry) = self.configs.get(config_name) else {
            error!("Configuration not found: {}", config_name);
            return Task::none();
        };

        // Read file content fresh from disk
        let config_content = match fs::read_to_string(&entry.config.path) {
            Ok(content) => content,
            Err(e) => {
                error!("Failed to read config file: {}", e);
                return Task::none();
            }
        };

        self.editor_state = Some(EditorState {
            config_name: config_name.clone(),
            content: text_editor::Content::with_text(&config_content),
        });

        info!("Editor opened for config: {}", config_name);
        Task::none()
    }

    /// Handles text editor actions in the modal.
    pub fn handle_editor_action(&mut self, action: text_editor::Action) -> Task<Message> {
        if let Some(editor_state) = self.editor_state.as_mut() {
            editor_state.content.perform(action);
            debug!("Editor action applied");
        }
        Task::none()
    }

    /// Closes the editor modal without saving.
    pub fn handle_close_editor(&mut self) -> Task<Message> {
        let editor_state = match self.editor_state.as_ref() {
            Some(state) => state,
            None => return Task::none(),
        };

        let Some(ref config_name) = self.selected_config else {
            error!("No configuration selected");
            self.editor_state = None;
            return Task::none();
        };

        let Some(entry) = self.configs.get(config_name) else {
            error!("Configuration not found: {}", config_name);
            self.editor_state = None;
            return Task::none();
        };

        // Read original content from disk to compare
        let original_content = match fs::read_to_string(&entry.config.path) {
            Ok(content) => content,
            Err(e) => {
                error!("Failed to read config file: {}", e);
                self.editor_state = None;
                return Task::none();
            }
        };

        let current_content = editor_state.content.text();

        // Check if there are unsaved changes
        if original_content != current_content {
            // Show confirmation dialog
            let confirmation_state = ConfirmationState {
                title: "Unsaved Changes".to_string(),
                message: "You have unsaved changes. Are you sure you want to discard them?"
                    .to_string(),
                confirm_action: ConfirmAction::DiscardEditorChanges,
            };
            return Task::done(Message::Confirm(ConfirmMsg::Show(confirmation_state)));
        }

        // No changes, close immediately
        if let Some(editor_state) = self.editor_state.take() {
            info!(
                "Editor closed without changes for config: {}",
                editor_state.config_name
            );
        }
        Task::none()
    }

    /// Saves changes from the editor and closes the modal (keeps editor open on I/O failure).
    pub fn handle_save_editor(&mut self) -> Task<Message> {
        let Some(ref config_name) = self.selected_config else {
            error!("No configuration selected");
            return Task::none();
        };

        let Some(entry) = self.configs.get_mut(config_name) else {
            error!("Configuration not found: {}", config_name);
            return Task::none();
        };

        let Some(editor_state) = self.editor_state.as_ref() else {
            error!("No editor state to save");
            return Task::none();
        };

        let config_content = zeroize::Zeroizing::new(editor_state.content.text());

        // Save to disk atomically with 0600 permissions
        match write_config_file_secure(&entry.config.path, &config_content) {
            Ok(_) => {
                info!("Config file saved: {}", entry.config.path.display());
                self.editor_state = None;

                // Load with Turbo's real loader and validate, surfacing the
                // exact error (secrets are never included in the message).
                load_entry_config(entry, true);
            }
            Err(e) => {
                error!("Failed to save config file: {}", e);
                entry.parse_error = Some(format!("Failed to save config file: {e}"));
            }
        }

        Task::none()
    }

    // ========== Camouflage Pin Handlers ==========

    /// Fetches the selected config's server certificate pin over TLS.
    ///
    /// The pin is only *shown* first: inserting it into the config requires
    /// an explicit confirmation (a fetched pin is trust-on-first-use).
    pub fn handle_fetch_pin(&mut self) -> Task<Message> {
        if self.editor_state.is_some() || self.pin_paste_state.is_some() || self.pin_fetch_in_flight
        {
            return Task::none();
        }

        let Some(config_name) = self.selected_config.clone() else {
            error!("No configuration selected");
            return Task::none();
        };
        let Some(entry) = self.configs.get(&config_name) else {
            error!("Configuration not found: {}", config_name);
            return Task::none();
        };

        // Parse only: a config without pins is exactly the one that needs
        // this feature, so it must not be rejected by validate() here.
        let config = match load_config(&entry.config.path) {
            Ok(config) => config,
            Err(e) => {
                // Rendered without source text: a secret pasted into a broken
                // line of this config must not reach the UI or the log.
                let message = safe_load_error(e);
                if let Some(entry) = self.configs.get_mut(&config_name) {
                    entry.parse_error = Some(message);
                }
                return Task::none();
            }
        };

        // Bare host for the fetch; display/logging re-bracket IPv6.
        let host = config.server.bare_host().to_string();
        let port = config.server.port;
        // Turbo mode authenticates the target SNI; plain mode follows the
        // normal connection SNI resolution (transport.sni, then host).
        let sni = if config.camouflage.is_turbo() {
            Some(config.camouflage.target_sni.clone())
        } else {
            config.transport.sni.clone()
        };
        // Carries mode, secret and target_sni: in turbo mode the fetch must
        // authenticate exactly like a real client.
        let camouflage = config.camouflage.clone();

        let target = super::utils::format_host_port(&host, port);
        // Debug formatting escapes any control characters in the configured host.
        info!("Fetching server pin from {:?}", target);
        self.pin_fetch_in_flight = true;

        Task::future(async move {
            let result = turbo::protocol::camouflage::pin::fetch_server_pin(
                &host,
                port,
                sni.as_deref(),
                Some(&camouflage),
                Duration::from_secs(10),
            )
            .await
            .map_err(GuiError::from);

            Message::Pin(PinMsg::FetchCompleted(config_name, target, result))
        })
    }

    /// Shows a fetched pin (with its certificate summary and TOFU warning) and
    /// asks for confirmation before inserting it.
    pub fn handle_fetch_pin_completed(
        &mut self,
        config_name: String,
        target: String,
        result: std::result::Result<(String, String), GuiError>,
    ) -> Task<Message> {
        self.pin_fetch_in_flight = false;

        let confirmation = match result {
            Ok((pin, summary)) => ConfirmationState {
                title: "Fetched server pin".to_string(),
                // The TOFU warning comes first: the certificate summary is
                // attacker-controlled text and must never push it out of view.
                message: format!(
                    "WARNING: a fetched pin is trust-on-first-use (TOFU). Compare it with the \
                     output of `turbo pin --cert <server_cert.pem>` from the server operator \
                     before trusting it.\n\n\
                     Fetch pin for '{config_name}' at {target}?\n\n\
                     Pin: {pin}\nCertificate: {summary}\n\n\
                     Insert it into camouflage.server_pins?"
                ),
                confirm_action: ConfirmAction::InsertPin { config_name, pin },
            },
            Err(e) => ConfirmationState {
                title: "Could not fetch server pin".to_string(),
                message: format!("Fetch pin for '{config_name}' at {target} failed: {e}"),
                confirm_action: ConfirmAction::Dismiss,
            },
        };

        Task::done(Message::Confirm(ConfirmMsg::Show(confirmation)))
    }

    /// Opens the "Paste pin" modal for the selected config.
    pub fn handle_open_pin_paste(&mut self) -> Task<Message> {
        if self.editor_state.is_some() {
            return Task::none();
        }

        let Some(config_name) = self.selected_config.clone() else {
            error!("No configuration selected");
            return Task::none();
        };

        self.pin_paste_state = Some(PinPasteState {
            config_name,
            value: String::new(),
            error: None,
        });
        Task::none()
    }

    /// Updates the pasted pin text and clears the previous error.
    pub fn handle_pin_paste_changed(&mut self, value: String) -> Task<Message> {
        if let Some(state) = self.pin_paste_state.as_mut() {
            state.value = value;
            state.error = None;
        }
        Task::none()
    }

    /// Validates the pasted pin with Turbo's `parse_pin` and inserts it.
    pub fn handle_confirm_pin_paste(&mut self) -> Task<Message> {
        let Some(mut state) = self.pin_paste_state.take() else {
            return Task::none();
        };

        // Outer whitespace from a copy/paste is harmless to trim and cannot
        // weaken validation.
        let pin = state.value.trim().to_string();
        if let Err(e) = turbo::protocol::camouflage::pin::parse_pin(&pin) {
            state.error = Some(e.to_string());
            self.pin_paste_state = Some(state);
            return Task::none();
        }

        match self.insert_pin(&state.config_name, &pin) {
            Ok(()) => Task::none(),
            Err(e) => {
                state.error = Some(e);
                self.pin_paste_state = Some(state);
                Task::none()
            }
        }
    }

    /// Closes the "Paste pin" modal.
    pub fn handle_cancel_pin_paste(&mut self) -> Task<Message> {
        self.pin_paste_state = None;
        Task::none()
    }

    /// Inserts a pin into the config file's `camouflage.server_pins` while
    /// preserving comments and formatting, verifies the edited file with the
    /// real loader and restores the original on any failure.
    fn insert_pin(&mut self, config_name: &str, pin: &str) -> std::result::Result<(), String> {
        let Some(entry) = self.configs.get_mut(config_name) else {
            return Err(format!("configuration not found: {config_name}"));
        };
        let path = entry.config.path.clone();

        let original = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let updated = crate::toml_pins::insert_server_pin(&original, pin)?;

        if updated != original {
            write_and_verify(&path, &original, &updated, |edited| {
                let config = load_config(edited).map_err(|e| {
                    // Never echo the edited file's source text.
                    format!(
                        "the edited config could not be loaded: {}",
                        safe_load_error(e)
                    )
                })?;
                if config.camouflage.server_pins.iter().any(|p| p == pin) {
                    Ok(())
                } else {
                    Err("the pin was not present after reloading the edited config".to_string())
                }
            })?;
            info!("Inserted server pin into {}", path.display());
        }

        load_entry_config(entry, true);
        Ok(())
    }

    // ========== Connection State Machine Handlers ==========

    /// Handles VPN connection request.
    /// Transitions: Idle/Error -> Connecting
    pub fn handle_connect(&mut self) -> Task<Message> {
        if self.editor_state.is_some() {
            return Task::none();
        }

        let Some(ref config_name) = self.selected_config else {
            error!("No configuration selected");
            return Task::none();
        };

        let Some(entry) = self.configs.get_mut(config_name) else {
            error!("Configuration not found: {}", config_name);
            return Task::none();
        };

        if entry.state.has_active_instance() {
            warn!(
                "Config {} is already connecting/connected; ignoring duplicate request",
                config_name
            );
            return Task::none();
        }

        if let Err(e) = validation::validate_config_name(config_name) {
            entry.state = ConfigState::Error { error: e.into() };
            return Task::none();
        }

        // Validate exactly like the daemon will before starting: surface the
        // exact error in the UI instead of spawning a process that fails.
        load_entry_config(entry, true);
        if let Some(err) = entry.parse_error.clone() {
            entry.state = ConfigState::Error {
                error: GuiError::other(err),
            };
            return Task::none();
        }

        let config_name = config_name.clone();
        let config_path = entry.config.path.clone();

        // Set state to Connecting immediately (instance will be set when IPC connects)
        entry.state = ConfigState::Connecting {
            started_at: Instant::now(),
            instance: None,
        };

        Task::future(async move {
            info!("Connecting to instance: {}", config_name);

            match TurboInstance::start(config_name.clone(), config_path).await {
                Ok((instance, metrics)) => {
                    info!(
                        "Instance {} started, waiting for VPN connection",
                        config_name
                    );
                    Message::Instance(InstanceMsg::ConnectedInstance(instance, metrics))
                }
                Err(e) => {
                    error!("Failed to start Turbo instance: {}", e);
                    Message::Instance(InstanceMsg::ConnectFailed(config_name, e.into()))
                }
            }
        })
    }

    /// Handles VPN disconnection request.
    /// Transitions: Connected -> Disconnecting -> Idle
    pub fn handle_disconnect(&mut self) -> Task<Message> {
        if self.editor_state.is_some() {
            return Task::none();
        }

        let Some(ref config_name) = self.selected_config else {
            error!("No configuration selected");
            return Task::none();
        };

        let Some(entry) = self.configs.get_mut(config_name) else {
            error!("Configuration not found: {}", config_name);
            return Task::none();
        };

        let mut instance = match std::mem::take(&mut entry.state) {
            ConfigState::Connected { instance, .. } => instance,
            other => {
                entry.state = other;
                error!("Cannot disconnect: not in Connected state");
                return Task::none();
            }
        };

        entry.state = ConfigState::Disconnecting;
        let config_name = config_name.clone();

        info!("Disconnecting instance: {}", config_name);

        Task::future(async move {
            match instance.stop().await {
                Ok(_) => info!("Instance {} disconnected", config_name),
                Err(e) => error!("Failed to stop client instance: {}", e),
            }

            Message::Instance(InstanceMsg::Disconnected)
        })
    }

    /// Handles cancellation of an in-progress connection.
    /// Transitions: Connecting -> Idle
    pub fn handle_cancel_connect(&mut self) -> Task<Message> {
        let Some(ref config_name) = self.selected_config else {
            error!("No configuration selected");
            return Task::none();
        };

        let Some(entry) = self.configs.get_mut(config_name) else {
            error!("Configuration not found: {}", config_name);
            return Task::none();
        };

        // Get the current state and extract instance if in Connecting state
        match std::mem::take(&mut entry.state) {
            ConfigState::Connecting { instance, .. } => {
                info!("Cancelling connection for: {}", config_name);

                // Transition to Idle immediately
                entry.state = ConfigState::Idle;

                let config_name = config_name.clone();

                // Send shutdown to daemon via IPC if we have an instance
                if let Some(inst) = instance {
                    Task::future(async move {
                        if let Some(ipc_client) = inst.ipc_client() {
                            let mut conn = ipc_client.lock().await;
                            if let Err(e) = conn.send(&IpcMessage::Shutdown).await {
                                warn!("Failed to send shutdown to daemon: {}", e);
                            } else {
                                info!("Sent shutdown to daemon for {}", config_name);
                            }
                        }
                        Message::Instance(InstanceMsg::Disconnected)
                    })
                } else {
                    // No instance yet (still spawning daemon), just transition to Idle
                    // The async task will return ConnectFailed or ConnectedInstance,
                    // which we'll ignore since we're now Idle
                    info!("Cancelled before daemon connected for {}", config_name);
                    Task::none()
                }
            }
            other => {
                // Not in Connecting state, put it back
                entry.state = other;
                warn!("Cannot cancel: not in Connecting state");
                Task::none()
            }
        }
    }

    /// Handles periodic metrics updates for all connected and connecting instances.
    /// Also polls instances in `Connecting` state to detect when they become `Connected`.
    pub fn handle_update_metrics(&self) -> Task<Message> {
        let tasks: Vec<Task<Message>> = self
            .configs
            .iter()
            .filter_map(|(name, entry)| {
                let instance = match &entry.state {
                    ConfigState::Connected { instance, .. } => instance,
                    ConfigState::Connecting {
                        instance: Some(instance),
                        ..
                    } => instance,
                    _ => return None,
                };
                let name = name.clone();
                let ipc_client = instance.ipc_client()?.clone();
                Some((name, ipc_client))
            })
            .map(|(name, ipc_client)| {
                Task::future(async move {
                    let mut conn = ipc_client.lock().await;
                    if let Err(e) = conn.send(&IpcMessage::GetStatus).await {
                        return Message::Instance(InstanceMsg::DisconnectedWithError(
                            name,
                            GuiError::ipc(e.to_string()),
                        ));
                    }
                    match conn.recv().await {
                        Ok(IpcMessage::StatusUpdate(status)) => match status.status {
                            ConnectionStatus::Disconnected => {
                                Message::Instance(InstanceMsg::DisconnectedWithError(
                                    name,
                                    GuiError::connection_closed("Connection lost"),
                                ))
                            }
                            ConnectionStatus::Error(err) => {
                                Message::Instance(InstanceMsg::DisconnectedWithError(name, err))
                            }
                            ConnectionStatus::Connecting => {
                                // Still connecting, no state change needed
                                Message::System(SystemMsg::Noop)
                            }
                            ConnectionStatus::Connected => {
                                Message::Instance(InstanceMsg::StatusUpdated(name, status.metrics))
                            }
                        },
                        Ok(IpcMessage::Error(err)) => {
                            Message::Instance(InstanceMsg::DisconnectedWithError(name, err))
                        }
                        Ok(other) => Message::Instance(InstanceMsg::DisconnectedWithError(
                            name,
                            GuiError::ipc(format!("Unexpected IPC message: {:?}", other)),
                        )),
                        Err(e) => Message::Instance(InstanceMsg::DisconnectedWithError(
                            name,
                            GuiError::ipc(e.to_string()),
                        )),
                    }
                })
            })
            .collect();

        Task::batch(tasks)
    }

    /// Handles disconnection with error.
    /// Transitions: Any -> Error
    pub fn handle_disconnected_with_error(
        &mut self,
        name: String,
        error: GuiError,
    ) -> Task<Message> {
        info!("Config {} disconnected with error: {}", name, error);
        if let Some(entry) = self.configs.get_mut(&name) {
            entry.state = ConfigState::Error { error };
        }
        Task::none()
    }

    /// Handles successful instance startup (daemon connected, VPN connecting).
    /// Transitions: Idle -> Connecting
    /// The daemon is now connected via IPC and starting the VPN connection.
    pub fn handle_connected_instance(
        &mut self,
        mut instance: TurboInstance,
        metrics: Option<ConnectionMetrics>,
    ) -> Task<Message> {
        let name = instance.name.clone();

        let Some(entry) = self.configs.get_mut(&name) else {
            warn!("Config {} not found for connected instance; stopping", name);
            return Task::future(async move {
                let _ = instance.stop().await;
                Message::System(SystemMsg::Noop)
            });
        };

        // If the user already cancelled while the daemon was still spawning,
        // stop the late-arriving daemon immediately instead of resurrecting it.
        if !matches!(entry.state, ConfigState::Connecting { .. }) {
            info!(
                "Ignoring late connected instance for {} (state is {:?}); stopping daemon",
                name, entry.state
            );
            return Task::future(async move {
                let _ = instance.stop().await;
                Message::System(SystemMsg::Noop)
            });
        }

        // If we have metrics, go straight to Connected
        // Otherwise, update Connecting state with the instance
        if metrics.is_some() {
            info!("Instance {} fully connected", name);
            entry.state = ConfigState::Connected { instance, metrics };
        } else {
            info!("Instance {} daemon started, VPN connecting", name);
            let started_at = match &entry.state {
                ConfigState::Connecting { started_at, .. } => *started_at,
                _ => Instant::now(),
            };
            entry.state = ConfigState::Connecting {
                started_at,
                instance: Some(instance),
            };
        }

        Task::none()
    }

    /// Handles status/metrics update from daemon.
    /// May transition Connecting -> Connected when VPN is ready.
    pub fn handle_status_updated(
        &mut self,
        name: String,
        metrics: Option<ConnectionMetrics>,
    ) -> Task<Message> {
        let Some(entry) = self.configs.get_mut(&name) else {
            return Task::none();
        };

        match std::mem::take(&mut entry.state) {
            ConfigState::Connecting {
                instance: Some(instance),
                ..
            } => {
                // VPN is now connected
                info!("Instance {} VPN connected", name);
                entry.state = ConfigState::Connected { instance, metrics };
            }
            ConfigState::Connecting { instance: None, .. } => {
                // No instance yet, can't transition - put state back
                warn!("Status update for {} but no instance yet", name);
                entry.state = ConfigState::Connecting {
                    started_at: Instant::now(),
                    instance: None,
                };
            }
            ConfigState::Connected { instance, .. } => {
                // Update metrics
                entry.state = ConfigState::Connected { instance, metrics };
            }
            other => {
                // Put it back unchanged
                entry.state = other;
            }
        }

        Task::none()
    }

    /// Handles successful disconnection.
    /// Transitions: Disconnecting -> Idle
    pub fn handle_disconnected(&mut self) -> Task<Message> {
        let Some(ref config_name) = self.selected_config else {
            error!("No configuration selected");
            return Task::none();
        };

        let Some(entry) = self.configs.get_mut(config_name) else {
            error!("Configuration not found: {}", config_name);
            return Task::none();
        };

        if !matches!(entry.state, ConfigState::Disconnecting) {
            debug!(
                "Ignoring Disconnected message for {} in state {:?}",
                config_name, entry.state
            );
            return Task::none();
        }

        info!("Instance {} disconnected successfully", config_name);
        entry.state = ConfigState::Idle;
        Task::none()
    }

    /// Handles a successful connection event (legacy handler).
    pub fn handle_connected(&mut self, _config_name: String) -> Task<Message> {
        Task::none()
    }

    /// Handles a failed connection attempt.
    /// Transitions: Connecting -> Error (ignored if already cancelled to Idle)
    pub fn handle_connect_failed(&mut self, config_name: String, error: GuiError) -> Task<Message> {
        info!("Connection failed for {}: {}", config_name, error);
        if let Some(entry) = self.configs.get_mut(&config_name) {
            if matches!(entry.state, ConfigState::Connecting { .. }) {
                entry.state = ConfigState::Error { error };
            }
        }
        Task::none()
    }

    // ========== Window Lifecycle Handlers ==========

    /// Handles window closed event - shuts down all connected and connecting
    /// daemons cleanly before exiting.
    pub fn handle_window_closed(&mut self, _window_id: iced::window::Id) -> Task<Message> {
        info!("Window closed, shutting down application");

        let shutdown_tasks: Vec<Task<Message>> = self
            .configs
            .iter_mut()
            .filter_map(|(name, entry)| {
                let maybe_instance = match &entry.state {
                    ConfigState::Connected { instance, .. } => Some(instance),
                    ConfigState::Connecting {
                        instance: Some(instance),
                        ..
                    } => Some(instance),
                    _ => None,
                };
                maybe_instance.map(|instance| {
                    let name = name.clone();
                    let mut instance = instance.clone();
                    Task::future(async move {
                        if let Err(e) = instance.stop().await {
                            error!("Failed to stop instance {}: {}", name, e);
                        }
                        Message::Instance(InstanceMsg::Disconnected)
                    })
                })
            })
            .collect();

        for entry in self.configs.values_mut() {
            entry.state = ConfigState::Idle;
        }

        Task::batch(shutdown_tasks).chain(Task::future(exit()))
    }

    // ========== Confirmation Modal Handlers ==========

    /// Shows a confirmation modal with the given state.
    pub fn handle_show_confirmation(&mut self, state: ConfirmationState) -> Task<Message> {
        self.confirmation_state = Some(state);
        Task::none()
    }

    /// Handles confirmation action (user clicked Confirm).
    pub fn handle_confirm(&mut self) -> Task<Message> {
        let confirmation_state = match self.confirmation_state.take() {
            Some(state) => state,
            None => {
                error!("No confirmation state to confirm");
                return Task::none();
            }
        };

        match confirmation_state.confirm_action {
            ConfirmAction::DeleteConfig(config_name) => self.perform_delete_config(config_name),
            ConfirmAction::DiscardEditorChanges => {
                self.editor_state = None;
                Task::none()
            }
            ConfirmAction::InsertPin { config_name, pin } => {
                match self.insert_pin(&config_name, &pin) {
                    Ok(()) => Task::none(),
                    Err(e) => Task::done(Message::Confirm(ConfirmMsg::Show(ConfirmationState {
                        title: "Could not insert pin".to_string(),
                        message: e,
                        confirm_action: ConfirmAction::Dismiss,
                    }))),
                }
            }
            ConfirmAction::Dismiss => Task::none(),
        }
    }

    /// Handles cancel action (user clicked Cancel).
    pub fn handle_cancel_confirmation(&mut self) -> Task<Message> {
        self.confirmation_state = None;
        Task::none()
    }

    /// Performs the actual deletion of a configuration.
    fn perform_delete_config(&mut self, config_name: String) -> Task<Message> {
        let Some(entry) = self.configs.get(&config_name) else {
            error!("Configuration not found: {}", config_name);
            return Task::none();
        };

        match fs::remove_file(&entry.config.path) {
            Ok(_) => {
                info!("Config file deleted: {}", entry.config.path.display());
            }
            Err(e) => {
                error!("Failed to delete config file: {}", e);
            }
        }

        self.configs.remove(&config_name);

        // If this was the selected config, clear the selection
        if self.selected_config.as_ref() == Some(&config_name) {
            self.selected_config = None;
        }

        Task::none()
    }
}

/// Exits the application gracefully.
async fn exit() -> Message {
    process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn client_config_template_matches_example() {
        // The GUI template is a copy of the workspace example; it lives in
        // the crate so the published package builds on its own. The workspace
        // example is not part of the packaged crate, so the comparison only
        // runs inside the repository checkout.
        let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples");
        if !examples.is_dir() {
            return;
        }
        let example = std::fs::read_to_string(examples.join("client.toml"))
            .expect("examples/client.toml must be readable in a repository checkout");
        assert_eq!(
            CLIENT_CONFIG_TEMPLATE, example,
            "turbo-gui/resources/client.toml must stay identical to examples/client.toml"
        );
    }

    fn write_temp_config(content: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "turbo-gui-validation-{}-{:?}.toml",
            std::process::id(),
            std::thread::current().id()
        ));
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(content.as_bytes()).unwrap();
        path
    }

    fn entry_for(path: std::path::PathBuf) -> ConfigEntry {
        ConfigEntry {
            config: TurboConfig {
                name: "test".to_string(),
                path,
            },
            state: ConfigState::default(),
            parsed: None,
            parse_error: None,
        }
    }

    #[test]
    fn validated_load_surfaces_the_exact_error_without_secrets() {
        let sentinel = "validation-secret-sentinel-0123456789";
        let toml = format!(
            r#"
[server]
host = "example.com"

[authentication]
username = "user"
password = "pass"

[transport]
protocols = ["tcp"]

[camouflage]
mode = "turbo"
target_sni = "www.example.com"
secret = "0123456789abcdef0123456789abcdef"
server_pins = ["{sentinel}"]

[log]
level = "info"
"#
        );
        let path = write_temp_config(&toml);
        let mut entry = entry_for(path.clone());

        load_entry_config(&mut entry, true);

        let error = entry.parse_error.expect("invalid pin must be reported");
        assert!(error.contains("camouflage.server_pins"), "{error}");
        assert!(!error.contains(sentinel), "error must not echo the value");
        assert!(entry.parsed.is_some(), "parsed config stays visible");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn validated_load_accepts_a_valid_config() {
        let toml = r#"
[server]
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

[log]
level = "info"
"#;
        let path = write_temp_config(toml);
        let mut entry = entry_for(path.clone());

        load_entry_config(&mut entry, true);

        assert_eq!(entry.parse_error, None);
        assert!(entry.parsed.is_some());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn parse_failure_clears_the_parsed_config() {
        let path = write_temp_config("[server\nhost = ");
        let mut entry = entry_for(path.clone());

        load_entry_config(&mut entry, false);

        assert!(entry.parsed.is_none());
        assert!(entry.parse_error.is_some());
        let _ = fs::remove_file(path);
    }
    fn gui_with_config(name: &str, path: std::path::PathBuf) -> TurboGui {
        let mut configs = std::collections::BTreeMap::new();
        configs.insert(name.to_string(), entry_for(path));
        TurboGui {
            config_dir: std::env::temp_dir(),
            configs,
            load_errors: Vec::new(),
            selected_config: Some(name.to_string()),
            editor_state: None,
            confirmation_state: None,
            pin_paste_state: None,
            pin_fetch_in_flight: false,
        }
    }

    const VALID_TOML: &str = r#"
[server]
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

[log]
level = "info"
"#;

    const GOOD_PIN: &str = "sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=";

    #[test]
    fn failed_verification_restores_the_original_file() {
        let path = write_temp_config("[camouflage]\n");
        let original = fs::read_to_string(&path).unwrap();

        let err = write_and_verify(&path, &original, "[camouflage]\nserver_pins = []\n", |_| {
            Err("verification failed".to_string())
        })
        .unwrap_err();

        assert!(err.contains("verification failed"), "{err}");
        assert!(err.contains("restored"), "{err}");
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn insert_pin_writes_it_once_and_updates_the_entry() {
        let path = write_temp_config(VALID_TOML);
        let mut gui = gui_with_config("test", path.clone());

        gui.insert_pin("test", GOOD_PIN).unwrap();

        let content = fs::read_to_string(&path).unwrap();
        assert_eq!(content.matches(GOOD_PIN).count(), 1, "{content}");
        let entry = &gui.configs["test"];
        assert_eq!(entry.parse_error, None);
        assert!(entry
            .parsed
            .as_ref()
            .unwrap()
            .camouflage
            .server_pins
            .contains(&GOOD_PIN.to_string()));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn insert_pin_with_an_invalid_pin_leaves_the_file_unchanged() {
        let path = write_temp_config(VALID_TOML);
        let before = fs::read_to_string(&path).unwrap();
        let mut gui = gui_with_config("test", path.clone());

        assert!(gui.insert_pin("test", "not-a-pin").is_err());

        assert_eq!(fs::read_to_string(&path).unwrap(), before);
        let _ = fs::remove_file(path);
    }
}

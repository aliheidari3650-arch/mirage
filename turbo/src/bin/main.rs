use std::io::Write;
use std::path::PathBuf;
use std::process::exit;

use clap::Parser;

use tracing::{error, info};
use turbo::config::{
    user_safe_config_error, ClientConfig, ConfigErrorOrigin, FromPath, ServerConfig,
};
use turbo::network::interface::tun_rs::TunRsInterface;
use turbo::utils::tracing::log_subscriber;
use turbo::Result;

#[derive(Parser)]
#[command(
    name = "turbo",
    version,
    about = "Turbo VPN - Stealth L3 VPN with Camouflage and Traffic Obfuscation"
)]
enum Cli {
    /// Run as VPN client
    Client {
        #[arg(long, default_value = "client.toml")]
        config: PathBuf,
        #[arg(long, default_value = "TURBO_")]
        env_prefix: String,
    },
    /// Run as VPN server
    Server {
        #[arg(long, default_value = "server.toml")]
        config: PathBuf,
        #[arg(long, default_value = "TURBO_")]
        env_prefix: String,
    },
    /// Manage users
    Users {
        #[arg(short, long, group = "mode")]
        add: bool,
        #[arg(short, long, group = "mode")]
        delete: bool,
        #[arg(requires = "mode", default_value = "users")]
        users_file_path: PathBuf,
    },
    /// Print or fetch the public-key pin for camouflage.server_pins
    Pin {
        /// Path to the server certificate (PEM), e.g. server_cert.pem
        #[arg(long, group = "pin_source")]
        cert: Option<PathBuf>,
        /// Fetch the pin from a running server: host:port (IPv6 hosts as
        /// [addr]:port). The target may be omitted when --config is given.
        #[arg(long, group = "pin_source", num_args = 0..=1, default_missing_value = "")]
        fetch: Option<String>,
        /// Client config to read host, port, SNI and camouflage settings from
        #[arg(long, requires = "fetch")]
        config: Option<PathBuf>,
        /// SNI to use when fetching (default: the config's target SNI or the host)
        #[arg(long, requires = "fetch")]
        sni: Option<String>,
    },
    /// Run or manage the built-in browser Web Management Panel
    Panel {
        #[command(subcommand)]
        command: PanelCommand,
    },
}

#[derive(clap::Subcommand)]
enum PanelCommand {
    /// Start the HTTPS/HTTP browser management panel
    Serve {
        #[arg(long, default_value = "/etc/turbo/panel.json")]
        config: PathBuf,
    },
    /// Initialize /etc/turbo/panel.json with Argon2id credentials and random stealth URL path
    Init {
        #[arg(long, default_value = "/etc/turbo/panel.json")]
        config: PathBuf,
        #[arg(long, default_value = "/etc/turbo/server.toml")]
        server_config: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8443")]
        bind: String,
        #[arg(long)]
        public_host: String,
        #[arg(long, default_value = "admin")]
        username: String,
        /// Read admin password from stdin (avoids exposing secrets in process list); if omitted, auto-generates a strong password
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        #[arg(long)]
        tls_key: Option<PathBuf>,
        #[arg(long, default_value = "turbo-server")]
        service_name: String,
        /// Output JSON for installer scripts
        #[arg(long)]
        json: bool,
    },
    /// Reset admin username/password or rotate the stealth secret URL path
    Passwd {
        #[arg(long, default_value = "/etc/turbo/panel.json")]
        config: PathBuf,
        #[arg(long)]
        username: Option<String>,
        /// Read new password from stdin; if omitted and --rotate-path is not set, generates a random strong password
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        rotate_path: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show the configured panel URL, bind address, and admin username
    Info {
        #[arg(long, default_value = "/etc/turbo/panel.json")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    let mut default_logger = Some(tracing::subscriber::set_default(log_subscriber("info")));
    let cli = Cli::parse();

    let result = match cli {
        Cli::Client { config, env_prefix } => {
            run_client(config, env_prefix, &mut default_logger).await
        }
        Cli::Server { config, env_prefix } => {
            run_server(config, env_prefix, &mut default_logger).await
        }
        Cli::Users {
            add,
            delete,
            users_file_path,
        } => run_users(add, delete, users_file_path),
        Cli::Pin {
            cert,
            fetch,
            config,
            sni,
        } => run_pin(cert, fetch, config, sni).await,
        Cli::Panel { command } => run_panel(command).await,
    };

    if let Err(e) = result {
        error!("A critical error occurred: {e}");
        exit(1);
    }
}

const BANNER_ANSI: &str = include_str!("../../resources/banner.ansi");
const BANNER_PLAIN: &str = include_str!("../../resources/banner.txt");

/// Prints the Turbo Dragon brand banner to stderr on interactive server/client launch.
fn print_banner(mode: &str) {
    use std::io::IsTerminal;
    if std::env::var_os("TURBO_NO_BANNER").is_some() {
        return;
    }
    let use_color = std::io::stderr().is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true);
    let mut stderr = std::io::stderr().lock();
    let _ = stderr.write_all(if use_color {
        BANNER_ANSI.as_bytes()
    } else {
        BANNER_PLAIN.as_bytes()
    });
    let _ = writeln!(
        stderr,
        "  Starting Turbo VPN v{} ({} mode)\n",
        env!("CARGO_PKG_VERSION"),
        mode
    );
}

// ─── Client ──────────────────────────────────────────────────────────────────

async fn run_client(
    config_path: PathBuf,
    env_prefix: String,
    default_logger: &mut Option<tracing::subscriber::DefaultGuard>,
) -> Result<()> {
    print_banner("client");
    let config = ClientConfig::from_path(&config_path, &env_prefix).map_err(|e| {
        turbo::TurboError::config_error(user_safe_config_error(&ConfigErrorOrigin::Loaded(e)))
    })?;
    config.validate().map_err(|e| {
        turbo::TurboError::config_error(user_safe_config_error(&ConfigErrorOrigin::Validation(e)))
    })?;
    tracing::subscriber::set_global_default(log_subscriber(&config.log.level))?;
    // Release the temporary main-thread guard so `config.log.level` takes effect here too.
    default_logger.take();

    let mut client = turbo::client::TurboClient::new(config);

    // Reconnection Loop
    loop {
        match client
            .start::<TunRsInterface, _>(Some(shutdown_signal()), None)
            .await
        {
            Ok(_) => {
                info!("Client stopped gracefully.");
                break Ok(());
            }
            Err(e) => {
                error!("Connection failed: {}", e);
                let retry_interval =
                    std::time::Duration::from_secs(client.config().connection.retry_interval_s);
                info!("Reconnecting in {:?}...", retry_interval);

                tokio::select! {
                    _ = tokio::time::sleep(retry_interval) => {
                        info!("Retrying connection...");
                        continue;
                    }
                    _ = shutdown_signal() => {
                        info!("Received shutdown signal during wait, exiting.");
                        break Ok(());
                    }
                }
            }
        }
    }
}

// ─── Server ──────────────────────────────────────────────────────────────────

async fn run_server(
    config_path: PathBuf,
    env_prefix: String,
    default_logger: &mut Option<tracing::subscriber::DefaultGuard>,
) -> Result<()> {
    print_banner("server");
    let config = ServerConfig::from_path(&config_path, &env_prefix).map_err(|e| {
        turbo::TurboError::config_error(user_safe_config_error(&ConfigErrorOrigin::Loaded(e)))
    })?;
    config.validate().map_err(|e| {
        turbo::TurboError::config_error(user_safe_config_error(&ConfigErrorOrigin::Validation(e)))
    })?;
    tracing::subscriber::set_global_default(log_subscriber(&config.log.level))?;
    // Release the temporary main-thread guard so `config.log.level` takes effect here too.
    default_logger.take();

    let server = turbo::server::TurboServer::new(config)?;
    server.run::<TunRsInterface>().await
}

// ─── Users ───────────────────────────────────────────────────────────────────

/// Rejects usernames that would corrupt the `username:hash\n` file or inject
/// quotes/HTML/shell characters when displayed in the Web Management Panel.
fn validate_username(username: &str) -> Result<()> {
    if username.is_empty() || username.len() > 64 {
        return Err(turbo::TurboError::config_error(
            "Username must be 1..=64 characters",
        ));
    }
    if username == "."
        || username == ".."
        || !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(turbo::TurboError::config_error(
            "Username may only contain ASCII letters, digits, '_', '-', and '.'",
        ));
    }
    Ok(())
}

fn run_users(add: bool, delete: bool, users_file_path: PathBuf) -> Result<()> {
    use argon2::password_hash::SaltString;
    use argon2::{Argon2, PasswordHasher};
    use dashmap::DashMap;
    use rand_core::OsRng;
    use rpassword::prompt_password;
    use turbo::users_file::{load_users_file, save_users_file, User};
    use turbo::TurboError;
    use zeroize::Zeroizing;

    fn prompt_username() -> Result<String> {
        let mut username = String::new();
        print!("Enter the username: ");
        std::io::stdout().flush()?;
        std::io::stdin().read_line(&mut username)?;
        Ok(username.trim_end().to_owned())
    }

    fn hash_password(password: Zeroizing<String>) -> Result<String> {
        let argon = Argon2::default();
        let salt = SaltString::generate(&mut OsRng);
        let password_hash = argon
            .hash_password(password.as_bytes(), salt.as_salt())
            .map_err(|e| TurboError::system(format!("Failed to hash password: {e}")))?;
        Ok(password_hash.to_string())
    }

    fn add_user(users: DashMap<String, User>) -> Result<DashMap<String, User>> {
        let username = prompt_username()?;
        validate_username(&username)?;
        let password = Zeroizing::new(prompt_password(format!(
            "Enter password for user '{username}': "
        ))?);
        let password_again = Zeroizing::new(prompt_password(format!(
            "Confirm password for user '{username}': "
        ))?);

        if password.as_str() != password_again.as_str() {
            drop(password);
            drop(password_again);
            eprintln!("Passwords do not match");
            exit(1);
        }
        drop(password_again);

        let password_hash = hash_password(password)?;
        users.insert(username.clone(), User::new(username, password_hash));
        Ok(users)
    }

    fn remove_user(users: DashMap<String, User>) -> Result<DashMap<String, User>> {
        let username = prompt_username()?;
        match users.remove(&username) {
            Some(_) => Ok(users),
            None => {
                eprintln!("User does not exist: {username}");
                exit(1);
            }
        }
    }

    let mut users = if add && !users_file_path.exists() {
        eprintln!("Users file not found, creating new one.");
        DashMap::new()
    } else {
        load_users_file(&users_file_path)?
    };

    users = match (add, delete) {
        (true, false) => add_user(users)?,
        (false, true) => remove_user(users)?,
        _ => {
            eprintln!("Either add or delete switch must be specified");
            exit(1);
        }
    };

    save_users_file(&users_file_path, users)?;
    Ok(())
}

// ─── Pin ─────────────────────────────────────────────────────────────────────

/// Prints the HPKP-style SPKI SHA-256 pin of a PEM certificate, or fetches it
/// from a running server.
///
/// Server operators run `turbo pin --cert server_cert.pem` and copy the
/// printed pin into every client's `camouflage.server_pins`. Clients that
/// cannot reach the operator can fetch it with `turbo pin --fetch host:port`,
/// which is trust-on-first-use and must be compared with the operator's pin.
async fn run_pin(
    cert_path: Option<PathBuf>,
    fetch: Option<String>,
    config_path: Option<PathBuf>,
    sni: Option<String>,
) -> Result<()> {
    match (cert_path, fetch) {
        (Some(cert_path), None) => {
            let pem = std::fs::read(&cert_path)?;
            let pin = turbo::protocol::camouflage::spki_pin_from_pem(&pem)?;
            info!(
                "Pin for {} (copy into the client's camouflage.server_pins):",
                cert_path.display()
            );
            println!("{pin}");
        }
        (None, Some(target)) => {
            // With --config, the camouflage settings (mode, secret,
            // target_sni) are read from it and host/port/SNI default to the
            // config's values; an explicit host:port still wins.
            let (host, port, sni, camouflage) = if let Some(config_path) = config_path {
                let config = ClientConfig::from_path(&config_path, "TURBO_").map_err(|e| {
                    turbo::TurboError::config_error(user_safe_config_error(
                        &ConfigErrorOrigin::Loaded(e),
                    ))
                })?;
                let (host, port) = if target.is_empty() {
                    (config.server.host.clone(), config.server.port)
                } else {
                    parse_host_port(&target)?
                };
                let sni = sni.or_else(|| {
                    if config.camouflage.is_turbo() {
                        Some(config.camouflage.target_sni.clone())
                    } else {
                        config.transport.sni.clone()
                    }
                });
                (host, port, sni, Some(config.camouflage))
            } else {
                let (host, port) = parse_host_port(&target)?;
                (host, port, sni, None)
            };

            let (pin, summary) = turbo::protocol::camouflage::pin::fetch_server_pin(
                &host,
                port,
                sni.as_deref(),
                camouflage.as_ref(),
                std::time::Duration::from_secs(10),
            )
            .await?;

            // Summary and warnings on stderr so stdout stays exactly the pin
            // (safe to pipe into a config). The summary is already sanitised
            // and length-capped by fetch_server_pin.
            eprintln!("Certificate: {summary}");
            println!("{pin}");
            eprintln!(
                "WARNING: a fetched pin is trust-on-first-use (TOFU). Compare it with the \
                 output of `turbo pin --cert <server_cert.pem>` from the server operator \
                 before trusting it."
            );
        }
        _ => {
            eprintln!("Either --cert <path> or --fetch host:port must be specified");
            exit(1);
        }
    }
    Ok(())
}

/// Parses `host:port`, accepting bracketed IPv6 literals (`[fd00::1]:443`).
fn parse_host_port(target: &str) -> Result<(String, u16)> {
    let invalid = || {
        turbo::TurboError::config_error(format!(
            "invalid address {target:?}: expected host:port (IPv6 as [addr]:port)"
        ))
    };

    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let (host, port) = rest.split_once("]:").ok_or_else(invalid)?;
        (host.to_string(), port)
    } else {
        let (host, port) = target.rsplit_once(':').ok_or_else(invalid)?;
        (host.to_string(), port)
    };

    if host.is_empty() {
        return Err(invalid());
    }
    let port: u16 = port.parse().map_err(|_| invalid())?;
    Ok((host, port))
}

// ─── Signal Handling ─────────────────────────────────────────────────────────

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(windows)]
    {
        let ctrl_close = async {
            match tokio::signal::windows::ctrl_close() {
                Ok(mut stream) => stream.recv().await,
                Err(_) => std::future::pending::<Option<()>>().await,
            }
        };
        let ctrl_shutdown = async {
            match tokio::signal::windows::ctrl_shutdown() {
                Ok(mut stream) => stream.recv().await,
                Err(_) => std::future::pending::<Option<()>>().await,
            }
        };
        let ctrl_break = async {
            match tokio::signal::windows::ctrl_break() {
                Ok(mut stream) => stream.recv().await,
                Err(_) => std::future::pending::<Option<()>>().await,
            }
        };

        tokio::select! {
            _ = ctrl_c => { info!("Received Ctrl+C, shutting down..."); },
            _ = ctrl_close => { info!("Window closed (Ctrl+Close), cleaning up..."); },
            _ = ctrl_shutdown => { info!("System shutting down, cleaning up..."); },
            _ = ctrl_break => { info!("Received Ctrl+Break, cleaning up..."); },
        }
    }

    #[cfg(not(windows))]
    {
        let terminate = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut stream) => stream.recv().await,
                Err(_) => std::future::pending::<Option<()>>().await,
            }
        };

        tokio::select! {
            _ = ctrl_c => { info!("Received Ctrl+C, shutting down..."); },
            _ = terminate => { info!("Received SIGTERM, shutting down..."); },
        }
    }
}

// ─── Web Management Panel ────────────────────────────────────────────────────

async fn run_panel(command: PanelCommand) -> Result<()> {
    use std::io::Read;
    use turbo::panel::{
        build_panel_url, init_panel_config, load_panel_config, serve_panel,
        update_panel_credentials, PanelInitParams,
    };

    let read_stdin_password = || -> Result<Option<String>> {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        let trimmed = s.trim_end_matches(&['\r', '\n'][..]).to_string();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(trimmed))
        }
    };

    match command {
        PanelCommand::Serve { config } => {
            print_banner("panel");
            serve_panel(config, shutdown_signal()).await
        }
        PanelCommand::Init {
            config,
            server_config,
            bind,
            public_host,
            username,
            password_stdin,
            tls_cert,
            tls_key,
            service_name,
            json,
        } => {
            let admin_password = if password_stdin {
                read_stdin_password()?
            } else {
                None
            };
            let out = init_panel_config(PanelInitParams {
                config_path: config,
                server_config_path: server_config,
                bind_address: bind,
                public_host,
                admin_username: username,
                admin_password,
                tls_cert_file: tls_cert,
                tls_key_file: tls_key,
                service_name,
            })?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&out).map_err(|e| {
                        turbo::TurboError::config_error(format!("JSON encode failed: {e}"))
                    })?
                );
            } else {
                println!("Panel URL : {}", out.panel_url);
                println!("Username  : {}", out.admin_username);
                println!("Password  : {}", out.admin_password);
            }
            Ok(())
        }
        PanelCommand::Passwd {
            config,
            username,
            password_stdin,
            rotate_path,
            json,
        } => {
            let new_password = if password_stdin {
                read_stdin_password()?
            } else {
                None
            };
            let out = update_panel_credentials(&config, username, new_password, rotate_path)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&out).map_err(|e| {
                        turbo::TurboError::config_error(format!("JSON encode failed: {e}"))
                    })?
                );
            } else {
                println!("Panel URL : {}", out.panel_url);
                println!("Username  : {}", out.admin_username);
                println!("Password  : {}", out.admin_password);
            }
            Ok(())
        }
        PanelCommand::Info { config } => {
            let cfg = load_panel_config(&config)?;
            println!("Panel URL    : {}", build_panel_url(&cfg));
            println!("Bind Address : {}", cfg.bind_address);
            println!("Secret Path  : {}/", cfg.secret_path);
            println!("Username     : {}", cfg.admin_username);
            println!("Server Config: {}", cfg.server_config_path.display());
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_host_port, validate_username, Cli};
    use clap::Parser;
    use std::path::PathBuf;

    #[test]
    fn validate_username_rejects_format_delimiters() {
        assert!(validate_username("alice").is_ok());
        assert!(validate_username("user_1-2.3").is_ok());
        for bad in [
            "", "a:b", ":a", "a:", "a\nb", "a\rb", "\n", "\r", "a\tb", "a\0b",
        ] {
            assert!(validate_username(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn fetch_accepts_a_bare_flag_with_a_config() {
        let cli = Cli::try_parse_from(["turbo", "pin", "--fetch", "--config", "client.toml"])
            .expect("--fetch without a target is allowed with --config");
        match cli {
            Cli::Pin {
                fetch: Some(target),
                config: Some(config),
                ..
            } => {
                assert!(target.is_empty());
                assert_eq!(config, PathBuf::from("client.toml"));
            }
            _ => panic!("unexpected CLI shape"),
        }
    }

    #[test]
    fn fetch_keeps_host_port_and_rejects_cert_together() {
        let cli = Cli::try_parse_from(["turbo", "pin", "--fetch", "[fd00::1]:443"])
            .expect("bracketed IPv6 target");
        assert!(matches!(cli, Cli::Pin { fetch: Some(_), .. }));

        assert!(Cli::try_parse_from([
            "turbo",
            "pin",
            "--cert",
            "server_cert.pem",
            "--fetch",
            "example.com:443",
        ])
        .is_err());
    }

    #[test]
    fn parse_host_port_accepts_dns_v4_and_v6() {
        assert_eq!(
            parse_host_port("example.com:443").unwrap(),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            parse_host_port("127.0.0.1:8443").unwrap(),
            ("127.0.0.1".to_string(), 8443)
        );
        // IPv6 literals are bracketed so the port separator stays unambiguous.
        assert_eq!(
            parse_host_port("[fd00::1]:443").unwrap(),
            ("fd00::1".to_string(), 443)
        );
        assert_eq!(
            parse_host_port("[::1]:443").unwrap(),
            ("::1".to_string(), 443)
        );
    }

    #[test]
    fn parse_host_port_rejects_malformed_addresses() {
        for bad in [
            "example.com",
            ":443",
            "example.com:not-a-port",
            "[fd00::1]443",
            "",
        ] {
            assert!(parse_host_port(bad).is_err(), "{bad:?} must be rejected");
        }
    }
}

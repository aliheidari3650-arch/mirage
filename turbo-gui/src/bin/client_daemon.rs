#![windows_subsystem = "windows"]

use clap::Parser;
use ipnet::IpNet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, oneshot, Mutex};
use tokio::time::sleep;
use tracing::{debug, error, info, warn};
use tracing_subscriber::EnvFilter;
use turbo::client::TurboClient;
use turbo::config::error_display::{user_safe_config_error, ConfigErrorOrigin};
use turbo::config::{ClientConfig, FromPath};
use turbo::network::interface::tun_rs::TunRsInterface;
use turbo::network::interface::InterfaceIO;
use turbo::network::packet::Packet;
use turbo::{Result, TurboError};
use turbo_gui::gui::GuiError;
use turbo_gui::ipc::{ClientStatus, ConnectionMetrics, ConnectionStatus, IpcClient, IpcMessage};

#[derive(Parser)]
#[command(name = "turbo-client-daemon")]
pub struct Args {
    #[arg(long)]
    pub instance_name: String,
    #[arg(long)]
    pub config_path: PathBuf,
    #[arg(long)]
    pub socket_path: PathBuf,
    #[arg(long)]
    pub log_path: PathBuf,
    /// Uid of the unprivileged GUI user whose directory holds the log; the
    /// root daemon accepts a log directory/file owned by this uid.
    #[arg(long)]
    pub log_owner_uid: Option<u32>,
    #[arg(long, default_value = "TURBO_")]
    pub env_prefix: String,
    #[arg(long, default_value = "info")]
    pub log_level: String,
}

#[derive(Clone, Default)]
struct ConnectionState {
    start_time: Option<Instant>,
    // Primary addresses of either family (IPv6 on an IPv6-primary server).
    client_address: Option<ipnet::IpNet>,
    server_address: Option<ipnet::IpNet>,
    // Optional secondary addresses of the opposite family.
    client_address_v6: Option<ipnet::IpNet>,
    server_address_v6: Option<ipnet::IpNet>,
    is_running: bool,
}

/// Tunnel addresses the server assigned when the interface was created.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct AssignedTunnel {
    client_address: Option<IpNet>,
    client_address_v6: Option<IpNet>,
    // Server tunnel gateways, captured when the interface configures routes.
    server_gateway_v4: Option<IpAddr>,
    server_gateway_v6: Option<IpAddr>,
}

impl AssignedTunnel {
    /// Keeps both addresses verbatim: the primary may be IPv6 and the
    /// secondary IPv4 (or the other way round).
    fn from_interface(primary: IpNet, secondary: Option<IpNet>) -> Self {
        Self {
            client_address: Some(primary),
            client_address_v6: secondary,
            ..Default::default()
        }
    }

    /// Records the per-family server gateways seen by `configure_routes`.
    fn set_server_gateways(&mut self, gateway_v4: Option<IpAddr>, gateway_v6: Option<IpAddr>) {
        self.server_gateway_v4 = gateway_v4;
        self.server_gateway_v6 = gateway_v6;
    }

    /// Returns the server tunnel `(primary, secondary)` addresses, with the
    /// primary in the same family as the client primary. The prefix is taken
    /// from the client network of the same family (the gateway is a host in
    /// that tunnel subnet), falling back to a host prefix.
    fn server_addresses(&self) -> (Option<IpNet>, Option<IpNet>) {
        let client_nets = [self.client_address, self.client_address_v6];
        let prefix_for = |ip: IpAddr| -> u8 {
            client_nets
                .into_iter()
                .flatten()
                .find(|net| net.addr().is_ipv4() == ip.is_ipv4())
                .map(|net| net.prefix_len())
                .unwrap_or(if ip.is_ipv4() { 32 } else { 128 })
        };
        let v4 = self
            .server_gateway_v4
            .and_then(|ip| IpNet::new(ip, prefix_for(ip)).ok());
        let v6 = self
            .server_gateway_v6
            .and_then(|ip| IpNet::new(ip, prefix_for(ip)).ok());

        match self.client_address.map(|net| net.addr().is_ipv6()) {
            Some(true) => (v6, v4),
            Some(false) => (v4, v6),
            None => (v4, v6),
        }
    }
}

/// Filled by [`ReportingTun::create_interface`] from inside the client task.
static ASSIGNED_TUNNEL: StdMutex<Option<AssignedTunnel>> = StdMutex::new(None);

/// `TunRsInterface` wrapper that records the addresses the server assigned.
///
/// The client owns its `TurboClient` while `start()` runs, so the daemon
/// cannot read `TurboClient::client_address()` directly; the interface
/// creation hook is the earliest place the assigned addresses are visible.
/// Both families are kept as `IpNet`, so an IPv6 primary and an IPv4
/// secondary survive unchanged.
struct ReportingTun {
    inner: TunRsInterface,
}

impl InterfaceIO for ReportingTun {
    fn create_interface(
        interface_address: IpNet,
        interface_address_v6: Option<IpNet>,
        mtu: u16,
        tunnel_gateway: Option<IpAddr>,
        interface_name: Option<&str>,
        routes: Option<&[IpNet]>,
        dns_servers: Option<&[IpAddr]>,
    ) -> Result<Self> {
        let inner = <TunRsInterface as InterfaceIO>::create_interface(
            interface_address,
            interface_address_v6,
            mtu,
            tunnel_gateway,
            interface_name,
            routes,
            dns_servers,
        )?;

        if let Ok(mut assigned) = ASSIGNED_TUNNEL.lock() {
            *assigned = Some(AssignedTunnel::from_interface(
                interface_address,
                interface_address_v6,
            ));
        }

        Ok(Self { inner })
    }

    fn configure_routes(
        &self,
        routes: &[IpNet],
        gateway_v4: Option<IpAddr>,
        gateway_v6: Option<IpAddr>,
    ) -> Result<()> {
        if let Ok(mut assigned) = ASSIGNED_TUNNEL.lock() {
            assigned
                .get_or_insert_with(AssignedTunnel::default)
                .set_server_gateways(gateway_v4, gateway_v6);
        }
        InterfaceIO::configure_routes(&self.inner, routes, gateway_v4, gateway_v6)
    }

    fn configure_dns(&self, dns_servers: &[IpAddr]) -> Result<()> {
        InterfaceIO::configure_dns(&self.inner, dns_servers)
    }

    fn cleanup_routes(&self, routes: &[IpNet]) -> Result<()> {
        InterfaceIO::cleanup_routes(&self.inner, routes)
    }

    fn cleanup_dns(&self, dns_servers: &[IpAddr]) -> Result<()> {
        InterfaceIO::cleanup_dns(&self.inner, dns_servers)
    }

    fn down(&self) -> Result<()> {
        InterfaceIO::down(&self.inner)
    }

    fn mtu(&self) -> u16 {
        InterfaceIO::mtu(&self.inner)
    }

    fn name(&self) -> Option<String> {
        InterfaceIO::name(&self.inner)
    }

    async fn read_packet(&self) -> Result<Packet> {
        InterfaceIO::read_packet(&self.inner).await
    }

    async fn read_packets(&self) -> Result<Vec<Packet>> {
        InterfaceIO::read_packets(&self.inner).await
    }

    async fn write_packet(&self, packet: Packet) -> Result<()> {
        InterfaceIO::write_packet(&self.inner, packet).await
    }

    async fn write_packets(&self, packets: Vec<Packet>) -> Result<()> {
        InterfaceIO::write_packets(&self.inner, packets).await
    }
}

struct ClientDaemon {
    state: Arc<Mutex<ConnectionState>>,
    instance_name: String,
    shutdown_tx: broadcast::Sender<()>,
}

impl ClientDaemon {
    fn new(instance_name: String) -> Self {
        let (shutdown_tx, _) = broadcast::channel(1);
        Self {
            state: Arc::new(Mutex::new(ConnectionState::default())),
            instance_name,
            shutdown_tx,
        }
    }

    async fn start_client_cancellable(
        &self,
        config_path: PathBuf,
        env_prefix: &str,
        mut cancel_rx: oneshot::Receiver<()>,
    ) -> Result<bool> {
        let state = self.state.clone();

        {
            let state_guard = state.lock().await;
            if state_guard.is_running {
                return Err(TurboError::system("Client is already running"));
            }
        }
        // A new attempt starts with no reported addresses.
        if let Ok(mut assigned) = ASSIGNED_TUNNEL.lock() {
            *assigned = None;
        }

        // Config errors are rendered without source text (a secret pasted
        // into a broken line must not reach the IPC client or the log).
        let config = ClientConfig::from_path(&config_path, env_prefix).map_err(|e| {
            TurboError::config_error(user_safe_config_error(&ConfigErrorOrigin::Loaded(e)))
        })?;
        config.validate().map_err(|e| {
            TurboError::config_error(user_safe_config_error(&ConfigErrorOrigin::Validation(e)))
        })?;
        let mut client = TurboClient::new(config);

        let (tx, rx) = oneshot::channel();
        let state_clone = state.clone();

        let client_task = tokio::spawn(async move {
            // [修复] 传入 None 作为 shutdown_signal, Some(tx) 作为 connection_event_tx
            // 这里使用 std::future::Pending<()> 显式指定泛型 F
            let result = client
                .start::<ReportingTun, std::future::Pending<()>>(None, Some(tx))
                .await;

            let mut state_guard = state_clone.lock().await;
            state_guard.is_running = false;
            state_guard.start_time = None;
            state_guard.client_address = None;
            state_guard.server_address = None;
            state_guard.client_address_v6 = None;
            state_guard.server_address_v6 = None;

            result
        });

        tokio::select! {
            _ = rx => {
                info!("Connection established successfully!");
                let mut state_guard = state.lock().await;
                // Addresses captured by ReportingTun::create_interface and
                // configure_routes.
                let assigned = ASSIGNED_TUNNEL
                    .lock()
                    .ok()
                    .and_then(|assigned| *assigned);
                if let Some(assigned) = assigned {
                    state_guard.client_address = assigned.client_address;
                    state_guard.client_address_v6 = assigned.client_address_v6;
                    let (server, server_v6) = assigned.server_addresses();
                    state_guard.server_address = server;
                    state_guard.server_address_v6 = server_v6;
                }
                state_guard.is_running = true;
                state_guard.start_time = Some(Instant::now());
                Ok(true)
            }
            task_res = client_task => {
                match task_res {
                    Ok(Ok(())) => {
                        info!("Client finished normally");
                        Ok(false)
                    }
                    Ok(Err(e)) => {
                        error!("Client failed: {}", e);
                        Err(e)
                    }
                    Err(e) => {
                        error!("Client task panicked: {}", e);
                        Err(TurboError::system("Client task panicked"))
                    }
                }
            }
            _ = &mut cancel_rx => {
                info!("Client start cancelled");
                Ok(false)
            }
        }
    }

    async fn stop_client(&self) -> Result<()> {
        let mut state_guard = self.state.lock().await;

        if state_guard.is_running {
            state_guard.is_running = false;
            state_guard.start_time = None;
            state_guard.client_address = None;
            state_guard.server_address = None;
            state_guard.client_address_v6 = None;
            state_guard.server_address_v6 = None;
            info!("Client stopped successfully");
        }

        Ok(())
    }

    async fn get_status(&self) -> ClientStatus {
        let state_guard = self.state.lock().await;

        if state_guard.is_running {
            let connection_duration = state_guard
                .start_time
                .map(|start| start.elapsed())
                .unwrap_or_default();

            // The active outer transport is a global set by the client when
            // it connects ("TCP", "UDP", "WEBSOCKET" or "GRPC").
            let active_protocol = turbo::client::get_active_protocol();
            ClientStatus {
                status: ConnectionStatus::Connected,
                metrics: Some(ConnectionMetrics {
                    bytes_sent: 0,
                    bytes_received: 0,
                    packets_sent: 0,
                    packets_received: 0,
                    connection_duration,
                    client_address: state_guard.client_address,
                    server_address: state_guard.server_address,
                    client_address_v6: state_guard.client_address_v6,
                    server_address_v6: state_guard.server_address_v6,
                    active_protocol: (!active_protocol.is_empty()).then_some(active_protocol),
                }),
            }
        } else {
            ClientStatus {
                status: ConnectionStatus::Disconnected,
                metrics: None,
            }
        }
    }

    async fn run_ipc_client(&self, socket_path: &Path, config_path: &Path) -> Result<()> {
        let mut ipc_client = self.connect_to_gui_server(socket_path).await?;
        info!("Connected to GUI IPC server");

        let mut shutdown_rx = self.shutdown_tx.subscribe();

        loop {
            tokio::select! {
                _ = shutdown_rx.recv() => {
                    info!("IPC client received shutdown signal");
                    break;
                }
                result = ipc_client.recv() => {
                    match result {
                        Ok(message) => {
                            let should_exit = self.handle_message_with_cancel(
                                message,
                                &mut ipc_client,
                                config_path,
                            ).await?;
                            if should_exit {
                                break;
                            }
                        }
                        Err(e) => {
                            info!("IPC connection closed by GUI: {}", e);
                            break;
                        }
                    }
                }
            }
        }

        info!("IPC client shutdown complete");
        Ok(())
    }

    async fn handle_message_with_cancel(
        &self,
        message: IpcMessage,
        ipc_client: &mut IpcClient,
        config_path: &Path,
    ) -> Result<bool> {
        match message {
            IpcMessage::StartClient {
                config_path: cfg_path,
            } => {
                let path = if cfg_path.as_os_str().is_empty() {
                    config_path.to_path_buf()
                } else {
                    cfg_path
                };

                let (cancel_tx, cancel_rx) = oneshot::channel();
                let cancel_tx = Arc::new(Mutex::new(Some(cancel_tx)));
                let cancel_tx_clone = cancel_tx.clone();
                let shutdown_tx = self.shutdown_tx.clone();

                let daemon = self.clone();
                let path_clone = path.clone();

                let mut connect_handle = tokio::spawn(async move {
                    daemon
                        .start_client_cancellable(path_clone, "TURBO_", cancel_rx)
                        .await
                });

                loop {
                    tokio::select! {
                        result = &mut connect_handle => {
                            match result {
                                Ok(Ok(true)) => {
                                    let status = self.get_status().await;
                                    if let Err(e) = ipc_client.send(&IpcMessage::StatusUpdate(status)).await {
                                        error!("Failed to send status: {}", e);
                                    }
                                    break Ok(false);
                                }
                                Ok(Ok(false)) => {
                                    if let Err(e) = ipc_client
                                        .send(&IpcMessage::Error(GuiError::other(
                                            "Connection cancelled",
                                        )))
                                        .await
                                    {
                                        error!("Failed to send cancel response: {}", e);
                                    }
                                    break Ok(true);
                                }
                                Ok(Err(e)) => {
                                    if let Err(send_err) = ipc_client
                                        .send(&IpcMessage::Error(e.into()))
                                        .await
                                    {
                                        error!("Failed to send error: {}", send_err);
                                    }
                                    break Ok(false);
                                }
                                Err(e) => {
                                    error!("Connect task panicked: {}", e);
                                    break Ok(true);
                                }
                            }
                        }
                        msg_result = ipc_client.recv() => {
                            match msg_result {
                                Ok(IpcMessage::Shutdown) | Ok(IpcMessage::StopClient) => {
                                    info!("Received cancel/shutdown while connecting");
                                    if let Some(tx) = cancel_tx_clone.lock().await.take() {
                                        let _ = tx.send(());
                                    }
                                    let _ = shutdown_tx.send(());
                                    break Ok(true);
                                }
                                Ok(IpcMessage::GetStatus) => {
                                    let status = ClientStatus {
                                        status: ConnectionStatus::Connecting,
                                        metrics: None,
                                    };
                                    if let Err(e) = ipc_client.send(&IpcMessage::StatusUpdate(status)).await {
                                        error!("Failed to send status: {}", e);
                                    }
                                }
                                Ok(other) => {
                                    debug!("Ignoring message while connecting: {:?}", other);
                                }
                                Err(e) => {
                                    info!("IPC connection lost while connecting: {}", e);
                                    if let Some(tx) = cancel_tx_clone.lock().await.take() {
                                        let _ = tx.send(());
                                    }
                                    break Ok(true);
                                }
                            }
                        }
                    }
                }
            }
            IpcMessage::StopClient => {
                let response = self.handle_stop_client_message().await;
                ipc_client.send(&response).await?;
                Ok(false)
            }
            IpcMessage::GetStatus => {
                let status = self.get_status().await;
                ipc_client.send(&IpcMessage::StatusUpdate(status)).await?;
                Ok(false)
            }
            IpcMessage::Shutdown => {
                let response = self.handle_shutdown_message().await;
                ipc_client.send(&response).await?;
                Ok(true)
            }
            _ => {
                ipc_client
                    .send(&IpcMessage::Error(GuiError::ipc("Invalid message")))
                    .await?;
                Ok(false)
            }
        }
    }

    async fn connect_to_gui_server(&self, socket_path: &Path) -> Result<IpcClient> {
        const MAX_RETRIES: u32 = 30;
        const RETRY_DELAY: Duration = Duration::from_millis(500);

        for attempt in 1..=MAX_RETRIES {
            match IpcClient::connect(socket_path).await {
                Ok(client) => {
                    info!(
                        "Successfully connected to GUI server on attempt {}",
                        attempt
                    );
                    return Ok(client);
                }
                Err(e) => {
                    if attempt == MAX_RETRIES {
                        error!(
                            "Failed to connect to GUI server after {} attempts: {}",
                            MAX_RETRIES, e
                        );
                        return Err(e);
                    }
                    debug!(
                        "Connection attempt {} failed, retrying in {:?}: {}",
                        attempt, RETRY_DELAY, e
                    );
                    sleep(RETRY_DELAY).await;
                }
            }
        }

        unreachable!()
    }

    async fn handle_stop_client_message(&self) -> IpcMessage {
        match self.stop_client().await {
            Ok(()) => {
                let status = self.get_status().await;
                IpcMessage::StatusUpdate(status)
            }
            Err(e) => IpcMessage::Error(e.into()),
        }
    }

    async fn handle_shutdown_message(&self) -> IpcMessage {
        info!("Received shutdown request, stopping client and daemon");
        if let Err(e) = self.stop_client().await {
            error!("Failed to stop client during shutdown: {}", e);
        }

        if let Err(e) = self.shutdown_tx.send(()) {
            warn!("Failed to send shutdown signal: {}", e);
        }

        IpcMessage::Shutdown
    }
}

impl Clone for ClientDaemon {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            instance_name: self.instance_name.clone(),
            shutdown_tx: self.shutdown_tx.clone(),
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    initialize_logging(&args.log_level, &args.log_path, args.log_owner_uid);

    use turbo_gui::validation;
    validation::validate_instance_name(&args.instance_name)?;

    info!("Starting Turbo client daemon: {}", args.instance_name);

    let daemon = ClientDaemon::new(args.instance_name.clone());

    daemon
        .run_ipc_client(&args.socket_path, &args.config_path)
        .await?;

    info!("Daemon shutdown complete");
    Ok(())
}

fn initialize_logging(log_level: &str, log_path: &Path, log_owner_uid: Option<u32>) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level));

    #[cfg(unix)]
    let opened = turbo_gui::ipc::open_log_file_safely_for(log_path, log_owner_uid);
    #[cfg(not(unix))]
    let opened = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path);

    #[cfg(not(unix))]
    let _ = log_owner_uid;

    match opened {
        Ok(log_file) => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(log_file)
            .init(),
        Err(e) => {
            // Visible, not silent: logs go to stderr instead of the file.
            eprintln!(
                "warning: cannot open log file {}: {e}; logging to stderr",
                log_path.display()
            );
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .init();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AssignedTunnel;

    #[test]
    fn assigned_tunnel_keeps_an_ipv6_primary_and_ipv4_secondary() {
        let assigned = AssignedTunnel::from_interface(
            "fd00::2/64".parse().unwrap(),
            Some("10.11.12.13/24".parse().unwrap()),
        );

        assert!(assigned.client_address.unwrap().addr().is_ipv6());
        assert!(assigned.client_address_v6.unwrap().addr().is_ipv4());
    }

    #[test]
    fn assigned_tunnel_keeps_a_v4_primary_and_v6_secondary() {
        let assigned = AssignedTunnel::from_interface(
            "10.11.12.13/24".parse().unwrap(),
            Some("fd00::2/64".parse().unwrap()),
        );

        assert!(assigned.client_address.unwrap().addr().is_ipv4());
        assert!(assigned.client_address_v6.unwrap().addr().is_ipv6());
    }

    #[test]
    fn assigned_tunnel_supports_v6_only() {
        let assigned = AssignedTunnel::from_interface("fd00::2/64".parse().unwrap(), None);
        assert!(assigned.client_address.is_some());
        assert!(assigned.client_address_v6.is_none());
    }

    #[test]
    fn server_addresses_keep_the_client_primary_family_and_prefix() {
        let mut assigned = AssignedTunnel::from_interface(
            "fd00::2/64".parse().unwrap(),
            Some("10.11.12.13/24".parse().unwrap()),
        );
        assigned.set_server_gateways(
            Some("10.11.12.1".parse().unwrap()),
            Some("fd00::1".parse().unwrap()),
        );

        let (primary, secondary) = assigned.server_addresses();
        assert_eq!(primary.unwrap().to_string(), "fd00::1/64");
        assert_eq!(secondary.unwrap().to_string(), "10.11.12.1/24");
    }

    #[test]
    fn server_addresses_fall_back_to_a_host_prefix_without_client_networks() {
        let mut assigned = AssignedTunnel::default();
        assigned.set_server_gateways(
            Some("10.11.12.1".parse().unwrap()),
            Some("fd00::1".parse().unwrap()),
        );

        let (primary, secondary) = assigned.server_addresses();
        assert_eq!(primary.unwrap().to_string(), "10.11.12.1/32");
        assert_eq!(secondary.unwrap().to_string(), "fd00::1/128");
    }
}

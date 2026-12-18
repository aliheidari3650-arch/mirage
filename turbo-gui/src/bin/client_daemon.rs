#![windows_subsystem = "windows"]

use clap::Parser;
use ipnet::IpNet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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
    is_connecting: bool,
    last_error: Option<GuiError>,
}

/// Live atomic byte/packet counters updated by [`ReportingTun`].
static TX_BYTES: AtomicU64 = AtomicU64::new(0);
static RX_BYTES: AtomicU64 = AtomicU64::new(0);
static TX_PACKETS: AtomicU64 = AtomicU64::new(0);
static RX_PACKETS: AtomicU64 = AtomicU64::new(0);

fn reset_traffic_counters() {
    TX_BYTES.store(0, Ordering::Relaxed);
    RX_BYTES.store(0, Ordering::Relaxed);
    TX_PACKETS.store(0, Ordering::Relaxed);
    RX_PACKETS.store(0, Ordering::Relaxed);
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

/// `TunRsInterface` wrapper that records the addresses the server assigned
/// and tracks live TX/RX traffic counters for the Desktop GUI.
struct ReportingTun {
    inner: TunRsInterface,
}

impl InterfaceIO for ReportingTun {
    fn create_interface(
        interface_address: IpNet,
        interface_address_v6: Option<IpNet>,
        mtu: u16,
        tunnel_gateway: Option<IpAddr>,
        tunnel_gateway_v6: Option<IpAddr>,
        interface_name: Option<&str>,
        routes: Option<&[IpNet]>,
        dns_servers: Option<&[IpAddr]>,
    ) -> Result<Self> {
        let inner = <TunRsInterface as InterfaceIO>::create_interface(
            interface_address,
            interface_address_v6,
            mtu,
            tunnel_gateway,
            tunnel_gateway_v6,
            interface_name,
            routes,
            dns_servers,
        )?;

        reset_traffic_counters();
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
        let pkt = InterfaceIO::read_packet(&self.inner).await?;
        TX_BYTES.fetch_add(pkt.len() as u64, Ordering::Relaxed);
        TX_PACKETS.fetch_add(1, Ordering::Relaxed);
        Ok(pkt)
    }

    async fn read_packets(&self) -> Result<Vec<Packet>> {
        let pkts = InterfaceIO::read_packets(&self.inner).await?;
        let bytes: u64 = pkts.iter().map(|p| p.len() as u64).sum();
        TX_BYTES.fetch_add(bytes, Ordering::Relaxed);
        TX_PACKETS.fetch_add(pkts.len() as u64, Ordering::Relaxed);
        Ok(pkts)
    }

    async fn write_packet(&self, packet: Packet) -> Result<()> {
        let len = packet.len() as u64;
        InterfaceIO::write_packet(&self.inner, packet).await?;
        RX_BYTES.fetch_add(len, Ordering::Relaxed);
        RX_PACKETS.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn write_packets(&self, packets: Vec<Packet>) -> Result<()> {
        let count = packets.len() as u64;
        let bytes: u64 = packets.iter().map(|p| p.len() as u64).sum();
        InterfaceIO::write_packets(&self.inner, packets).await?;
        RX_BYTES.fetch_add(bytes, Ordering::Relaxed);
        RX_PACKETS.fetch_add(count, Ordering::Relaxed);
        Ok(())
    }
}

struct ActiveClient {
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<()>>,
}

struct ClientDaemon {
    state: Arc<Mutex<ConnectionState>>,
    active_client: Arc<Mutex<Option<ActiveClient>>>,
    instance_name: String,
    env_prefix: String,
    expected_owner_uid: Option<u32>,
    shutdown_tx: broadcast::Sender<()>,
}

impl ClientDaemon {
    fn new(instance_name: String, env_prefix: String, expected_owner_uid: Option<u32>) -> Self {
        let (shutdown_tx, _) = broadcast::channel(1);
        Self {
            state: Arc::new(Mutex::new(ConnectionState::default())),
            active_client: Arc::new(Mutex::new(None)),
            instance_name,
            env_prefix,
            expected_owner_uid,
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
            let mut state_guard = state.lock().await;
            if state_guard.is_running {
                return Err(TurboError::system("Client is already running"));
            }
            state_guard.is_connecting = true;
            state_guard.last_error = None;
        }
        // A new attempt starts with no reported addresses.
        if let Ok(mut assigned) = ASSIGNED_TUNNEL.lock() {
            *assigned = None;
        }

        // CRIT-10: Read and validate the config file directly from an O_NOFOLLOW
        // descriptor (zero TOCTOU, rejects symlinks/FIFOs/root-owned files) before
        // parsing as root/Administrator.
        let config = load_client_config_safely(&config_path, env_prefix, self.expected_owner_uid)?;
        config.validate().map_err(|e| {
            TurboError::config_error(user_safe_config_error(&ConfigErrorOrigin::Validation(e)))
        })?;
        let mut client = TurboClient::new(config);

        let (tx, rx) = oneshot::channel();
        let (client_shutdown_tx, client_shutdown_rx) = oneshot::channel::<()>();
        let state_clone = state.clone();

        let mut client_task = tokio::spawn(async move {
            let shutdown_future = async move {
                let _ = client_shutdown_rx.await;
            };
            let result = client
                .start::<ReportingTun, _>(Some(shutdown_future), Some(tx))
                .await;

            let mut state_guard = state_clone.lock().await;
            state_guard.is_running = false;
            state_guard.is_connecting = false;
            state_guard.start_time = None;
            state_guard.client_address = None;
            state_guard.server_address = None;
            state_guard.client_address_v6 = None;
            state_guard.server_address_v6 = None;
            if let Err(ref e) = result {
                state_guard.last_error = Some(GuiError::other(e.to_string()));
            }

            result
        });

        let mut client_shutdown_tx = Some(client_shutdown_tx);

        tokio::select! {
            ready = rx => {
                match ready {
                    Ok(()) => {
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
                        state_guard.is_connecting = false;
                        state_guard.last_error = None;
                        state_guard.start_time = Some(Instant::now());
                        drop(state_guard);

                        *self.active_client.lock().await = Some(ActiveClient {
                            shutdown_tx: client_shutdown_tx.take(),
                            task: client_task,
                        });
                        Ok(true)
                    }
                    Err(_) => {
                        // CRIT-12: Fail closed — `tx` dropped without signaling
                        // readiness means startup failed; await the real error.
                        match client_task.await {
                            Ok(Ok(())) => Err(TurboError::system(
                                "Client exited before establishing connection",
                            )),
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
                }
            }
            task_res = &mut client_task => {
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
                if let Some(stop_tx) = client_shutdown_tx.take() {
                    let _ = stop_tx.send(());
                }
                if tokio::time::timeout(Duration::from_secs(5), &mut client_task)
                    .await
                    .is_err()
                {
                    client_task.abort();
                    let _ = client_task.await;
                }
                Ok(false)
            }
        }
    }

    async fn stop_client(&self) -> Result<()> {
        let active = self.active_client.lock().await.take();
        if let Some(mut active) = active {
            if let Some(tx) = active.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if tokio::time::timeout(Duration::from_secs(5), &mut active.task)
                .await
                .is_err()
            {
                warn!("Timed out waiting for VPN client shutdown; aborting task");
                active.task.abort();
                let _ = active.task.await;
            }
        }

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
                    bytes_sent: TX_BYTES.load(Ordering::Relaxed),
                    bytes_received: RX_BYTES.load(Ordering::Relaxed),
                    packets_sent: TX_PACKETS.load(Ordering::Relaxed),
                    packets_received: RX_PACKETS.load(Ordering::Relaxed),
                    connection_duration,
                    client_address: state_guard.client_address,
                    server_address: state_guard.server_address,
                    client_address_v6: state_guard.client_address_v6,
                    server_address_v6: state_guard.server_address_v6,
                    active_protocol: (!active_protocol.is_empty()).then_some(active_protocol),
                }),
            }
        } else if state_guard.is_connecting {
            ClientStatus {
                status: ConnectionStatus::Connecting,
                metrics: None,
            }
        } else if let Some(ref err) = state_guard.last_error {
            ClientStatus {
                status: ConnectionStatus::Error(err.clone()),
                metrics: None,
            }
        } else {
            ClientStatus {
                status: ConnectionStatus::Disconnected,
                metrics: None,
            }
        }
    }

    async fn run_ipc_client(&self, socket_path: &Path, config_path: &Path) -> Result<()> {
        #[cfg(unix)]
        turbo_gui::ipc::verify_socket_expected_owner(socket_path, self.expected_owner_uid)?;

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

        // Always stop the running VPN client cleanly before exiting.
        let _ = self.stop_client().await;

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
                // CRIT-10: Never allow an IPC message to redirect the elevated
                // daemon to an arbitrary filesystem path; always use the
                // `--config-path` supplied at elevation time.
                if !cfg_path.as_os_str().is_empty() && cfg_path != config_path {
                    warn!(
                        "Ignoring IPC config_path override ({}); using elevated CLI --config-path",
                        cfg_path.display()
                    );
                }
                let path = config_path.to_path_buf();

                let (cancel_tx, cancel_rx) = oneshot::channel();
                let cancel_tx = Arc::new(Mutex::new(Some(cancel_tx)));
                let cancel_tx_clone = cancel_tx.clone();
                let shutdown_tx = self.shutdown_tx.clone();

                let daemon = self.clone();
                let path_clone = path.clone();
                let env_prefix = self.env_prefix.clone();

                let mut connect_handle = tokio::spawn(async move {
                    daemon
                        .start_client_cancellable(path_clone, &env_prefix, cancel_rx)
                        .await
                });

                loop {
                    tokio::select! {
                        result = &mut connect_handle => {
                            // Keep IPC strictly 1-request/1-response: record
                            // terminal state here so the GUI's next `GetStatus`
                            // reads it without shifting the pipe off-by-one.
                            match result {
                                Ok(Ok(true)) => {
                                    break Ok(false);
                                }
                                Ok(Ok(false)) => {
                                    let mut sg = self.state.lock().await;
                                    sg.is_connecting = false;
                                    sg.last_error = Some(GuiError::other("Connection cancelled"));
                                    break Ok(true);
                                }
                                Ok(Err(e)) => {
                                    let mut sg = self.state.lock().await;
                                    sg.is_connecting = false;
                                    sg.last_error = Some(e.into());
                                    break Ok(false);
                                }
                                Err(e) => {
                                    error!("Connect task panicked: {}", e);
                                    let mut sg = self.state.lock().await;
                                    sg.is_connecting = false;
                                    sg.last_error = Some(GuiError::other("Connect task panicked"));
                                    break Ok(false);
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
                                    let _ = connect_handle.await;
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
                                    let _ = connect_handle.await;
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
            active_client: self.active_client.clone(),
            instance_name: self.instance_name.clone(),
            env_prefix: self.env_prefix.clone(),
            expected_owner_uid: self.expected_owner_uid,
            shutdown_tx: self.shutdown_tx.clone(),
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    // Validate instance_name BEFORE opening log files so log filename checks
    // rely on a strict validated identifier.
    use turbo_gui::validation;
    validation::validate_instance_name(&args.instance_name)?;

    let effective_owner_uid = resolve_expected_owner_uid(args.log_owner_uid);
    initialize_logging(
        &args.log_level,
        &args.log_path,
        &args.instance_name,
        effective_owner_uid,
    );

    info!("Starting Turbo client daemon: {}", args.instance_name);

    let daemon = ClientDaemon::new(
        args.instance_name.clone(),
        args.env_prefix.clone(),
        effective_owner_uid,
    );

    daemon
        .run_ipc_client(&args.socket_path, &args.config_path)
        .await?;

    info!("Daemon shutdown complete");
    Ok(())
}

/// Resolves the trusted invoking user UID on Unix (`PKEXEC_UID` / `SUDO_UID`
/// take precedence over the CLI `--log-owner-uid` argument when elevated).
fn resolve_expected_owner_uid(cli_uid: Option<u32>) -> Option<u32> {
    #[cfg(unix)]
    {
        for var in ["PKEXEC_UID", "SUDO_UID"] {
            if let Ok(val) = std::env::var(var) {
                if let Ok(uid) = val.parse::<u32>() {
                    if uid != 0 {
                        return Some(uid);
                    }
                }
            }
        }
        // Refuse `--log-owner-uid 0` so an unprivileged caller cannot target
        // root-owned system directories via the CLI flag.
        cli_uid.filter(|&uid| uid != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = cli_uid;
        None
    }
}

/// Safely reads and parses `config_path` directly from a vetted file descriptor
/// (zero TOCTOU, rejects symlinks, FIFOs, hardlinks, and root-owned files on Unix,
/// and rejects symlinks/reparse points and protected OS directories on Windows).
fn load_client_config_safely(
    config_path: &Path,
    env_prefix: &str,
    expected_owner_uid: Option<u32>,
) -> Result<ClientConfig> {
    #[cfg(unix)]
    let toml_str = turbo_gui::ipc::read_config_file_safely_for(config_path, expected_owner_uid)
        .map_err(|e| {
            TurboError::config_error(format!(
                "cannot safely read config file {}: {e}",
                config_path.display()
            ))
        })?;

    #[cfg(not(unix))]
    let toml_str = {
        use std::io::Read;
        let _ = expected_owner_uid;
        reject_windows_protected_or_symlinked_path(config_path, "config file").map_err(|e| {
            TurboError::config_error(format!(
                "cannot safely read config file {}: {e}",
                config_path.display()
            ))
        })?;
        let meta = std::fs::symlink_metadata(config_path).map_err(|e| {
            TurboError::config_error(format!(
                "cannot inspect config file {}: {e}",
                config_path.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(TurboError::config_error(format!(
                "refusing config path {}: must be a regular file",
                config_path.display()
            )));
        }
        let mut file = std::fs::File::open(config_path).map_err(|e| {
            TurboError::config_error(format!(
                "cannot open config file {}: {e}",
                config_path.display()
            ))
        })?;
        let fmeta = file.metadata().map_err(|e| {
            TurboError::config_error(format!(
                "cannot stat open config file {}: {e}",
                config_path.display()
            ))
        })?;
        const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
        if !fmeta.is_file() || fmeta.len() > MAX_CONFIG_BYTES {
            return Err(TurboError::config_error(format!(
                "refusing config file {}: not a regular file or exceeds 1 MiB",
                config_path.display()
            )));
        }
        let mut buf = String::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut buf)
            .map_err(|e| {
                TurboError::config_error(format!(
                    "cannot read config file {}: {e}",
                    config_path.display()
                ))
            })?;
        if buf.len() as u64 > MAX_CONFIG_BYTES {
            return Err(TurboError::config_error(format!(
                "refusing config file {}: exceeds 1 MiB",
                config_path.display()
            )));
        }
        buf
    };

    ClientConfig::from_toml_str(&toml_str, env_prefix).map_err(|e| {
        TurboError::config_error(user_safe_config_error(&ConfigErrorOrigin::Loaded(e)))
    })
}

fn initialize_logging(
    log_level: &str,
    log_path: &Path,
    instance_name: &str,
    log_owner_uid: Option<u32>,
) {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(log_level))
        .unwrap_or_else(|_| EnvFilter::new("info"));

    // CRIT-09: Enforce strict log filename `turbo-<instance_name>.log` so the
    // elevated daemon can never be directed to create/append/chmod arbitrary
    // system files.
    let expected_name = format!("turbo-{instance_name}.log");
    let name_ok = log_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n == expected_name)
        .unwrap_or(false);

    let opened = if !name_ok {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing log path {}: filename must be {expected_name}",
                log_path.display()
            ),
        ))
    } else {
        #[cfg(unix)]
        {
            turbo_gui::ipc::open_log_file_safely_for(log_path, log_owner_uid)
        }
        #[cfg(not(unix))]
        {
            let _ = log_owner_uid;
            open_windows_log_safely(log_path)
        }
    };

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

#[cfg(not(unix))]
fn reject_windows_protected_or_symlinked_path(path: &Path, label: &str) -> std::io::Result<()> {
    // Reject relative or traversal components so prefix checks cannot be bypassed.
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing non-canonical {label} path"),
        ));
    }

    let norm_target = path.to_string_lossy().to_ascii_lowercase();
    for env_var in [
        "SystemRoot",
        "WINDIR",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ] {
        if let Ok(root) = std::env::var(env_var) {
            let root_norm = root.trim_end_matches(['\\', '/']).to_ascii_lowercase();
            if !root_norm.is_empty()
                && (norm_target == root_norm
                    || norm_target.starts_with(&format!("{root_norm}\\"))
                    || norm_target.starts_with(&format!("{root_norm}/")))
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing {label} inside protected system directory ({env_var})"),
                ));
            }
        }
    }

    // Walk every ancestor (not just immediate parent) to reject junctions / symlinks.
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        // Skip bare drive roots like `C:\`.
        if ancestor.parent().is_none() {
            continue;
        }
        let ameta = std::fs::symlink_metadata(ancestor)?;
        if ameta.file_type().is_symlink() || !ameta.file_type().is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing symlinked or non-directory ancestor for {label}"),
            ));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn open_windows_log_safely(log_path: &Path) -> std::io::Result<std::fs::File> {
    reject_windows_protected_or_symlinked_path(log_path, "log file")?;
    if let Ok(meta) = std::fs::symlink_metadata(log_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing symlinked or non-regular log file",
            ));
        }
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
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

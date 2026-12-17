//! Tokio runtime management for the FFI boundary.
//!
//! The Rust async world (Tokio) needs a runtime. Since the FFI caller (Swift) is synchronous,
//! we manage a dedicated Tokio runtime that lives as long as the `TurboHandle`.

use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, oneshot};
use tracing::{error, info};
use turbo::client::TurboClient;
use turbo::config::ClientConfig;
use turbo::TurboError;

#[cfg(target_os = "android")]
use crate::android_interface::{
    set_init_state as set_android_init_state, take_tunnel_config, try_acquire_android_instance,
    AndroidIOInit, AndroidInterfaceIO,
};
#[cfg(target_os = "android")]
use crate::jni::AndroidCallbacks;

#[cfg(not(target_os = "android"))]
use crate::interface::{
    json_string_array_fitting, set_init_state, try_acquire_apple_instance, AppleIOInit,
    AppleInterfaceIO,
};
#[cfg(not(target_os = "android"))]
use crate::types::TurboTunnelConfig;
use crate::types::{
    copy_str_to_buf, TurboMetrics, TurboPacketWriteCallback, TurboStatus, TurboStatusCallback,
    TurboTunnelConfigCallback,
};

#[cfg(any(all(not(target_os = "ios"), not(target_os = "android")), test))]
const LEGACY_LOG_DIR_WARNING: &str =
    "MIRAGE_LOG_DIR is deprecated; set TURBO_LOG_DIR instead. Support for MIRAGE_LOG_DIR will be removed in Turbo 1.0.0.";

/// Selects the FFI log directory from `(TURBO_LOG_DIR, MIRAGE_LOG_DIR)`.
///
/// `TURBO_LOG_DIR` takes precedence; if it is unset or empty, `MIRAGE_LOG_DIR`
/// is used as a fallback along with a deprecation warning. Defaults to `"/tmp"`.
#[cfg(any(all(not(target_os = "ios"), not(target_os = "android")), test))]
fn select_log_dir_from(
    turbo_log_dir: Option<String>,
    mirage_log_dir: Option<String>,
) -> (String, Option<&'static str>) {
    if let Some(dir) = turbo_log_dir.filter(|s| !s.is_empty()) {
        return (dir, None);
    }
    if let Some(dir) = mirage_log_dir.filter(|s| !s.is_empty()) {
        return (dir, Some(LEGACY_LOG_DIR_WARNING));
    }
    ("/tmp".to_string(), None)
}

/// Result of a JNI start request, reported to Kotlin after the per-handle lock
/// is released.
#[cfg(target_os = "android")]
pub(crate) enum AndroidStartOutcome {
    Accepted,
    Rejected(&'static str),
}

/// Internal state managed by the FFI handle.
pub struct TurboRuntime {
    /// Tokio runtime (owned, single instance per handle; wrapped in Option so
    /// Drop can safely call `shutdown_background()` if dropped inside a Tokio thread).
    runtime: Option<Runtime>,
    /// Parsed client configuration
    config: ClientConfig,
    /// Current connection status
    status: Arc<std::sync::atomic::AtomicU8>,
    /// Shutdown signal sender (synchronized so `stop()` can safely take `&self`)
    shutdown_tx: std::sync::Mutex<Option<oneshot::Sender<()>>>,
    /// Channel to send packets from Swift → Rust (synchronized for lock-free
    /// concurrent reads vs `stop()` teardown without `&mut` aliasing UB)
    packet_tx: std::sync::RwLock<Option<mpsc::Sender<bytes::Bytes>>>,
    /// Metrics counters
    pub(crate) metrics: Arc<TurboMetricsInner>,
}

impl Drop for TurboRuntime {
    fn drop(&mut self) {
        self.stop();
        if let Some(rt) = self.runtime.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                // Dropping a Runtime synchronously inside a Tokio worker panics.
                rt.shutdown_background();
            } else {
                rt.shutdown_timeout(std::time::Duration::from_secs(2));
            }
        }
    }
}

/// Atomic metrics counters (lock-free, shared between Rust tasks and FFI reads).
pub(crate) struct TurboMetricsInner {
    pub bytes_sent: AtomicU64,
    pub bytes_received: AtomicU64,
    pub packets_sent: AtomicU64,
    pub packets_received: AtomicU64,
    pub start_time: std::sync::Mutex<Option<std::time::Instant>>,
    /// The transport protocol actually in use (e.g. "TCP" or "UDP").
    pub active_protocol: std::sync::Mutex<String>,
}

impl Default for TurboMetricsInner {
    fn default() -> Self {
        Self {
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            packets_sent: AtomicU64::new(0),
            packets_received: AtomicU64::new(0),
            start_time: std::sync::Mutex::new(None),
            active_protocol: std::sync::Mutex::new(String::new()),
        }
    }
}

impl TurboRuntime {
    /// Creates a new runtime with parsed configuration.
    pub fn new(config: ClientConfig) -> Result<Self, String> {
        // Android: forward tracing to Kotlin's onLog ring buffer (no filesystem
        // log directory exists in the app sandbox). The level comes from
        // `log.level` because Android apps have no environment variables.
        #[cfg(target_os = "android")]
        {
            use tracing_subscriber::layer::SubscriberExt;

            let filter = tracing_subscriber::EnvFilter::try_new(&config.log.level)
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
            let subscriber = tracing_subscriber::registry()
                .with(filter)
                .with(crate::jni::JniLogLayer);
            let _ = tracing::subscriber::set_global_default(subscriber);
        }

        // iOS: skip tracing entirely to save ~1-2 MB of formatter/writer memory.
        // On iOS we rely on NSLog from Swift for diagnostics.
        // macOS/desktop: write to file since stderr is invisible in sandboxed app extensions.
        #[cfg(all(not(target_os = "ios"), not(target_os = "android")))]
        {
            let (log_dir, legacy_warning) = select_log_dir_from(
                std::env::var("TURBO_LOG_DIR").ok(),
                std::env::var("MIRAGE_LOG_DIR").ok(),
            );
            let log_path = std::path::Path::new(&log_dir).join("turbo_tunnel.log");
            if let Some(log_file) = open_log_file(&log_path) {
                let subscriber = tracing_subscriber::fmt()
                    .with_env_filter(
                        tracing_subscriber::EnvFilter::try_from_default_env()
                            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
                    )
                    .with_writer(std::sync::Mutex::new(log_file))
                    .with_ansi(false)
                    .finish();
                let _ = tracing::subscriber::set_global_default(subscriber);
            }
            if let Some(warning) = legacy_warning {
                tracing::warn!("{warning}");
            }
        }

        // iOS Network Extensions have 50MB hard memory limit (jetsam).
        // 1 worker thread with 512KB stack is sufficient for single-connection mode.
        #[cfg(target_os = "ios")]
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_stack_size(512 * 1024)
            .enable_all()
            .build()
            .map_err(|e| format!("Failed to create Tokio runtime: {e}"))?;

        #[cfg(not(target_os = "ios"))]
        let runtime = Runtime::new().map_err(|e| format!("Failed to create Tokio runtime: {e}"))?;
        Ok(Self {
            runtime: Some(runtime),
            config,
            status: Arc::new(std::sync::atomic::AtomicU8::new(
                TurboStatus::Disconnected as u8,
            )),
            shutdown_tx: std::sync::Mutex::new(None),
            packet_tx: std::sync::RwLock::new(None),
            metrics: Arc::new(TurboMetricsInner::default()),
        })
    }

    /// Returns the current connection status.
    pub fn status(&self) -> TurboStatus {
        match self.status.load(Ordering::Relaxed) {
            0 => TurboStatus::Disconnected,
            1 => TurboStatus::Connecting,
            2 => TurboStatus::Connected,
            _ => TurboStatus::Error,
        }
    }

    /// Returns a snapshot of the current metrics.
    pub fn metrics_snapshot(&self) -> TurboMetrics {
        let uptime = self
            .metrics
            .start_time
            .lock()
            .ok()
            .and_then(|t| t.map(|s| s.elapsed().as_secs()))
            .unwrap_or(0);
        let mut metrics = TurboMetrics {
            bytes_sent: self.metrics.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.metrics.bytes_received.load(Ordering::Relaxed),
            packets_sent: self.metrics.packets_sent.load(Ordering::Relaxed),
            packets_received: self.metrics.packets_received.load(Ordering::Relaxed),
            uptime_seconds: uptime,
            active_protocol: [0; 16],
        };
        if let Ok(proto) = self.metrics.active_protocol.lock() {
            copy_str_to_buf(&proto, &mut metrics.active_protocol);
        }
        metrics
    }

    /// Starts the VPN connection on the Tokio runtime.
    ///
    /// C ABI entry point for the Apple platforms. Android uses the JNI layer
    /// ([`TurboRuntime::start_android`]); the C start is rejected there.
    pub fn start(
        &self,
        write_cb: TurboPacketWriteCallback,
        status_cb: TurboStatusCallback,
        tunnel_config_cb: TurboTunnelConfigCallback,
        context: *mut c_void,
    ) {
        #[cfg(target_os = "android")]
        {
            let _ = (write_cb, tunnel_config_cb);
            self.status
                .store(TurboStatus::Error as u8, Ordering::Relaxed);
            report_status(
                status_cb,
                TurboStatus::Error,
                "The C start API is not supported on Android; use the JNI API",
                context,
            );
        }
        #[cfg(not(target_os = "android"))]
        self.start_apple(write_cb, status_cb, tunnel_config_cb, context);
    }

    /// Starts the VPN connection on the Tokio runtime.
    ///
    /// This is non-blocking — it spawns the connection task and returns immediately.
    /// Status changes are reported via the `status_cb` callback.
    #[cfg(not(target_os = "android"))]
    fn start_apple(
        &self,
        write_cb: TurboPacketWriteCallback,
        status_cb: TurboStatusCallback,
        tunnel_config_cb: TurboTunnelConfigCallback,
        context: *mut c_void,
    ) {
        if self.status() != TurboStatus::Disconnected {
            return;
        }

        // Claim the process-global Apple interface slots (APPLE_IO_INIT /
        // TUNNEL_CONFIG_INFO). Only one tunnel instance may be active per
        // process; a second concurrent start fails here instead of
        // overwriting the first instance's callbacks/channel. The guard is
        // moved into the connection task below and released when it ends.
        let Some(apple_guard) = try_acquire_apple_instance() else {
            error!(
                "turbo_start rejected: another tunnel instance is already active in this process"
            );
            self.status
                .store(TurboStatus::Error as u8, Ordering::Relaxed);
            report_status(
                status_cb,
                TurboStatus::Error,
                "Another tunnel instance is already active",
                context,
            );
            return;
        };

        // Create the shutdown channel
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        *self.shutdown_tx.lock().unwrap_or_else(|p| p.into_inner()) = Some(shutdown_tx);

        // Create the packet channel (Swift → Rust)
        // iOS: smaller buffer to stay under 50MB jetsam limit
        let channel_size = if cfg!(target_os = "ios") { 32 } else { 256 };
        let (packet_tx, packet_rx) = mpsc::channel::<bytes::Bytes>(channel_size);
        *self.packet_tx.write().unwrap_or_else(|p| p.into_inner()) = Some(packet_tx);

        // Update status to Connecting
        self.status
            .store(TurboStatus::Connecting as u8, Ordering::Relaxed);

        // Safety: context pointer must remain valid for the lifetime of the connection
        report_status(status_cb, TurboStatus::Connecting, "Connecting...", context);

        // Set init state for AppleInterfaceIO::create_interface() to consume
        // Must happen BEFORE spawning the async task. If the slot is already
        // occupied, fail this start (dropping `apple_guard` releases the
        // instance claim) rather than overwriting a live init state.
        if let Err(_init) = set_init_state(AppleIOInit {
            write_cb,
            context,
            packet_rx,
            metrics: self.metrics.clone(),
            excluded_routes: self
                .config
                .network
                .excluded_routes
                .iter()
                .map(|r| r.to_string())
                .collect(),
        }) {
            error!("turbo_start rejected: Apple interface init state is already set");
            *self.shutdown_tx.lock().unwrap_or_else(|p| p.into_inner()) = None;
            *self.packet_tx.write().unwrap_or_else(|p| p.into_inner()) = None;
            self.status
                .store(TurboStatus::Error as u8, Ordering::Relaxed);
            report_status(
                status_cb,
                TurboStatus::Error,
                "Tunnel start already in progress",
                context,
            );
            return;
        }

        let config = self.config.clone();
        let status = self.status.clone();
        let metrics_for_proto = self.metrics.clone();
        let metrics_for_uptime_clear = self.metrics.clone();
        // Wrap the context in SendPtr so it can cross the spawn boundary
        let ctx = SendPtr(context);

        let Some(rt) = self.runtime.as_ref() else {
            return;
        };
        rt.spawn(async move {
            // Held for the whole connection; dropped (releasing the
            // process-global instance slot) when this task ends or is
            // cancelled with the runtime.
            let _apple_guard = apple_guard;
            let mut client = TurboClient::new(config);

            let (event_tx, event_rx) = oneshot::channel::<()>();

            // Start the client with shutdown signal
            // AppleInterfaceIO will be created internally by TurboClient via create_interface()
            let shutdown_future = async {
                let _ = shutdown_rx.await;
            };

            // Spawn a task to wait for the connection-ready signal
            let status_clone = status.clone();
            let ctx_clone = SendPtr(ctx.0);
            let event_handle = tokio::spawn(async move {
                if event_rx.await.is_ok() {
                    // Tunnel is up: start the uptime clock reported via
                    // turbo_get_metrics().uptime_seconds.
                    if let Ok(mut start) = metrics_for_proto.start_time.lock() {
                        *start = Some(std::time::Instant::now());
                    }

                    // Store the active protocol in metrics
                    let active_proto = turbo::client::get_active_protocol();
                    if let Ok(mut proto) = metrics_for_proto.active_protocol.lock() {
                        *proto = active_proto;
                    }

                    // Client connected and relayer started!
                    // First, fire tunnel_config_cb with server-assigned network config
                    if let Some(config_cb) = tunnel_config_cb {
                        if let Some(info) = crate::interface::take_tunnel_config() {
                            let mut tc = TurboTunnelConfig::empty();
                            copy_str_to_buf(&info.client_address, &mut tc.client_address);
                            copy_str_to_buf(&info.client_address_v6, &mut tc.client_address_v6);
                            copy_str_to_buf(&info.server_address, &mut tc.server_address);
                            copy_str_to_buf(&info.server_address_v6, &mut tc.server_address_v6);
                            tc.mtu = info.mtu;
                            // DNS/routes/excluded as JSON arrays. The FFI
                            // buffers are fixed-size; fit whole entries into
                            // them (dropping trailing entries with a warning)
                            // so Swift never receives truncated invalid JSON.
                            // Usable capacity is buffer len - 1 (NUL terminator).
                            let dns_json = json_string_array_fitting(
                                &info.dns_servers,
                                tc.dns_servers_json.len() - 1,
                                "dns_servers_json",
                            );
                            copy_str_to_buf(&dns_json, &mut tc.dns_servers_json);
                            let routes_json = json_string_array_fitting(
                                &info.routes,
                                tc.routes_json.len() - 1,
                                "routes_json",
                            );
                            copy_str_to_buf(&routes_json, &mut tc.routes_json);
                            let excluded_json = json_string_array_fitting(
                                &info.excluded_routes,
                                tc.excluded_routes_json.len() - 1,
                                "excluded_routes_json",
                            );
                            copy_str_to_buf(&excluded_json, &mut tc.excluded_routes_json);

                            info!(
                                "Sending tunnel config: addr={}, v6={}, mtu={}, excluded_routes={:?}",
                                info.client_address, info.client_address_v6, info.mtu, info.excluded_routes
                            );
                            unsafe {
                                config_cb(&tc, ctx_clone.0);
                            }
                        }
                    }

                    // Then fire status_cb(Connected)
                    status_clone.store(TurboStatus::Connected as u8, Ordering::Relaxed);
                    report_status_sendptr(
                        status_cb,
                        TurboStatus::Connected,
                        "Connected",
                        &ctx_clone,
                    );
                    info!("VPN connection established successfully");
                }
            });

            let result = client
                .start::<AppleInterfaceIO, _>(Some(shutdown_future), Some(event_tx))
                .await;

            // Ensure the ready-event task finishes BEFORE emitting terminal
            // status or dropping `_apple_guard`, so Connected/config_cb can
            // never race after Disconnected/Error.
            event_handle.abort();
            let _ = event_handle.await;

            match result {
                Ok(()) => {
                    info!("VPN connection ended normally");
                    if let Ok(mut start) = metrics_for_uptime_clear.start_time.lock() {
                        *start = None;
                    }
                    status.store(TurboStatus::Disconnected as u8, Ordering::Relaxed);
                    report_status_sendptr(
                        status_cb,
                        TurboStatus::Disconnected,
                        "Disconnected",
                        &ctx,
                    );
                }
                Err(e) => {
                    error!("VPN connection failed: {e}");
                    if let Ok(mut start) = metrics_for_uptime_clear.start_time.lock() {
                        *start = None;
                    }
                    status.store(TurboStatus::Error as u8, Ordering::Relaxed);
                    let msg = format!("Connection error: {e}");
                    report_status_sendptr(status_cb, TurboStatus::Error, &msg, &ctx);
                }
            }
        });
    }

    /// Starts the VPN connection for the Android JNI layer.
    ///
    /// Same skeleton as the Apple path, but the interface is
    /// [`AndroidInterfaceIO`] (TUN fd from Kotlin, no packet channel) and the
    /// process-global slots are Android's. No Kotlin upcall happens here: the
    /// JNI caller holds the per-handle lock and reports the outcome afterwards
    /// (Rust never upcalls while holding a handle lock).
    #[cfg(target_os = "android")]
    pub(crate) fn start_android(&self, callbacks: AndroidCallbacks) -> AndroidStartOutcome {
        if self.status() != TurboStatus::Disconnected {
            return AndroidStartOutcome::Rejected(
                "ERR_ANDROID: handle is not disconnected; destroy it and create a new handle",
            );
        }

        let Some(android_guard) = try_acquire_android_instance() else {
            error!(
                "nativeStart rejected: another tunnel instance is already active in this process"
            );
            self.status
                .store(TurboStatus::Error as u8, Ordering::Relaxed);
            return AndroidStartOutcome::Rejected(
                "ERR_ANDROID: Another tunnel instance is already active",
            );
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        *self.shutdown_tx.lock().unwrap_or_else(|p| p.into_inner()) = Some(shutdown_tx);

        self.status
            .store(TurboStatus::Connecting as u8, Ordering::Relaxed);

        // Init state must be set before the async task runs; on failure the
        // guard is dropped, releasing the instance claim.
        if let Err(_init) = set_android_init_state(AndroidIOInit {
            callbacks: callbacks.clone(),
            metrics: self.metrics.clone(),
            excluded_routes: self.config.network.excluded_routes.clone(),
        }) {
            error!("nativeStart rejected: Android interface init state is already set");
            *self.shutdown_tx.lock().unwrap_or_else(|p| p.into_inner()) = None;
            self.status
                .store(TurboStatus::Error as u8, Ordering::Relaxed);
            return AndroidStartOutcome::Rejected("ERR_ANDROID: Tunnel start already in progress");
        }

        let config = self.config.clone();
        let status = self.status.clone();
        let metrics_for_proto = self.metrics.clone();
        let metrics_for_uptime_clear = self.metrics.clone();

        let Some(rt) = self.runtime.as_ref() else {
            return AndroidStartOutcome::Rejected("Runtime already shut down");
        };
        rt.spawn(async move {
            // Held for the whole connection; releases the process-global slot.
            let _android_guard = android_guard;
            // First upcall of the task, so it is ordered before Connected.
            callbacks.on_status(TurboStatus::Connecting, Some("Connecting..."));
            let mut client = TurboClient::new(config);

            let (event_tx, event_rx) = oneshot::channel::<()>();
            let shutdown_future = async {
                let _ = shutdown_rx.await;
            };

            // Waits for the connection-ready signal: tunnel config first,
            // then Connected (Apple ordering).
            let status_clone = status.clone();
            let callbacks_for_event = callbacks.clone();
            let event_handle = tokio::spawn(async move {
                if event_rx.await.is_ok() {
                    if let Ok(mut start) = metrics_for_proto.start_time.lock() {
                        *start = Some(std::time::Instant::now());
                    }
                    let active_protocol = turbo::client::get_active_protocol();
                    if let Ok(mut protocol) = metrics_for_proto.active_protocol.lock() {
                        *protocol = active_protocol;
                    }

                    if let Some(info) = take_tunnel_config() {
                        callbacks_for_event.on_tunnel_config(&info);
                    }

                    status_clone.store(TurboStatus::Connected as u8, Ordering::Relaxed);
                    callbacks_for_event.on_status(TurboStatus::Connected, Some("Connected"));
                }
            });

            let result = client
                .start::<AndroidInterfaceIO, _>(Some(shutdown_future), Some(event_tx))
                .await;

            // Ensure the ready-event task finishes before emitting terminal
            // status, and release the instance guard before invoking the final
            // Kotlin callback so Kotlin can immediately start a new handle.
            event_handle.abort();
            let _ = event_handle.await;
            drop(_android_guard);

            match result {
                Ok(()) => {
                    info!("Android VPN connection ended normally");
                    if let Ok(mut start) = metrics_for_uptime_clear.start_time.lock() {
                        *start = None;
                    }
                    status.store(TurboStatus::Disconnected as u8, Ordering::Relaxed);
                    callbacks.on_status(TurboStatus::Disconnected, Some("Disconnected"));
                }
                Err(e) => {
                    error!("Android VPN connection failed: {e}");
                    if let Ok(mut start) = metrics_for_uptime_clear.start_time.lock() {
                        *start = None;
                    }
                    status.store(TurboStatus::Error as u8, Ordering::Relaxed);
                    let message = error_message_with_kind(&e);
                    callbacks.on_status(TurboStatus::Error, Some(&message));
                }
            }
        });

        AndroidStartOutcome::Accepted
    }

    /// Stops the VPN connection.
    pub fn stop(&self) {
        if let Some(tx) = self
            .shutdown_tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = tx.send(());
        }
        *self.packet_tx.write().unwrap_or_else(|p| p.into_inner()) = None;
        self.status
            .store(TurboStatus::Disconnected as u8, Ordering::Relaxed);

        // Reset metrics
        if let Ok(mut start) = self.metrics.start_time.lock() {
            *start = None;
        }
    }

    /// Sends a packet from Swift into the Rust tunnel (TUN → Tunnel).
    pub fn write_packet(&self, data: &[u8]) -> bool {
        let guard = self.packet_tx.read().unwrap_or_else(|p| p.into_inner());
        if let Some(tx) = guard.as_ref() {
            tx.try_send(bytes::Bytes::copy_from_slice(data)).is_ok()
        } else {
            false
        }
    }

    /// Sends multiple packets from Swift into the Rust tunnel in one batch.
    /// Returns the number of packets successfully queued.
    pub fn write_packets_batch(&self, packets: &[&[u8]]) -> usize {
        let guard = self.packet_tx.read().unwrap_or_else(|p| p.into_inner());
        if let Some(tx) = guard.as_ref() {
            let mut sent = 0;
            for pkt in packets {
                if tx.try_send(bytes::Bytes::copy_from_slice(pkt)).is_ok() {
                    sent += 1;
                } else {
                    break; // Channel full
                }
            }
            sent
        } else {
            0
        }
    }

    /// Returns the client config (for reading addresses, routes, DNS, etc.)
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Active transport protocol as last reported by the client ("TCP",
    /// "UDP", …); empty before a connection is made.
    pub fn active_protocol(&self) -> String {
        self.metrics
            .active_protocol
            .lock()
            .map(|protocol| protocol.clone())
            .unwrap_or_default()
    }
}

/// Stable error-kind tag for the asynchronous status message (§6.2).
///
/// Kotlin maps the tag to a localized string; the raw message goes to the log
/// ring. `ERR_ANDROID` is reserved for Android integration failures, which the
/// Android interface reports as `System` messages starting with `android:`.
#[allow(dead_code)] // used by the Android start path and the unit tests
pub(crate) fn error_kind_tag(err: &TurboError) -> &'static str {
    match err {
        TurboError::Auth(_) => "AUTH",
        TurboError::Config(_) => "CONFIG",
        TurboError::Network(_) => "NETWORK",
        TurboError::Certificate(_) => "CERT",
        TurboError::Quic(_) => "QUIC",
        TurboError::Interface(_) => "INTERFACE",
        TurboError::Dns(_) | TurboError::Route(_) | TurboError::Socket(_) | TurboError::Io(_) => {
            "NETWORK"
        }
        TurboError::System { message } if message.starts_with("android:") => "ANDROID",
        TurboError::System { .. } => "SYSTEM",
    }
}

/// `ERR_<KIND>: <error>` for `onStatus(Error, message)`.
#[allow(dead_code)] // used by the Android start path and the unit tests
pub(crate) fn error_message_with_kind(err: &TurboError) -> String {
    format!("ERR_{}: {err}", error_kind_tag(err))
}

/// Reports status to the Swift callback (for use outside async blocks).
fn report_status(
    cb: TurboStatusCallback,
    status: TurboStatus,
    message: &str,
    context: *mut c_void,
) {
    if let Some(cb) = cb {
        let c_msg = std::ffi::CString::new(message).unwrap_or_default();
        unsafe {
            cb(status, c_msg.as_ptr(), context);
        }
    }
}

/// Reports status to the Swift callback (for use inside async blocks with SendPtr).
#[cfg(not(target_os = "android"))]
fn report_status_sendptr(
    cb: TurboStatusCallback,
    status: TurboStatus,
    message: &str,
    ctx: &SendPtr,
) {
    report_status(cb, status, message, ctx.0);
}

/// Wrapper to send `*mut c_void` across thread boundaries.
/// Safety: The caller guarantees the pointer remains valid.
#[cfg(not(target_os = "android"))]
struct SendPtr(*mut c_void);
#[cfg(not(target_os = "android"))]
unsafe impl Send for SendPtr {}
#[cfg(not(target_os = "android"))]
unsafe impl Sync for SendPtr {}

/// Opens the desktop tracing log securely. On Unix the open uses `O_NOFOLLOW` and mode 0600, the
/// handle must be a regular file owned by the current euid, and permissions are tightened to 0600
/// before the file is truncated (so a planted symlink or foreign file is never written). Returns
/// `None` (file logging skipped) on any failure.
#[cfg(all(not(target_os = "ios"), not(target_os = "android")))]
fn open_log_file(path: &std::path::Path) -> Option<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK: a planted FIFO fails with ENXIO instead of blocking start.
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid has no preconditions and cannot fail.
        if meta.uid() != unsafe { libc::geteuid() } {
            return None;
        }
        // A planted hard link to one of our own files (no protected_hardlinks
        // on macOS) passes the uid check; refuse any file with extra links.
        if meta.nlink() != 1 {
            return None;
        }
        if meta.mode() & 0o777 != 0o600 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .ok()?;
        }
    }
    file.set_len(0).ok()?;
    Some(file)
}

#[cfg(test)]
mod tests {
    use super::{
        error_kind_tag, error_message_with_kind, select_log_dir_from, LEGACY_LOG_DIR_WARNING,
    };
    use turbo::error::{
        AuthError, CertificateError, ConfigError, DnsError, InterfaceError, NetworkError,
        QuicError, RouteError, SocketError,
    };
    use turbo::TurboError;

    #[cfg(all(unix, not(any(target_os = "ios", target_os = "android"))))]
    mod log_file {
        use super::super::open_log_file;
        use std::os::unix::fs::{symlink, PermissionsExt};

        fn scratch(name: &str) -> std::path::PathBuf {
            let d = std::env::temp_dir().join(format!(
                "turbo_ffi_logtest_{}_{}",
                name,
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            d
        }

        #[test]
        fn creates_new_file_with_mode_0600() {
            let d = scratch("new");
            let p = d.join("a.log");
            assert!(open_log_file(&p).is_some());
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn refuses_symlink_and_leaves_target_untouched() {
            let d = scratch("sym");
            let target = d.join("victim");
            std::fs::write(&target, b"precious").unwrap();
            let link = d.join("link.log");
            symlink(&target, &link).unwrap();
            assert!(open_log_file(&link).is_none());
            assert_eq!(std::fs::read(&target).unwrap(), b"precious");
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn refuses_hard_linked_file_and_leaves_it_untouched() {
            let d = scratch("hard");
            let target = d.join("victim");
            std::fs::write(&target, b"precious").unwrap();
            let link = d.join("hard.log");
            std::fs::hard_link(&target, &link).unwrap();
            assert!(open_log_file(&link).is_none());
            assert_eq!(std::fs::read(&target).unwrap(), b"precious");
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn refuses_fifo_without_blocking() {
            let d = scratch("fifo");
            let p = d.join("fifo.log");
            let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
            // SAFETY: valid NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            assert!(open_log_file(&p).is_none());
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn tightens_and_truncates_existing_file() {
            let d = scratch("old");
            let p = d.join("b.log");
            std::fs::write(&p, b"old contents").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(open_log_file(&p).is_some());
            let m = std::fs::metadata(&p).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
            assert_eq!(m.len(), 0);
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn every_turbo_error_variant_gets_a_stable_tag() {
        let cases: Vec<(TurboError, &str)> = vec![
            (TurboError::Auth(AuthError::InvalidCredentials), "AUTH"),
            (
                TurboError::Config(ConfigError::MissingField {
                    field: "server.host".to_string(),
                }),
                "CONFIG",
            ),
            (TurboError::Network(NetworkError::Timeout), "NETWORK"),
            (TurboError::Certificate(CertificateError::Expired), "CERT"),
            (TurboError::Quic(QuicError::IdleTimeout), "QUIC"),
            (
                TurboError::Interface(InterfaceError::PermissionDenied),
                "INTERFACE",
            ),
            (TurboError::Dns(DnsError::QueryTimeout), "NETWORK"),
            (TurboError::Route(RouteError::QueryFailed), "NETWORK"),
            (TurboError::Socket(SocketError::CreationFailed), "NETWORK"),
            (TurboError::Io(std::io::Error::other("boom")), "NETWORK"),
            (TurboError::system("plain failure"), "SYSTEM"),
            (
                TurboError::system("android: protect failed for fd 7"),
                "ANDROID",
            ),
        ];

        for (error, expected) in cases {
            assert_eq!(error_kind_tag(&error), expected, "{error}");
            let message = error_message_with_kind(&error);
            assert!(
                message.starts_with(&format!("ERR_{expected}: ")),
                "{message}"
            );
        }
    }

    #[test]
    fn log_dir_prefers_turbo_then_falls_back_to_mirage_then_tmp() {
        assert_eq!(select_log_dir_from(None, None), ("/tmp".to_string(), None));

        assert_eq!(
            select_log_dir_from(Some("/var/log/turbo".to_string()), None),
            ("/var/log/turbo".to_string(), None)
        );

        assert_eq!(
            select_log_dir_from(
                Some("/var/log/turbo".to_string()),
                Some("/var/log/mirage".to_string())
            ),
            ("/var/log/turbo".to_string(), None)
        );

        assert_eq!(
            select_log_dir_from(None, Some("/var/log/mirage".to_string())),
            ("/var/log/mirage".to_string(), Some(LEGACY_LOG_DIR_WARNING))
        );

        assert_eq!(
            select_log_dir_from(Some(String::new()), Some("/var/log/mirage".to_string())),
            ("/var/log/mirage".to_string(), Some(LEGACY_LOG_DIR_WARNING))
        );

        assert_eq!(
            select_log_dir_from(Some(String::new()), Some(String::new())),
            ("/tmp".to_string(), None)
        );
    }
}

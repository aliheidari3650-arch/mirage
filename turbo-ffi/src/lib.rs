//! Turbo VPN FFI — C API for Apple (macOS / iOS) integration.
//!
//! This crate provides a C-compatible FFI layer over the Turbo VPN client library,
//! compiled as a static library (`libturbo_ffi.a`) for use with Swift and
//! Apple's `NEPacketTunnelProvider`.
//!
//! # Architecture
//!
//! ```text
//! Swift (NEPacketTunnelProvider)
//!   │
//!   ├─ turbo_create(config_toml)     → creates handle
//!   ├─ turbo_start(handle, cbs)      → starts async VPN connection
//!   ├─ turbo_send_packet(handle, data) → Swift→Rust packet delivery
//!   ├─ turbo_get_status(handle)      → polls status
//!   ├─ turbo_get_metrics(handle)     → polls metrics
//!   ├─ turbo_stop(handle)            → graceful shutdown
//!   └─ turbo_destroy(handle)         → frees all resources
//!
//! Swift app UI (config helpers, no handle needed)
//!   │
//!   ├─ turbo_validate_config(toml)            → parse + validate for the save dialog
//!   ├─ turbo_fetch_server_pin(toml, …)        → TOFU pin fetch for the trust dialog
//!   └─ turbo_insert_pin(toml, pin, out)        → comment-preserving pin insertion
//! ```
//!
//! The config helpers are one-shot: they never create a tunnel instance and
//! never touch the process-wide Apple tunnel slots, so the app can call them
//! while a tunnel is running.
//!
//! # Tunnel configuration address families
//!
//! In `TurboTunnelConfig`, `client_address` / `server_address` hold the
//! *primary* tunnel network and `client_address_v6` / `server_address_v6`
//! the *secondary* network of the opposite family (the `_v6` suffix is a
//! legacy field name). Either family may be primary: on an IPv6-primary
//! server the primary fields contain IPv6 addresses (e.g. `"fd00::2/64"`)
//! and the secondary fields IPv4. Callers must detect the family of each
//! address (e.g. by the presence of `:`) instead of assuming IPv4-primary.
//! A secondary field is an empty string when the server assigned none.
//!
//! # Metrics, instance and buffer limits
//!
//! - `uptime_seconds` counts from the moment the tunnel connects; it is
//!   reset when the connection ends.
//! - Only one tunnel instance may be active per process. A second
//!   concurrent `turbo_start()` is rejected with an `Error` status
//!   callback instead of disturbing the running instance.
//! - The JSON fields (`dns_servers_json` 512 bytes, `routes_json` and
//!   `excluded_routes_json` 2048 bytes) are fixed-size. If a list does not
//!   fit, whole trailing entries are dropped (with a warning in the Rust
//!   log) so the string always remains valid JSON.

#[cfg(any(target_os = "android", all(test, unix)))]
pub mod android_interface;
pub mod config;
#[cfg(any(target_os = "android", test))]
pub mod handle_registry;
pub mod interface;
#[cfg(target_os = "android")]
pub mod jni;
pub mod runtime;
pub mod toml_pins;
pub mod types;

use std::ffi::{c_char, c_void, CStr};

use types::*;

// ═══════════════════════════════════════════════════════════════════════════════
//  Lifecycle
// ═══════════════════════════════════════════════════════════════════════════════

/// Creates a new Turbo VPN client from a TOML configuration string.
///
/// Returns a heap-allocated `TurboHandle` on success, or `NULL` on failure.
/// The `err` parameter is populated with error details if the function fails.
///
/// # Safety
/// - `config_toml` must be a valid null-terminated UTF-8 string.
/// - The returned handle must be freed with `turbo_destroy()`.
#[no_mangle]
pub unsafe extern "C" fn turbo_create(
    config_toml: *const c_char,
    err: *mut TurboError,
) -> *mut TurboHandle {
    let set_err = |e: TurboError| {
        if !err.is_null() {
            unsafe { *err = e };
        }
    };

    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Parse config TOML string
        let config_str = if config_toml.is_null() {
            set_err(TurboError::new(1, "config_toml is NULL"));
            return std::ptr::null_mut();
        } else {
            match CStr::from_ptr(config_toml).to_str() {
                Ok(s) => s,
                Err(_) => {
                    set_err(TurboError::new(2, "config_toml is not valid UTF-8"));
                    return std::ptr::null_mut();
                }
            }
        };

        // Parse the TOML config into ClientConfig
        let config = match parse_config_from_toml(config_str) {
            Ok(c) => c,
            Err(e) => {
                set_err(TurboError::new(3, &e));
                return std::ptr::null_mut();
            }
        };

        // Create the runtime
        let rt = match runtime::TurboRuntime::new(config) {
            Ok(rt) => rt,
            Err(e) => {
                set_err(TurboError::new(4, &e));
                return std::ptr::null_mut();
            }
        };

        set_err(TurboError::ok());
        Box::into_raw(Box::new(TurboHandle { inner: Some(rt) }))
    })) {
        Ok(ptr) => ptr,
        Err(_) => {
            set_err(TurboError::new(4, "internal panic in turbo_create"));
            std::ptr::null_mut()
        }
    }
}

/// Maximum batch count accepted by `turbo_send_packets` to bound per-call allocation.
const MAX_FFI_PACKET_BATCH: usize = 4096;
/// Maximum single packet byte length accepted over FFI.
const MAX_FFI_PACKET_LEN: usize = 65_535;

/// Starts the VPN connection asynchronously.
///
/// The connection runs on an internal Tokio runtime. Status updates,
/// received packets, and tunnel configuration are delivered via the provided callbacks.
///
/// # Safety
/// - `handle` must be a valid pointer from `turbo_create()`.
/// - `context` must remain valid until `turbo_destroy()` is called.
/// - Callbacks will be invoked from a Tokio worker thread.
#[no_mangle]
pub unsafe extern "C" fn turbo_start(
    handle: *mut TurboHandle,
    write_cb: TurboPacketWriteCallback,
    status_cb: TurboStatusCallback,
    tunnel_config_cb: TurboTunnelConfigCallback,
    context: *mut c_void,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if handle.is_null() {
            return;
        }
        let handle = &*handle;
        if let Some(rt) = &handle.inner {
            rt.start_with_drop(write_cb, status_cb, tunnel_config_cb, context, None);
        }
    }));
}

/// Starts the VPN connection asynchronously with a reference-counted context
/// destructor (`drop_cb`) invoked strictly after every Tokio task and interface
/// holding `context` has exited.
///
/// # Safety
/// - `handle` must be a valid pointer from `turbo_create()`.
/// - `drop_cb`, if non-null, will be called at most once with `context` once
///   no further callbacks can execute against `context`.
#[no_mangle]
pub unsafe extern "C" fn turbo_start_with_drop(
    handle: *mut TurboHandle,
    write_cb: TurboPacketWriteCallback,
    status_cb: TurboStatusCallback,
    tunnel_config_cb: TurboTunnelConfigCallback,
    context: *mut c_void,
    drop_cb: TurboContextDropCallback,
) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if handle.is_null() {
            if let Some(cb) = drop_cb {
                cb(context);
            }
            return;
        }
        let handle = &*handle;
        if let Some(rt) = &handle.inner {
            rt.start_with_drop(write_cb, status_cb, tunnel_config_cb, context, drop_cb);
        } else if let Some(cb) = drop_cb {
            cb(context);
        }
    }));
    let _ = result;
}

/// Sends a packet from Swift into the Rust VPN tunnel.
///
/// Call this from `packetFlow.readPackets()` to deliver inbound TUN packets to the tunnel.
///
/// Returns `true` if the packet was accepted, `false` if the channel is full or disconnected.
///
/// # Safety
/// - `handle` must be a valid pointer from `turbo_create()`.
/// - `data` must point to `len` bytes of valid memory.
#[no_mangle]
pub unsafe extern "C" fn turbo_send_packet(
    handle: *mut TurboHandle,
    data: *const u8,
    len: usize,
) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if handle.is_null() || data.is_null() || len == 0 || len > MAX_FFI_PACKET_LEN {
            return false;
        }
        let handle = &*handle;
        if let Some(rt) = &handle.inner {
            let slice = std::slice::from_raw_parts(data, len);
            rt.write_packet(slice)
        } else {
            false
        }
    }))
    .unwrap_or(false)
}

/// Sends multiple packets from Swift to Rust in a single FFI call.
///
/// Each packet is described by a pointer in `data_ptrs[i]` and length in `data_lens[i]`.
/// Returns the number of packets successfully queued.
///
/// # Safety
/// - `handle` must be a valid pointer from `turbo_create()`.
/// - `data_ptrs` must point to `count` valid `*const u8` pointers.
/// - `data_lens` must point to `count` `usize` values.
/// - Each `data_ptrs[i]` must point to `data_lens[i]` bytes.
#[no_mangle]
pub unsafe extern "C" fn turbo_send_packets(
    handle: *mut TurboHandle,
    data_ptrs: *const *const u8,
    data_lens: *const usize,
    count: usize,
) -> usize {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if handle.is_null() || data_ptrs.is_null() || data_lens.is_null() || count == 0 {
            return 0;
        }
        let bounded_count = count.min(MAX_FFI_PACKET_BATCH);
        let handle = &*handle;
        if let Some(rt) = &handle.inner {
            let ptrs = std::slice::from_raw_parts(data_ptrs, bounded_count);
            let lens = std::slice::from_raw_parts(data_lens, bounded_count);
            let packets: Vec<&[u8]> = ptrs
                .iter()
                .zip(lens.iter())
                .filter(|(p, l)| !p.is_null() && **l > 0 && **l <= MAX_FFI_PACKET_LEN)
                .map(|(p, l)| std::slice::from_raw_parts(*p, *l))
                .collect();
            rt.write_packets_batch(&packets)
        } else {
            0
        }
    }))
    .unwrap_or(0)
}

/// Stops the VPN connection gracefully.
///
/// # Safety
/// - `handle` must be a valid pointer from `turbo_create()`.
#[no_mangle]
pub unsafe extern "C" fn turbo_stop(handle: *mut TurboHandle) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if handle.is_null() {
            return;
        }
        let handle = &*handle;
        if let Some(rt) = &handle.inner {
            rt.stop();
        }
    }));
}

/// Frees all resources associated with the handle.
///
/// After this call, the handle pointer is invalid and must not be used.
///
/// # Safety
/// - `handle` must be a valid pointer from `turbo_create()`, or `NULL`.
/// - Must not be called while `turbo_start` callbacks are still running.
#[no_mangle]
pub unsafe extern "C" fn turbo_destroy(handle: *mut TurboHandle) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !handle.is_null() {
            let boxed = Box::from_raw(handle);
            // Stop if still running
            if let Some(rt) = &boxed.inner {
                rt.stop();
            }
            // Drop will clean up the Tokio runtime
            drop(boxed);
        }
    }));
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Status & Metrics
// ═══════════════════════════════════════════════════════════════════════════════

/// Returns the current connection status.
///
/// # Safety
/// - `handle` must be a valid pointer from `turbo_create()`.
#[no_mangle]
pub unsafe extern "C" fn turbo_get_status(handle: *const TurboHandle) -> TurboStatus {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if handle.is_null() {
            return TurboStatus::Disconnected;
        }
        let handle = &*handle;
        handle
            .inner
            .as_ref()
            .map(|rt| rt.status())
            .unwrap_or(TurboStatus::Disconnected)
    }))
    .unwrap_or(TurboStatus::Error)
}

/// Returns a snapshot of current connection metrics.
///
/// # Safety
/// - `handle` must be a valid pointer from `turbo_create()`.
#[no_mangle]
pub unsafe extern "C" fn turbo_get_metrics(handle: *const TurboHandle) -> TurboMetrics {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if handle.is_null() {
            return TurboMetrics::default();
        }
        let handle = &*handle;
        handle
            .inner
            .as_ref()
            .map(|rt| rt.metrics_snapshot())
            .unwrap_or_default()
    }))
    .unwrap_or_default()
}

// ═══════════════════════════════════════════════════════════════════════════════
//  String helpers
// ═══════════════════════════════════════════════════════════════════════════════

/// Frees a string that was returned by a `turbo_get_*` function.
///
/// # Safety
/// - `s` must be a pointer returned by a `turbo_get_*` function, or `NULL`.
#[no_mangle]
pub unsafe extern "C" fn turbo_free_string(s: *mut c_char) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !s.is_null() {
            drop(std::ffi::CString::from_raw(s));
        }
    }));
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Internal helpers
// ═══════════════════════════════════════════════════════════════════════════════

/// Parses a TOML string into a validated `ClientConfig`.
///
/// Error strings are rendered through turbo's
/// [`user_safe_config_error`](turbo::config::error_display::user_safe_config_error)
/// and never echo TOML source text or secret values.
pub(crate) fn parse_config_from_toml(
    toml_str: &str,
) -> Result<turbo::config::ClientConfig, String> {
    use figment::providers::{Format, Toml};
    use figment::Figment;
    use turbo::config::error_display::{user_safe_config_error, ConfigErrorOrigin};

    let mut config: turbo::config::ClientConfig = Figment::new()
        .merge(Toml::string(toml_str))
        .extract()
        .map_err(|e| user_safe_config_error(&ConfigErrorOrigin::Parse(e)))?;
    config.connection.timeout_s =
        turbo::config::clamp_connection_timeout_s(config.connection.timeout_s);

    config
        .validate()
        .map_err(|e| user_safe_config_error(&ConfigErrorOrigin::Validation(e)))?;

    Ok(config)
}

//! C-compatible FFI types for the Turbo VPN library.
//!
//! These types are exported via cbindgen to generate the C header file.

use std::ffi::{c_char, c_void};

/// Opaque handle to a Turbo VPN client instance.
/// Created by `turbo_create()`, freed by `turbo_destroy()`.
pub struct TurboHandle {
    pub(crate) inner: Option<crate::runtime::TurboRuntime>,
}

/// Status of the VPN connection.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurboStatus {
    /// Not connected
    Disconnected = 0,
    /// Connection in progress
    Connecting = 1,
    /// Connected and tunneling traffic
    Connected = 2,
    /// An error has occurred
    Error = 3,
}

/// Connection metrics.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TurboMetrics {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub uptime_seconds: u64,
    /// Active transport protocol (e.g. "TCP", "UDP"), null-terminated
    pub active_protocol: [c_char; 16],
}

/// Error information returned from FFI calls.
#[repr(C)]
pub struct TurboError {
    /// Error code (0 = success)
    pub code: i32,
    /// Human-readable error message (null-terminated)
    pub message: [c_char; 256],
}

impl TurboError {
    /// Creates a success (no-error) value.
    pub fn ok() -> Self {
        Self {
            code: 0,
            message: [0; 256],
        }
    }

    /// Creates an error with the given code and message.
    ///
    /// Messages longer than the fixed buffer are truncated at a UTF-8
    /// character boundary, so the NUL-terminated result is always valid
    /// UTF-8 (Swift's `String(cString:)` never sees a split sequence).
    pub fn new(code: i32, msg: &str) -> Self {
        let mut error = Self {
            code,
            message: [0; 256],
        };
        let bytes = msg.as_bytes();
        let mut len = bytes.len().min(255);
        // Back up over continuation bytes so no multi-byte character is cut.
        while len > 0 && len < bytes.len() && (bytes[len] & 0xC0) == 0x80 {
            len -= 1;
        }
        for (i, &b) in bytes[..len].iter().enumerate() {
            error.message[i] = b as c_char;
        }
        error.message[len] = 0;
        error
    }
}

/// Tunnel configuration received from the server after authentication.
/// Swift uses this to construct `NEPacketTunnelNetworkSettings`.
///
/// Address fields are textual (`IpNet`-formatted, e.g. `"10.0.0.2/24"` or
/// `"fd00::2/64"`). `client_address`/`server_address` hold the *primary*
/// tunnel network, whose family follows the server's primary network — it is
/// not necessarily IPv4. On an IPv6-primary server a client without the
/// IPv6-primary capability is assigned the IPv4 secondary as its primary, so
/// Swift must not assume a fixed family either way.
#[repr(C)]
pub struct TurboTunnelConfig {
    /// Client VPN primary address (either family, e.g. "10.0.0.2/24" or
    /// "fd00::2/64"), null-terminated
    pub client_address: [c_char; 64],
    /// Client VPN secondary address of the opposite family (optional, empty
    /// string if none)
    pub client_address_v6: [c_char; 64],
    /// Server VPN primary address (same family as `client_address`, e.g.
    /// "10.0.0.1/24" or "fd00::1/64"), null-terminated
    pub server_address: [c_char; 64],
    /// Server VPN secondary address of the opposite family (optional, empty
    /// string if none)
    pub server_address_v6: [c_char; 64],
    /// MTU for the tunnel interface
    pub mtu: u16,
    /// DNS servers as JSON array string (e.g. '["1.1.1.1","8.8.8.8"]')
    pub dns_servers_json: [c_char; 512],
    /// Routes as JSON array string (e.g. '["0.0.0.0/0","::0/0"]')
    pub routes_json: [c_char; 2048],
    /// Excluded routes as JSON array string (e.g. '["110.42.53.245/32"]')
    pub excluded_routes_json: [c_char; 2048],
}

impl TurboTunnelConfig {
    pub fn empty() -> Self {
        Self {
            client_address: [0; 64],
            client_address_v6: [0; 64],
            server_address: [0; 64],
            server_address_v6: [0; 64],
            mtu: 0,
            dns_servers_json: [0; 512],
            routes_json: [0; 2048],
            excluded_routes_json: [0; 2048],
        }
    }
}

/// Callback invoked by Rust to deliver outbound packets to the TUN interface.
/// Swift should call `packetFlow.writePackets()` with this data.
///
/// - `data`: pointer to raw IP packet bytes
/// - `len`: length of the packet
/// - `context`: opaque pointer passed via `turbo_start()`
pub type TurboPacketWriteCallback =
    Option<unsafe extern "C" fn(data: *const u8, len: usize, context: *mut c_void)>;

/// Batch callback invoked by Rust to deliver multiple outbound packets in one FFI call.
/// Reduces per-packet C-call overhead for downlink bursts.
///
/// - `data_ptrs`: array of pointers to raw IP packet bytes
/// - `data_lens`: array of corresponding packet lengths
/// - `count`: number of packets
/// - `context`: opaque pointer passed via `turbo_start()`
pub type TurboPacketWriteBatchCallback = Option<
    unsafe extern "C" fn(
        data_ptrs: *const *const u8,
        data_lens: *const usize,
        count: usize,
        context: *mut c_void,
    ),
>;

/// Callback invoked by Rust to report status changes.
///
/// - `status`: new connection status
/// - `message`: optional human-readable message (null-terminated, may be null)
/// - `context`: opaque pointer passed via `turbo_start()`
pub type TurboStatusCallback =
    Option<unsafe extern "C" fn(status: TurboStatus, message: *const c_char, context: *mut c_void)>;

/// Callback invoked when tunnel configuration is available (after auth).
/// Swift should use this to call `setTunnelNetworkSettings()`.
///
/// - `config`: tunnel configuration (addresses, DNS, routes, MTU)
/// - `context`: opaque pointer passed via `turbo_start()`
pub type TurboTunnelConfigCallback =
    Option<unsafe extern "C" fn(config: *const TurboTunnelConfig, context: *mut c_void)>;

/// Optional destructor invoked by Rust once every task and interface holding
/// `context` has finished, eliminating callback-context UAF on shutdown.
pub type TurboContextDropCallback = Option<unsafe extern "C" fn(context: *mut c_void)>;

/// Helper to copy a Rust string into a fixed-size C char buffer, truncating at
/// a UTF-8 character boundary and always NUL-terminating when `buf` is non-empty.
pub(crate) fn copy_str_to_buf(s: &str, buf: &mut [c_char]) {
    if buf.is_empty() {
        return;
    }
    let max_len = buf.len() - 1;
    let mut len = s.len().min(max_len);
    while len > 0 && !s.is_char_boundary(len) {
        len -= 1;
    }
    for (i, &b) in s.as_bytes()[..len].iter().enumerate() {
        buf[i] = b as c_char;
    }
    buf[len] = 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decodes the NUL-terminated message of an error.
    fn message_string(error: &TurboError) -> String {
        let end = error.message.iter().position(|&c| c == 0).unwrap();
        let bytes: Vec<u8> = error.message[..end].iter().map(|&c| c as u8).collect();
        String::from_utf8(bytes).expect("message must be valid UTF-8")
    }

    #[test]
    fn short_messages_are_copied_verbatim() {
        let error = TurboError::new(3, "invalid config");
        assert_eq!(message_string(&error), "invalid config");
    }

    #[test]
    fn long_messages_truncate_at_a_character_boundary() {
        // 300 two-byte characters: byte-truncation at 255 would split a
        // character in the middle of the buffer.
        let long = "é".repeat(300);
        assert!(long.len() > 255);
        let error = TurboError::new(1, &long);
        let truncated = message_string(&error);
        assert!(
            truncated.chars().all(|c| c == 'é'),
            "split sequence: {truncated:?}"
        );
        // 127 whole characters fit in 255 bytes (with the NUL terminator).
        assert_eq!(truncated.chars().count(), 127);
    }
}

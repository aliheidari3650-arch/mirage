use crate::Result;
use std::net::IpAddr;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use tracing::{debug, info};

/// Windows process creation flag to suppress console window.
const CREATE_NO_WINDOW: u32 = 0x08000000;
use wintun_bindings::Adapter;

/// Hold the WFP DNS lock alive for the duration of the VPN session.
static WFP_DNS_LOCK: Mutex<Option<WfpDnsLock>> = Mutex::new(None);

/// Loads `wintun.dll` strictly from the current executable's directory (never
/// from the caller's current working directory) to prevent DLL planting.
fn load_wintun_safely() -> Result<wintun_bindings::Wintun> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from));
    if let Some(dir) = exe_dir {
        let candidate = dir.join("wintun.dll");
        if candidate.is_file() {
            return unsafe {
                wintun_bindings::load_from_path(&candidate).map_err(|e| {
                    crate::error::DnsError::PlatformError {
                        message: format!(
                            "failed to load WinTun library from {}: {e}",
                            candidate.display()
                        ),
                    }
                    .into()
                })
            };
        }
    }
    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let sys_candidate = sys_root.join("System32").join("wintun.dll");
    unsafe {
        wintun_bindings::load_from_path(&sys_candidate).map_err(|e| {
            crate::error::DnsError::PlatformError {
                message: format!(
                    "failed to load WinTun library from {}: {e}",
                    sys_candidate.display()
                ),
            }
            .into()
        })
    }
}

/// Returns the absolute path to `%SystemRoot%\System32\ipconfig.exe`.
fn ipconfig_path() -> PathBuf {
    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    sys_root.join("System32").join("ipconfig.exe")
}

/// Sets DNS servers on the TUN adapter and activates WFP DNS lock.
///
/// DNS leak prevention via WFP kernel filters:
/// - Permits DNS (port 53) ONLY over the WinTun interface (`adapter_luid`) to VPN DNS servers
/// - Blocks DNS (port 53) to all other servers / interfaces (prevents Windows SMHNR leak)
/// - Both IPv4 and IPv6
/// - Dynamic session — auto-cleaned by OS on crash
/// - Fails closed if WFP lock creation or any filter addition fails
pub fn add_dns_servers(dns_servers: &[IpAddr], interface_name: &str) -> Result<()> {
    // Step 1: Set DNS on TUN adapter (native WinTun API)
    let wintun = load_wintun_safely()?;

    let adapter = Adapter::open(&wintun, interface_name).map_err(|e| {
        crate::error::DnsError::PlatformError {
            message: format!("failed to open adapter: {e}"),
        }
    })?;
    // SAFETY: `NET_LUID_LH` is a C union over the 64-bit interface LUID (`Value`).
    let adapter_luid: u64 = unsafe { adapter.get_luid().Value };
    adapter
        .set_dns_servers(dns_servers)
        .map_err(|_e| crate::error::DnsError::ConfigurationFailed)?;

    let dns_list: String = dns_servers
        .iter()
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    info!("DNS servers set on TUN adapter: [{}]", dns_list);

    // Step 2: WFP DNS lock — fail closed so DNS can never silently leak via SMHNR
    let lock = WfpDnsLock::create(dns_servers, adapter_luid).map_err(|e| {
        crate::error::DnsError::PlatformError {
            message: format!("WFP DNS lock failed: {e}"),
        }
    })?;
    *WFP_DNS_LOCK.lock().unwrap_or_else(|e| e.into_inner()) = Some(lock);

    // Step 3: Flush DNS cache
    flush_dns_cache();

    Ok(())
}

/// Cleans up DNS settings and releases WFP DNS lock.
pub fn delete_dns_servers() -> Result<()> {
    // Release WFP DNS lock (if any); Drop closes the WFP engine handle.
    let _ = WFP_DNS_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();

    flush_dns_cache();
    info!("DNS cleanup complete");
    Ok(())
}

/// Flushes the Windows DNS resolver cache and re-registers DNS using the
/// absolute System32 `ipconfig.exe` path.
fn flush_dns_cache() {
    let ipconfig = ipconfig_path();
    let _ = Command::new(&ipconfig)
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = Command::new(&ipconfig)
        .arg("/registerdns")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    debug!("DNS cache flushed and re-registered");
}

// ─── WFP DNS Lock ────────────────────────────────────────────────────
//
// Blocks DNS (port 53) to non-VPN servers and non-TUN interfaces on IPv4 + IPv6.
// Uses dynamic WFP session — auto-cleaned by OS on process exit / crash.

use windows::core::GUID;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

// Raw FFI — windows crate 0.52 missing wrapper
#[link(name = "fwpuclnt")]
extern "system" {
    fn FwpmEngineOpen0(
        serverName: *const u16,
        authnService: u32,
        authIdentity: *const std::ffi::c_void,
        session: *const FWPM_SESSION0,
        engineHandle: *mut HANDLE,
    ) -> u32;
}

const RPC_C_AUTHN_WINNT: u32 = 10;

// Fresh random UUIDv4 generated for Turbo WFP DNS sublayer (Decision D8):
// 13ca0e88-db2e-4db3-9b97-0328e00bcdaa
const TURBO_DNS_SUBLAYER_GUID: GUID = GUID::from_values(
    0x13ca0e88,
    0xdb2e,
    0x4db3,
    [0x9b, 0x97, 0x03, 0x28, 0xe0, 0x0b, 0xcd, 0xaa],
);

/// Holds an active WFP DNS lock session. Closes the WFP engine handle on drop.
struct WfpDnsLock {
    engine: HANDLE,
}

// SAFETY: A WFP engine handle is thread-safe for closing from another thread.
unsafe impl Send for WfpDnsLock {}

impl Drop for WfpDnsLock {
    fn drop(&mut self) {
        if !self.engine.is_invalid() {
            unsafe {
                let _ = FwpmEngineClose0(self.engine);
            }
            self.engine = HANDLE::default();
            info!("WFP DNS lock released");
        }
    }
}

impl WfpDnsLock {
    /// Create a WFP DNS lock that permits DNS only to the given VPN servers
    /// over `adapter_luid`, and blocks all other port-53 DNS traffic.
    fn create(dns_servers: &[IpAddr], adapter_luid: u64) -> std::result::Result<Self, String> {
        unsafe {
            // Open WFP engine with DYNAMIC flag
            let session_opts = FWPM_SESSION0 {
                flags: FWPM_SESSION_FLAG_DYNAMIC,
                ..Default::default()
            };
            let mut engine = HANDLE::default();
            let result = FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null(),
                &session_opts,
                &mut engine,
            );
            if result != 0 {
                return Err(format!("FwpmEngineOpen0 failed: 0x{:08x}", result));
            }
            // Wrap immediately in `WfpDnsLock` so every early return closes `engine`.
            let lock = WfpDnsLock { engine };

            // Begin transaction
            let result = FwpmTransactionBegin0(lock.engine, 0);
            if result != 0 {
                return Err(format!("FwpmTransactionBegin0 failed: 0x{:08x}", result));
            }

            // Add sublayer
            let sublayer_name: Vec<u16> = "Turbo DNS Lock\0".encode_utf16().collect();
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: TURBO_DNS_SUBLAYER_GUID,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: windows::core::PWSTR(sublayer_name.as_ptr() as *mut u16),
                    description: windows::core::PWSTR::null(),
                },
                providerKey: std::ptr::null_mut(),
                weight: 0xFFFF,
                ..Default::default()
            };
            let result = FwpmSubLayerAdd0(lock.engine, &sublayer, None);
            if result != 0 && result != 0x80320009 {
                let _ = FwpmTransactionAbort0(lock.engine);
                return Err(format!("FwpmSubLayerAdd0 failed: 0x{:08x}", result));
            }

            let mut fid = 0u64;
            let mut cnt = 0u32;
            let mut tun_luid = adapter_luid;

            let layers = [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ];

            for layer in layers {
                let is_v4 = layer == FWPM_LAYER_ALE_AUTH_CONNECT_V4;
                let tag = if is_v4 { "V4" } else { "V6" };

                // ─── Permit DNS to each VPN DNS server ONLY on the WinTun interface (weight=12) ───
                for dns_ip in dns_servers {
                    if is_v4 {
                        if let IpAddr::V4(v4) = dns_ip {
                            let ip = u32::from_be_bytes(v4.octets());
                            let mut addr = FWP_V4_ADDR_AND_MASK {
                                addr: ip,
                                mask: 0xFFFFFFFF,
                            };
                            let n: Vec<u16> = format!("Turbo Permit DNS {} V4\0", dns_ip)
                                .encode_utf16()
                                .collect();
                            let mut conds = [
                                FWPM_FILTER_CONDITION0 {
                                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                    matchType: FWP_MATCH_EQUAL,
                                    conditionValue: FWP_CONDITION_VALUE0 {
                                        r#type: FWP_V4_ADDR_MASK,
                                        Anonymous: FWP_CONDITION_VALUE0_0 {
                                            v4AddrMask: &mut addr,
                                        },
                                    },
                                },
                                FWPM_FILTER_CONDITION0 {
                                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                                    matchType: FWP_MATCH_EQUAL,
                                    conditionValue: FWP_CONDITION_VALUE0 {
                                        r#type: FWP_UINT16,
                                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
                                    },
                                },
                                FWPM_FILTER_CONDITION0 {
                                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                                    matchType: FWP_MATCH_EQUAL,
                                    conditionValue: FWP_CONDITION_VALUE0 {
                                        r#type: FWP_UINT64,
                                        Anonymous: FWP_CONDITION_VALUE0_0 {
                                            uint64: &mut tun_luid,
                                        },
                                    },
                                },
                            ];
                            let f = FWPM_FILTER0 {
                                displayData: FWPM_DISPLAY_DATA0 {
                                    name: windows::core::PWSTR(n.as_ptr() as *mut u16),
                                    description: windows::core::PWSTR::null(),
                                },
                                layerKey: layer,
                                subLayerKey: TURBO_DNS_SUBLAYER_GUID,
                                weight: FWP_VALUE0 {
                                    r#type: FWP_UINT8,
                                    Anonymous: FWP_VALUE0_0 { uint8: 12 },
                                },
                                action: FWPM_ACTION0 {
                                    r#type: FWP_ACTION_PERMIT,
                                    ..Default::default()
                                },
                                flags: FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                                numFilterConditions: conds.len() as u32,
                                filterCondition: conds.as_mut_ptr(),
                                ..Default::default()
                            };
                            let status = FwpmFilterAdd0(lock.engine, &f, None, Some(&mut fid));
                            if status != 0 {
                                let _ = FwpmTransactionAbort0(lock.engine);
                                return Err(format!(
                                    "FwpmFilterAdd0 (permit V4 {dns_ip}) failed: 0x{status:08x}"
                                ));
                            }
                            cnt += 1;
                        }
                    } else if let IpAddr::V6(v6) = dns_ip {
                        let mut addr = FWP_V6_ADDR_AND_MASK {
                            addr: v6.octets(),
                            prefixLength: 128,
                        };
                        let n: Vec<u16> = format!("Turbo Permit DNS {} V6\0", dns_ip)
                            .encode_utf16()
                            .collect();
                        let mut conds = [
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_V6_ADDR_MASK,
                                    Anonymous: FWP_CONDITION_VALUE0_0 {
                                        v6AddrMask: &mut addr,
                                    },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_UINT16,
                                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_UINT64,
                                    Anonymous: FWP_CONDITION_VALUE0_0 {
                                        uint64: &mut tun_luid,
                                    },
                                },
                            },
                        ];
                        let f = FWPM_FILTER0 {
                            displayData: FWPM_DISPLAY_DATA0 {
                                name: windows::core::PWSTR(n.as_ptr() as *mut u16),
                                description: windows::core::PWSTR::null(),
                            },
                            layerKey: layer,
                            subLayerKey: TURBO_DNS_SUBLAYER_GUID,
                            weight: FWP_VALUE0 {
                                r#type: FWP_UINT8,
                                Anonymous: FWP_VALUE0_0 { uint8: 12 },
                            },
                            action: FWPM_ACTION0 {
                                r#type: FWP_ACTION_PERMIT,
                                ..Default::default()
                            },
                            flags: FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                            numFilterConditions: conds.len() as u32,
                            filterCondition: conds.as_mut_ptr(),
                            ..Default::default()
                        };
                        let status = FwpmFilterAdd0(lock.engine, &f, None, Some(&mut fid));
                        if status != 0 {
                            let _ = FwpmTransactionAbort0(lock.engine);
                            return Err(format!(
                                "FwpmFilterAdd0 (permit V6 {dns_ip}) failed: 0x{status:08x}"
                            ));
                        }
                        cnt += 1;
                    }
                }

                // ─── Block ALL other DNS (port 53) (weight=0) ───────
                let n: Vec<u16> = format!("Turbo Block DNS {}\0", tag)
                    .encode_utf16()
                    .collect();
                let mut cond = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
                    },
                };
                let f = FWPM_FILTER0 {
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: windows::core::PWSTR(n.as_ptr() as *mut u16),
                        description: windows::core::PWSTR::null(),
                    },
                    layerKey: layer,
                    subLayerKey: TURBO_DNS_SUBLAYER_GUID,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_VALUE0_0 { uint8: 0 },
                    },
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_BLOCK,
                        ..Default::default()
                    },
                    numFilterConditions: 1,
                    filterCondition: &mut cond,
                    ..Default::default()
                };
                let status = FwpmFilterAdd0(lock.engine, &f, None, Some(&mut fid));
                if status != 0 {
                    let _ = FwpmTransactionAbort0(lock.engine);
                    return Err(format!(
                        "FwpmFilterAdd0 (block {tag}) failed: 0x{status:08x}"
                    ));
                }
                cnt += 1;
            }

            // Commit
            let result = FwpmTransactionCommit0(lock.engine);
            if result != 0 {
                let _ = FwpmTransactionAbort0(lock.engine);
                return Err(format!("FwpmTransactionCommit0 failed: 0x{:08x}", result));
            }

            info!(
                "WFP DNS lock: {} filters active (permit VPN DNS on WinTun LUID {}, block others)",
                cnt, adapter_luid
            );
            Ok(lock)
        }
    }
}

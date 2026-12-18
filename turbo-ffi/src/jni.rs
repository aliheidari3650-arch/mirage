//! Hand-written JNI entry points for the Android client (design decision §4).
//!
//! Kotlin contract (class `com.mciart.mirage.MirageNative`, a Kotlin
//! `object`; every function below is an instance method on it):
//!
//! ```kotlin
//! external fun nativeCreate(toml: String): Long
//! external fun nativeValidateConfig(toml: String): String?
//! external fun nativeStart(handle: Long, callbacks: MirageCallbacks)
//! external fun nativeStop(handle: Long)
//! external fun nativeDestroy(handle: Long)
//! external fun nativeGetStatus(handle: Long): Int
//! external fun nativeGetMetrics(handle: Long): LongArray
//! external fun nativeGetActiveProtocol(handle: Long): String
//! external fun nativeSetProtectHook(handle: Long, protector: SocketProtector?)
//! external fun nativeFetchPin(host: String, port: Int, sni: String, timeoutSec: Int,
//!                             protector: SocketProtector?, camouflageTargetSni: String,
//!                             camouflageSecret: String): String
//!
//! interface MirageCallbacks {
//!     fun onStatus(status: Int, message: String?)
//!     fun onTunnelConfig(primary: String, secondary: String, mtu: Int, dnsCsv: String,
//!                        routesCsv: String, excludedCsv: String,
//!                        carriesV4: Boolean, carriesV6: Boolean)
//!     fun onLog(level: String, message: String)
//!     fun establishTunnel(mtu: Int, primary: String, secondary: String, dnsCsv: String,
//!                         routesCsv: String, excludedCsv: String,
//!                         carriesV4: Boolean, carriesV6: Boolean): Int
//! }
//!
//! interface SocketProtector { fun protect(fd: Int): Boolean }
//! ```
//!
//! The carried families are explicit on both tunnel-config paths so Kotlin
//! can implement the no-leak rule (owner Q6). Rust itself drops packets whose
//! IP version belongs to a family the tunnel does not carry (Kotlin routes
//! that family into the VPN, so they arrive here): "blackhole" means dropped
//! in Rust, exactly like the desktop `PacketDropFilter` and the Apple
//! extension-side drop. DNS is already filtered by carried family with the Q5
//! fallback before it reaches Kotlin; routes and excluded routes are passed
//! through unchanged (split-tunnel-ready, Q8).
//!
//! `nativeFetchPin` additionally takes the camouflage target SNI and secret:
//! a turbo-mode fetch without them would authenticate as an anonymous probe
//! and return the impersonated site's pin (a TOFU footgun). Empty secret
//! means a plain fetch. Fetch is **refused while a tunnel instance is active**
//! (design §7.4): hostname resolution happens inside bionic/netd and cannot be
//! protected, so the UI must disable Fetch while Connected. With no tunnel
//! active the dial may be unprotected (there is no TUN to loop into); a
//! supplied `SocketProtector` still protects it.
//!
//! Error model (§6.2): configuration/lifecycle failures throw
//! `MirageException(code, message)`; asynchronous failures arrive through
//! `onStatus` with a stable `ERR_<KIND>: ` prefix. No message ever contains a
//! secret value, and every entry point is panic-guarded.
//!
//! # Lifecycle and threading contract for Kotlin
//!
//! - Handles are opaque `Long` ids, never pointers. All `native*` calls for a
//!   handle must be serialised on one background executor (`mirage-native`);
//!   the Rust registry also makes violations memory-safe. A handle is valid
//!   exactly until `nativeDestroy` returns: double destroy, use after destroy
//!   or polling racing destroy throw `MirageException(1, ...)` instead of
//!   touching freed memory. Destroy exactly once, only after a terminal
//!   status (`Disconnected`, or `Error`), because the connection task may
//!   still deliver callbacks until then. An Errored handle cannot restart:
//!   destroy it and create a fresh one (design §2.1).
//! - `nativeCreate`/`nativeStart`/`nativeStop`/`nativeDestroy` may block
//!   briefly (Tokio runtime setup/teardown): never call them on the UI thread.
//! - `establishTunnel` runs on a Rust worker thread and blocks it. It must
//!   store the established `ParcelFileDescriptor` in service state *before*
//!   returning its fd, self-timeout below 10 s and return -1 on failure, and
//!   must never call a `native*` function (deadlock, design §5.3). Kotlin owns
//!   the PFD on every path (success, denial, JNI failure, Rust timeout) and
//!   closes it exactly once in its cleanup; Rust owns only its duplicate.
//! - `onStatus`, `onTunnelConfig`, `onLog` may be invoked from any Rust
//!   thread: post to the main thread before touching UI state. `protect(fd)`
//!   is a leaf binder call (`VpnService.protect`) and must not re-enter
//!   native code or take controller locks.
//! - The tracing filter comes from `log.level` and is installed once per
//!   process: a later handle with a different level keeps the first filter
//!   until the process restarts.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use jni::objects::{GlobalRef, JObject, JString, JValue};
use jni::sys::{jint, jlong, jstring};
use jni::{JNIEnv, JavaVM};

use turbo::config::CamouflageConfig;
use turbo::network::socket_protect::{self, ProtectHook};
use turbo::protocol::camouflage::pin::fetch_server_pin_with_protect;
use turbo::{Result as TurboResult, TurboError};

use crate::android_interface::{android_instance_active, TunnelConfigInfo, TunnelParams};
use crate::handle_registry::HandleRegistry;
use crate::runtime::{AndroidStartOutcome, TurboRuntime};
use crate::types::TurboStatus;

/// Kotlin exception carrying the §6.2 code plus a safe message.
const EXCEPTION_CLASS: &str = "com/mciart/mirage/MirageException";

/// §6.2 synchronous error codes.
const ERR_NULL: i32 = 1;
const ERR_UTF8: i32 = 2;
const ERR_CONFIG: i32 = 3;
const ERR_RUNTIME: i32 = 4;
const ERR_PROTECT: i32 = 5;
const ERR_FETCH: i32 = 7;
const ERR_SYSTEM: i32 = 90;

/// Process-wide JVM: JNI upcalls run on Rust worker threads.
static JAVA_VM: OnceLock<Arc<JavaVM>> = OnceLock::new();

/// The `MirageCallbacks` instance used by the tracing layer (`onLog`).
static LOG_CALLBACK: Mutex<Option<GlobalRef>> = Mutex::new(None);

/// The `SocketProtector` instance backing the turbo-core protect hook.
static PROTECT_TARGET: Mutex<Option<GlobalRef>> = Mutex::new(None);

/// Live runtime handles, keyed by the opaque id Kotlin holds.
static HANDLES: OnceLock<HandleRegistry<TurboRuntime>> = OnceLock::new();

fn handles() -> &'static HandleRegistry<TurboRuntime> {
    HANDLES.get_or_init(HandleRegistry::new)
}

// Re-entrancy guard: a log upcall must never log again.
thread_local! {
    static IN_LOG_UPCALL: AtomicBool = const { AtomicBool::new(false) };
}
// ═══════════════════════════════════════════════════════════════════════════════
//  Callback plumbing
// ═══════════════════════════════════════════════════════════════════════════════

/// Clears (and describes into logcat) a pending Java exception.
fn clear_pending_exception(env: &mut JNIEnv) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_describe();
        let _ = env.exception_clear();
    }
}

/// Cloned references to the Kotlin callbacks for one tunnel.
#[derive(Clone)]
pub(crate) struct AndroidCallbacks {
    vm: Arc<JavaVM>,
    callbacks: GlobalRef,
}

impl AndroidCallbacks {
    pub(crate) fn new(vm: Arc<JavaVM>, callbacks: GlobalRef) -> Self {
        Self { vm, callbacks }
    }

    fn attach(&self) -> Option<jni::AttachGuard<'_>> {
        self.vm.attach_current_thread().ok()
    }

    /// `MirageCallbacks.onStatus(status: Int, message: String?)`.
    pub(crate) fn on_status(&self, status: TurboStatus, message: Option<&str>) {
        let Some(mut env) = self.attach() else {
            return;
        };
        let _ = env.with_local_frame(16, |env| -> jni::errors::Result<()> {
            let message_string = match message {
                Some(m) => match env.new_string(m) {
                    Ok(s) => Some(s),
                    Err(_) => {
                        clear_pending_exception(env);
                        None
                    }
                },
                None => None,
            };
            let null = JObject::null();
            let message_value = match &message_string {
                Some(string) => JValue::Object(string),
                None => JValue::Object(&null),
            };
            let _ = env.call_method(
                self.callbacks.as_obj(),
                "onStatus",
                "(ILjava/lang/String;)V",
                &[JValue::Int(status as i32), message_value],
            );
            clear_pending_exception(env);
            Ok(())
        });
    }

    /// `MirageCallbacks.onTunnelConfig(...)` with the carried families.
    pub(crate) fn on_tunnel_config(&self, info: &TunnelConfigInfo) {
        let Some(mut env) = self.attach() else {
            return;
        };
        let _ = env.with_local_frame(16, |env| -> jni::errors::Result<()> {
            let _ = (|| -> jni::errors::Result<()> {
                let primary = env.new_string(&info.client_address)?;
                let secondary = env.new_string(&info.client_address_v6)?;
                let dns = env.new_string(info.dns_csv())?;
                let routes = env.new_string(info.routes_csv())?;
                let excluded = env.new_string(info.excluded_csv())?;
                env.call_method(
                    self.callbacks.as_obj(),
                    "onTunnelConfig",
                    "(Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;ZZ)V",
                    &[
                        JValue::Object(&primary),
                        JValue::Object(&secondary),
                        JValue::Int(info.mtu as i32),
                        JValue::Object(&dns),
                        JValue::Object(&routes),
                        JValue::Object(&excluded),
                        JValue::Bool(info.carries_v4 as u8),
                        JValue::Bool(info.carries_v6 as u8),
                    ],
                )?;
                Ok(())
            })();
            clear_pending_exception(env);
            Ok(())
        });
    }

    /// Blocks in `MirageCallbacks.establishTunnel(...)`, returns the TUN fd
    /// (or a negative value on denial). `None` means the JNI call failed.
    fn establish_tunnel(&self, params: &TunnelParams) -> Option<jint> {
        let mut env = self.attach()?;
        let res = env.with_local_frame(16, |env| -> jni::errors::Result<Option<jint>> {
            let inner = (|| -> jni::errors::Result<jint> {
                let primary = env.new_string(params.primary.to_string())?;
                let secondary = env.new_string(
                    params
                        .secondary
                        .map(|network| network.to_string())
                        .unwrap_or_default(),
                )?;
                let dns = env.new_string(
                    params
                        .dns_servers
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(","),
                )?;
                let routes = env.new_string(
                    params
                        .routes
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(","),
                )?;
                let excluded = env.new_string(
                    params
                        .excluded_routes
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(","),
                )?;
                let value = env.call_method(
                    self.callbacks.as_obj(),
                    "establishTunnel",
                    "(ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;ZZ)I",
                    &[
                        JValue::Int(params.mtu as i32),
                        JValue::Object(&primary),
                        JValue::Object(&secondary),
                        JValue::Object(&dns),
                        JValue::Object(&routes),
                        JValue::Object(&excluded),
                        JValue::Bool(params.carries_v4 as u8),
                        JValue::Bool(params.carries_v6 as u8),
                    ],
                )?;
                if env.exception_check().unwrap_or(false) {
                    clear_pending_exception(env);
                    return Err(jni::errors::Error::JavaException);
                }
                value.i()
            })();
            match inner {
                Ok(fd) => Ok(Some(fd)),
                Err(_) => {
                    clear_pending_exception(env);
                    Ok(None)
                }
            }
        });
        res.ok().flatten()
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Logging (Rust tracing → Kotlin ring buffer)
// ═══════════════════════════════════════════════════════════════════════════════

/// RAII reset guard so `IN_LOG_UPCALL` is always cleared even on panic/unwind.
struct LogUpcallGuard;

impl Drop for LogUpcallGuard {
    fn drop(&mut self) {
        IN_LOG_UPCALL.with(|flag| flag.store(false, Ordering::Relaxed));
    }
}

/// Emits one log line to Kotlin's `onLog(level, message)`.
pub(crate) fn emit_log(level: &str, message: &str) {
    if IN_LOG_UPCALL.with(|flag| flag.swap(true, Ordering::Relaxed)) {
        return;
    }
    let _guard = LogUpcallGuard;
    let Some(vm) = JAVA_VM.get() else {
        return;
    };
    let Some(callbacks) = LOG_CALLBACK.lock().ok().and_then(|g| g.clone()) else {
        return;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return;
    };
    let _ = env.with_local_frame(16, |env| -> jni::errors::Result<()> {
        let _ = (|| -> jni::errors::Result<()> {
            let level = env.new_string(level)?;
            let message = env.new_string(message)?;
            env.call_method(
                callbacks.as_obj(),
                "onLog",
                "(Ljava/lang/String;Ljava/lang/String;)V",
                &[JValue::Object(&level), JValue::Object(&message)],
            )?;
            Ok(())
        })();
        clear_pending_exception(env);
        Ok(())
    });
}

/// `tracing` layer forwarding formatted events to [`emit_log`].
pub(crate) struct JniLogLayer;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for JniLogLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        emit_log(event.metadata().level().as_str(), &visitor.finish());
    }
}

#[derive(Default)]
struct FieldVisitor {
    message: String,
    fields: Vec<String>,
}

impl FieldVisitor {
    fn finish(&self) -> String {
        if self.fields.is_empty() {
            self.message.clone()
        } else if self.message.is_empty() {
            self.fields.join(" ")
        } else {
            format!("{} {}", self.message, self.fields.join(" "))
        }
    }
}

impl tracing::field::Visit for FieldVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.fields.push(format!("{}={value}", field.name()));
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.fields.push(format!("{}={value:?}", field.name()));
        }
    }
}

fn set_log_callback(callback: Option<GlobalRef>) {
    if let Ok(mut slot) = LOG_CALLBACK.lock() {
        *slot = callback;
    }
}

/// Releases the process-wide Kotlin callback references of a finished
/// tunnel. Called from the Android instance guard, never from the destroy of a
/// spare handle (that would steal the active tunnel's hook).
pub(crate) fn release_instance_callbacks() {
    set_log_callback(None);
    if let Ok(mut slot) = PROTECT_TARGET.lock() {
        *slot = None;
    }
    socket_protect::set_protect_hook(None);
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Protect hook (turbo core ↔ VpnService.protect)
// ═══════════════════════════════════════════════════════════════════════════════

/// Calls `SocketProtector.protect(fd)`; any JNI failure is `false` (fail
/// closed in the core).
fn protect_fd(vm: &JavaVM, target: &GlobalRef, fd: i32) -> bool {
    let Ok(mut env) = vm.attach_current_thread() else {
        return false;
    };
    let res = env.with_local_frame(8, |env| -> jni::errors::Result<bool> {
        let value = match env.call_method(target.as_obj(), "protect", "(I)Z", &[JValue::Int(fd)]) {
            Ok(value) => value,
            Err(_) => {
                clear_pending_exception(env);
                return Ok(false);
            }
        };
        if env.exception_check().unwrap_or(false) {
            clear_pending_exception(env);
            return Ok(false);
        }
        Ok(value.z().unwrap_or(false))
    });
    res.unwrap_or(false)
}

/// Registers `target` as the process-wide protect hook (or clears it).
fn register_protect_hook(vm: Arc<JavaVM>, target: Option<GlobalRef>) {
    let hook = target.as_ref().map(|target| {
        let vm = vm.clone();
        let target = target.clone();
        Arc::new(move |fd| protect_fd(&vm, &target, fd)) as ProtectHook
    });
    socket_protect::set_protect_hook(hook);
    if let Ok(mut slot) = PROTECT_TARGET.lock() {
        *slot = target;
    }
}

/// Builds a one-shot hook for `nativeFetchPin`'s optional protector.
fn protector_hook(vm: Arc<JavaVM>, target: GlobalRef) -> ProtectHook {
    Arc::new(move |fd| protect_fd(&vm, &target, fd))
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Establish upcall (10 s timeout, design §5.3)
// ═══════════════════════════════════════════════════════════════════════════════

/// Asks Kotlin to establish the VpnService, waiting at most `timeout`.
///
/// The blocking JNI call runs on a dedicated thread so the Tokio worker is
/// never stuck forever. The fd returned by `establishTunnel` belongs to
/// Kotlin's `ParcelFileDescriptor` on every path (success, denial, JNI
/// failure or this timeout): Rust never closes it. On timeout the thread
/// simply drops the number; Kotlin closes the PFD in its error cleanup.
pub(crate) fn establish_tunnel_with_timeout(
    callbacks: &AndroidCallbacks,
    params: &TunnelParams,
    timeout: Duration,
) -> TurboResult<i32> {
    let (tx, rx) = std::sync::mpsc::channel::<i32>();
    let callbacks = callbacks.clone();
    let params = params.clone();

    std::thread::Builder::new()
        .name("turbo-establish".to_string())
        .spawn(move || {
            let fd = callbacks.establish_tunnel(&params).unwrap_or(-2);
            // Kotlin owns the established ParcelFileDescriptor on every path.
            // If the caller already timed out, only drop the fd *number*: it
            // must never be closed here (double-close / fd-reuse hazard).
            let _ = tx.send(fd);
        })
        .map_err(|e| {
            TurboError::system(format!("android: spawning establish thread failed: {e}"))
        })?;

    match rx.recv_timeout(timeout) {
        Ok(fd) if fd == -2 => Err(TurboError::system(
            "android: establishTunnel JNI call failed",
        )),
        Ok(fd) => Ok(fd),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(TurboError::system(format!(
            "android: establishTunnel timed out after {}s",
            timeout.as_secs()
        ))),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(TurboError::system(
            "android: establishTunnel thread exited without a result",
        )),
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Guards and helpers
// ═══════════════════════════════════════════════════════════════════════════════

type NativeResult<T> = std::result::Result<T, (i32, String)>;

fn java_vm(env: &JNIEnv) -> NativeResult<Arc<JavaVM>> {
    if let Some(vm) = JAVA_VM.get() {
        return Ok(vm.clone());
    }
    let vm = Arc::new(
        env.get_java_vm()
            .map_err(|e| (ERR_SYSTEM, format!("cannot access the Java VM: {e}")))?,
    );
    let _ = JAVA_VM.set(vm.clone());
    Ok(vm)
}

fn handle_entry(handle: jlong) -> NativeResult<Arc<Mutex<TurboRuntime>>> {
    if handle <= 0 {
        return Err((ERR_NULL, "handle is NULL".to_string()));
    }
    handles()
        .get(handle as u64)
        .ok_or((ERR_NULL, format!("unknown or destroyed handle: {handle}")))
}

fn lock_runtime(
    entry: &Arc<Mutex<TurboRuntime>>,
) -> NativeResult<std::sync::MutexGuard<'_, TurboRuntime>> {
    entry
        .lock()
        .map_err(|_| (ERR_SYSTEM, "handle lock is poisoned".to_string()))
}

fn java_string(env: &mut JNIEnv, input: &JString, field: &str) -> NativeResult<String> {
    if input.is_null() {
        return Err((ERR_NULL, format!("{field} is NULL")));
    }
    env.get_string(input)
        .map(String::from)
        .map_err(|_| (ERR_UTF8, format!("{field} is not valid UTF-8")))
}

/// Throws `MirageException(code, message)` (falls back to RuntimeException).
fn throw_exception(env: &mut JNIEnv, code: i32, message: &str) {
    // A pending exception would make the class lookup fail: describe and
    // clear it first, then surface our mapped exception instead.
    clear_pending_exception(env);
    let class = match env.find_class(EXCEPTION_CLASS) {
        Ok(class) => class,
        Err(_) => {
            // find_class left ClassNotFoundException pending; clear it so the
            // fallback exception is the one Kotlin actually receives.
            clear_pending_exception(env);
            let _ = env.throw_new("java/lang/RuntimeException", message);
            return;
        }
    };
    let message_string = match env.new_string(message) {
        Ok(message) => message,
        Err(_) => return,
    };
    match env.new_object(
        class,
        "(ILjava/lang/String;)V",
        &[JValue::Int(code), JValue::Object(&message_string)],
    ) {
        Ok(exception) => {
            let _ = env.throw(jni::objects::JThrowable::from(exception));
        }
        Err(_) => {
            clear_pending_exception(env);
            let _ = env.throw_new("java/lang/RuntimeException", message);
        }
    }
}

/// Runs `body`, converting a panic into an `ERR_SYSTEM` Kotlin exception.
fn guard<T>(env: &mut JNIEnv, fallback: T, body: impl FnOnce(&mut JNIEnv) -> NativeResult<T>) -> T {
    match catch_unwind(AssertUnwindSafe(|| body(env))) {
        Ok(Ok(value)) => value,
        Ok(Err((code, message))) => {
            throw_exception(env, code, &message);
            fallback
        }
        Err(_) => {
            throw_exception(env, ERR_SYSTEM, "internal panic in a native method");
            fallback
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  JNI entry points
// ═══════════════════════════════════════════════════════════════════════════════

#[no_mangle]
pub extern "system" fn Java_com_mciart_mirage_MirageNative_nativeCreate(
    mut env: JNIEnv,
    _this: JObject,
    toml: JString,
) -> jlong {
    guard(&mut env, 0, |env| {
        let toml = java_string(env, &toml, "config TOML")?;
        let config = crate::parse_config_from_toml(&toml).map_err(|e| (ERR_CONFIG, e))?;
        let runtime = TurboRuntime::new(config).map_err(|e| (ERR_RUNTIME, e))?;
        Ok(handles().insert(runtime) as jlong)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_mciart_mirage_MirageNative_nativeValidateConfig(
    mut env: JNIEnv,
    _this: JObject,
    toml: JString,
) -> jstring {
    guard(&mut env, std::ptr::null_mut(), |env| {
        let toml = java_string(env, &toml, "config TOML")?;
        match crate::parse_config_from_toml(&toml) {
            // Valid: Kotlin receives null.
            Ok(_) => Ok(std::ptr::null_mut()),
            Err(message) => env
                .new_string(message)
                .map(|string| string.into_raw())
                .map_err(|e| (ERR_SYSTEM, format!("cannot create the error string: {e}"))),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_com_mciart_mirage_MirageNative_nativeStart(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
    callbacks: JObject,
) {
    guard(&mut env, (), |env| {
        if callbacks.is_null() {
            return Err((ERR_NULL, "callbacks is NULL".to_string()));
        }
        let vm = java_vm(env)?;
        let callbacks = env
            .new_global_ref(&callbacks)
            .map_err(|e| (ERR_NULL, format!("callbacks is not a valid object: {e}")))?;
        let entry = handle_entry(handle)?;
        // The upcall reporting the outcome happens after this guard is
        // released: a Kotlin callback may re-enter the handle registry.
        let android_callbacks = AndroidCallbacks::new(vm, callbacks.clone());
        // Install LOG_CALLBACK before spawning the connection task so early
        // startup logs aren't dropped; only replace it if no other tunnel is
        // currently active so a rejected concurrent start can't hijack logs.
        let installed_log_cb = if !android_instance_active() {
            set_log_callback(Some(callbacks.clone()));
            true
        } else {
            false
        };
        let outcome = {
            let mut runtime = lock_runtime(&entry)?;
            runtime.start_android(android_callbacks.clone())
        };
        match outcome {
            AndroidStartOutcome::Accepted => {
                if !installed_log_cb {
                    set_log_callback(Some(callbacks));
                }
            }
            AndroidStartOutcome::Rejected(message) => {
                if installed_log_cb && !android_instance_active() {
                    set_log_callback(None);
                }
                android_callbacks.on_status(TurboStatus::Error, Some(message))
            }
        }
        Ok(())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_mciart_mirage_MirageNative_nativeStop(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) {
    guard(&mut env, (), |_env| {
        let entry = handle_entry(handle)?;
        let mut runtime = lock_runtime(&entry)?;
        runtime.stop();
        Ok(())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_mciart_mirage_MirageNative_nativeDestroy(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) {
    guard(&mut env, (), |_env| {
        if handle <= 0 {
            return Err((ERR_NULL, "handle is NULL".to_string()));
        }
        // Removing from the registry is the single ownership transfer: a
        // second destroy (or a stale id) is an error, never a double free.
        let entry = handles()
            .remove(handle as u64)
            .ok_or((ERR_NULL, format!("unknown or destroyed handle: {handle}")))?;
        {
            let mut runtime = lock_runtime(&entry)?;
            runtime.stop();
        }
        // A spare handle must never clear the active tunnel's protect hook
        // or log callback: the instance guard releases them when it ends.
        if !android_instance_active() {
            release_instance_callbacks();
        }
        Ok(())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_mciart_mirage_MirageNative_nativeGetStatus(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jint {
    guard(&mut env, TurboStatus::Disconnected as jint, |_env| {
        let entry = handle_entry(handle)?;
        let runtime = lock_runtime(&entry)?;
        Ok(runtime.status() as jint)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_mciart_mirage_MirageNative_nativeGetMetrics(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jni::sys::jlongArray {
    guard(&mut env, std::ptr::null_mut(), |env| {
        let entry = handle_entry(handle)?;
        let metrics = {
            let runtime = lock_runtime(&entry)?;
            runtime.metrics_snapshot()
        };
        let array = env.new_long_array(5).map_err(|e| {
            (
                ERR_SYSTEM,
                format!("cannot allocate the metrics array: {e}"),
            )
        })?;
        env.set_long_array_region(
            &array,
            0,
            &[
                metrics.bytes_sent as jlong,
                metrics.bytes_received as jlong,
                metrics.packets_sent as jlong,
                metrics.packets_received as jlong,
                metrics.uptime_seconds as jlong,
            ],
        )
        .map_err(|e| (ERR_SYSTEM, format!("cannot fill the metrics array: {e}")))?;
        Ok(array.into_raw())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_mciart_mirage_MirageNative_nativeGetActiveProtocol(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jstring {
    guard(&mut env, std::ptr::null_mut(), |env| {
        let entry = handle_entry(handle)?;
        let protocol = {
            let runtime = lock_runtime(&entry)?;
            runtime.active_protocol()
        };
        env.new_string(protocol)
            .map(|string| string.into_raw())
            .map_err(|e| {
                (
                    ERR_SYSTEM,
                    format!("cannot create the protocol string: {e}"),
                )
            })
    })
}

#[no_mangle]
pub extern "system" fn Java_com_mciart_mirage_MirageNative_nativeSetProtectHook(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
    protector: JObject,
) {
    guard(&mut env, (), |env| {
        let entry = handle_entry(handle)?;
        // Never allow a spare/inactive (Disconnected or Error) handle to clear
        // or replace the active tunnel's process-wide protect hook while a
        // tunnel is already running.
        if android_instance_active() {
            let runtime = lock_runtime(&entry)?;
            if !matches!(
                runtime.status(),
                TurboStatus::Connecting | TurboStatus::Connected
            ) {
                return Err((
                    ERR_PROTECT,
                    "cannot modify protect hook from an inactive handle while a tunnel is active"
                        .to_string(),
                ));
            }
        }
        let vm = java_vm(env)?;
        let target = if protector.is_null() {
            None
        } else {
            Some(
                env.new_global_ref(&protector)
                    .map_err(|e| (ERR_PROTECT, format!("protector is not a valid object: {e}")))?,
            )
        };
        register_protect_hook(vm, target);
        Ok(())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_mciart_mirage_MirageNative_nativeFetchPin(
    mut env: JNIEnv,
    _this: JObject,
    host: JString,
    port: jint,
    sni: JString,
    timeout_sec: jint,
    protector: JObject,
    camouflage_target_sni: JString,
    camouflage_secret: JString,
) -> jstring {
    guard(&mut env, std::ptr::null_mut(), |env| {
        // Design §7.4: fetch only while disconnected. Resolution goes through
        // bionic/netd, which cannot be protect()ed, so a fetch with the TUN up
        // could resolve through the tunnel. Refuse it in Rust instead of
        // relying on Kotlin UI state.
        if android_instance_active() {
            return Err((
                ERR_FETCH,
                "pin fetch is not allowed while the VPN tunnel is active: disconnect first"
                    .to_string(),
            ));
        }
        if !(0..=u16::MAX as jint).contains(&port) {
            return Err((ERR_FETCH, format!("invalid port: {port}")));
        }
        let host = java_string(env, &host, "host")?;
        let sni = java_string(env, &sni, "sni")?;
        let target_sni = java_string(env, &camouflage_target_sni, "camouflageTargetSni")?;
        let secret = java_string(env, &camouflage_secret, "camouflageSecret")?;

        let camouflage = if secret.is_empty() {
            None
        } else {
            // `CamouflageConfig` is `Drop` (zeroize), so it cannot be built
            // with struct-update syntax: start from Default and assign.
            let mut camouflage = CamouflageConfig::default();
            camouflage.mode = "turbo".to_string();
            camouflage.secret = Some(secret);
            camouflage.target_sni = if target_sni.is_empty() {
                sni.clone()
            } else {
                target_sni
            };
            Some(camouflage)
        };

        let hook = if protector.is_null() {
            // No explicit protector: reuse the registered hook if one exists.
            // With no tunnel instance active there is no TUN to loop into, so
            // an unprotected dial is acceptable; the hook only adds safety.
            let registered = PROTECT_TARGET.lock().ok().and_then(|slot| slot.clone());
            match registered {
                Some(target) => Some(protector_hook(java_vm(env)?, target)),
                None => None,
            }
        } else {
            let vm = java_vm(env)?;
            let protector = env
                .new_global_ref(&protector)
                .map_err(|e| (ERR_PROTECT, format!("protector is not a valid object: {e}")))?;
            Some(protector_hook(vm, protector))
        };

        let timeout = if timeout_sec > 0 {
            timeout_sec as u64
        } else {
            10
        };

        // Short-lived runtime: one TCP + TLS handshake, no tunnel state.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| (ERR_FETCH, format!("cannot create a runtime: {e}")))?;

        let (pin, _summary) = runtime
            .block_on(fetch_server_pin_with_protect(
                &host,
                port as u16,
                if sni.is_empty() { None } else { Some(&sni) },
                camouflage.as_ref(),
                Duration::from_secs(timeout),
                hook.as_ref(),
            ))
            .map_err(|e| (ERR_FETCH, e.to_string()))?;

        env.new_string(pin)
            .map(|string| string.into_raw())
            .map_err(|e| (ERR_FETCH, format!("cannot create the pin string: {e}")))
    })
}

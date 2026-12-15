package com.mciart.mirage

/**
 * JNI contract with `libmirage_ffi.so` (Rust side: `mirage-ffi/src/jni.rs`,
 * committed in stage 7A). This file must match that contract exactly:
 *
 * - [MirageNative] is a Kotlin `object` whose external instance methods map
 *   to the exported symbols `Java_com_mciart_mirage_MirageNative_native*`.
 * - Handles are opaque [Long] ids from a Rust registry, valid exactly until
 *   `nativeDestroy` returns. Destroy exactly once, only after a terminal
 *   status (`Disconnected`/`Error`); guard `handle != 0L` after a failed
 *   create (destroying 0/an unknown handle throws code 1).
 * - All `native*` calls for a handle are serialised on one background
 *   executor (`mirage-native`); never call them on the UI thread.
 * - `establishTunnel` (see [MirageCallbacks]) runs on a Rust worker thread
 *   and blocks it. It must store the established `ParcelFileDescriptor`
 *   before returning its fd, self-timeout below 10 s, return -1 on failure,
 *   and must never call a `native*` function (design §5.3 deadlock rule).
 * - `onStatus`/`onTunnelConfig`/`onLog` may be invoked from any Rust thread:
 *   post to the main thread before touching UI state, and never re-enter
 *   native code synchronously from them.
 * - `protect(fd)` is a leaf binder call ([SocketProtector]); it must not
 *   re-enter native code or take controller locks.
 * - Pin fetch is refused in Rust while a tunnel instance is active; the UI
 *   must also disable Fetch while Connected (design §7.4).
 * - No TOML or secret value is ever logged from Kotlin (Rust Debug impls
 *   redact, but Kotlin must never stringify the config TOML).
 */
object MirageNative {
    init {
        System.loadLibrary("mirage_ffi")
    }

    /** Throws [MirageException] on config/runtime failures. */
    external fun nativeCreate(toml: String): Long

    /** Parse + `ClientConfig::validate` only; no runtime. Null error = valid. */
    external fun nativeValidateConfig(toml: String): String?

    external fun nativeStart(handle: Long, callbacks: MirageCallbacks)
    external fun nativeStop(handle: Long)
    external fun nativeDestroy(handle: Long)
    external fun nativeGetStatus(handle: Long): Int

    /** `[sentBytes, receivedBytes, sentPackets, receivedPackets, uptimeSec]` */
    external fun nativeGetMetrics(handle: Long): LongArray

    external fun nativeGetActiveProtocol(handle: Long): String

    external fun nativeSetProtectHook(handle: Long, protector: SocketProtector?)

    /**
     * Fetches the server SPKI pin via an unverified (TOFU) TLS dial, refused
     * in Rust while a tunnel is active. Empty [camouflageSecret] means a
     * plain fetch; for mirage-mode servers the profile secret must be passed
     * or the returned pin belongs to the impersonated site.
     */
    external fun nativeFetchPin(
        host: String,
        port: Int,
        sni: String,
        timeoutSec: Int,
        protector: SocketProtector?,
        camouflageTargetSni: String,
        camouflageSecret: String,
    ): String
}

/**
 * Callbacks from Rust into Kotlin, invoked from arbitrary Rust threads.
 * Implementations must be thread-safe, must not call `native*` synchronously,
 * and must post to the main thread before touching UI state (except the leaf
 * contract of [protect] and the blocking contract of [establishTunnel]).
 */
interface MirageCallbacks {
    /** `status` is the Rust `MirageStatus` raw value: 0 disconnected, 1 connecting, 2 connected, 3 error. */
    fun onStatus(status: Int, message: String?)

    /**
     * Server-assigned tunnel configuration. [primary] and [secondary] are
     * CIDR strings in either family order (`secondary` empty if none);
     * [carriesV4]/[carriesV6] state explicitly which families the tunnel
     * carries (owner Q6). Lists are comma-separated; empty list = "".
     */
    fun onTunnelConfig(
        primary: String,
        secondary: String,
        mtu: Int,
        dnsCsv: String,
        routesCsv: String,
        excludedCsv: String,
        carriesV4: Boolean,
        carriesV6: Boolean,
    )

    fun onLog(level: String, message: String)

    /**
     * Blocking establish upcall (Rust thread waits). Must run the
     * `VpnService.Builder.establish()` on the main thread (post to a Handler
     * + latch, self-timeout < 10 s), store the `ParcelFileDescriptor` in
     * service state before returning its fd, and return -1 on denial.
     * Must never call a `native*` function.
     */
    fun establishTunnel(
        mtu: Int,
        primary: String,
        secondary: String,
        dnsCsv: String,
        routesCsv: String,
        excludedCsv: String,
        carriesV4: Boolean,
        carriesV6: Boolean,
    ): Int
}

/** Leaf protector implemented by the VPN service: `VpnService.protect(fd)`. */
interface SocketProtector {
    fun protect(fd: Int): Boolean
}

/**
 * Synchronous JNI failure (design §6.2.1). Codes: 1 null/unknown handle,
 * 2 UTF-8, 3 config parse/`validate`, 4 runtime creation, 5 protect,
 * 7 fetch-pin, 90 internal panic. Messages never contain secrets.
 */
class MirageException(val code: Int, message: String?) : Exception(message)

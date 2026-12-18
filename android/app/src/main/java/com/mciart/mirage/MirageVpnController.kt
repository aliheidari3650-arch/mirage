package com.mciart.mirage

import com.mciart.mirage.model.ProfileFields
import com.mciart.mirage.model.bareHost
import com.mciart.mirage.model.displayName
import com.mciart.mirage.model.isIpLiteral
import com.mciart.mirage.model.toToml
import java.util.ArrayDeque
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Raw Rust status values (`MirageStatus` in mirage-ffi). */
object NativeStatus {
    const val DISCONNECTED = 0
    const val CONNECTING = 1
    const val CONNECTED = 2
    const val ERROR = 3
}

/** Point-in-time metrics snapshot (mirrors `nativeGetMetrics`). */
data class TunnelMetrics(
    val bytesSent: Long = 0,
    val bytesReceived: Long = 0,
    val packetsSent: Long = 0,
    val packetsReceived: Long = 0,
    val uptimeSeconds: Long = 0,
    val activeProtocol: String = "",
) {
    companion object {
        fun fromArray(values: LongArray, protocol: String = ""): TunnelMetrics {
            fun at(i: Int) = values.getOrElse(i) { 0L }
            return TunnelMetrics(at(0), at(1), at(2), at(3), at(4), protocol)
        }
    }
}

/** Controller state machine (design §8.5). */
sealed interface VpnState {
    data object Disconnected : VpnState
    data object Preparing : VpnState
    data object Connecting : VpnState
    data class Connected(val metrics: TunnelMetrics = TunnelMetrics()) : VpnState
    data object Disconnecting : VpnState
    data class Error(val code: Int, val message: String) : VpnState
    data class Reconnecting(val attempt: Int, val nextDelayMs: Long) : VpnState
}

/**
 * Bounded exponential backoff (design §9.3): 1 s → 2 s → 5 s → 15 s → cap
 * 30 s, ±20 % jitter, unlimited attempts, reset on success. Pure and
 * unit-tested; [random] is injectable for deterministic tests.
 */
class BackoffPolicy(
    private val random: Random = Random.Default,
    private val jitterFraction: Double = 0.20,
) {
    private val baseMs = longArrayOf(1_000, 2_000, 5_000, 15_000, 30_000)

    /** Delay before reconnect attempt [attempt] (1-based). */
    fun delayMs(attempt: Int): Long {
        val base = baseMs[(attempt - 1).coerceIn(0, baseMs.lastIndex)]
        if (jitterFraction <= 0.0) return base
        val jitter = base * jitterFraction
        val delta = (random.nextDouble() * 2.0 - 1.0) * jitter
        return (base + delta).toLong().coerceAtLeast(1)
    }
}

/** Cancellable delayed task (implemented by a scheduled executor in prod). */
fun interface CancelHandle {
    fun cancel()
}

/** Schedules one-shot delayed work (metrics ticks, reconnect timers). */
fun interface Delayer {
    fun schedule(delayMs: Long, task: () -> Unit): CancelHandle
}

/** Production [Delayer] over a single-thread scheduled executor. */
class ExecutorDelayer(private val scheduler: ScheduledExecutorService) : Delayer {
    override fun schedule(delayMs: Long, task: () -> Unit): CancelHandle {
        val future = scheduler.schedule({ task() }, delayMs.coerceAtLeast(0), TimeUnit.MILLISECONDS)
        return CancelHandle { future.cancel(false) }
    }
}

/**
 * Singleton owner of the native handle lifecycle (design §6.3, §8.5).
 *
 * Threading contract (jni.rs header, normative for Kotlin):
 * - Every `native*` call for a handle is serialised on one background
 *   executor (`mirage-native`); never the UI thread, except the leaf
 *   upcalls (`protect`, `establishTunnel`) which the service implements.
 *   Metrics/status/protocol polls are dispatched to that executor too
 *   (gate fix item 5) — the delayer only times them.
 * - Callbacks may arrive from any Rust thread; they are posted via
 *   [callbackPoster] (main thread in prod, design §6.3) before state is
 *   touched, and never call `native*` synchronously (reconnect/destroy
 *   work is dispatched to the executor). `establishTunnel` is the one
 *   exception: it stays on the Rust thread (blocking upcall contract).
 * - Stop order is strict: stop → await terminal status (≤3 s, skipped
 *   instantly when the handle already reported a terminal status) →
 *   destroy → [onTunnelStopped] (the service then closes its PFD).
 * - An Errored handle cannot restart: reconnect always destroys and
 *   creates a fresh handle.
 * - No-leak during backoff (gate fixes items 6 + round-2 item 1): on
 *   Error the established TUN/PFD is KEPT (traffic blackholes into it,
 *   never reaching the physical network) for the WHOLE backoff,
 *   including across failed retries. Each attempt resolves the server
 *   host through the underlying physical network (see [hostResolver],
 *   IP literal + explicit SNI, bounded timeout, off the native
 *   executor) BEFORE the errored handle is stopped/destroyed without
 *   closing the PFD; the PFD is closed only by the next `establish()`
 *   replacing it, or by user disconnect/revoke/service destroy.
 */
class MirageVpnController(
    private val bridge: NativeBridge,
    private val nativeExecutor: java.util.concurrent.Executor =
        Executors.newSingleThreadExecutor { r -> Thread(r, "mirage-native") },
    private val delayer: Delayer = ExecutorDelayer(
        Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "mirage-scheduler") }
    ),
    private val backoff: BackoffPolicy = BackoffPolicy(),
    /** Mirror log lines somewhere (prod: logcat). Must never receive secrets. */
    private val logSink: (level: String, message: String) -> Unit = { _, _ -> },
    /**
     * Resolves a server hostname to an IP literal using the UNDERLYING
     * physical network (bypassing any established TUN). Supplied by the
     * service (`Network.getAllByName` on the tracked non-VPN network);
     * null = resolution unavailable (attempt fails into backoff, TUN kept).
     * Never called for IP-literal hosts. Invoked on the DNS pool under a
     * bounded timeout from the resolve executor (never the native one).
     */
    private val hostResolver: (String) -> String? = { null },
    /** Posts callback handling to the main thread (prod); direct in tests. */
    private val callbackPoster: (() -> Unit) -> Unit = { it() },
    /**
     * Attempt-prep executor: runs host resolution OFF the native executor
     * (gate fix round 2) so a slow DNS can never delay a queued
     * stop/destroy. Handle calls still serialise on [nativeExecutor].
     */
    private val resolveExecutor: java.util.concurrent.Executor =
        Executors.newSingleThreadExecutor { r -> Thread(r, "mirage-resolve") },
    /** Pool that executes the (possibly blocking) DNS call itself. */
    private val dnsExecutor: java.util.concurrent.ExecutorService =
        Executors.newCachedThreadPool { r -> Thread(r, "mirage-dns").apply { isDaemon = true } },
) {
    private val lock = Any()
    private val _state = MutableStateFlow<VpnState>(VpnState.Disconnected)
    val state: StateFlow<VpnState> = _state.asStateFlow()

    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs: StateFlow<List<String>> = _logs.asStateFlow()
    private val logRing = ArrayDeque<String>(LOG_CAPACITY)

    /** Most recent terminal error (kept after Reconnecting replaces the state). */
    @Volatile var lastError: VpnState.Error? = null
        private set

    @Volatile private var handle: Long = 0L
    @Volatile private var userIntentConnected = false
    @Volatile private var reconnectAttempt = 0
    @Volatile private var pendingProfile: ProfileFields? = null

    /** Monotonic attempt sequence: stale resolutions never apply (M6). */
    private val attemptSeq = AtomicLong(0)
    private var reconnectTimer: CancelHandle? = null
    private var metricsTimer: CancelHandle? = null
    @Volatile private var pendingTerminalLatch: CountDownLatch? = null

    /** True once the current handle reported Error/Disconnected (reset per handle). */
    @Volatile private var terminalSeen = false

    // Set by the service: establish handler (main-thread latch) and the
    // SocketProtector leaf. Read on the native executor / Rust threads only
    // through the callbacks object below.
    @Volatile var establishHandler: ((TunnelParams) -> Int)? = null
    @Volatile var protector: SocketProtector? = null

    /** Invoked (on the native executor) after destroy, before PFD close by the service. */
    @Volatile var onTunnelStopped: (() -> Unit)? = null

    /**
     * Service-supplied resolver override (the service owns the tracked
     * underlying `Network`). When set it takes precedence over the
     * constructor [hostResolver]; the service clears it in `onDestroy`.
     */
    @Volatile var serviceHostResolver: ((String) -> String?)? = null

    private fun resolveHost(host: String): String? =
        (serviceHostResolver ?: hostResolver)(host)

    /** Builds a callback adapter bound to a single attempt sequence number. */
    private fun callbacksForAttempt(seq: Long): MirageCallbacks = object : MirageCallbacks {
        override fun onStatus(status: Int, message: String?) {
            // Posted to the main thread in prod (design §6.3); lightweight
            // state update only — no native calls from here.
            callbackPoster {
                if (seq != attemptSeq.get()) {
                    // Always unblock stopOnExecutor's terminal wait even for a
                    // superseded handle, without mutating newer attempt state.
                    if (status == NativeStatus.DISCONNECTED || status == NativeStatus.ERROR) {
                        terminalSeen = true
                        signalTerminal()
                    }
                    return@callbackPoster
                }
                handleStatus(status, message)
            }
        }

        override fun onTunnelConfig(
            primary: String, secondary: String, mtu: Int, dnsCsv: String,
            routesCsv: String, excludedCsv: String, carriesV4: Boolean, carriesV6: Boolean,
        ) {
            if (seq != attemptSeq.get()) return
            callbackPoster {
                if (seq != attemptSeq.get()) return@callbackPoster
                appendLog(
                    "INFO",
                    "tunnel config primary=$primary secondary=${secondary.ifBlank { "-" }} mtu=$mtu " +
                        "dns=${dnsCsv.ifBlank { "-" }} routes=${routesCsv.ifBlank { "-" }} " +
                        "excluded=${excludedCsv.ifBlank { "-" }} v4=$carriesV4 v6=$carriesV6"
                )
            }
        }

        override fun onLog(level: String, message: String) {
            callbackPoster { appendLog(level, message) }
        }

        override fun establishTunnel(
            mtu: Int, primary: String, secondary: String, dnsCsv: String,
            routesCsv: String, excludedCsv: String, carriesV4: Boolean, carriesV6: Boolean,
        ): Int {
            if (seq != attemptSeq.get() || !userIntentConnected) return -1
            val handler = establishHandler ?: return -1
            val params = TunnelParams.fromCsv(
                mtu, primary, secondary, dnsCsv, routesCsv, excludedCsv,
                carriesV4, carriesV6,
                sessionName = currentSessionName(),
            )
            return try {
                handler(params)
            } catch (e: Exception) {
                appendLog("ERROR", "establishTunnel handler failed: ${e.message}")
                -1
            }
        }
    }

    @Volatile private var sessionName = "Mirage"

    private fun currentSessionName(): String = sessionName

    private fun handleStatus(status: Int, message: String?) {
        when (status) {
            NativeStatus.CONNECTING -> {
                synchronized(lock) {
                    if (_state.value is VpnState.Preparing) {
                        _state.value = VpnState.Connecting
                    }
                }
            }
            NativeStatus.CONNECTED -> {
                if (!userIntentConnected) return
                synchronized(lock) {
                    reconnectAttempt = 0
                    _state.value = VpnState.Connected()
                }
                scheduleMetricsPoll()
            }
            NativeStatus.ERROR -> {
                val msg = message ?: "unknown error"
                val error = VpnState.Error(code = errorCodeOf(msg), message = msg)
                lastError = error
                terminalSeen = true
                setStateIfNotTerminal(error)
                signalTerminal()
                maybeScheduleReconnect()
            }
            NativeStatus.DISCONNECTED -> {
                terminalSeen = true
                synchronized(lock) {
                    if (!userIntentConnected && _state.value !is VpnState.Disconnected) {
                        _state.value = VpnState.Disconnected
                    }
                }
                signalTerminal()
            }
            else -> appendLog("INFO", "unknown native status $status")
        }
    }

    /**
     * Connect flow (gate fix round 2, items 1+7): the attempt is PREPARED
     * off the native executor — the server host is resolved through the
     * underlying network FIRST — and only then, on the native executor,
     * any existing handle is stopped → awaited → destroyed WITHOUT
     * closing the PFD (the old TUN keeps blackholing traffic), followed
     * by a fresh create. The old PFD is closed only when the next
     * `establish()` replaces it, or on user disconnect/revoke/destroy.
     * Resolution or create failure therefore never costs the blackhole
     * TUN: every backoff window runs with the old TUN established.
     */
    fun connect(profile: ProfileFields, sessionName: String = profile.displayName()) {
        synchronized(lock) {
            userIntentConnected = true
            pendingProfile = profile
            this.sessionName = sessionName
            cancelReconnectLocked()
            cancelMetricsLocked()
            reconnectAttempt = 0
            _state.value = VpnState.Preparing
        }
        beginAttempt(profile)
    }

    /** Monotonic attempt prep: resolve (bounded, off-executor), then apply. */
    private fun beginAttempt(profile: ProfileFields) {
        val seq = attemptSeq.incrementAndGet()
        resolveExecutor.execute {
            if (seq != attemptSeq.get() || !userIntentConnected) return@execute
            val toml = buildToml(profile)
            if (toml == null) {
                val shouldFail = synchronized(lock) { seq == attemptSeq.get() && userIntentConnected }
                if (!shouldFail) return@execute
                val error = VpnState.Error(70, "could not resolve server host on the underlying network")
                lastError = error
                setState(error)
                maybeScheduleReconnect()
                return@execute
            }
            nativeExecutor.execute { applyAttempt(seq, toml) }
        }
    }

    /** Builds the connect TOML, resolving hostnames with a bounded timeout. */
    private fun buildToml(profile: ProfileFields): String? {
        if (isIpLiteral(profile.host)) return profile.toToml()
        val resolved = try {
            val future = dnsExecutor.submit<String?> { resolveHost(bareHost(profile.host)) }
            future.get(RESOLVE_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (e: Exception) {
            appendLog("ERROR", "server host resolution failed: ${e.message}")
            null
        }
        return if (resolved.isNullOrBlank()) null else profile.toToml(resolvedHost = resolved)
    }

    private fun applyAttempt(seq: Long, toml: String) {
        // Runs ONLY on the native executor. M6: a disconnect that raced the
        // resolution invalidates the attempt before any handle call.
        if (seq != attemptSeq.get() || !userIntentConnected) return
        if (synchronized(lock) { handle } != 0L) {
            // Stop → await → destroy the old handle, but do NOT close the
            // PFD (notifyStopped = false): the old TUN keeps blackholing
            // until the next establish() replaces it (round-2 item 1).
            stopOnExecutor(notifyStopped = false)
        }
        // Re-check after stopOnExecutor in case a disconnect/newer attempt arrived.
        if (seq != attemptSeq.get() || !userIntentConnected) return
        terminalSeen = false
        val newHandle: Long = try {
            bridge.create(toml)
        } catch (e: MirageException) {
            val error = VpnState.Error(e.code, e.message ?: "native create failed")
            lastError = error
            setState(error)
            maybeScheduleReconnect()
            return
        }
        synchronized(lock) {
            if (seq != attemptSeq.get() || !userIntentConnected) {
                // Invalidated while creating: destroy immediately without starting.
                try {
                    bridge.destroy(newHandle)
                } catch (_: Exception) {
                }
                return
            }
            handle = newHandle
        }
        val attemptCallbacks = callbacksForAttempt(seq)
        try {
            bridge.setProtectHook(newHandle, protector)
            bridge.start(newHandle, attemptCallbacks)
        } catch (e: MirageException) {
            destroyHandleOnExecutor()
            val error = VpnState.Error(e.code, e.message ?: "native start failed")
            lastError = error
            setState(error)
            maybeScheduleReconnect()
            return
        }
        // Transition Preparing/Reconnecting -> Connecting without overwriting
        // Connected, Error, or Disconnecting produced by a fast native callback.
        synchronized(lock) {
            val cur = _state.value
            if (seq == attemptSeq.get() && (cur is VpnState.Preparing || cur is VpnState.Reconnecting)) {
                _state.value = VpnState.Connecting
            }
        }
    }

    /**
     * User disconnect: cancel backoff/metrics, then strict stop ordering
     * (stop → await terminal ≤3 s → destroy → [onTunnelStopped]).
     */
    fun disconnect() {
        attemptSeq.incrementAndGet() // invalidate any in-flight resolution
        synchronized(lock) {
            userIntentConnected = false
            cancelReconnectLocked()
            cancelMetricsLocked()
            if (handle != 0L) _state.value = VpnState.Disconnecting
        }
        nativeExecutor.execute { stopOnExecutor() }
    }

    /** Service `onRevoke()` path: same ordering as [disconnect]. */
    fun onRevoke() = disconnect()

    /**
     * Genuine default-network change (design §9.3): full restart cycle —
     * stop → await → destroy → close PFD (via [onTunnelStopped]) → fresh
     * create/start with fresh underlying-network resolution. Ignored when
     * the user has disconnected.
     */
    fun onNetworkChanged() {
        val profile: ProfileFields
        synchronized(lock) {
            if (!userIntentConnected) return
            profile = pendingProfile ?: return
            cancelReconnectLocked()
            cancelMetricsLocked()
            reconnectAttempt = 0
            _state.value = VpnState.Preparing
        }
        // Fresh attempt: resolution runs against the NEW underlying network
        // (tracker already updated); the old handle is stopped without
        // closing the PFD inside applyAttempt (round-2 item 1).
        beginAttempt(profile)
    }

    /** True while the user intent is "connected" (service keeps running). */
    fun wantsConnection(): Boolean = userIntentConnected

    /** Synchronous snapshot for tests/UI. */
    fun currentState(): VpnState = _state.value

    /** Log ring snapshot (≤ [LOG_CAPACITY] lines, oldest first). */
    fun logSnapshot(): List<String> = synchronized(lock) { _logs.value }

    private fun stopOnExecutor(notifyStopped: Boolean = true) {
        val h = synchronized(lock) { handle }
        if (h != 0L) {
            if (terminalSeen) {
                // Already terminal (Error/Disconnected delivered): stop is
                // still signalled, but no callback will ever arrive to
                // release the latch — destroy now instead of waiting 3 s
                // (gate note M6).
                try {
                    bridge.stop(h)
                } catch (e: MirageException) {
                    appendLog("WARN", "nativeStop failed (code ${e.code}): ${e.message}")
                }
            } else {
                // Install the latch BEFORE stop(): the terminal callback
                // may be delivered synchronously from inside nativeStop.
                val latch = CountDownLatch(1)
                pendingTerminalLatch = latch
                try {
                    bridge.stop(h)
                } catch (e: MirageException) {
                    appendLog("WARN", "nativeStop failed (code ${e.code}): ${e.message}")
                }
                latch.await(STOP_AWAIT_MS, TimeUnit.MILLISECONDS)
                if (pendingTerminalLatch === latch) pendingTerminalLatch = null
            }
            destroyHandleOnExecutor()
        }
        synchronized(lock) {
            // Only settle to Disconnected when no reconnect is pending.
            if (!userIntentConnected && _state.value !is VpnState.Reconnecting) {
                _state.value = VpnState.Disconnected
            }
        }
        if (notifyStopped) {
            try {
                onTunnelStopped?.invoke()
            } catch (e: Exception) {
                appendLog("WARN", "onTunnelStopped callback failed: ${e.message}")
            }
        }
    }

    private fun destroyHandleOnExecutor() {
        val h = synchronized(lock) {
            val cur = handle
            handle = 0L
            cur
        }
        if (h == 0L) return // guard: failed create leaves handle 0; destroy(0) throws
        try {
            bridge.destroy(h)
        } catch (e: MirageException) {
            appendLog("WARN", "nativeDestroy failed (code ${e.code}): ${e.message}")
        }
    }

    private fun maybeScheduleReconnect() {
        val profile: ProfileFields
        val attempt: Int
        val delay: Long
        synchronized(lock) {
            if (!userIntentConnected) return
            profile = pendingProfile ?: return
            reconnectAttempt += 1
            attempt = reconnectAttempt
            delay = backoff.delayMs(attempt)
            _state.value = VpnState.Reconnecting(attempt, delay)
        }
        // NOTE (item 6): nothing is torn down here — the old TUN/PFD stays
        // established for the whole backoff window, blackholing traffic.
        val timer = delayer.schedule(delay) {
            val shouldRun = synchronized(lock) {
                userIntentConnected && reconnectAttempt == attempt &&
                    _state.value is VpnState.Reconnecting
            }
            if (shouldRun) {
                beginAttempt(profile)
            }
        }
        synchronized(lock) { reconnectTimer = timer }
    }

    private fun scheduleMetricsPoll() {
        // The delayer only times the tick; the poll (native calls) is
        // dispatched to the mirage-native executor (gate fix item 5).
        val timer = delayer.schedule(METRICS_INTERVAL_MS) {
            nativeExecutor.execute { pollMetrics() }
        }
        synchronized(lock) {
            cancelMetricsLocked()
            if (_state.value is VpnState.Connected || userIntentConnected) {
                metricsTimer = timer
            }
        }
    }

    private fun pollMetrics() {
        // Runs ONLY on the native executor (item 5): getMetrics /
        // getActiveProtocol therefore never race stop/destroy/create.
        val h = synchronized(lock) { handle }
        if (h == 0L) return
        try {
            val metrics = TunnelMetrics.fromArray(
                bridge.getMetrics(h),
                runCatching { bridge.getActiveProtocol(h) }.getOrDefault("")
            )
            synchronized(lock) {
                if (_state.value is VpnState.Connected) {
                    _state.value = VpnState.Connected(metrics)
                }
            }
        } catch (e: MirageException) {
            appendLog("DEBUG", "metrics poll stopped (code ${e.code})")
            return
        }
        if (synchronized(lock) { _state.value is VpnState.Connected }) {
            scheduleMetricsPoll()
        }
    }

    private fun signalTerminal() {
        pendingTerminalLatch?.countDown()
    }

    private fun setState(newState: VpnState) {
        _state.value = newState
    }

    private fun setStateIfNotTerminal(newState: VpnState) {
        synchronized(lock) {
            val cur = _state.value
            if (cur !is VpnState.Error && cur !is VpnState.Disconnecting) {
                _state.value = newState
            }
        }
    }

    private fun cancelReconnectLocked() {
        reconnectTimer?.cancel()
        reconnectTimer = null
    }

    private fun cancelMetricsLocked() {
        metricsTimer?.cancel()
        metricsTimer = null
    }

    /** Clears the in-memory UI log ring buffer. */
    fun clearLogs() {
        synchronized(lock) {
            logRing.clear()
            _logs.value = emptyList()
        }
    }

    private fun appendLog(level: String, message: String) {
        synchronized(lock) {
            while (logRing.size >= LOG_CAPACITY) logRing.pollFirst()
            logRing.addLast(message)
            _logs.value = logRing.toList()
        }
        try {
            logSink(level, message)
        } catch (_: Exception) {
            // Logging must never break callbacks.
        }
    }

    companion object {
        const val LOG_CAPACITY = 500
        const val METRICS_INTERVAL_MS = 1_000L
        const val STOP_AWAIT_MS = 3_000L

        /** Bounded timeout for one underlying-network resolution. */
        const val RESOLVE_TIMEOUT_MS = 5_000L

        /** Maps the Rust `ERR_<KIND>:` prefix to a stable display code (design §6.2.2). */
        fun errorCodeOf(message: String): Int = when {
            message.startsWith("ERR_CONFIG:") -> 10
            message.startsWith("ERR_AUTH:") -> 20
            message.startsWith("ERR_NETWORK:") -> 30
            message.startsWith("ERR_CERT:") -> 40
            message.startsWith("ERR_QUIC:") -> 50
            message.startsWith("ERR_INTERFACE:") -> 60
            message.startsWith("ERR_ANDROID:") -> 70
            message.startsWith("ERR_SYSTEM:") -> 90
            else -> 0
        }
    }
}

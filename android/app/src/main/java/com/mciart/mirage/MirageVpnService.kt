package com.mciart.mirage

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import androidx.core.app.NotificationCompat
import com.mciart.mirage.model.ProfileStore
import com.mciart.mirage.model.displayName
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * The single `VpnService` (design §5, §9). Single process with the UI;
 * state lives in [MirageVpnController] (app-scoped singleton).
 *
 * Responsibilities:
 * - `establishTunnel` main-thread latch (§5.3): Rust blocks a worker thread
 *   with a 10 s timeout; this service posts Builder work to the main thread,
 *   stores the [ParcelFileDescriptor] in service state BEFORE returning its
 *   fd, self-times out at 9 s returning -1, and never calls `native*` here.
 *   Kotlin owns the PFD on every path (success/denial/JNI failure/timeout):
 *   a generation check ([EstablishTracker]) guarantees work that runs after
 *   the timeout or after service destruction closes its PFD immediately
 *   instead of storing it (gate fix item 2).
 * - Stop order (§5.2): the PFD is closed ONLY from the controller's
 *   `onTunnelStopped` (after stop → await → destroy) or at the start of the
 *   next establish (previous handle already destroyed). `onDestroy` never
 *   closes it directly.
 * - [SocketProtector] leaf: `VpnService.protect(fd)` before every outbound
 *   connect (Rust hook, §7). No locks, no native re-entry.
 * - Foreground notification (throttled, item 8), consent-agnostic always-on
 *   restart (`onStartCommand` null intent = last profile, §9.1),
 *   network-change handling that ignores the VPN network itself and tracks
 *   the underlying network for resolution (§9.3, item 4).
 */
class MirageVpnService : VpnService() {

    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile private var tunPfd: ParcelFileDescriptor? = null

    /** Generation of the stored PFD (round-2 boundary-race fix). */
    @Volatile private var tunPfdGeneration: Long = 0L
    private val pfdLock = Any()

    /** Abandoned/superseded establish generations must never store a PFD. */
    private val establishTracker = EstablishTracker()

    @Volatile private var destroyed = false

    @Volatile private var pendingEstablishRunnable: Runnable? = null

    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    // ── underlying-network tracking (item 4) ───────────────────────────────
    private val networkTracker = UnderlyingNetworkTracker()
    private val networksByKey = ConcurrentHashMap<String, Network>()

    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var underlyingCallback: ConnectivityManager.NetworkCallback? = null
    private val networkDebounce = Runnable {
        if (MirageApp.controller.wantsConnection()) {
            Log.i(TAG, "underlying network changed; restarting tunnel")
            MirageApp.controller.onNetworkChanged()
        }
    }

    private var stateObserverJob: Job? = null

    // Notification throttle (item 8): identical text at most every 5 s.
    @Volatile private var lastNotifText: String? = null
    @Volatile private var lastNotifAtMs: Long = 0L

    /** Leaf protector handed to Rust via `nativeSetProtectHook`. */
    private val socketProtector = object : SocketProtector {
        override fun protect(fd: Int): Boolean {
            val ok = protectSocketFromVpn(fd)
            if (BuildConfig.DEBUG) {
                // G-B evidence: one logcat line per protected socket.
                Log.i(TAG, "protect(fd=$fd) -> $ok")
            }
            return ok
        }
    }

    /** Kernel history note: superclass call must not dispatch to an override. */
    private fun protectSocketFromVpn(fd: Int): Boolean = super.protect(fd)

    @Volatile private var stopSelfAfterDisconnect = false
    private var registeredEstablishHandler: ((TunnelParams) -> Int)? = null
    private var registeredStoppedHandler: (() -> Unit)? = null
    private var registeredHostResolver: ((String) -> String?)? = null

    override fun onCreate() {
        super.onCreate()
        val controller = MirageApp.controller
        val estHandler: (TunnelParams) -> Int = { params -> establishOnMainThread(params) }
        val stopHandler: () -> Unit = {
            // A completed stop invalidates any in-flight establish (M1):
            // a PFD stored after this point by late main-thread work is
            // closed by its generation check instead of leaking a TUN.
            establishTracker.invalidateAll()
            closeTunPfd()
            if (stopSelfAfterDisconnect) {
                stopSelfAfterDisconnect = false
                mainHandler.post { stopSelf() }
            }
        }
        val hostResolver: (String) -> String? = { host -> resolveOnUnderlying(host) }
        registeredEstablishHandler = estHandler
        registeredStoppedHandler = stopHandler
        registeredHostResolver = hostResolver

        controller.protector = socketProtector
        controller.establishHandler = estHandler
        controller.onTunnelStopped = stopHandler
        controller.serviceHostResolver = hostResolver
        observeStateForNotification()
        registerNetworkCallback()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // START_STICKY: a null intent means the system restarted us
        // (always-on VPN / lockdown, §9.1) — reconnect the last profile
        // without any UI or consent prompt (consent was granted when the
        // user enabled always-on in system Settings).
        val profileId = intent?.getStringExtra(EXTRA_PROFILE_ID)
        val action = intent?.action
        when {
            action == ACTION_DISCONNECT -> {
                stopSelfAfterDisconnect = true
                MirageApp.controller.disconnect()
            }
            intent == null -> {
                stopSelfAfterDisconnect = false
                startLastProfile()
            }
            else -> {
                stopSelfAfterDisconnect = false
                // Profile id only in the intent (never TOML/secrets, §9.1).
                startProfile(profileId)
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        // Same §5.2 order as a user disconnect: stop → await → destroy →
        // close PFD → stopSelf() (driven by onTunnelStopped once native stops).
        stopSelfAfterDisconnect = true
        MirageApp.controller.onRevoke()
    }

    override fun onDestroy() {
        destroyed = true
        stopSelfAfterDisconnect = false
        // No queued/late establish work may store a PFD after teardown.
        establishTracker.invalidateAll()
        pendingEstablishRunnable?.let { mainHandler.removeCallbacks(it) }
        pendingEstablishRunnable = null
        serviceScope.cancel()
        stateObserverJob?.cancel()
        unregisterNetworkCallback()
        mainHandler.removeCallbacks(networkDebounce)

        // Detach only our own registered callbacks from the process singleton
        // so we neither leak this Service instance nor clobber a newer instance.
        val controller = MirageApp.controller
        if (controller.protector === socketProtector) {
            controller.protector = null
        }
        if (controller.establishHandler === registeredEstablishHandler) {
            controller.establishHandler = null
        }
        if (controller.serviceHostResolver === registeredHostResolver) {
            controller.serviceHostResolver = null
        }
        val wasActiveService = controller.onTunnelStopped === registeredStoppedHandler
        if (wasActiveService) {
            // Keep our PFD-closing callback until disconnect finishes, then clear it.
            val myClose = {
                establishTracker.invalidateAll()
                closeTunPfd()
                if (controller.onTunnelStopped === registeredStoppedHandler) {
                    controller.onTunnelStopped = null
                }
            }
            registeredStoppedHandler = myClose
            controller.onTunnelStopped = myClose
            controller.disconnect()
        } else {
            // Another service instance already took over the singleton; close our
            // own PFD immediately so this destroyed instance cannot leak it.
            closeTunPfd()
        }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = super.onBind(intent)

    // ── establishTunnel (Rust-thread blocking upcall, design §5.3) ─────────

    /**
     * Runs on a Rust worker thread. Posts the Builder work to the main
     * thread and waits on a latch with a 9 s self-timeout (Rust gives up at
     * 10 s). The PFD is stored in service state before the fd is returned;
     * on timeout the generation is abandoned and removed from the queue —
     * if the work is already running on the main thread it closes its PFD
     * immediately instead of storing it (Kotlin owns it on every path).
     */
    private fun establishOnMainThread(params: TunnelParams): Int {
        val generation = establishTracker.begin()
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return establishDirect(params, generation)
        }
        val latch = CountDownLatch(1)
        val resultFd = AtomicInteger(-1)
        val work = Runnable {
            try {
                resultFd.set(establishDirect(params, generation))
            } catch (e: Exception) {
                Log.e(TAG, "establish failed: ${e.message}")
                resultFd.set(-1)
            } finally {
                latch.countDown()
            }
        }
        pendingEstablishRunnable = work
        mainHandler.post(work)
        val completed = latch.await(ESTABLISH_SELF_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        if (!completed) {
            establishTracker.abandon(generation)
            mainHandler.removeCallbacks(work)
            pendingEstablishRunnable = null
            // Boundary race (M2): if the main thread stored this attempt's
            // PFD just before the abandon landed, close it now under the
            // same lock the store uses — generation-tagged, so a newer
            // attempt's PFD is never touched.
            synchronized(pfdLock) {
                if (tunPfdGeneration == generation) {
                    tunPfd?.let { pfd ->
                        tunPfd = null
                        tunPfdGeneration = 0L
                        try {
                            pfd.close()
                        } catch (e: Exception) {
                            Log.w(TAG, "closing timed-out PFD failed: ${e.message}")
                        }
                    }
                }
            }
            Log.e(TAG, "establishTunnel self-timeout after ${ESTABLISH_SELF_TIMEOUT_MS}ms")
            return -1
        }
        pendingEstablishRunnable = null
        return resultFd.get()
    }

    /**
     * Main-thread only: build + establish + store PFD, return fd or -1.
     * A stale generation (timeout already fired, or service destroyed)
     * closes any just-established PFD at once and stores nothing.
     */
    private fun establishDirect(params: TunnelParams, generation: Long): Int {
        check(Looper.myLooper() == Looper.getMainLooper()) { "establish must run on main thread" }
        if (destroyed || !establishTracker.isCurrent(generation)) {
            Log.w(TAG, "establish skipped: attempt abandoned or service destroyed")
            return -1
        }
        val builder = Builder()
        val ops = TunnelBuilder.build(params)
        Log.i(
            TAG,
            "establishing tunnel: ${ops.size} builder ops, " +
                "v4=${params.carriesV4} v6=${params.carriesV6} mtu=${params.mtu}"
        )
        TunnelBuilderAdapter.apply(builder, ops)
        val pfd: ParcelFileDescriptor = try {
            builder.establish()
                ?: run {
                    Log.e(TAG, "establish() returned null (consent revoked or another VPN active)")
                    return -1
                }
        } catch (e: Exception) {
            Log.e(TAG, "establish() threw: ${e.message}")
            return -1
        }
        // Re-check AFTER establish(): the latch may have timed out (or the
        // service been destroyed) while the binder call was in flight.
        // Swap atomically and close any previous PFD AFTER the new tunnel is
        // established so traffic never leaks during reconnect/network handover.
        var previousPfd: ParcelFileDescriptor? = null
        val store = synchronized(pfdLock) {
            if (!destroyed && establishTracker.isCurrent(generation)) {
                previousPfd = tunPfd
                tunPfd = pfd
                tunPfdGeneration = generation
                true
            } else {
                false
            }
        }
        if (previousPfd != null) {
            try {
                previousPfd?.close()
            } catch (e: Exception) {
                Log.w(TAG, "closing previous PFD after handover failed: ${e.message}")
            }
        }
        if (!store) {
            Log.w(TAG, "establish abandoned after establish(); closing PFD without storing")
            try {
                pfd.close()
            } catch (e: Exception) {
                Log.w(TAG, "closing abandoned PFD failed: ${e.message}")
            }
            return -1
        }
        return pfd.fd
    }

    /** Closes the stored PFD exactly once (idempotent). */
    private fun closeTunPfd() {
        val pfd = synchronized(pfdLock) {
            val cur = tunPfd
            tunPfd = null
            tunPfdGeneration = 0L
            cur
        }
        try {
            pfd?.close()
        } catch (e: Exception) {
            Log.w(TAG, "closing TUN PFD failed: ${e.message}")
        }
    }

    // ── profile start (always-on / explicit) ───────────────────────────────

    private fun startLastProfile() {
        // FGS window: go foreground synchronously, before any IO.
        if (!startForegroundNotification("Mirage", "Connecting…")) return
        serviceScope.launch {
            val profile = ProfileStore(filesDir).load()
            if (destroyed) return@launch
            if (profile == null) {
                Log.w(TAG, "always-on restart requested but no stored profile")
                stopSelf()
                return@launch
            }
            sessionLabel = profile.displayName()
            MirageApp.controller.connect(profile, profile.displayName())
        }
    }

    private fun startProfile(profileId: String?) {
        // 7B stores a single profile; the id extra is accepted for the 7C
        // multi-profile store and currently selects that stored profile.
        if (!startForegroundNotification("Mirage", "Connecting…")) return
        serviceScope.launch {
            val profile = ProfileStore(filesDir).load()
            if (destroyed) return@launch
            if (profile == null) {
                Log.w(TAG, "start requested (id=$profileId) but no stored profile")
                stopSelf()
                return@launch
            }
            sessionLabel = profile.displayName()
            MirageApp.controller.connect(profile, profile.displayName())
        }
    }

    // ── host resolution on the underlying network (item 6) ─────────────────

    /**
     * Resolves [host] through the tracked UNDERLYING (non-VPN) network via
     * `Network.getAllByName`, which bypasses any established VPN — so
     * reconnect attempts never need DNS through a (possibly dead) TUN.
     * Invoked on the controller's DNS pool (bounded timeout there);
     * briefly waits for the first underlying network to be reported
     * (registration burst) instead of failing the first connect.
     *
     * Address choice (round-2 note): the config can carry only ONE
     * `server.host`, so Rust's Happy Eyeballs / dual-stack pool sees a
     * single address. We prefer an address of a family the underlying
     * network actually carries (its `LinkProperties`), falling back to
     * the first result — documented limitation: if that family is
     * unreachable the retry re-resolves to the same choice.
     */
    private fun resolveOnUnderlying(host: String): String? {
        var network: Network? = null
        val deadline = SystemClock.elapsedRealtime() + UNDERLYING_WAIT_MS
        while (network == null && SystemClock.elapsedRealtime() < deadline) {
            val key = networkTracker.currentUnderlyingKey()
            network = key?.let { networksByKey[it] }
            if (network == null) Thread.sleep(UNDERLYING_POLL_MS)
        }
        val underlying = network ?: return null
        return try {
            val all = underlying.getAllByName(host)
            if (all.isEmpty()) return null
            val cm = getSystemService(ConnectivityManager::class.java)
            val linkAddrs = cm.getLinkProperties(underlying)?.linkAddresses.orEmpty()
            val hasV4 = linkAddrs.any { it.address is java.net.Inet4Address }
            val hasV6 = linkAddrs.any { it.address is java.net.Inet6Address }
            val chosen = all.firstOrNull { addr ->
                (addr is java.net.Inet4Address && hasV4) || (addr is java.net.Inet6Address && hasV6)
            } ?: all.first()
            chosen.hostAddress
        } catch (e: Exception) {
            Log.w(TAG, "underlying resolution failed for host: ${e.message}")
            null
        }
    }

    // ── notification (throttled: status text changes, or ≥5 s) ─────────────

    private fun observeStateForNotification() {
        stateObserverJob = CoroutineScope(Dispatchers.Main).launch {
            MirageApp.controller.state.collect { state ->
                val text = when (state) {
                    VpnState.Disconnected -> null
                    VpnState.Preparing -> "Preparing…"
                    VpnState.Connecting -> "Connecting…"
                    is VpnState.Connected ->
                        if (state.metrics.activeProtocol.isBlank()) "Connected"
                        else "Connected (${state.metrics.activeProtocol})"
                    VpnState.Disconnecting -> "Disconnecting…"
                    is VpnState.Error -> "Error: ${state.message}"
                    is VpnState.Reconnecting -> "Reconnecting (attempt ${state.attempt})…"
                }
                if (text != null) {
                    updateNotification(currentSessionLabel(), text)
                }
            }
        }
    }

    @Volatile private var sessionLabel = "Mirage"

    private fun currentSessionLabel(): String = sessionLabel

    private fun startForegroundNotification(title: String, text: String): Boolean {
        sessionLabel = title
        val notification = buildNotification(title, text)
        lastNotifText = text
        lastNotifAtMs = SystemClock.elapsedRealtime()
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIF_ID, notification)
            }
            return true
        } catch (e: Exception) {
            // FGS-type enforcement differences across OEMs: try the legacy
            // two-arg form once; if that also fails, fail loudly (clear log
            // + stop) instead of escaping the service lifecycle (note N12).
            Log.w(TAG, "typed startForeground failed (${e.message}); retrying untyped")
            return try {
                startForeground(NOTIF_ID, notification)
                true
            } catch (e2: Exception) {
                Log.e(TAG, "startForeground failed twice; stopping service: ${e2.message}")
                stopSelf()
                false
            }
        }
    }

    private fun updateNotification(title: String, text: String) {
        sessionLabel = title
        val now = SystemClock.elapsedRealtime()
        // Identical status text (e.g. every 1 s metrics tick while
        // Connected) must not re-notify; refresh at most every 5 s.
        if (text == lastNotifText && now - lastNotifAtMs < NOTIF_MIN_INTERVAL_MS) return
        lastNotifText = text
        lastNotifAtMs = now
        val manager = getSystemService(NotificationManager::class.java)
        ensureChannel(manager)
        manager.notify(NOTIF_ID, buildNotification(title, text))
    }

    private fun buildNotification(title: String, text: String): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        ensureChannel(manager)
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, com.mciart.mirage.ui.MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val disconnectIntent = PendingIntent.getService(
            this, 1,
            Intent(this, MirageVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Disconnect", disconnectIntent)
            .build()
    }

    private fun ensureChannel(manager: NotificationManager) {
        if (manager.getNotificationChannel(CHANNEL_ID) == null) {
            val channel = NotificationChannel(
                CHANNEL_ID, "Mirage connection", NotificationManager.IMPORTANCE_LOW
            )
            channel.description = "Shows while the Mirage tunnel is active"
            manager.createNotificationChannel(channel)
        }
    }

    // ── network changes (design §9.3; gate fix item 4) ─────────────────────

    private fun registerNetworkCallback() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        // (a) Default-network callback: tracks the VPN's own lifecycle and,
        // while no tunnel is up, the physical default. Its events are
        // ignored by the tracker once the VPN is the default.
        val callback = sharedCallback(cm)
        networkCallback = callback
        try {
            cm.registerDefaultNetworkCallback(callback)
        } catch (e: Exception) {
            Log.w(TAG, "registerDefaultNetworkCallback failed: ${e.message}")
        }
        // (b) Non-default callback for INTERNET networks (round-2 item 2):
        // physical networks keep being reported while our VPN is the
        // process default, so underlay loss/switch/airplane-mode are seen
        // while connected. Request matching cannot express "not VPN"
        // (there is no negative transport match; NOT_VPN is a capability
        // the system stamps on non-VPN networks and must not be relied on
        // as a request filter), so the request asks only for INTERNET and
        // every event is filtered by TRANSPORT_VPN inside the callback.
        val underlying = sharedCallback(cm)
        underlyingCallback = underlying
        try {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            cm.registerNetworkCallback(request, underlying)
        } catch (e: Exception) {
            Log.w(TAG, "registerNetworkCallback(INTERNET) failed: ${e.message}")
        }
        // Registration burst: settle initial tracking, then arm restarts.
        mainHandler.postDelayed({ networkTracker.markInitialised() }, INITIAL_SYNC_MS)
    }

    /** One callback shape feeding the tracker from either registration. */
    private fun sharedCallback(
        cm: ConnectivityManager,
    ): ConnectivityManager.NetworkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val caps = cm.getNetworkCapabilities(network) ?: return // N2: ignore null caps
            val key = networkKey(network)
            networksByKey[key] = network
            val isVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            if (networkTracker.onAvailable(key, isVpn, validated)) scheduleRestart()
        }

        override fun onLost(network: Network) {
            val key = networkKey(network)
            // A LOST for the previous default when our VPN took over
            // still has capabilities (network alive) — the tracker
            // ignores it; a genuine loss has none and restarts.
            val stillExists = cm.getNetworkCapabilities(network) != null
            if (networkTracker.onLost(key, stillExists)) scheduleRestart()
            if (!stillExists && networkTracker.currentUnderlyingKey() != key) {
                networksByKey.remove(key)
            }
        }

        override fun onCapabilitiesChanged(
            network: Network,
            caps: NetworkCapabilities,
        ) {
            val key = networkKey(network)
            networksByKey[key] = network
            val isVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            if (networkTracker.onCapabilities(key, isVpn, validated)) scheduleRestart()
        }
    }

    private fun networkKey(network: Network): String = network.toString()

    private fun scheduleRestart() {
        mainHandler.removeCallbacks(networkDebounce)
        mainHandler.postDelayed(networkDebounce, NETWORK_DEBOUNCE_MS)
    }

    private fun unregisterNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java)
        networkCallback?.let { cb ->
            try {
                cm.unregisterNetworkCallback(cb)
            } catch (e: Exception) {
                Log.w(TAG, "unregisterNetworkCallback(default) failed: ${e.message}")
            }
        }
        networkCallback = null
        underlyingCallback?.let { cb ->
            try {
                cm.unregisterNetworkCallback(cb)
            } catch (e: Exception) {
                Log.w(TAG, "unregisterNetworkCallback(underlying) failed: ${e.message}")
            }
        }
        underlyingCallback = null
    }

    companion object {
        private const val TAG = "MirageVpnService"
        const val EXTRA_PROFILE_ID = "com.mciart.mirage.EXTRA_PROFILE_ID"
        const val ACTION_DISCONNECT = "com.mciart.mirage.action.DISCONNECT"
        private const val CHANNEL_ID = "mirage.connection"
        private const val NOTIF_ID = 1001

        /** Below Rust's 10 s establish timeout (design §5.3). */
        const val ESTABLISH_SELF_TIMEOUT_MS = 9_000L

        /** Registration-burst settle window before restarts are armed. */
        const val INITIAL_SYNC_MS = 500L

        /** Bounded wait for the first underlying network at first connect. */
        const val UNDERLYING_WAIT_MS = 2_000L
        const val UNDERLYING_POLL_MS = 100L
        const val NETWORK_DEBOUNCE_MS = 500L

        /** Minimum interval between refreshes of identical notification text. */
        const val NOTIF_MIN_INTERVAL_MS = 5_000L

        /** The single stored profile's id in 7B (a real id arrives with 7C). */
        const val PRIMARY_PROFILE_ID = "primary"

        fun startIntent(context: Context, profileId: String?): Intent =
            Intent(context, MirageVpnService::class.java).apply {
                if (!profileId.isNullOrBlank()) putExtra(EXTRA_PROFILE_ID, profileId)
            }
    }
}

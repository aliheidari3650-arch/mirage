package com.mciart.mirage

import java.util.concurrent.Executor
import kotlinx.coroutines.flow.first
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/**
 * Controller state-machine tests with a fake [NativeBridge] (design §11
 * stage 7B). The native executor runs inline and the delayer is manual, so
 * stop ordering and backoff are deterministic. No native library is loaded.
 */
class MirageVpnControllerTest {

    private class FakeBridge : NativeBridge {
        val calls = mutableListOf<String>()

        /** Shared ordered event log (stop/destroy/closePfd) for ordering proofs. */
        val events = mutableListOf<String>()
        var callbacks: MirageCallbacks? = null
        var nextHandle = 100L
        var createError: MirageException? = null
        var fireDisconnectedOnStop = true
        var metrics = longArrayOf(111, 222, 3, 4, 42)
        var destroyedHandles = mutableListOf<Long>()
        var lastToml: String? = null

        override fun create(toml: String): Long {
            calls += "create"
            lastToml = toml
            createError?.let { throw it }
            return nextHandle++
        }

        override fun validateConfig(toml: String): String? = null

        override fun start(handle: Long, callbacks: MirageCallbacks) {
            calls += "start($handle)"
            this.callbacks = callbacks
        }

        override fun stop(handle: Long) {
            calls += "stop($handle)"
            events += "stop($handle)"
            if (fireDisconnectedOnStop) callbacks?.onStatus(NativeStatus.DISCONNECTED, null)
        }

        override fun destroy(handle: Long) {
            calls += "destroy($handle)"
            events += "destroy($handle)"
            destroyedHandles += handle
            if (handle == 0L) throw MirageException(1, "unknown or destroyed handle: 0")
        }

        override fun getStatus(handle: Long): Int = NativeStatus.CONNECTED
        override fun getMetrics(handle: Long): LongArray {
            calls += "getMetrics($handle)"
            return metrics
        }
        override fun getActiveProtocol(handle: Long): String = "tcp"
        override fun setProtectHook(handle: Long, protector: SocketProtector?) {
            calls += "setProtectHook($handle,${if (protector == null) "null" else "set"})"
        }
        override fun fetchPin(
            host: String, port: Int, sni: String, timeoutSec: Int,
            protector: SocketProtector?, camouflageTargetSni: String, camouflageSecret: String,
        ): String = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    }

    private class FakeDelayer : Delayer {
        class Task(val delayMs: Long, val task: () -> Unit) {
            @Volatile var cancelled = false
        }

        val tasks = mutableListOf<Task>()

        override fun schedule(delayMs: Long, task: () -> Unit): CancelHandle {
            val t = Task(delayMs, task)
            synchronized(this) { tasks += t }
            return CancelHandle { t.cancelled = true }
        }

        fun lastPending(): Task? = synchronized(this) { tasks.lastOrNull { !it.cancelled } }
        fun pendingDelays(): List<Long> = synchronized(this) {
            tasks.filter { !it.cancelled }.map { it.delayMs }
        }
    }

    private fun controller(
        bridge: FakeBridge,
        delayer: FakeDelayer,
        onStopped: (() -> Unit)? = null,
        resolver: (String) -> String? = { null },
    ): MirageVpnController {
        val c = MirageVpnController(
            bridge = bridge,
            nativeExecutor = Executor { it.run() },
            delayer = delayer,
            backoff = BackoffPolicy(random = Random(1), jitterFraction = 0.0),
            hostResolver = resolver,
            resolveExecutor = Executor { it.run() },
            dnsExecutor = java.util.concurrent.Executors.newCachedThreadPool(),
        )
        c.onTunnelStopped = onStopped
        return c
    }

    /** IP-literal host: no resolution needed unless [host] is overridden. */
    private fun profile(host: String = "192.0.2.10") = com.mciart.mirage.model.ProfileFields(
        name = "Test", host = host, port = 443, username = "alice",
        password = "pw", secret = "s".repeat(32),
        serverPins = listOf("sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA="),
    )

    @Test
    fun `create failure maps to Error code 3 and never destroys handle 0`() {
        val bridge = FakeBridge().apply { createError = MirageException(3, "bad config") }
        val delayer = FakeDelayer()
        val c = controller(bridge, delayer)

        c.connect(profile())

        assertEquals(listOf("create"), bridge.calls)
        assertEquals(3, c.lastError?.code)
        assertTrue(bridge.destroyedHandles.isEmpty())
        // User intent is connected, so a reconnect is armed at attempt 1.
        val state = c.currentState()
        assertTrue(state is VpnState.Reconnecting)
        assertEquals(1, (state as VpnState.Reconnecting).attempt)
        assertEquals(1_000L, state.nextDelayMs)
    }

    @Test
    fun `connect registers protect hook before start and reports Connecting`() {
        val bridge = FakeBridge()
        val delayer = FakeDelayer()
        val c = controller(bridge, delayer)
        c.protector = object : SocketProtector {
            override fun protect(fd: Int): Boolean = true
        }

        c.connect(profile())

        assertEquals(
            listOf("create", "setProtectHook(100,set)", "start(100)"),
            bridge.calls
        )
        assertEquals(VpnState.Connecting, c.currentState())

        bridge.callbacks!!.onStatus(NativeStatus.CONNECTED, null)
        assertTrue(c.currentState() is VpnState.Connected)
        // Metrics polling armed at 1 s.
        assertTrue(1_000L in delayer.pendingDelays())
    }

    @Test
    fun `metrics poll updates Connected state`() {
        val bridge = FakeBridge()
        val delayer = FakeDelayer()
        val c = controller(bridge, delayer)
        c.connect(profile())
        bridge.callbacks!!.onStatus(NativeStatus.CONNECTED, null)

        delayer.lastPending()!!.task()

        val state = c.currentState()
        assertTrue(state is VpnState.Connected)
        val m = (state as VpnState.Connected).metrics
        assertEquals(111L, m.bytesSent)
        assertEquals(222L, m.bytesReceived)
        assertEquals(42L, m.uptimeSeconds)
        assertEquals("tcp", m.activeProtocol)
        assertTrue(bridge.calls.contains("getMetrics(100)"))
    }

    @Test
    fun `stop ordering is stop then await then destroy then PFD close`() {
        val bridge = FakeBridge()
        val delayer = FakeDelayer()
        val c = controller(bridge, delayer, onStopped = { bridge.events += "closePfd" })
        c.connect(profile())
        bridge.callbacks!!.onStatus(NativeStatus.CONNECTED, null)
        bridge.calls.clear()
        bridge.events.clear()

        c.disconnect()

        // One shared ordered log proves closePfd happens strictly after
        // destroy (which itself follows stop), on every path.
        assertEquals(listOf("stop(100)", "destroy(100)", "closePfd"), bridge.events)
        assertEquals(VpnState.Disconnected, c.currentState())
        assertFalse(c.wantsConnection())
    }

    @Test
    fun `error destroys the handle and recreates a fresh one on reconnect`() {
        val bridge = FakeBridge()
        val delayer = FakeDelayer()
        val c = controller(bridge, delayer)
        c.connect(profile())
        bridge.callbacks!!.onStatus(NativeStatus.ERROR, "ERR_NETWORK: boom")

        val state = c.currentState()
        assertTrue(state is VpnState.Reconnecting)
        assertEquals(1, (state as VpnState.Reconnecting).attempt)
        bridge.calls.clear()

        // Fire the reconnect timer: fresh handle, old one destroyed first.
        delayer.lastPending()!!.task()

        // stop→destroy of the errored handle precedes the fresh create.
        assertEquals(
            listOf("stop(100)", "destroy(100)", "create", "setProtectHook(101,null)", "start(101)"),
            bridge.calls
        )
    }

    @Test
    fun `connect while Reconnecting stops and destroys before creating`() {
        val bridge = FakeBridge()
        val delayer = FakeDelayer()
        val c = controller(bridge, delayer)
        c.connect(profile())
        bridge.callbacks!!.onStatus(NativeStatus.ERROR, "ERR_NETWORK: boom")
        val pending = delayer.lastPending()!!
        assertTrue(c.currentState() is VpnState.Reconnecting)
        bridge.calls.clear()

        c.connect(profile())

        assertTrue(pending.cancelled)
        assertEquals(
            listOf("stop(100)", "destroy(100)", "create", "setProtectHook(101,null)", "start(101)"),
            bridge.calls
        )
        assertEquals(VpnState.Connecting, c.currentState())
    }

    @Test
    fun `hostname is resolved before create and handed over as IP plus SNI`() {
        val bridge = FakeBridge()
        val delayer = FakeDelayer()
        var resolvedFor: String? = null
        val c = controller(bridge, delayer, resolver = { host ->
            resolvedFor = host
            "203.0.113.7"
        })

        c.connect(profile(host = "vpn.example.com"))

        assertEquals("vpn.example.com", resolvedFor)
        assertEquals(listOf("create", "setProtectHook(100,null)", "start(100)"), bridge.calls)
        val toml = bridge.lastToml!!
        assertTrue(toml.contains("host = \"203.0.113.7\""))
        assertTrue(toml.contains("sni = \"vpn.example.com\""))
    }

    @Test
    fun `two failed retries never close the TUN (round-2 item 1)`() {
        val bridge = FakeBridge()
        val delayer = FakeDelayer()
        val events = bridge.events
        var resolveOk = true
        val c = controller(
            bridge, delayer,
            onStopped = { events += "closePfd" },
            resolver = { host -> events += "resolve($host)"; if (resolveOk) "203.0.113.7" else null }
        )
        c.connect(profile(host = "vpn.example.com"))
        bridge.callbacks!!.onStatus(NativeStatus.CONNECTED, null)
        bridge.callbacks!!.onStatus(NativeStatus.ERROR, "ERR_NETWORK: server down")
        assertTrue(c.currentState() is VpnState.Reconnecting)

        // Retry 1: server still down -> create fails after resolve+stop.
        bridge.createError = MirageException(30, "ERR_NETWORK: connect failed")
        events.clear(); bridge.calls.clear()
        delayer.lastPending()!!.task()
        assertTrue(events.contains("resolve(vpn.example.com)"))
        assertTrue("closePfd" !in events)
        assertTrue(c.currentState() is VpnState.Reconnecting)

        // Retry 2: resolution now fails too -> handle/PFD untouched.
        resolveOk = false
        events.clear(); bridge.calls.clear()
        delayer.lastPending()!!.task()
        assertEquals(listOf("resolve(vpn.example.com)"), events)
        assertTrue(bridge.calls.isEmpty())
        assertTrue(c.currentState() is VpnState.Reconnecting)
        assertEquals(3, (c.currentState() as VpnState.Reconnecting).attempt)

        // Retry 3 succeeds; only the explicit user disconnect closes the
        // PFD, strictly after stop+destroy.
        resolveOk = true
        bridge.createError = null
        delayer.lastPending()!!.task()
        assertEquals(VpnState.Connecting, c.currentState())
        events.clear()
        c.disconnect()
        assertEquals(listOf("stop(101)", "destroy(101)", "closePfd"), events)
    }

    @Test
    fun `failed resolution fails into backoff without creating a handle`() {
        val bridge = FakeBridge()
        val delayer = FakeDelayer()
        val c = controller(bridge, delayer, resolver = { null })

        c.connect(profile(host = "vpn.example.com"))

        assertTrue(bridge.calls.isEmpty())
        assertEquals(70, c.lastError?.code)
        val state = c.currentState()
        assertTrue(state is VpnState.Reconnecting)
        assertEquals(1, (state as VpnState.Reconnecting).attempt)
    }

    @Test
    fun `user disconnect cancels a pending reconnect`() {
        val bridge = FakeBridge()
        val delayer = FakeDelayer()
        val c = controller(bridge, delayer)
        c.connect(profile())
        bridge.callbacks!!.onStatus(NativeStatus.ERROR, "ERR_NETWORK: boom")
        val pending = delayer.lastPending()!!
        assertEquals(1_000L, pending.delayMs)

        c.disconnect()
        assertTrue(pending.cancelled)
        assertEquals(VpnState.Disconnected, c.currentState())

        bridge.calls.clear()
        pending.task() // even if a stale timer fires, the guard must hold
        assertTrue(bridge.calls.none { it.startsWith("create") })
    }

    @Test
    fun `network change runs the full restart cycle`() {
        val bridge = FakeBridge()
        val delayer = FakeDelayer()
        val order = mutableListOf<String>()
        val c = controller(bridge, delayer, onStopped = { order += "closePfd" })
        c.connect(profile())
        bridge.callbacks!!.onStatus(NativeStatus.CONNECTED, null)
        bridge.calls.clear()

        c.onNetworkChanged()

        assertEquals(
            listOf("stop(100)", "destroy(100)", "create", "setProtectHook(101,null)", "start(101)"),
            bridge.calls
        )
        // Round-2 item 1: the restart does NOT close the PFD; the next
        // establish() replaces it (traffic blackholes in the gap).
        assertTrue(order.isEmpty())
        assertEquals(VpnState.Connecting, c.currentState())
    }

    @Test
    fun `network change is ignored after user disconnect`() {
        val bridge = FakeBridge()
        val delayer = FakeDelayer()
        val c = controller(bridge, delayer)
        c.connect(profile())
        c.disconnect()
        bridge.calls.clear()

        c.onNetworkChanged()

        assertTrue(bridge.calls.isEmpty())
        assertEquals(VpnState.Disconnected, c.currentState())
    }

    @Test
    fun `backoff sequence is 1s 2s 5s 15s then 30s cap`() {
        val policy = BackoffPolicy(random = Random(7), jitterFraction = 0.0)
        val seq = (1..7).map { policy.delayMs(it) }
        assertEquals(listOf(1_000L, 2_000L, 5_000L, 15_000L, 30_000L, 30_000L, 30_000L), seq)
    }

    @Test
    fun `backoff jitter stays within twenty percent`() {
        val policy = BackoffPolicy(random = Random(42), jitterFraction = 0.20)
        for (attempt in 1..6) {
            val base = listOf(1_000L, 2_000L, 5_000L, 15_000L, 30_000L, 30_000L)[attempt - 1]
            val value = policy.delayMs(attempt)
            assertTrue("attempt $attempt: $value outside ±20% of $base",
                value in (base * 0.8).toLong()..(base * 1.2).toLong())
        }
    }

    @Test
    fun `log ring is bounded at 500 lines`() {
        val bridge = FakeBridge()
        val delayer = FakeDelayer()
        val c = controller(bridge, delayer)
        c.connect(profile())
        repeat(600) { i -> bridge.callbacks!!.onLog("INFO", "line-$i") }

        val logs = c.logSnapshot()
        assertEquals(500, logs.size)
        assertEquals("line-100", logs.first())
        assertEquals("line-599", logs.last())
    }

    @Test
    fun `error kind prefixes map to display codes`() {
        assertEquals(10, MirageVpnController.errorCodeOf("ERR_CONFIG: x"))
        assertEquals(20, MirageVpnController.errorCodeOf("ERR_AUTH: x"))
        assertEquals(30, MirageVpnController.errorCodeOf("ERR_NETWORK: x"))
        assertEquals(40, MirageVpnController.errorCodeOf("ERR_CERT: x"))
        assertEquals(50, MirageVpnController.errorCodeOf("ERR_QUIC: x"))
        assertEquals(60, MirageVpnController.errorCodeOf("ERR_INTERFACE: x"))
        assertEquals(70, MirageVpnController.errorCodeOf("ERR_ANDROID: x"))
        assertEquals(90, MirageVpnController.errorCodeOf("ERR_SYSTEM: x"))
        assertEquals(0, MirageVpnController.errorCodeOf("plain message"))
    }

    @Test
    fun `state flow emits transitions`() = kotlinx.coroutines.runBlocking {
        val bridge = FakeBridge()
        val delayer = FakeDelayer()
        val c = controller(bridge, delayer)
        assertEquals(VpnState.Disconnected, c.state.first())
        c.connect(profile())
        assertEquals(VpnState.Connecting, c.state.first())
    }
}

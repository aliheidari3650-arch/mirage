package com.mciart.mirage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Gate-fix unit tests: underlying-network decision logic (item 4),
 * establish generation tracking (item 2). Pure JVM, no Android types.
 */
class GateFixTrackerTest {

    @Test
    fun `registration then VPN establish never triggers a restart`() {
        val t = UnderlyingNetworkTracker()
        // Registration delivers the current physical default network.
        assertFalse(t.onAvailable("wifi", isVpn = false))
        assertEquals("wifi", t.currentUnderlyingKey())
        // Our VPN becomes the default: ignored entirely.
        assertFalse(t.onAvailable("vpn0", isVpn = true))
        assertTrue(t.isVpnActive())
        // Default-switch artifact: old default LOST but network still alive.
        assertFalse(t.onLost("wifi", stillExists = true))
        assertEquals("wifi", t.currentUnderlyingKey())
        // VPN capabilities churn: ignored.
        assertFalse(t.onCapabilities("vpn0", isVpn = true, validated = false))
        // Tunnel teardown: VPN LOST, physical available again — no restart.
        assertFalse(t.onLost("vpn0", stillExists = true))
        assertFalse(t.isVpnActive())
        assertFalse(t.onAvailable("wifi", isVpn = false))
        assertEquals("wifi", t.currentUnderlyingKey())
    }

    @Test
    fun `registration burst retargets silently until initialised`() {
        val t = UnderlyingNetworkTracker()
        // Both callbacks report every present network at registration.
        assertFalse(t.onAvailable("wifi", isVpn = false, validated = true))
        assertFalse(t.onAvailable("cell", isVpn = false, validated = true))
        assertEquals("cell", t.currentUnderlyingKey())
        assertFalse(t.onAvailable("vpn0", isVpn = true))
        // After settle, a switch away from a validated network restarts.
        t.markInitialised()
        assertTrue(t.onAvailable("wifi", isVpn = false, validated = true))
        assertEquals("wifi", t.currentUnderlyingKey())
    }

    @Test
    fun `genuine underlying loss restarts exactly once`() {
        val t = UnderlyingNetworkTracker()
        assertFalse(t.onAvailable("wifi", isVpn = false, validated = true))
        t.markInitialised()
        assertFalse(t.onAvailable("vpn0", isVpn = true))
        // Airplane mode: wifi really gone (no capabilities any more).
        assertTrue(t.onLost("wifi", stillExists = false))
        assertEquals(null, t.currentUnderlyingKey())
        // A fresh underlying network appears: tracked, no second restart
        // storm from the same transition (the restart itself re-establishes).
        assertFalse(t.onAvailable("cell", isVpn = false))
        assertEquals("cell", t.currentUnderlyingKey())
    }

    @Test
    fun `underlying switch to a different network restarts`() {
        val t = UnderlyingNetworkTracker()
        assertFalse(t.onAvailable("wifi", isVpn = false, validated = true))
        t.markInitialised()
        assertTrue(t.onAvailable("cell", isVpn = false))
        assertEquals("cell", t.currentUnderlyingKey())
        // Repeat event for the same network: no restart.
        assertFalse(t.onAvailable("cell", isVpn = false))
    }

    @Test
    fun `losing VALIDATED on the underlying network restarts, VPN caps do not`() {
        val t = UnderlyingNetworkTracker()
        assertFalse(t.onAvailable("wifi", isVpn = false))
        assertFalse(t.onCapabilities("wifi", isVpn = false, validated = true))
        t.markInitialised()
        assertTrue(t.onCapabilities("wifi", isVpn = false, validated = false))
        assertFalse(t.onCapabilities("vpn0", isVpn = true, validated = false))
        assertFalse(t.onCapabilities("other", isVpn = false, validated = false))
    }

    @Test
    fun `airplane mode while VPN is default is seen via non-default events`() {
        // Round-2 item 2: physical events arrive from the INTERNET callback
        // even while the VPN is the default network.
        val t = UnderlyingNetworkTracker()
        assertFalse(t.onAvailable("wifi", isVpn = false, validated = true))
        t.markInitialised()
        assertFalse(t.onAvailable("vpn0", isVpn = true))
        assertFalse(t.onCapabilities("vpn0", isVpn = true, validated = false))
        // Airplane on: wifi lost for real -> restart (resolver rebinds).
        assertTrue(t.onLost("wifi", stillExists = false))
        assertEquals(null, t.currentUnderlyingKey())
        // Airplane off: wifi returns validated -> tracked, no storm.
        assertFalse(t.onAvailable("wifi", isVpn = false, validated = true))
        assertEquals("wifi", t.currentUnderlyingKey())
    }

    @Test
    fun `establish generations abandon and invalidate make attempts stale`() {
        val tracker = EstablishTracker()
        val g1 = tracker.begin()
        assertTrue(tracker.isCurrent(g1))
        // Latch timeout abandons the generation.
        tracker.abandon(g1)
        assertFalse(tracker.isCurrent(g1))
        // A new attempt supersedes any earlier generation.
        val g2 = tracker.begin()
        assertTrue(tracker.isCurrent(g2))
        assertFalse(tracker.isCurrent(g1))
        // Service destruction invalidates everything.
        tracker.invalidateAll()
        assertFalse(tracker.isCurrent(g2))
        // Generation 0 / negative ids are never current.
        assertFalse(tracker.isCurrent(0))
        assertFalse(tracker.isCurrent(-1))
    }

    @Test
    fun `establish abandoning an old generation does not stale the new one`() {
        val tracker = EstablishTracker()
        val g1 = tracker.begin()
        val g2 = tracker.begin()
        tracker.abandon(g1) // late timeout of attempt 1
        assertTrue(tracker.isCurrent(g2))
        assertFalse(tracker.isCurrent(g1))
    }
}

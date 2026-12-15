package com.mciart.mirage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure Builder mapping tests (design §11 stage 7B): op lists are compared
 * exactly; no Android Builder is involved. Owner Q6 no-leak cases are the
 * first three tests: a family the tunnel does not carry must never get an
 * address, a DNS server or an AllowFamily op — only its blackhole default
 * route into the TUN (where Rust drops it).
 */
class TunnelBuilderTest {

    private fun params(
        primary: String,
        secondary: String = "",
        dns: List<String> = emptyList(),
        routes: List<String> = emptyList(),
        excluded: List<String> = emptyList(),
        carriesV4: Boolean,
        carriesV6: Boolean,
        mtu: Int = 1280,
    ) = TunnelParams(
        mtu = mtu,
        primary = primary,
        secondary = secondary,
        dnsServers = dns,
        routes = routes,
        excludedRoutes = excluded,
        carriesV4 = carriesV4,
        carriesV6 = carriesV6,
    )

    private fun opsOf(p: TunnelParams, sdk: Int = 34) = TunnelBuilder.build(p, sdkInt = sdk)

    @Test
    fun `v4-only tunnel blackholes v6 and never allows it`() {
        val ops = opsOf(
            params(
                primary = "10.8.0.2/24",
                dns = listOf("1.1.1.1", "8.8.8.8"),
                carriesV4 = true, carriesV6 = false
            )
        )
        assertEquals(
            listOf(
                BuilderOp.AddAddress("10.8.0.2/24"),
                BuilderOp.AddRoute("0.0.0.0/0"),            // carried family: full tunnel
                BuilderOp.AddBlackholeRoute("::/0"),        // missing family: into TUN, dropped by Rust
                BuilderOp.AddDns("1.1.1.1"),
                BuilderOp.AddDns("8.8.8.8"),
                BuilderOp.SetSession("Mirage"),
                BuilderOp.SetMtu(1280),
                BuilderOp.SetBlockingFalse,
                BuilderOp.SetMeteredFalse,
            ),
            ops
        )
        assertNoLeak(ops, carriesV4 = true, carriesV6 = false)
    }

    @Test
    fun `v6-only tunnel blackholes v4 and never allows it`() {
        val ops = opsOf(
            params(
                primary = "fd00::2/64",
                dns = listOf("2606:4700:4700::1111"),
                carriesV4 = false, carriesV6 = true
            )
        )
        assertEquals(
            listOf(
                BuilderOp.AddAddress("fd00::2/64"),
                BuilderOp.AddRoute("::/0"),
                BuilderOp.AddBlackholeRoute("0.0.0.0/0"),
                BuilderOp.AddDns("2606:4700:4700::1111"),
                BuilderOp.SetSession("Mirage"),
                BuilderOp.SetMtu(1280),
                BuilderOp.SetBlockingFalse,
                BuilderOp.SetMeteredFalse,
            ),
            ops
        )
        assertNoLeak(ops, carriesV4 = false, carriesV6 = true)
    }

    @Test
    fun `v6-primary with v4 secondary is dual-stack with no blackhole`() {
        // IPv6-primary server (M4): primary is v6, secondary is v4. Family
        // follows each address, never the slot position.
        val ops = opsOf(
            params(
                primary = "fd00::2/64",
                secondary = "10.8.0.2/24",
                dns = listOf("2606:4700:4700::1111", "1.1.1.1"),
                carriesV4 = true, carriesV6 = true
            )
        )
        assertEquals(
            listOf(
                BuilderOp.AddAddress("fd00::2/64"),
                BuilderOp.AddAddress("10.8.0.2/24"),
                BuilderOp.AddRoute("0.0.0.0/0"),
                BuilderOp.AddRoute("::/0"),
                BuilderOp.AddDns("2606:4700:4700::1111"),
                BuilderOp.AddDns("1.1.1.1"),
                BuilderOp.SetSession("Mirage"),
                BuilderOp.SetMtu(1280),
                BuilderOp.SetBlockingFalse,
                BuilderOp.SetMeteredFalse,
            ),
            ops
        )
        assertTrue(ops.none { it is BuilderOp.AddBlackholeRoute })
        assertTrue(ops.none { it is BuilderOp.AllowFamily })
    }

    @Test
    fun `v4-primary with v6 secondary is dual-stack`() {
        val ops = opsOf(
            params(
                primary = "10.8.0.2/24",
                secondary = "fd00::2/64",
                carriesV4 = true, carriesV6 = true
            )
        )
        assertEquals(BuilderOp.AddAddress("10.8.0.2/24"), ops[0])
        assertEquals(BuilderOp.AddAddress("fd00::2/64"), ops[1])
        assertTrue(ops.none { it is BuilderOp.AddBlackholeRoute })
    }

    @Test
    fun `configured routes replace the full-tunnel defaults`() {
        val ops = opsOf(
            params(
                primary = "10.8.0.2/24",
                routes = listOf("10.0.0.0/8", "192.168.0.0/16"),
                carriesV4 = true, carriesV6 = false
            )
        )
        val routes = ops.filterIsInstance<BuilderOp.AddRoute>().map { it.cidr }
        assertEquals(listOf("10.0.0.0/8", "192.168.0.0/16"), routes)
        // The missing family is still blackholed even for a split route list.
        assertTrue(BuilderOp.AddBlackholeRoute("::/0") in ops)
        assertNoLeak(ops, carriesV4 = true, carriesV6 = false)
    }

    @Test
    fun `excluded routes are routes-list only in v1 (owner Q4)`() {
        val base = params(
            primary = "10.8.0.2/24",
            carriesV4 = true, carriesV6 = true
        )
        val withExcluded = base.copy(excludedRoutes = listOf("192.168.1.0/24", "10.10.0.0/16"))
        // Excluded networks produce no Builder ops; they are expressed by
        // omitting them from the routes list (doc'd routes-list only).
        assertEquals(opsOf(base), opsOf(withExcluded))
        assertTrue(opsOf(withExcluded).none { it.toString().contains("192.168.1") })
    }

    @Test
    fun `dns of the missing family is dropped, never unblocking it`() {
        // Even if a wrong-family DNS arrives, it must not reach the Builder:
        // adding one would un-block that family (official docs).
        val ops = opsOf(
            params(
                primary = "10.8.0.2/24",
                dns = listOf("2606:4700:4700::1111", "1.1.1.1"),
                carriesV4 = true, carriesV6 = false
            )
        )
        val dns = ops.filterIsInstance<BuilderOp.AddDns>().map { it.ip }
        assertEquals(listOf("1.1.1.1"), dns)
        assertNoLeak(ops, carriesV4 = true, carriesV6 = false)
    }

    @Test
    fun `empty dns falls back per carried family only (Q5)`() {
        val opsV4 = opsOf(
            params(primary = "10.8.0.2/24", carriesV4 = true, carriesV6 = false)
        )
        assertEquals(
            listOf("1.1.1.1"),
            opsV4.filterIsInstance<BuilderOp.AddDns>().map { it.ip }
        )

        val opsV6 = opsOf(
            params(primary = "fd00::2/64", carriesV4 = false, carriesV6 = true)
        )
        assertEquals(
            listOf("2606:4700:4700::1111"),
            opsV6.filterIsInstance<BuilderOp.AddDns>().map { it.ip }
        )

        val opsDual = opsOf(
            params(
                primary = "fd00::2/64", secondary = "10.8.0.2/24",
                carriesV4 = true, carriesV6 = true
            )
        )
        assertEquals(
            listOf("1.1.1.1", "2606:4700:4700::1111"),
            opsDual.filterIsInstance<BuilderOp.AddDns>().map { it.ip }
        )
    }

    @Test
    fun `bare addresses get host prefixes by family`() {
        val ops = opsOf(
            params(primary = "10.8.0.2", secondary = "fd00::2", carriesV4 = true, carriesV6 = true)
        )
        assertEquals(BuilderOp.AddAddress("10.8.0.2/32"), ops[0])
        assertEquals(BuilderOp.AddAddress("fd00::2/128"), ops[1])
    }

    @Test
    fun `split tunnelling ops are carried and API-gated (Q8 reserved)`() {
        val p = params(primary = "10.8.0.2/24", carriesV4 = true, carriesV6 = true)
            .copy(disallowedApps = listOf("com.example.bank"))

        // Disallowed list applies on every API level.
        assertTrue(
            BuilderOp.AddDisallowedApp("com.example.bank") in opsOf(p, sdk = 26)
        )

        // Allowed list is recorded since API 21 (api-versions.xml); below
        // that it is dropped (full tunnel). minSdk is 26, so it applies.
        val allowed = p.copy(
            allowedApps = listOf("com.example.browser"),
            disallowedApps = emptyList()
        )
        assertTrue(BuilderOp.AddAllowedApp("com.example.browser") in opsOf(allowed, sdk = 34))
        assertTrue(BuilderOp.AddAllowedApp("com.example.browser") in opsOf(allowed, sdk = 26))
        assertTrue(opsOf(allowed, sdk = 20).none { it is BuilderOp.AddAllowedApp })
    }

    @Test
    fun `inconsistent params are defensively filtered by carried flags`() {
        // Gate note M11: even if a caller passes an address whose family
        // the carried flags deny, it must never reach the Builder.
        val ops = opsOf(
            params(
                primary = "10.8.0.2/24",
                secondary = "fd00::2/64",
                carriesV4 = true, carriesV6 = false
            )
        )
        assertEquals(listOf("10.8.0.2/24"), ops.filterIsInstance<BuilderOp.AddAddress>().map { it.cidr })
        assertNoLeak(ops, carriesV4 = true, carriesV6 = false)
    }

    @Test
    fun `csv parsing matches the Rust wire format`() {
        val p = TunnelParams.fromCsv(
            mtu = 1280,
            primary = "fd00::2/64",
            secondary = "",
            dnsCsv = "1.1.1.1,8.8.8.8",
            routesCsv = "",
            excludedCsv = "192.168.1.0/24",
            carriesV4 = true, carriesV6 = true
        )
        assertEquals(listOf("1.1.1.1", "8.8.8.8"), p.dnsServers)
        assertEquals(emptyList<String>(), p.routes)
        assertEquals(listOf("192.168.1.0/24"), p.excludedRoutes)
        assertEquals("", p.secondary)
        assertEquals(emptyList<String>(), TunnelParams.splitCsv(null))
        assertEquals(emptyList<String>(), TunnelParams.splitCsv(""))
        assertEquals(emptyList<String>(), TunnelParams.splitCsv(" , ,"))
    }

    /**
     * The Q6 invariant, checked over every op list: no AllowFamily ever, no
     * address/DNS of a missing family, and exactly one blackhole default
     * route for each missing family.
     */
    private fun assertNoLeak(ops: List<BuilderOp>, carriesV4: Boolean, carriesV6: Boolean) {
        assertTrue("allowFamily must never be emitted", ops.none { it is BuilderOp.AllowFamily })
        for (op in ops) {
            when (op) {
                is BuilderOp.AddAddress -> {
                    if (TunnelBuilder.isV6(op.cidr)) {
                        assertTrue("v6 address on a tunnel without v6", carriesV6)
                    } else {
                        assertTrue("v4 address on a tunnel without v4", carriesV4)
                    }
                }
                is BuilderOp.AddDns -> {
                    if (TunnelBuilder.isV6(op.ip)) {
                        assertTrue("v6 DNS on a tunnel without v6", carriesV6)
                    } else {
                        assertTrue("v4 DNS on a tunnel without v4", carriesV4)
                    }
                }
                is BuilderOp.AddRoute -> {
                    // A carried-family route with no address is still fine
                    // (split config), but a missing-family *route* op must
                    // only ever appear as the blackhole default.
                    if (TunnelBuilder.isV6(op.cidr)) {
                        assertTrue("v6 route but tunnel carries no v6", carriesV6)
                    } else {
                        assertTrue("v4 route but tunnel carries no v4", carriesV4)
                    }
                }
                is BuilderOp.AddBlackholeRoute -> {
                    if (TunnelBuilder.isV6(op.cidr)) {
                        assertFalse("v6 blackholed though v6 is carried", carriesV6)
                    } else {
                        assertFalse("v4 blackholed though v4 is carried", carriesV4)
                    }
                }
                else -> Unit
            }
        }
        val blackholes = ops.filterIsInstance<BuilderOp.AddBlackholeRoute>().map { it.cidr }
        val expected = mutableListOf<String>()
        if (!carriesV4) expected += "0.0.0.0/0"
        if (!carriesV6) expected += "::/0"
        assertEquals(expected, blackholes)
    }
}

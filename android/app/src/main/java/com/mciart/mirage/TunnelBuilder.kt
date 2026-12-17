package com.mciart.mirage

import android.net.VpnService
import android.os.Build
import android.util.Log
import java.net.InetAddress
import java.net.Inet4Address
import java.net.Inet6Address

/**
 * Everything `VpnService.Builder` needs for one tunnel, as delivered by the
 * Rust `establishTunnel` upcall (design §5.4). Addresses/routes are CIDR
 * strings in either family order; [carriesV4]/[carriesV6] say explicitly
 * which families the tunnel carries (owner Q6, from Rust).
 *
 * [allowedApps]/[disallowedApps] are the reserved split-tunnelling fields
 * (owner Q8, design §9.6): carried here and applied by the adapter, with no
 * UI in 7B.
 */
data class TunnelParams(
    val mtu: Int,
    val primary: String,
    val secondary: String,
    val dnsServers: List<String>,
    val routes: List<String>,
    val excludedRoutes: List<String>,
    val carriesV4: Boolean,
    val carriesV6: Boolean,
    val sessionName: String = "Mirage",
    val allowedApps: List<String> = emptyList(),
    val disallowedApps: List<String> = emptyList(),
) {
    companion object {
        fun fromCsv(
            mtu: Int,
            primary: String,
            secondary: String,
            dnsCsv: String,
            routesCsv: String,
            excludedCsv: String,
            carriesV4: Boolean,
            carriesV6: Boolean,
            sessionName: String = "Mirage",
            allowedApps: List<String> = emptyList(),
            disallowedApps: List<String> = emptyList(),
        ): TunnelParams = TunnelParams(
            mtu = mtu,
            primary = primary,
            secondary = secondary,
            dnsServers = splitCsv(dnsCsv),
            routes = splitCsv(routesCsv),
            excludedRoutes = splitCsv(excludedCsv),
            carriesV4 = carriesV4,
            carriesV6 = carriesV6,
            sessionName = sessionName,
            allowedApps = allowedApps,
            disallowedApps = disallowedApps,
        )

        /** CSV lists are comma-separated; empty list = empty string. */
        fun splitCsv(csv: String?): List<String> =
            csv.orEmpty().split(',').map { it.trim() }.filter { it.isNotEmpty() }
    }
}

/** One pure Builder operation. Recorded/applied by the adapter; unit-testable. */
sealed interface BuilderOp {
    data class AddAddress(val cidr: String) : BuilderOp

    /** A configured (or full-tunnel default) route of a carried family. */
    data class AddRoute(val cidr: String) : BuilderOp

    /**
     * Default route of a family the tunnel does NOT carry, with no address
     * or DNS of that family (owner Q6 no-leak blackhole): traffic of that
     * family is routed into the TUN and dropped by Rust (7A reader filter),
     * never sent outside the VPN.
     */
    data class AddBlackholeRoute(val cidr: String) : BuilderOp

    data class AddDns(val ip: String) : BuilderOp
    data class SetSession(val name: String) : BuilderOp
    data class SetMtu(val mtu: Int) : BuilderOp
    data object SetBlockingFalse : BuilderOp
    data object SetMeteredFalse : BuilderOp
    data class AddAllowedApp(val packageName: String) : BuilderOp
    data class AddDisallowedApp(val packageName: String) : BuilderOp

    /**
     * Deliberately never emitted for a missing family (owner Q6): calling
     * `allowFamily` would un-block that family to the underlying network.
     * The op exists so tests can assert its absence by construction.
     */
    data class AllowFamily(val family: Int) : BuilderOp
}

/**
 * Pure Builder mapping (design §5.4), family-agnostic and JVM-testable.
 *
 * No-leak rule (owner Q6 override), per the official
 * `VpnService.Builder` documentation (developer.android.com):
 * "By default, if no address, route or DNS server of a specific family
 * (IPv4 or IPv6) is added to this VPN, then all outgoing traffic of that
 * family is blocked. If any address, route or DNS server is added, that
 * family is allowed." and conversely `allowFamily` "allows an address
 * family to be unblocked even without adding an address, route or DNS
 * server" so its traffic "will then typically fall-through to the
 * underlying network". (Correction after gate review: the SDK's
 * `api-versions.xml` records `allowFamily` since API 21 and
 * `excludeRoute` since API 33; the earlier 7B text claiming API 33 for
 * `allowFamily` was wrong. The behaviour below does not depend on that
 * claim.) The robust behaviour implemented here is:
 *
 * 1. Never emit [BuilderOp.AllowFamily], never add an address or DNS
 *    server of a family the tunnel does not carry — the carried flags
 *    are re-checked defensively even though Rust derives them from the
 *    same addresses (gate note M11).
 * 2. Always add the missing family's default route as
 *    [BuilderOp.AddBlackholeRoute] (`::/0` for a missing v6, `0.0.0.0/0`
 *    for a missing v4): that family's traffic enters the TUN and Rust
 *    drops it (`packet_family_allowed`, 7A). This keeps one uniform,
 *    testable behaviour on every API level and does not rely solely on
 *    OEMs honouring the documented default-block.
 *
 * Routes (owner Q4): the configured routes list is applied verbatim; when
 * it is empty a full tunnel is synthesised from the carried families only.
 * `excludedRoutes` are routes-list only in v1: they produce no Builder ops
 * (exclusion is expressed by omitting networks from the routes list);
 * they are carried in [TunnelParams] for reporting/7C.
 *
 * DNS: Rust hands over an already family-filtered list with the Q5 Apple
 * fallback applied. Kotlin defensively drops any missing-family DNS
 * server (it would un-block/leak that family) and re-applies the same
 * fallback only if nothing usable remains.
 */
object TunnelBuilder {

    const val V4_DEFAULT = "0.0.0.0/0"
    const val V6_DEFAULT = "::/0"

    /** Apple-parity DNS fallback twins (owner Q5), per family. */
    const val FALLBACK_DNS_V4 = "1.1.1.1"
    const val FALLBACK_DNS_V6 = "2606:4700:4700::1111"

    fun isV6(value: String): Boolean = value.contains(':')

    /**
     * Maps [params] to ordered Builder ops. [sdkInt] gates only the
     * allowed-apps list (recorded since API 21 in `api-versions.xml`;
     * minSdk is 26 so it normally always applies — the gate stays for
     * the unit tests and older emulators): below the gate an allow-list
     * is dropped (full tunnel, no leak) rather than silently
     * half-applied.
     */
    fun build(params: TunnelParams, sdkInt: Int = Build.VERSION_CODES.CUR_DEVELOPMENT): List<BuilderOp> {
        val ops = mutableListOf<BuilderOp>()

        // Addresses by family, never assumed v4 (§5.4): primary/secondary
        // may be either family (IPv6-primary servers, M4). Defensively
        // filtered by the carried flags (gate note M11): an address of a
        // family the tunnel does not carry must never reach the Builder,
        // even if a future caller passes inconsistent params. If every
        // address is filtered the adapter's establish() fails closed.
        for (cidr in listOf(params.primary, params.secondary)) {
            val trimmed = cidr.trim()
            if (trimmed.isBlank()) continue
            val carried = if (isV6(trimmed)) params.carriesV6 else params.carriesV4
            if (carried) ops += BuilderOp.AddAddress(normaliseCidr(trimmed))
        }

        // Carried-family routes: configured list filtered to carried families, else full tunnel.
        val carriedRoutes = params.routes
            .map { it.trim() }
            .filter { route ->
                route.isNotEmpty() && (if (isV6(route)) params.carriesV6 else params.carriesV4)
            }
        if (carriedRoutes.isNotEmpty()) {
            for (route in carriedRoutes) {
                ops += BuilderOp.AddRoute(normaliseCidr(route))
            }
        } else {
            if (params.carriesV4) ops += BuilderOp.AddRoute(V4_DEFAULT)
            if (params.carriesV6) ops += BuilderOp.AddRoute(V6_DEFAULT)
        }

        // Q6 no-leak blackholes for the missing families (see class docs).
        if (!params.carriesV4) ops += BuilderOp.AddBlackholeRoute(V4_DEFAULT)
        if (!params.carriesV6) ops += BuilderOp.AddBlackholeRoute(V6_DEFAULT)

        // DNS: carried families only; Q5 fallback if nothing remains.
        val dns = params.dnsServers.filter { ip ->
            if (isV6(ip)) params.carriesV6 else params.carriesV4
        }
        if (dns.isNotEmpty()) {
            dns.forEach { ops += BuilderOp.AddDns(it) }
        } else {
            if (params.carriesV4) ops += BuilderOp.AddDns(FALLBACK_DNS_V4)
            if (params.carriesV6) ops += BuilderOp.AddDns(FALLBACK_DNS_V6)
        }

        // Session / flags / MTU. (setMtu has no `since` in api-versions.xml,
        // i.e. it predates per-method tracking; the adapter still guards
        // it and catches rejections.)
        ops += BuilderOp.SetSession(params.sessionName.ifBlank { "Mirage" })
        if (params.mtu > 0) ops += BuilderOp.SetMtu(params.mtu)
        ops += BuilderOp.SetBlockingFalse
        ops += BuilderOp.SetMeteredFalse

        // Split tunnelling (Q8 reserved): both lists are carried; the
        // platform Builder rejects mixing them, so if both are set the
        // allow-list wins and the disallow-list is logged/dropped by the
        // adapter. App icons are never resolved here (pure mapping).
        if (params.allowedApps.isNotEmpty() && sdkInt >= 21) {
            params.allowedApps.forEach { ops += BuilderOp.AddAllowedApp(it) }
        } else {
            params.disallowedApps.forEach { ops += BuilderOp.AddDisallowedApp(it) }
        }

        return ops
    }

    /**
     * Ensures a CIDR has a prefix: a bare address gets /32 (v4) or /128 (v6)
     * by the `:` family test. Rust normally sends full IpNet strings.
     */
    internal fun normaliseCidr(value: String): String {
        if (value.contains('/')) return value
        return if (isV6(value)) "$value/128" else "$value/32"
    }
}

/**
 * Applies pure [BuilderOp]s to a real `VpnService.Builder`. Android-only;
 * kept separate from the pure core so unit tests never touch the framework
 * Builder. API-gated calls: `setMetered` (29+; minSdk 26 needs the guard).
 * `setMtu`/`addAllowedApplication` are called unguarded (recorded since
 * long before minSdk; rejections are caught). `allowFamily` is never
 * called (owner Q6).
 */
object TunnelBuilderAdapter {

    fun apply(builder: VpnService.Builder, ops: List<BuilderOp>) {
        var allowedMode: Boolean? = null
        fun noteAppMode(allowed: Boolean) {
            val prev = allowedMode
            if (prev != null && prev != allowed) {
                Log.w(TAG, "both allowedApps and disallowedApps set; keeping the first mode")
                return
            }
            allowedMode = allowed
        }

        for (op in ops) {
            when (op) {
                is BuilderOp.AddAddress -> {
                    val (addr, prefix) = splitCidr(op.cidr)
                    builder.addAddress(addr, prefix)
                }
                is BuilderOp.AddRoute -> {
                    val (addr, prefix) = splitCidr(op.cidr)
                    builder.addRoute(addr, prefix)
                }
                is BuilderOp.AddBlackholeRoute -> {
                    val (addr, prefix) = splitCidr(op.cidr)
                    builder.addRoute(addr, prefix)
                }
                is BuilderOp.AddDns -> builder.addDnsServer(op.ip)
                is BuilderOp.SetSession -> builder.setSession(op.name)
                is BuilderOp.SetMtu -> {
                    try {
                        builder.setMtu(op.mtu)
                    } catch (e: Exception) {
                        Log.w(TAG, "setMtu(${op.mtu}) rejected: ${e.message}")
                    }
                }
                BuilderOp.SetBlockingFalse -> builder.setBlocking(false)
                BuilderOp.SetMeteredFalse -> {
                    if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
                }
                is BuilderOp.AddAllowedApp -> {
                    if (allowedMode == false) continue
                    noteAppMode(true)
                    try {
                        builder.addAllowedApplication(op.packageName)
                    } catch (e: Exception) {
                        // Unknown package: skip it rather than failing the
                        // whole establish() (availability over strictness;
                        // the app simply is not tunnelled by name).
                        Log.w(TAG, "addAllowedApplication(${op.packageName}) skipped: ${e.message}")
                    }
                }
                is BuilderOp.AddDisallowedApp -> {
                    if (allowedMode == true) continue
                    noteAppMode(false)
                    try {
                        builder.addDisallowedApplication(op.packageName)
                    } catch (e: Exception) {
                        Log.w(TAG, "addDisallowedApplication(${op.packageName}) skipped: ${e.message}")
                    }
                }
                is BuilderOp.AllowFamily -> {
                    // Owner Q6: never emitted by TunnelBuilder; ignore defensively.
                    Log.w(TAG, "ignoring AllowFamily(${op.family}) op (Q6 no-leak)")
                }
            }
        }
    }

    /** Splits `addr/prefix`; a bare address gets the family host prefix. */
    internal fun splitCidr(cidr: String): Pair<String, Int> {
        val slash = cidr.lastIndexOf('/')
        if (slash < 0) {
            return cidr to if (cidr.contains(':')) 128 else 32
        }
        val addr = cidr.substring(0, slash)
        val prefix = cidr.substring(slash + 1).toIntOrNull()
            ?: if (addr.contains(':')) 128 else 32
        return addr to prefix
    }

    /** Family test via the parsed address (used by logging/tests). */
    internal fun familyOf(ipOrCidr: String): Class<out InetAddress>? {
        val host = ipOrCidr.substringBefore('/')
        val addr = try {
            InetAddress.getByName(host)
        } catch (e: Exception) {
            return null
        }
        return when (addr) {
            is Inet6Address -> Inet6Address::class.java
            is Inet4Address -> Inet4Address::class.java
            else -> null
        }
    }

    private const val TAG = "MirageTunnelBuilder"
}

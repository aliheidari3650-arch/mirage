package com.mciart.mirage.model

import java.util.UUID

/**
 * Structured profile ⇄ TOML generation for the Turbo Android client.
 *
 * `toToml()` is a pure function unit-tested by snapshot. When optional advanced
 * settings stay at their defaults, the generated TOML stays minimal and
 * snapshot-identical. Rust `ClientConfig::validate` remains the final authority.
 *
 * Security: `toString()` redacts every secret (`password`, `secret`, `innerKey`,
 * `jlsPassword`). Raw TOML must never be logged or persisted in plaintext.
 */
data class ProfileFields(
    val id: String = DEFAULT_ID,
    val name: String = "",
    val host: String = "",
    val port: Int = 443,
    val username: String = "",
    val password: String = "",
    /** Camouflage secret (≥ 32 bytes when turbo/mirage mode + non-CDN TLS). */
    val secret: String = "",
    /** Server pins, public material (`sha256/<base64>` each). */
    val serverPins: List<String> = emptyList(),
    val targetSni: String = "www.microsoft.com",
    val mode: String = "mirage",
    /** Transport protocols in priority order, Rust spellings. */
    val protocols: List<String> = listOf("tcp"),
    // Split tunnelling (owner Q8, applied by TunnelBuilder).
    val allowedApps: List<String> = emptyList(),
    val disallowedApps: List<String> = emptyList(),
    // Advanced transport settings
    val customSni: String = "",
    val dualStack: Boolean = false,
    val parallelConnections: Int = 1,
    val tcpNodelay: Boolean = true,
    val insecure: Boolean = false,
    val portHoppingIntervalS: Int = 0,
    val wsPath: String = "/ws",
    val wsHost: String = "",
    val wsCdn: Boolean = false,
    val grpcPath: String = "/mirage.MirageTunnel/Stream",
    val grpcAuthority: String = "",
    val grpcCdn: Boolean = false,
    // Camouflage QUIC/JLS & Inner Encryption
    val jlsPassword: String = "",
    val jlsIv: String = "",
    val innerEncryption: Boolean = false,
    val innerKey: String = "",
    // Connection & multiplexing settings
    val mtu: Int = 1280,
    val maxLifetimeS: Int = 300,
    val muxMode: String = "round_robin",
    // Traffic obfuscation & shaping
    val obfuscationEnabled: Boolean = true,
    val tlsRecordPadding: Boolean = false,
    val paddingMin: Int = 40,
    val paddingMax: Int = 1200,
    val paddingProbability: Double = 0.15,
    val jitterMinMs: Int = 0,
    val jitterMaxMs: Int = 0,
    // Custom network routes & DNS (empty = full tunnel / Rust defaults)
    val routes: List<String> = emptyList(),
    val excludedRoutes: List<String> = emptyList(),
    val dnsServers: List<String> = emptyList(),
    // Log verbosity ("error", "warn", "info", "debug")
    val logLevel: String = "info",
) {
    /**
     * Redacted `toString`: never prints passwords, camouflage secrets, inner keys,
     * or JLS passwords.
     */
    override fun toString(): String =
        "ProfileFields(id=$id, name=$name, host=$host, port=$port, username=$username, " +
            "password=<redacted>, secret=<redacted>, innerKey=<redacted>, jlsPassword=<redacted>, " +
            "serverPins=$serverPins, targetSni=$targetSni, mode=$mode, protocols=$protocols)"

    /** Kotlin fast-fail mirror of the Rust rules; returns an error or null. */
    fun fastFailError(): String? {
        if (host.isBlank()) return "Server host is required"
        if (port !in 1..65535) return "Port must be between 1 and 65535"
        if (username.isBlank()) return "Username is required"
        if (password.isEmpty()) return "Password is required"
        if (protocols.isEmpty()) return "At least one transport protocol is required"
        if (parallelConnections !in 1..4) return "Parallel connections must be between 1 and 4"
        if (mtu !in 1280..65535) return "MTU must be between 1280 and 65535"
        if (portHoppingIntervalS < 0) return "Port hopping interval cannot be negative"
        if (maxLifetimeS < 0) return "Connection max lifetime cannot be negative"
        if (paddingMin < 0 || paddingMax < paddingMin) {
            return "Padding max must be greater than or equal to padding min"
        }
        if (jitterMinMs < 0 || jitterMaxMs < jitterMinMs) {
            return "Jitter max must be greater than or equal to jitter min"
        }

        val lowerProtos = protocols.map { it.lowercase() }
        if ("websocket" in lowerProtos && wsCdn && wsHost.isBlank()) {
            return "WebSocket CDN mode requires a CDN Host header"
        }
        if ("grpc" in lowerProtos && grpcCdn && grpcAuthority.isBlank()) {
            return "gRPC CDN mode requires a CDN Authority"
        }

        val needsPinnedCamouflage = lowerProtos.any { proto ->
            when (proto) {
                "tcp" -> true
                "websocket" -> !wsCdn
                "grpc" -> !grpcCdn
                else -> false
            }
        }
        val isCamouflageActive =
            mode.equals("turbo", ignoreCase = true) || mode.equals("mirage", ignoreCase = true)
        if (needsPinnedCamouflage && isCamouflageActive && !insecure) {
            if (secret.isEmpty()) return "Camouflage secret is required"
            if (secret.toByteArray(Charsets.UTF_8).size < 32) {
                return "Camouflage secret must be at least 32 bytes"
            }
            if (serverPins.isEmpty()) return "At least one server pin is required"
        } else if (needsPinnedCamouflage && isCamouflageActive && insecure) {
            if (secret.isEmpty()) return "Camouflage secret is required"
            if (secret.toByteArray(Charsets.UTF_8).size < 32) {
                return "Camouflage secret must be at least 32 bytes"
            }
        }
        if (innerEncryption && innerKey.toByteArray(Charsets.UTF_8).size < 32) {
            return "Inner encryption key must be at least 32 bytes"
        }
        for (pin in serverPins) {
            if (!isValidPin(pin)) return "A server pin has an invalid format"
        }
        return null
    }

    companion object {
        const val DEFAULT_ID = "primary"

        fun newId(): String = UUID.randomUUID().toString()

        /**
         * Mirror of Rust `parse_pin`: `sha256/` + 44-char standard base64
         * decoding to 32 bytes. Never echoes the entry in errors.
         */
        fun isValidPin(pin: String): Boolean {
            if (!pin.startsWith("sha256/")) return false
            val b64 = pin.removePrefix("sha256/")
            if (b64.length != 44) return false
            return try {
                java.util.Base64.getDecoder().decode(b64).size == 32
            } catch (e: IllegalArgumentException) {
                false
            }
        }
    }
}

/** Multi-profile collection persisted encrypted inside `profiles.enc`. */
data class ProfileCollection(
    val activeId: String = ProfileFields.DEFAULT_ID,
    val profiles: List<ProfileFields> = emptyList(),
) {
    fun activeProfile(): ProfileFields? =
        profiles.firstOrNull { it.id == activeId } ?: profiles.firstOrNull()

    fun findById(id: String?): ProfileFields? =
        if (id.isNullOrBlank()) activeProfile()
        else profiles.firstOrNull { it.id == id } ?: activeProfile()
}

/** Escapes a string for a TOML basic string (`"..."`). */
internal fun tomlBasicString(value: String): String {
    val out = StringBuilder(value.length + 2)
    out.append('"')
    for (ch in value) {
        when (ch) {
            '"' -> out.append("\\\"")
            '\\' -> out.append("\\\\")
            '\b' -> out.append("\\b")
            '\t' -> out.append("\\t")
            '\n' -> out.append("\\n")
            '\u000C' -> out.append("\\f")
            '\r' -> out.append("\\r")
            else -> {
                if (ch.code < 0x20 || ch.code == 0x7F) {
                    out.append(String.format("\\u%04X", ch.code))
                } else {
                    out.append(ch)
                }
            }
        }
    }
    out.append('"')
    return out.toString()
}

/**
 * True when [value] (brackets optional) is an IPv4 or IPv6 literal.
 */
internal fun isIpLiteral(value: String): Boolean {
    val bare = value.trim().removeSurrounding("[", "]")
    if (bare.isEmpty()) return false
    if (bare.contains(':')) {
        val noZone = bare.substringBefore('%')
        if (noZone.contains(":::")) return false
        val doubleColonCount = noZone.windowed(2).count { it == "::" }
        if (doubleColonCount > 1) return false
        if ((noZone.startsWith(":") && !noZone.startsWith("::")) ||
            (noZone.endsWith(":") && !noZone.endsWith("::"))
        ) {
            return false
        }
        val groups = noZone.split(':')
        val hasV4Tail = groups.last().contains('.')
        val maxGroups = if (hasV4Tail) 7 else 8
        val nonEmpty = groups.filter { it.isNotEmpty() }
        if (doubleColonCount == 0 && groups.size != maxGroups) return false
        if (doubleColonCount == 1 && nonEmpty.size >= maxGroups) return false
        return groups.withIndex().all { (i, g) ->
            if (g.contains('.')) {
                i == groups.lastIndex && g.split('.').let { parts ->
                    parts.size == 4 && parts.all {
                        it.isNotEmpty() && it.all(Char::isDigit) && it.toIntOrNull() in 0..255
                    }
                }
            } else {
                g.isEmpty() || (g.length in 1..4 && g.all { it.digitToIntOrNull(16) != null })
            }
        }
    }
    val parts = bare.split('.')
    return parts.size == 4 && parts.all { it.isNotEmpty() && it.all(Char::isDigit) && it.toIntOrNull() in 0..255 }
}

/** Brackets an IPv6 literal for use as a `server.host` (Rust ServerEndpoint rules). */
internal fun bracketIfV6(host: String): String =
    if (host.contains(':') && !host.startsWith("[")) "[$host]" else host

/** Bare (unbracketed) host form, for SNI. */
internal fun bareHost(host: String): String = host.trim().removeSurrounding("[", "]")

/**
 * Generates the exact TOML `nativeCreate` consumes for [ProfileFields].
 * Default values are omitted so minimal configs stay compact and snapshot-compatible.
 */
fun ProfileFields.toToml(resolvedHost: String? = null): String {
    val useResolved = !resolvedHost.isNullOrBlank() && !isIpLiteral(host) &&
        resolvedHost.trim() != bareHost(host)
    val effectiveHost = if (useResolved) bracketIfV6(resolvedHost!!.trim()) else host
    val effectiveSni = customSni.trim().ifEmpty { if (useResolved) bareHost(host) else "" }
    val lowerProtos = protocols.map { it.lowercase() }

    val lines = mutableListOf<String>()
    lines += "[server]"
    lines += "host = ${tomlBasicString(effectiveHost)}"
    lines += "port = $port"
    lines += ""
    lines += "[authentication]"
    lines += "username = ${tomlBasicString(username)}"
    lines += "password = ${tomlBasicString(password)}"
    lines += ""
    lines += "[transport]"
    lines += "protocols = [${protocols.joinToString(", ") { tomlBasicString(it) }}]"
    if (effectiveSni.isNotEmpty()) {
        lines += "sni = ${tomlBasicString(effectiveSni)}"
    }
    if (parallelConnections != 1) {
        lines += "parallel_connections = $parallelConnections"
    }
    if (dualStack) {
        lines += "dual_stack = true"
    }
    if (insecure) {
        lines += "insecure = true"
    }
    if (!tcpNodelay) {
        lines += "tcp_nodelay = false"
    }
    if (portHoppingIntervalS > 0) {
        lines += "port_hopping_interval_s = $portHoppingIntervalS"
    }
    if ("websocket" in lowerProtos && (wsPath != "/ws" || wsHost.isNotBlank() || wsCdn)) {
        lines += ""
        lines += "[transport.websocket]"
        lines += "path = ${tomlBasicString(wsPath.ifBlank { "/ws" })}"
        if (wsHost.isNotBlank()) {
            lines += "host = ${tomlBasicString(wsHost.trim())}"
        }
        if (wsCdn) {
            lines += "cdn = true"
        }
    }
    if ("grpc" in lowerProtos && (grpcPath != "/mirage.MirageTunnel/Stream" || grpcAuthority.isNotBlank() || grpcCdn)) {
        lines += ""
        lines += "[transport.grpc]"
        lines += "path = ${tomlBasicString(grpcPath.ifBlank { "/mirage.MirageTunnel/Stream" })}"
        if (grpcAuthority.isNotBlank()) {
            lines += "authority = ${tomlBasicString(grpcAuthority.trim())}"
        }
        if (grpcCdn) {
            lines += "cdn = true"
        }
    }
    lines += ""
    lines += "[camouflage]"
    lines += "mode = ${tomlBasicString(mode)}"
    lines += "target_sni = ${tomlBasicString(targetSni)}"
    if (secret.isNotEmpty()) {
        lines += "secret = ${tomlBasicString(secret)}"
    }
    if (serverPins.isNotEmpty()) {
        lines += "server_pins = [${serverPins.joinToString(", ") { tomlBasicString(it) }}]"
    }
    if (jlsPassword.isNotEmpty()) {
        lines += "jls_password = ${tomlBasicString(jlsPassword)}"
    }
    if (jlsIv.isNotEmpty()) {
        lines += "jls_iv = ${tomlBasicString(jlsIv)}"
    }
    if (innerKey.isNotEmpty()) {
        lines += "inner_key = ${tomlBasicString(innerKey)}"
    }

    val hasCustomConnection = mtu != 1280 || maxLifetimeS != 300 || muxMode != "round_robin"
    if (hasCustomConnection) {
        lines += ""
        lines += "[connection]"
        if (mtu != 1280) lines += "mtu = $mtu"
        if (maxLifetimeS != 300) lines += "max_lifetime_s = $maxLifetimeS"
        if (muxMode != "round_robin") lines += "mux_mode = ${tomlBasicString(muxMode)}"
    }

    val hasCustomObfuscation = !obfuscationEnabled || tlsRecordPadding || innerEncryption ||
        paddingMin != 40 || paddingMax != 1200 || kotlin.math.abs(paddingProbability - 0.15) > 1e-6 ||
        jitterMinMs != 0 || jitterMaxMs != 0
    if (hasCustomObfuscation) {
        lines += ""
        lines += "[obfuscation]"
        lines += "enabled = $obfuscationEnabled"
        if (kotlin.math.abs(paddingProbability - 0.15) > 1e-6) {
            lines += "padding_probability = $paddingProbability"
        }
        if (paddingMin != 40) lines += "padding_min = $paddingMin"
        if (paddingMax != 1200) lines += "padding_max = $paddingMax"
        if (jitterMinMs != 0) lines += "jitter_min_ms = $jitterMinMs"
        if (jitterMaxMs != 0) lines += "jitter_max_ms = $jitterMaxMs"
        if (tlsRecordPadding) lines += "tls_record_padding = true"
        if (innerEncryption) lines += "inner_encryption = true"
    }

    val hasCustomNetwork = routes.isNotEmpty() || excludedRoutes.isNotEmpty() || dnsServers.isNotEmpty()
    if (hasCustomNetwork) {
        lines += ""
        lines += "[network]"
        if (routes.isNotEmpty()) {
            lines += "routes = [${routes.joinToString(", ") { tomlBasicString(it) }}]"
        }
        if (excludedRoutes.isNotEmpty()) {
            lines += "excluded_routes = [${excludedRoutes.joinToString(", ") { tomlBasicString(it) }}]"
        }
        if (dnsServers.isNotEmpty()) {
            lines += "dns_servers = [${dnsServers.joinToString(", ") { tomlBasicString(it) }}]"
        }
    }

    lines += ""
    lines += "[log]"
    val effectiveLog = logLevel.lowercase().takeIf { it in setOf("error", "warn", "info", "debug") } ?: "info"
    lines += "level = ${tomlBasicString(effectiveLog)}"
    lines += ""
    return lines.joinToString("\n")
}

/** Profile name used for the session/notification (non-secret). */
fun ProfileFields.displayName(): String = name.ifBlank { host.ifBlank { "Turbo" } }

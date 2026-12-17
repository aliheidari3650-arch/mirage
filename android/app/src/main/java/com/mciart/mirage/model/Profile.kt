package com.mciart.mirage.model

/**
 * Structured profile ⇄ TOML generation (design §8.2).
 *
 * This is the 7B minimal field set (name/host/port/username/password/secret/
 * pins/target SNI) with the data model already ready for the deferred 7C
 * sections and for per-app split tunnelling (owner Q8: [allowedApps] /
 * [disallowedApps] package lists, reserved here, applied by TunnelBuilder
 * behind API 29 for the allow-list; no UI yet).
 *
 * `toToml()` is a pure function unit-tested by snapshot. The generated TOML
 * is handed to Rust `nativeCreate`, which is the single source of truth for
 * validity (`ClientConfig::validate`); Kotlin-side checks are UX fast-fail
 * mirrors only. The TOML contains raw secrets: it must never be logged,
 * stringified into errors/logs, or persisted in plaintext (see
 * [ProfileStore], Keystore-encrypted).
 */
data class ProfileFields(
    val name: String = "",
    val host: String = "",
    val port: Int = 443,
    val username: String = "",
    val password: String = "",
    /** Camouflage secret (≥ 32 bytes when mirage mode + TLS transports). */
    val secret: String = "",
    /** Server pins, public material (`sha256/<base64>` each). */
    val serverPins: List<String> = emptyList(),
    val targetSni: String = "www.microsoft.com",
    val mode: String = "mirage",
    /** Transport protocols in priority order, Rust spellings. */
    val protocols: List<String> = listOf("tcp"),
    // Reserved for split tunnelling (owner Q8, deferred UI in 7C).
    val allowedApps: List<String> = emptyList(),
    val disallowedApps: List<String> = emptyList(),
) {
    /**
     * Redacted `toString` (gate note N8): the data-class default would
     * print password/secret. Pins are public; secrets never appear.
     */
    override fun toString(): String =
        "ProfileFields(name=$name, host=$host, port=$port, username=$username, " +
            "password=<redacted>, secret=<redacted>, serverPins=$serverPins, " +
            "targetSni=$targetSni, mode=$mode, protocols=$protocols)"


    /** Kotlin fast-fail mirror of the Rust rules; returns an error or null. */
    fun fastFailError(): String? {
        if (host.isBlank()) return "Server host is required"
        if (port !in 1..65535) return "Port must be between 1 and 65535"
        if (username.isBlank()) return "Username is required"
        if (password.isEmpty()) return "Password is required"
        if (protocols.isEmpty()) return "At least one transport protocol is required"
        val pinned = protocols.any { it.lowercase() in setOf("tcp", "websocket", "grpc") }
        val isCamouflageActive =
            mode.equals("turbo", ignoreCase = true) || mode.equals("mirage", ignoreCase = true)
        if (pinned && isCamouflageActive) {
            if (secret.isEmpty()) return "Camouflage secret is required"
            if (secret.toByteArray(Charsets.UTF_8).size < 32) {
                return "Camouflage secret must be at least 32 bytes"
            }
            if (serverPins.isEmpty()) return "At least one server pin is required"
        }
        for (pin in serverPins) {
            if (!isValidPin(pin)) return "A server pin has an invalid format"
        }
        return null
    }

    companion object {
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
            '' -> out.append("\\f")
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
 * IPv6 groups must be 1–4 hex chars, with a dotted-quad IPv4 tail allowed
 * only as the final group — so a `host:port` made of hex-ish labels
 * (`dead.beef.cafe:443`) is NOT misclassified (gate note M7).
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
 * Generates the exact TOML `nativeCreate` consumes for [fields].
 * Output order is fixed (snapshot-tested). Secrets appear only inside the
 * quoted string values, exactly as Rust expects.
 *
 * [resolvedHost] (gate fix item 6): when the server hostname was already
 * resolved through the underlying physical network (bypassing any
 * established TUN, so backoff/reconnect never needs DNS through a dead
 * tunnel), pass the resulting IP literal here. The TOML then carries
 * the literal as `server.host` (IPv6 bracketed) plus
 * `transport.sni = <original hostname>` so TLS/SNI and WS/gRPC authority
 * stay correct; camouflage mode keeps using `target_sni` (Rust
 * `resolve_sni` prefers `transport.sni`, camouflage trust overrides
 * with the target). With no [resolvedHost] the TOML is unchanged.
 */
fun ProfileFields.toToml(resolvedHost: String? = null): String {
    val useResolved = !resolvedHost.isNullOrBlank() && !isIpLiteral(host) &&
        resolvedHost.trim() != bareHost(host)
    val effectiveHost = if (useResolved) bracketIfV6(resolvedHost!!.trim()) else host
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
    if (useResolved) {
        lines += "sni = ${tomlBasicString(bareHost(host))}"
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
    lines += ""
    lines += "[log]"
    lines += "level = \"info\""
    lines += ""
    return lines.joinToString("\n")
}

/** Profile name used for the session/notification (non-secret). */
fun ProfileFields.displayName(): String = name.ifBlank { host.ifBlank { "Mirage" } }

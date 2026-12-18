package com.mciart.mirage.model

import java.net.URLDecoder
import java.net.URLEncoder

/**
 * Pure JVM-testable config importer/exporter for Turbo Android.
 *
 * Supports:
 * - `turbo://` and `mirage://` share/QR URIs (exact format emitted by the Turbo Web Panel)
 * - Standard Turbo `.toml` configuration files (desktop & panel exports)
 * - Exporting any [ProfileFields] back to a `turbo://` URI
 *
 * Security: error messages never echo passwords, camouflage secrets, or raw URIs.
 */
object ConfigImporter {

    /** Auto-detects `turbo://` / `mirage://` URI vs TOML content and parses into [ProfileFields]. */
    fun importText(raw: String, fallbackName: String = ""): ProfileFields {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            throw IllegalArgumentException("Empty configuration")
        }
        return if (trimmed.startsWith("turbo://", ignoreCase = true) ||
            trimmed.startsWith("mirage://", ignoreCase = true)
        ) {
            parseTurboUri(trimmed, fallbackName)
        } else {
            parseToml(trimmed, fallbackName)
        }
    }

    /**
     * Parses a `turbo://user:pass@host:port?mode=turbo&sni=...&proto=...&pin=...&secret=...#name`
     * URI (and legacy `mirage://` scheme). Handles IPv6 bracketed hosts `[2001:db8::1]:443`.
     */
    fun parseTurboUri(uri: String, fallbackName: String = ""): ProfileFields {
        val trimmed = uri.trim()
        val afterScheme = when {
            trimmed.startsWith("turbo://", ignoreCase = true) -> trimmed.substring(8)
            trimmed.startsWith("mirage://", ignoreCase = true) -> trimmed.substring(9)
            else -> throw IllegalArgumentException("Link must start with turbo:// or mirage://")
        }

        val hashIdx = afterScheme.indexOf('#')
        val withoutFragment = if (hashIdx >= 0) afterScheme.substring(0, hashIdx) else afterScheme
        val fragmentName = if (hashIdx >= 0) pctDecode(afterScheme.substring(hashIdx + 1)) else ""

        val queryIdx = withoutFragment.indexOf('?')
        val authority = if (queryIdx >= 0) withoutFragment.substring(0, queryIdx) else withoutFragment
        val queryStr = if (queryIdx >= 0) withoutFragment.substring(queryIdx + 1) else ""

        val atIdx = authority.lastIndexOf('@')
        val userInfo = if (atIdx >= 0) authority.substring(0, atIdx) else ""
        val hostPort = (if (atIdx >= 0) authority.substring(atIdx + 1) else authority).substringBefore('/')

        val colonUserIdx = userInfo.indexOf(':')
        val username = if (colonUserIdx >= 0) pctDecode(userInfo.substring(0, colonUserIdx)) else pctDecode(userInfo)
        val password = if (colonUserIdx >= 0) pctDecode(userInfo.substring(colonUserIdx + 1)) else ""

        val (host, port) = parseHostPort(hostPort)
        if (host.isBlank()) {
            throw IllegalArgumentException("Missing server host in turbo:// link")
        }

        val params = parseQuery(queryStr)
        val mode = params["mode"]?.firstOrNull()?.lowercase()?.takeIf { it.isNotBlank() } ?: "turbo"
        val targetSni = params["sni"]?.firstOrNull()?.takeIf { it.isNotBlank() } ?: "www.microsoft.com"
        val protos = params["proto"]
            ?.flatMap { it.split(',') }
            ?.map { it.trim().lowercase() }
            ?.filter { it in setOf("tcp", "udp", "websocket", "grpc") }
            ?.distinct()
            .orEmpty()
            .ifEmpty { listOf("tcp") }

        val pins = params["pin"]
            ?.flatMap { it.split(',') }
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?.distinct()
            .orEmpty()

        val secret = params["secret"]?.firstOrNull().orEmpty()
        val innerKey = params["inner_key"]?.firstOrNull().orEmpty()
        val wsPath = params["ws_path"]?.firstOrNull()?.takeIf { it.isNotBlank() } ?: "/ws"
        val wsHost = params["ws_host"]?.firstOrNull().orEmpty()
        val grpcPath = params["grpc_path"]?.firstOrNull()?.takeIf { it.isNotBlank() }
            ?: "/mirage.MirageTunnel/Stream"
        val grpcAuthority = params["grpc_authority"]?.firstOrNull().orEmpty()
        val cdn = params["cdn"]?.firstOrNull().equals("true", ignoreCase = true) ||
            params["cdn"]?.firstOrNull() == "1"
        val jlsPassword = params["jls_password"]?.firstOrNull().orEmpty()
        val jlsIv = params["jls_iv"]?.firstOrNull().orEmpty()

        val profileName = fragmentName.ifBlank { fallbackName }.ifBlank { host }

        return ProfileFields(
            id = ProfileFields.newId(),
            name = profileName,
            host = host,
            port = port,
            username = username,
            password = password,
            secret = secret,
            serverPins = pins,
            targetSni = targetSni,
            mode = mode,
            protocols = protos,
            wsPath = wsPath,
            wsHost = wsHost,
            wsCdn = cdn && "websocket" in protos,
            grpcPath = grpcPath,
            grpcAuthority = grpcAuthority,
            grpcCdn = cdn && "grpc" in protos,
            jlsPassword = jlsPassword,
            jlsIv = jlsIv,
            innerEncryption = innerKey.isNotEmpty(),
            innerKey = innerKey,
        )
    }

    /** Serializes [profile] to a `turbo://` URI compatible with the Turbo Web Panel and QR scanner. */
    fun toTurboUri(profile: ProfileFields): String {
        val hostPart = bracketIfV6(profile.host.trim())
        val sb = StringBuilder()
        sb.append("turbo://")
        sb.append(pctEncode(profile.username))
        sb.append(':')
        sb.append(pctEncode(profile.password))
        sb.append('@')
        sb.append(hostPart)
        sb.append(':')
        sb.append(profile.port)
        sb.append("?mode=").append(pctEncode(if (profile.mode.equals("none", true)) "none" else "turbo"))
        sb.append("&sni=").append(pctEncode(profile.targetSni))
        sb.append("&proto=").append(profile.protocols.joinToString(",") { it.lowercase() })
        if (profile.serverPins.isNotEmpty()) {
            sb.append("&pin=").append(pctEncode(profile.serverPins.joinToString(",")))
        }
        if (profile.secret.isNotEmpty()) {
            sb.append("&secret=").append(pctEncode(profile.secret))
        }
        if (profile.innerEncryption && profile.innerKey.isNotEmpty()) {
            sb.append("&inner_key=").append(pctEncode(profile.innerKey))
        }
        if ("websocket" in profile.protocols.map { it.lowercase() }) {
            sb.append("&ws_path=").append(pctEncode(profile.wsPath))
            if (profile.wsHost.isNotBlank()) sb.append("&ws_host=").append(pctEncode(profile.wsHost))
        }
        if ("grpc" in profile.protocols.map { it.lowercase() }) {
            sb.append("&grpc_path=").append(pctEncode(profile.grpcPath))
            if (profile.grpcAuthority.isNotBlank()) {
                sb.append("&grpc_authority=").append(pctEncode(profile.grpcAuthority))
            }
        }
        if (profile.wsCdn || profile.grpcCdn) {
            sb.append("&cdn=true")
        }
        val label = profile.name.ifBlank { profile.username }.ifBlank { profile.host }
        if (label.isNotBlank()) {
            sb.append('#').append(pctEncode(label))
        }
        return sb.toString()
    }

    /**
     * Parses a Turbo client TOML document into [ProfileFields].
     * Supports `[section]`, dotted sections `[transport.websocket]`, single & multi-line arrays,
     * basic `"..."` and literal `'...'` strings, booleans, numbers, and `#` comments.
     */
    fun parseToml(toml: String, fallbackName: String = ""): ProfileFields {
        val values = LinkedHashMap<String, Any>()
        var currentSection = ""

        val lines = toml.replace("\r\n", "\n").split('\n')
        var i = 0
        while (i < lines.size) {
            val rawLine = stripComment(lines[i]).trim()
            i++
            if (rawLine.isEmpty()) continue

            if (rawLine.startsWith('[') && rawLine.endsWith(']') && !rawLine.startsWith("[[")) {
                currentSection = rawLine.substring(1, rawLine.length - 1).trim().lowercase()
                continue
            }

            val eqIdx = rawLine.indexOf('=')
            if (eqIdx <= 0) continue

            val key = rawLine.substring(0, eqIdx).trim().removeSurrounding("\"").removeSurrounding("'").lowercase()
            var valText = rawLine.substring(eqIdx + 1).trim()

            // Collect multi-line arrays `[` ... `]`
            if (valText.startsWith('[') && !hasBalancedBrackets(valText)) {
                val sb = StringBuilder(valText)
                while (i < lines.size && !hasBalancedBrackets(sb.toString())) {
                    val next = stripComment(lines[i]).trim()
                    i++
                    if (next.isNotEmpty()) {
                        sb.append(' ').append(next)
                    }
                }
                valText = sb.toString()
            }

            val fullKey = if (currentSection.isEmpty()) key else "$currentSection.$key"
            parseTomlValue(valText)?.let { values[fullKey] = it }
        }

        fun str(key: String, default: String = ""): String =
            (values[key] as? String) ?: default

        fun intVal(key: String, default: Int): Int =
            when (val v = values[key]) {
                is Long -> v.toInt()
                is Double -> v.toInt()
                else -> default
            }

        fun dblVal(key: String, default: Double): Double =
            when (val v = values[key]) {
                is Double -> v
                is Long -> v.toDouble()
                else -> default
            }

        fun boolVal(key: String, default: Boolean): Boolean =
            (values[key] as? Boolean) ?: default

        @Suppress("UNCHECKED_CAST")
        fun strList(key: String): List<String> =
            (values[key] as? List<String>) ?: emptyList()

        val host = str("server.host")
        if (host.isBlank()) {
            throw IllegalArgumentException("TOML configuration is missing [server] host")
        }

        val innerKey = str("camouflage.inner_key")
        val innerEnc = boolVal("obfuscation.inner_encryption", innerKey.isNotEmpty())

        return ProfileFields(
            id = ProfileFields.newId(),
            name = fallbackName.ifBlank { host },
            host = host,
            port = intVal("server.port", 443),
            username = str("authentication.username"),
            password = str("authentication.password"),
            secret = str("camouflage.secret"),
            serverPins = strList("camouflage.server_pins"),
            targetSni = str("camouflage.target_sni", "www.microsoft.com"),
            mode = str("camouflage.mode", "turbo"),
            protocols = strList("transport.protocols").ifEmpty { listOf("tcp") },
            customSni = str("transport.sni"),
            dualStack = boolVal("transport.dual_stack", false),
            parallelConnections = intVal("transport.parallel_connections", 1).coerceIn(1, 4),
            tcpNodelay = boolVal("transport.tcp_nodelay", true),
            insecure = boolVal("transport.insecure", false),
            portHoppingIntervalS = intVal("transport.port_hopping_interval_s", 0).coerceAtLeast(0),
            wsPath = str("transport.websocket.path", "/ws"),
            wsHost = str("transport.websocket.host"),
            wsCdn = boolVal("transport.websocket.cdn", false),
            grpcPath = str("transport.grpc.path", "/mirage.MirageTunnel/Stream"),
            grpcAuthority = str("transport.grpc.authority"),
            grpcCdn = boolVal("transport.grpc.cdn", false),
            jlsPassword = str("camouflage.jls_password"),
            jlsIv = str("camouflage.jls_iv"),
            innerEncryption = innerEnc,
            innerKey = innerKey,
            mtu = intVal("connection.mtu", 1280).coerceIn(1280, 65535),
            maxLifetimeS = intVal("connection.max_lifetime_s", 300).coerceAtLeast(0),
            muxMode = str("connection.mux_mode", "round_robin"),
            obfuscationEnabled = boolVal("obfuscation.enabled", true),
            tlsRecordPadding = boolVal("obfuscation.tls_record_padding", false),
            paddingMin = intVal("obfuscation.padding_min", 40).coerceAtLeast(0),
            paddingMax = intVal("obfuscation.padding_max", 1200).coerceAtLeast(0),
            paddingProbability = dblVal("obfuscation.padding_probability", 0.15).coerceIn(0.0, 1.0),
            jitterMinMs = intVal("obfuscation.jitter_min_ms", 0).coerceAtLeast(0),
            jitterMaxMs = intVal("obfuscation.jitter_max_ms", 0).coerceAtLeast(0),
            routes = strList("network.routes"),
            excludedRoutes = strList("network.excluded_routes"),
            dnsServers = strList("network.dns_servers"),
            logLevel = str("log.level", "info"),
        )
    }

    private fun parseHostPort(hostPort: String): Pair<String, Int> {
        val s = hostPort.trim()
        if (s.startsWith('[')) {
            val close = s.indexOf(']')
            if (close < 0) throw IllegalArgumentException("Malformed IPv6 host in link")
            val host = s.substring(1, close)
            val rest = s.substring(close + 1)
            val port = if (rest.startsWith(':')) {
                rest.substring(1).toIntOrNull() ?: throw IllegalArgumentException("Invalid port in link")
            } else {
                443
            }
            return host to port
        }
        val colon = s.lastIndexOf(':')
        return if (colon > 0) {
            val host = s.substring(0, colon)
            val port = s.substring(colon + 1).toIntOrNull()
                ?: throw IllegalArgumentException("Invalid port in link")
            host to port
        } else {
            s to 443
        }
    }

    private fun parseQuery(query: String): Map<String, List<String>> {
        if (query.isBlank()) return emptyMap()
        val out = LinkedHashMap<String, MutableList<String>>()
        for (pair in query.split('&')) {
            if (pair.isBlank()) continue
            val eq = pair.indexOf('=')
            val key = if (eq >= 0) pctDecode(pair.substring(0, eq)).lowercase() else pctDecode(pair).lowercase()
            val value = if (eq >= 0) pctDecode(pair.substring(eq + 1)) else ""
            out.getOrPut(key) { mutableListOf() }.add(value)
        }
        return out
    }

    private fun pctDecode(s: String): String = try {
        URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")
    } catch (_: Exception) {
        s
    }

    private fun pctEncode(s: String): String =
        URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    private fun stripComment(line: String): String {
        var inDouble = false
        var inSingle = false
        var escaped = false
        for (i in line.indices) {
            val ch = line[i]
            when {
                escaped -> escaped = false
                inDouble && ch == '\\' -> escaped = true
                inDouble && ch == '"' -> inDouble = false
                inSingle && ch == '\'' -> inSingle = false
                !inDouble && !inSingle && ch == '"' -> inDouble = true
                !inDouble && !inSingle && ch == '\'' -> inSingle = true
                !inDouble && !inSingle && ch == '#' -> return line.substring(0, i)
            }
        }
        return line
    }

    private fun hasBalancedBrackets(s: String): Boolean {
        var depth = 0
        var inDouble = false
        var inSingle = false
        var escaped = false
        for (ch in s) {
            when {
                escaped -> escaped = false
                inDouble && ch == '\\' -> escaped = true
                inDouble && ch == '"' -> inDouble = false
                inSingle && ch == '\'' -> inSingle = false
                !inDouble && !inSingle && ch == '"' -> inDouble = true
                !inDouble && !inSingle && ch == '\'' -> inSingle = true
                !inDouble && !inSingle && ch == '[' -> depth++
                !inDouble && !inSingle && ch == ']' -> depth--
            }
        }
        return depth <= 0
    }

    private fun parseTomlValue(raw: String): Any? {
        val s = raw.trim()
        if (s.isEmpty()) return null
        if (s == "true") return true
        if (s == "false") return false
        if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
            return unescapeTomlBasic(s.substring(1, s.length - 1))
        }
        if (s.startsWith('\'') && s.endsWith('\'') && s.length >= 2) {
            return s.substring(1, s.length - 1)
        }
        if (s.startsWith('[') && s.endsWith(']')) {
            return parseTomlStringArray(s.substring(1, s.length - 1))
        }
        s.replace("_", "").toLongOrNull()?.let { return it }
        s.replace("_", "").toDoubleOrNull()?.let { return it }
        return null
    }

    private fun parseTomlStringArray(inner: String): List<String> {
        val items = mutableListOf<String>()
        val cur = StringBuilder()
        var inDouble = false
        var inSingle = false
        var escaped = false
        fun flush() {
            val token = cur.toString().trim()
            cur.setLength(0)
            if (token.isEmpty()) return
            val parsed = parseTomlValue(token)
            if (parsed is String) items += parsed
        }
        for (ch in inner) {
            when {
                escaped -> {
                    cur.append(ch)
                    escaped = false
                }
                inDouble && ch == '\\' -> {
                    cur.append(ch)
                    escaped = true
                }
                inDouble && ch == '"' -> {
                    cur.append(ch)
                    inDouble = false
                }
                inSingle && ch == '\'' -> {
                    cur.append(ch)
                    inSingle = false
                }
                !inDouble && !inSingle && ch == '"' -> {
                    cur.append(ch)
                    inDouble = true
                }
                !inDouble && !inSingle && ch == '\'' -> {
                    cur.append(ch)
                    inSingle = true
                }
                !inDouble && !inSingle && ch == ',' -> flush()
                else -> cur.append(ch)
            }
        }
        flush()
        return items
    }

    private fun unescapeTomlBasic(s: String): String {
        val out = StringBuilder(s.length)
        var i = 0
        while (i < s.length) {
            val ch = s[i++]
            if (ch == '\\' && i < s.length) {
                when (val esc = s[i++]) {
                    '"' -> out.append('"')
                    '\\' -> out.append('\\')
                    'b' -> out.append('\b')
                    'f' -> out.append('\u000C')
                    'n' -> out.append('\n')
                    'r' -> out.append('\r')
                    't' -> out.append('\t')
                    'u' -> if (i + 4 <= s.length) {
                        s.substring(i, i + 4).toIntOrNull(16)?.let { out.append(it.toChar()) }
                        i += 4
                    }
                    else -> out.append(esc)
                }
            } else {
                out.append(ch)
            }
        }
        return out.toString()
    }
}

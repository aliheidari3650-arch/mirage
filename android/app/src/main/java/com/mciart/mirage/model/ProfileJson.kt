package com.mciart.mirage.model

/**
 * Dependency-free JSON encode/decode for [ProfileFields] and [ProfileCollection]
 * so the encrypted-at-rest format is 100% JVM unit-testable without `org.json`.
 * Supports strings, booleans, numbers, string lists, and nested objects/arrays.
 *
 * Security: blobs carry secrets and exist only in memory or AES-GCM ciphertext.
 */
object ProfileJson {

    fun encode(p: ProfileFields): String {
        val out = StringBuilder()
        appendProfile(out, p)
        return out.toString()
    }

    fun decode(json: String): ProfileFields {
        val parser = Parser(json)
        val map = parser.parseObject()
        parser.expectEnd()
        return mapToProfile(map)
    }

    fun encodeCollection(col: ProfileCollection): String {
        val out = StringBuilder()
        out.append("{\"version\":2,\"activeId\":")
        out.append(quote(col.activeId))
        out.append(",\"profiles\":[")
        col.profiles.forEachIndexed { idx, p ->
            if (idx > 0) out.append(',')
            appendProfile(out, p)
        }
        out.append("]}")
        return out.toString()
    }

    /**
     * Decodes either the v2 multi-profile [ProfileCollection] or transparently
     * upgrades a legacy v1 single-[ProfileFields] JSON object.
     */
    fun decodeCollection(json: String): ProfileCollection {
        val parser = Parser(json)
        val map = parser.parseObject()
        parser.expectEnd()
        val rawProfiles = map["profiles"] as? List<*>
        if (rawProfiles != null) {
            val profiles = rawProfiles.mapNotNull { entry ->
                @Suppress("UNCHECKED_CAST")
                (entry as? Map<String, Any?>)?.let { mapToProfile(it) }
            }
            val activeId = (map["activeId"] as? String)
                ?.takeIf { id -> profiles.any { it.id == id } }
                ?: profiles.firstOrNull()?.id
                ?: ProfileFields.DEFAULT_ID
            return ProfileCollection(activeId = activeId, profiles = profiles)
        }
        // Legacy v1 single-profile blob
        val legacy = mapToProfile(map)
        return ProfileCollection(activeId = legacy.id, profiles = listOf(legacy))
    }

    private fun appendProfile(out: StringBuilder, p: ProfileFields) {
        out.append('{')
        var first = true
        fun key(k: String) {
            if (!first) out.append(',')
            first = false
            out.append('"').append(k).append("\":")
        }
        fun str(k: String, v: String) {
            key(k); out.append(quote(v))
        }
        fun num(k: String, v: Number) {
            key(k); out.append(v)
        }
        fun bool(k: String, v: Boolean) {
            key(k); out.append(if (v) "true" else "false")
        }
        fun list(k: String, values: List<String>) {
            key(k)
            out.append('[')
            out.append(values.joinToString(",") { quote(it) })
            out.append(']')
        }

        str("id", p.id)
        str("name", p.name)
        str("host", p.host)
        num("port", p.port)
        str("username", p.username)
        str("password", p.password)
        str("secret", p.secret)
        list("serverPins", p.serverPins)
        str("targetSni", p.targetSni)
        str("mode", p.mode)
        list("protocols", p.protocols)
        list("allowedApps", p.allowedApps)
        list("disallowedApps", p.disallowedApps)
        str("customSni", p.customSni)
        bool("dualStack", p.dualStack)
        num("parallelConnections", p.parallelConnections)
        bool("tcpNodelay", p.tcpNodelay)
        bool("insecure", p.insecure)
        num("portHoppingIntervalS", p.portHoppingIntervalS)
        str("wsPath", p.wsPath)
        str("wsHost", p.wsHost)
        bool("wsCdn", p.wsCdn)
        str("grpcPath", p.grpcPath)
        str("grpcAuthority", p.grpcAuthority)
        bool("grpcCdn", p.grpcCdn)
        str("jlsPassword", p.jlsPassword)
        str("jlsIv", p.jlsIv)
        bool("innerEncryption", p.innerEncryption)
        str("innerKey", p.innerKey)
        num("mtu", p.mtu)
        num("maxLifetimeS", p.maxLifetimeS)
        str("muxMode", p.muxMode)
        bool("obfuscationEnabled", p.obfuscationEnabled)
        bool("tlsRecordPadding", p.tlsRecordPadding)
        num("paddingMin", p.paddingMin)
        num("paddingMax", p.paddingMax)
        num("paddingProbability", p.paddingProbability)
        num("jitterMinMs", p.jitterMinMs)
        num("jitterMaxMs", p.jitterMaxMs)
        list("routes", p.routes)
        list("excludedRoutes", p.excludedRoutes)
        list("dnsServers", p.dnsServers)
        str("logLevel", p.logLevel)
        out.append('}')
    }

    private fun mapToProfile(map: Map<String, Any?>): ProfileFields {
        fun string(key: String, default: String = ""): String =
            (map[key] as? String) ?: default

        fun intVal(key: String, default: Int): Int =
            (map[key] as? Number)?.toInt() ?: default

        fun doubleVal(key: String, default: Double): Double =
            (map[key] as? Number)?.toDouble() ?: default

        fun boolVal(key: String, default: Boolean): Boolean =
            (map[key] as? Boolean) ?: default

        fun stringList(key: String): List<String> =
            (map[key] as? List<*>)?.mapNotNull { it as? String } ?: emptyList()

        return ProfileFields(
            id = string("id", ProfileFields.DEFAULT_ID).ifBlank { ProfileFields.DEFAULT_ID },
            name = string("name"),
            host = string("host"),
            port = intVal("port", 443),
            username = string("username"),
            password = string("password"),
            secret = string("secret"),
            serverPins = stringList("serverPins"),
            targetSni = string("targetSni", "www.microsoft.com"),
            mode = string("mode", "mirage"),
            protocols = stringList("protocols").ifEmpty { listOf("tcp") },
            allowedApps = stringList("allowedApps"),
            disallowedApps = stringList("disallowedApps"),
            customSni = string("customSni"),
            dualStack = boolVal("dualStack", false),
            parallelConnections = intVal("parallelConnections", 1),
            tcpNodelay = boolVal("tcpNodelay", true),
            insecure = boolVal("insecure", false),
            portHoppingIntervalS = intVal("portHoppingIntervalS", 0),
            wsPath = string("wsPath", "/ws"),
            wsHost = string("wsHost"),
            wsCdn = boolVal("wsCdn", false),
            grpcPath = string("grpcPath", "/mirage.MirageTunnel/Stream"),
            grpcAuthority = string("grpcAuthority"),
            grpcCdn = boolVal("grpcCdn", false),
            jlsPassword = string("jlsPassword"),
            jlsIv = string("jlsIv"),
            innerEncryption = boolVal("innerEncryption", false),
            innerKey = string("innerKey"),
            mtu = intVal("mtu", 1280),
            maxLifetimeS = intVal("maxLifetimeS", 300),
            muxMode = string("muxMode", "round_robin"),
            obfuscationEnabled = boolVal("obfuscationEnabled", true),
            tlsRecordPadding = boolVal("tlsRecordPadding", false),
            paddingMin = intVal("paddingMin", 40),
            paddingMax = intVal("paddingMax", 1200),
            paddingProbability = doubleVal("paddingProbability", 0.15),
            jitterMinMs = intVal("jitterMinMs", 0),
            jitterMaxMs = intVal("jitterMaxMs", 0),
            routes = stringList("routes"),
            excludedRoutes = stringList("excludedRoutes"),
            dnsServers = stringList("dnsServers"),
            logLevel = string("logLevel", "info"),
        )
    }

    private fun quote(value: String): String {
        val out = StringBuilder(value.length + 2)
        out.append('"')
        for (ch in value) {
            when (ch) {
                '"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '\b' -> out.append("\\b")
                '\u000C' -> out.append("\\f")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                else -> {
                    if (ch.code < 0x20) out.append(String.format("\\u%04x", ch.code))
                    else out.append(ch)
                }
            }
        }
        out.append('"')
        return out.toString()
    }

    /** Strict little JSON parser supporting objects, arrays, strings, numbers, booleans, and null. */
    private class Parser(private val text: String) {
        private var pos = 0

        private fun fail(): Nothing = throw IllegalArgumentException("malformed profile JSON")

        private fun skipWs() {
            while (pos < text.length && text[pos].isWhitespace()) pos++
        }

        private fun peek(): Char {
            skipWs()
            if (pos >= text.length) fail()
            return text[pos]
        }

        private fun expect(ch: Char) {
            if (peek() != ch) fail()
            pos++
        }

        fun expectEnd() {
            skipWs()
            if (pos != text.length) fail()
        }

        fun parseObject(): Map<String, Any?> {
            expect('{')
            val map = LinkedHashMap<String, Any?>()
            if (peek() == '}') {
                pos++
                return map
            }
            while (true) {
                val key = parseString()
                expect(':')
                map[key] = parseValue()
                when (peek()) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return map
                    }
                    else -> fail()
                }
            }
        }

        private fun parseValue(): Any? = when (peek()) {
            '"' -> parseString()
            '[' -> parseArray()
            '{' -> parseObject()
            't' -> parseLiteral("true", true)
            'f' -> parseLiteral("false", false)
            'n' -> parseLiteral("null", null)
            else -> parseNumber()
        }

        private fun <T> parseLiteral(expected: String, value: T): T {
            skipWs()
            if (!text.startsWith(expected, pos)) fail()
            pos += expected.length
            return value
        }

        private fun parseArray(): List<Any?> {
            expect('[')
            val list = mutableListOf<Any?>()
            if (peek() == ']') {
                pos++
                return list
            }
            while (true) {
                list += parseValue()
                when (peek()) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return list
                    }
                    else -> fail()
                }
            }
        }

        private fun parseNumber(): Number {
            skipWs()
            val start = pos
            if (pos < text.length && text[pos] == '-') pos++
            while (pos < text.length && (text[pos].isDigit() || text[pos] in ".eE+-")) pos++
            if (start == pos) fail()
            return text.substring(start, pos).toDoubleOrNull() ?: fail()
        }

        private fun parseString(): String {
            expect('"')
            val out = StringBuilder()
            while (true) {
                if (pos >= text.length) fail()
                val ch = text[pos++]
                when (ch) {
                    '"' -> return out.toString()
                    '\\' -> {
                        if (pos >= text.length) fail()
                        when (text[pos++]) {
                            '"' -> out.append('"')
                            '\\' -> out.append('\\')
                            '/' -> out.append('/')
                            'b' -> out.append('\b')
                            'f' -> out.append('\u000C')
                            'n' -> out.append('\n')
                            'r' -> out.append('\r')
                            't' -> out.append('\t')
                            'u' -> {
                                if (pos + 4 > text.length) fail()
                                val hex = text.substring(pos, pos + 4)
                                pos += 4
                                out.append(hex.toIntOrNull(16)?.toChar() ?: fail())
                            }
                            else -> fail()
                        }
                    }
                    else -> out.append(ch)
                }
            }
        }
    }
}

package com.mciart.mirage.model

/**
 * Minimal JSON encode/decode for [ProfileFields] (flat object: strings, one
 * int, string lists). Hand-rolled so the encrypted-at-rest format has no
 * dependency and is unit-testable on the JVM (Android's `org.json` is not
 * available in local unit tests). The blob fed to [SecretCrypto] contains
 * secrets: it exists only in memory / AES-GCM ciphertext, never logged.
 */
object ProfileJson {

    fun encode(p: ProfileFields): String {
        val out = StringBuilder()
        out.append('{')
        fun str(key: String, value: String, first: Boolean) {
            if (!first) out.append(',')
            out.append('"').append(key).append("\":").append(quote(value))
        }
        fun list(key: String, values: List<String>) {
            out.append(",\"").append(key).append("\":[")
            out.append(values.joinToString(",") { quote(it) })
            out.append(']')
        }
        str("name", p.name, true)
        str("host", p.host, false)
        out.append(",\"port\":").append(p.port)
        str("username", p.username, false)
        str("password", p.password, false)
        str("secret", p.secret, false)
        list("serverPins", p.serverPins)
        str("targetSni", p.targetSni, false)
        str("mode", p.mode, false)
        list("protocols", p.protocols)
        list("allowedApps", p.allowedApps)
        list("disallowedApps", p.disallowedApps)
        out.append('}')
        return out.toString()
    }

    fun decode(json: String): ProfileFields {
        val parser = Parser(json)
        val map = parser.parseObject()
        parser.expectEnd()
        fun string(key: String, default: String = ""): String =
            (map[key] as? String) ?: default

        @Suppress("UNCHECKED_CAST")
        fun stringList(key: String): List<String> =
            (map[key] as? List<String>) ?: emptyList()

        return ProfileFields(
            name = string("name"),
            host = string("host"),
            port = (map["port"] as? Number)?.toInt() ?: 443,
            username = string("username"),
            password = string("password"),
            secret = string("secret"),
            serverPins = stringList("serverPins"),
            targetSni = string("targetSni", "www.microsoft.com"),
            mode = string("mode", "mirage"),
            protocols = stringList("protocols").ifEmpty { listOf("tcp") },
            allowedApps = stringList("allowedApps"),
            disallowedApps = stringList("disallowedApps"),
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
                '' -> out.append("\\f")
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

    /** Strict little parser for the flat schema above. Throws on malformed input. */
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

        fun parseObject(): Map<String, Any> {
            expect('{')
            val map = LinkedHashMap<String, Any>()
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

        private fun parseValue(): Any = when (peek()) {
            '"' -> parseString()
            '[' -> parseArray()
            else -> parseNumber()
        }

        private fun parseArray(): List<String> {
            expect('[')
            val list = mutableListOf<String>()
            if (peek() == ']') {
                pos++
                return list
            }
            while (true) {
                list += parseString()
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
            while (pos < text.length && (text[pos].isDigit() || text[pos] == '.')) pos++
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
                            'f' -> out.append('')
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

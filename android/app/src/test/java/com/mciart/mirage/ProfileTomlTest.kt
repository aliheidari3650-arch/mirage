package com.mciart.mirage

import com.mciart.mirage.model.AesGcm
import com.mciart.mirage.model.ProfileFields
import com.mciart.mirage.model.ProfileJson
import com.mciart.mirage.model.StrongBoxFallback
import com.mciart.mirage.model.toToml
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TOML generation snapshots (design §11 stage 7B) and the encrypted-store
 * primitives. The TOML snapshot is the exact string `nativeCreate`
 * consumes; Rust `ClientConfig::validate` remains the authority.
 */
class ProfileTomlTest {

    private val sample = ProfileFields(
        name = "Home",
        host = "vpn.example.com",
        port = 8443,
        username = "alice",
        password = "correct horse battery staple",
        secret = "s".repeat(64),
        serverPins = listOf(
            "sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=",
            "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ),
        targetSni = "www.microsoft.com",
    )

    @Test
    fun `toml snapshot for the minimal screen fields`() {
        val expected = """
            [server]
            host = "vpn.example.com"
            port = 8443

            [authentication]
            username = "alice"
            password = "correct horse battery staple"

            [transport]
            protocols = ["tcp"]

            [camouflage]
            mode = "mirage"
            target_sni = "www.microsoft.com"
            secret = "${"s".repeat(64)}"
            server_pins = ["sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA=", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]

            [log]
            level = "info"

        """.trimIndent()
        assertEquals(expected, sample.toToml())
    }

    @Test
    fun `toml escapes quotes backslashes and control characters`() {
        val p = sample.copy(password = "p\"a\\ss\nword\ttab")
        val toml = p.toToml()
        assertTrue(toml.contains("password = \"p\\\"a\\\\ss\\nword\\ttab\\u0001\""))
        // Raw control characters must never appear inside the TOML text.
        assertFalse(toml.contains("\nword"))
    }

    @Test
    fun `resolved host becomes IP literal plus explicit sni (item 6)`() {
        val toml = sample.copy(host = "vpn.example.com").toToml(resolvedHost = "203.0.113.7")
        assertTrue(toml.contains("host = \"203.0.113.7\""))
        assertTrue(toml.contains("sni = \"vpn.example.com\""))
        // IPv6 literals are bracketed per ServerEndpoint rules.
        val toml6 = sample.copy(host = "vpn.example.com").toToml(resolvedHost = "2001:db8::5")
        assertTrue(toml6.contains("host = \"[2001:db8::5]\""))
        // An IP-literal profile host is never rewritten.
        val literal = sample.copy(host = "192.0.2.9").toToml(resolvedHost = "203.0.113.7")
        assertTrue(literal.contains("host = \"192.0.2.9\""))
        assertFalse(literal.contains("\nsni ="))
    }

    @Test
    fun `ip literal detection does not misclassify host port pairs`() {
        assertTrue(com.mciart.mirage.model.isIpLiteral("192.0.2.1"))
        assertTrue(com.mciart.mirage.model.isIpLiteral("::1"))
        assertTrue(com.mciart.mirage.model.isIpLiteral("[2001:db8::1]"))
        assertTrue(com.mciart.mirage.model.isIpLiteral("2001:db8::1"))
        assertTrue(com.mciart.mirage.model.isIpLiteral("::ffff:192.0.2.1"))
        assertFalse(com.mciart.mirage.model.isIpLiteral("dead.beef.cafe:443"))
        assertFalse(com.mciart.mirage.model.isIpLiteral("vpn.example.com"))
        assertFalse(com.mciart.mirage.model.isIpLiteral("999.1.1.1"))
    }

    @Test
    fun `profile toString redacts secrets`() {
        val rendered = sample.toString()
        assertFalse(rendered.contains(sample.password))
        assertFalse(rendered.contains(sample.secret))
        assertTrue(rendered.contains("password=<redacted>"))
        assertTrue(rendered.contains("secret=<redacted>"))
    }

    @Test
    fun `empty secret and pins are omitted from toml`() {
        val p = sample.copy(secret = "", serverPins = emptyList())
        val toml = p.toToml()
        assertFalse(toml.contains("secret ="))
        assertFalse(toml.contains("server_pins"))
        assertTrue(toml.contains("mode = \"mirage\""))
    }

    @Test
    fun `fast-fail mirrors the rust rules`() {
        assertEquals(null, sample.fastFailError())
        assertEquals("Server host is required", sample.copy(host = "").fastFailError())
        assertEquals("Port must be between 1 and 65535", sample.copy(port = 0).fastFailError())
        assertEquals("Username is required", sample.copy(username = "").fastFailError())
        assertEquals("Camouflage secret is required", sample.copy(secret = "").fastFailError())
        assertEquals(
            "Camouflage secret must be at least 32 bytes",
            sample.copy(secret = "short").fastFailError()
        )
        assertEquals(
            "At least one server pin is required",
            sample.copy(serverPins = emptyList()).fastFailError()
        )
        assertEquals(
            "A server pin has an invalid format",
            sample.copy(serverPins = listOf("sha256/not-base64!!")).fastFailError()
        )
        val err = sample.copy(serverPins = listOf("hunter2-secret")).fastFailError()
        assertTrue(err != null && !err.contains("hunter2"))
    }

    @Test
    fun `pin validation mirrors parse_pin`() {
        assertTrue(ProfileFields.isValidPin("sha256/XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA="))
        assertFalse(ProfileFields.isValidPin("XmvsYiZOv+w4BAaoyjjjrldVOdWlJwiO5LW5JbKvXGA="))
        assertFalse(ProfileFields.isValidPin("sha256/short"))
        assertFalse(ProfileFields.isValidPin("sha256/*******************************************"))
        assertFalse(ProfileFields.isValidPin(""))
    }

    @Test
    fun `profile json round trips including escapes and lists`() {
        val p = sample.copy(
            name = "Ho\"me\\",
            password = "pä55\nword",
            protocols = listOf("tcp", "udp"),
            allowedApps = listOf("com.example.a"),
            disallowedApps = listOf("com.example.bank"),
        )
        assertEquals(p, ProfileJson.decode(ProfileJson.encode(p)))
    }

    @Test
    fun `strongbox fallback retries with a fresh non-strongbox spec`() {
        fun fakeKey(): SecretKey =
            KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()

        // StrongBox attempt fails -> fallback must be invoked with false.
        val attempts = mutableListOf<Boolean>()
        val key = StrongBoxFallback.generate(sdkInt = 34) { strongBox ->
            attempts += strongBox
            if (strongBox) throw SecurityException("StrongBox unavailable")
            fakeKey()
        }
        assertEquals(listOf(true, false), attempts)
        assertEquals("AES", key.algorithm)

        // Pre-StrongBox SDK: never attempts StrongBox.
        val attemptsOld = mutableListOf<Boolean>()
        StrongBoxFallback.generate(sdkInt = 27) { strongBox ->
            attemptsOld += strongBox
            fakeKey()
        }
        assertEquals(listOf(false), attemptsOld)

        // Non-StrongBox failure propagates (no silent third attempt).
        var propagated = false
        try {
            StrongBoxFallback.generate(sdkInt = 34) { throw SecurityException("nope") }
        } catch (e: SecurityException) {
            propagated = true
        }
        assertTrue(propagated)
    }

    @Test
    fun `aes gcm round trips and uses a fresh iv per encryption`() {
        fun newKey(): SecretKey =
            KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

        val key = newKey()
        val plain = "profile-json-with-secrets".toByteArray(Charsets.UTF_8)
        val a = AesGcm.encrypt(key, plain)
        val b = AesGcm.encrypt(key, plain)
        assertNotEquals(a.toList(), b.toList()) // random IV prepended
        assertEquals("profile-json-with-secrets", String(AesGcm.decrypt(key, a), Charsets.UTF_8))
        assertEquals("profile-json-with-secrets", String(AesGcm.decrypt(key, b), Charsets.UTF_8))
        // Ciphertext must not contain the plaintext.
        assertFalse(String(a, Charsets.ISO_8859_1).contains("profile-json-with-secrets"))
        // Wrong key must fail (GCM tag), never return garbage plaintext.
        var failed = false
        try {
            AesGcm.decrypt(newKey(), a)
        } catch (e: Exception) {
            failed = true
        }
        assertTrue(failed)
    }
}

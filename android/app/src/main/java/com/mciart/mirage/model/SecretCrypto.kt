package com.mciart.mirage.model

import android.annotation.SuppressLint
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * AES-GCM at-rest encryption for profiles (design §8.6).
 *
 * The profile blob (including password and camouflage secret) is encrypted
 * with AES/GCM/NoPadding under an AndroidKeyStore key
 * (`mirage_profile_key`, no user authentication required so always-on /
 * lockdown restarts after first unlock can decrypt). Ciphertext layout:
 * 12-byte random IV prepended. Plaintext profile JSON is never written to
 * disk and never logged. StrongBox is attempted with graceful fallback to
 * TEE/software (API 28+).
 *
 * The pure [AesGcm] core takes an explicit key so it is unit-testable on the
 * JVM; the Keystore itself needs instrumented tests (deferred to 7D CI).
 */
object AesGcm {
    private const val IV_LEN = 12
    private const val TAG_BITS = 128
    const val TRANSFORMATION = "AES/GCM/NoPadding"

    fun encrypt(key: SecretKey, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        require(iv.size == IV_LEN) { "unexpected IV length" }
        return iv + cipher.doFinal(plaintext)
    }

    fun decrypt(key: SecretKey, blob: ByteArray): ByteArray {
        require(blob.size > IV_LEN) { "ciphertext too short" }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, blob.copyOfRange(0, IV_LEN)))
        return cipher.doFinal(blob, IV_LEN, blob.size - IV_LEN)
    }
}

/**
 * StrongBox attempt/fallback decision (gate S-B3), extracted as a pure
 * seam so the fallback logic is JVM-unit-testable without a Keystore:
 * [tryGenerate] is invoked with `strongBox = true` first when the SDK
 * level allows it, and — on ANY failure — retried with a FRESH spec
 * built with `strongBox = false` (the prod path builds a new
 * `KeyGenParameterSpec.Builder` per attempt; reusing the mutated
 * StrongBox spec was the bug). A failure of the non-StrongBox attempt
 * propagates.
 */
internal object StrongBoxFallback {
    fun generate(sdkInt: Int, tryGenerate: (strongBox: Boolean) -> SecretKey): SecretKey {
        if (sdkInt >= Build.VERSION_CODES.P) {
            try {
                return tryGenerate(true)
            } catch (e: Exception) {
                // Fall through to a fresh non-StrongBox spec below.
            }
        }
        return tryGenerate(false)
    }
}

/** Supplies the Keystore-backed AES key. */
object KeystoreKeyProvider {
    const val ALIAS = "mirage_profile_key"

    // NewApi: setIsStrongBoxBacked (API 28) is only invoked on the
    // strongBox=true path, which StrongBoxFallback guarantees is taken
    // solely when sdkInt >= Build.VERSION_CODES.P (unit-tested).
    @Synchronized
    @SuppressLint("NewApi")
    fun getKey(): SecretKey {
        val keyStore = java.security.KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)
        (keyStore.getEntry(ALIAS, null) as? java.security.KeyStore.SecretKeyEntry)
            ?.let { return it.secretKey }

        return StrongBoxFallback.generate(Build.VERSION.SDK_INT) { strongBox ->
            // Fresh spec per attempt: a failed StrongBox attempt must never
            // leak its setIsStrongBoxBacked(true) into the fallback (S-B3).
            val spec = KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                // No user authentication: always-on restart while locked-after-unlock
                // must be able to decrypt (design §8.6 trade-off, documented there).
                .setUserAuthenticationRequired(false)
            if (strongBox) spec.setIsStrongBoxBacked(true)
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            generator.init(spec.build())
            generator.generateKey()
        }
    }
}

/**
 * Minimal (7B) single-profile store: one encrypted profile in
 * `filesDir/profiles.enc`. The format is ready for the multi-profile 7C
 * store. All methods do file IO — call off the main thread.
 */
class ProfileStore(
    private val file: File,
    private val keyProvider: () -> SecretKey = { KeystoreKeyProvider.getKey() },
) {
    constructor(dir: File) : this(File(dir, "profiles.enc"), { KeystoreKeyProvider.getKey() })

    /**
     * Persists [profile] encrypted. Never logs contents. The write is
     * atomic (temp file + fsync + rename) so a crash mid-write cannot
     * truncate the only copy of the profile (gate note N11).
     */
    fun save(profile: ProfileFields) {
        val json = ProfileJson.encode(profile).toByteArray(Charsets.UTF_8)
        val encrypted = AesGcm.encrypt(keyProvider(), json)
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeBytes(encrypted)
        java.io.RandomAccessFile(tmp, "rw").channel.use { it.force(true) }
        if (!tmp.renameTo(file)) {
            // renameTo can fail across filesystems; fall back to a copy so
            // saving never silently loses the profile, then drop the temp.
            file.writeBytes(encrypted)
            tmp.delete()
        }
    }

    /** Loads the stored profile, or null if none / unreadable. */
    fun load(): ProfileFields? {
        if (!file.exists()) return null
        return try {
            val plain = AesGcm.decrypt(keyProvider(), file.readBytes())
            ProfileJson.decode(String(plain, Charsets.UTF_8))
        } catch (e: Exception) {
            // Corrupt blob / key mismatch: behave as "no profile" rather than
            // crashing; the UI then starts from an empty draft.
            null
        }
    }

    fun delete() {
        if (file.exists()) file.delete()
    }
}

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
 * Multi-profile encrypted store in `filesDir/profiles.enc`.
 *
 * Transparently upgrades legacy v1 single-profile blobs into a [ProfileCollection].
 * All writes are atomic (temp file + fsync + rename). Call off the main thread.
 */
class ProfileStore(
    private val file: File,
    private val keyProvider: () -> SecretKey = { KeystoreKeyProvider.getKey() },
) {
    constructor(dir: File) : this(File(dir, "profiles.enc"), { KeystoreKeyProvider.getKey() })

    /** Atomically persists the full encrypted [ProfileCollection]. Never logs contents. */
    fun saveCollection(collection: ProfileCollection) {
        val json = ProfileJson.encodeCollection(collection).toByteArray(Charsets.UTF_8)
        val encrypted = AesGcm.encrypt(keyProvider(), json)
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeBytes(encrypted)
        java.io.RandomAccessFile(tmp, "rw").channel.use { it.force(true) }
        if (!tmp.renameTo(file)) {
            file.writeBytes(encrypted)
            tmp.delete()
        }
    }

    /** Loads the encrypted multi-profile collection, or an empty collection if absent/unreadable. */
    fun loadCollection(): ProfileCollection {
        if (!file.exists()) return ProfileCollection()
        return try {
            val plain = AesGcm.decrypt(keyProvider(), file.readBytes())
            ProfileJson.decodeCollection(String(plain, Charsets.UTF_8))
        } catch (_: Exception) {
            ProfileCollection()
        }
    }

    /** Inserts or replaces [profile] by `id`, optionally making it active, and persists atomically. */
    fun upsert(profile: ProfileFields, select: Boolean = true): ProfileCollection {
        val existing = loadCollection()
        val idx = existing.profiles.indexOfFirst { it.id == profile.id }
        val updatedList = if (idx >= 0) {
            existing.profiles.toMutableList().apply { set(idx, profile) }
        } else {
            existing.profiles + profile
        }
        val activeId = if (select || existing.profiles.isEmpty()) profile.id else existing.activeId
        val next = ProfileCollection(activeId = activeId, profiles = updatedList)
        saveCollection(next)
        return next
    }

    /** Deletes profile [id] and selects the first remaining profile if needed. */
    fun deleteProfile(id: String): ProfileCollection {
        val existing = loadCollection()
        val remaining = existing.profiles.filterNot { it.id == id }
        val nextActive = if (existing.activeId == id) {
            remaining.firstOrNull()?.id ?: ProfileFields.DEFAULT_ID
        } else {
            existing.activeId
        }
        val next = ProfileCollection(activeId = nextActive, profiles = remaining)
        if (remaining.isEmpty()) {
            delete()
        } else {
            saveCollection(next)
        }
        return next
    }

    /** Marks [id] as the active profile for Connect & Always-On VPN restarts. */
    fun setActive(id: String): ProfileCollection {
        val existing = loadCollection()
        if (existing.profiles.none { it.id == id }) return existing
        val next = existing.copy(activeId = id)
        saveCollection(next)
        return next
    }

    /** Back-compat single-profile upsert & select. */
    fun save(profile: ProfileFields) {
        upsert(profile, select = true)
    }

    /** Loads the active profile, or null if none exist. */
    fun load(): ProfileFields? = loadCollection().activeProfile()

    /** Loads a specific profile by [id], falling back to the active profile. */
    fun loadById(id: String?): ProfileFields? = loadCollection().findById(id)

    fun delete() {
        if (file.exists()) file.delete()
    }
}

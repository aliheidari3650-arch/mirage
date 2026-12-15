package com.mciart.mirage

/**
 * Testable boundary over [MirageNative]. The controller only ever talks to
 * this interface (serialised on its `mirage-native` executor), so JVM unit
 * tests substitute a fake and never load `libmirage_ffi.so`.
 */
interface NativeBridge {
    /** Throws [MirageException] (code 3 config, 4 runtime, …). */
    @Throws(MirageException::class)
    fun create(toml: String): Long

    /** Error text, or null when valid. Throws only on JNI-level failure. */
    @Throws(MirageException::class)
    fun validateConfig(toml: String): String?

    @Throws(MirageException::class)
    fun start(handle: Long, callbacks: MirageCallbacks)

    @Throws(MirageException::class)
    fun stop(handle: Long)

    /** Exactly once per handle, after a terminal status. Throws code 1 on stale handle. */
    @Throws(MirageException::class)
    fun destroy(handle: Long)

    @Throws(MirageException::class)
    fun getStatus(handle: Long): Int

    /** `[sentB, recvB, sentP, recvP, uptimeSec]` */
    @Throws(MirageException::class)
    fun getMetrics(handle: Long): LongArray

    @Throws(MirageException::class)
    fun getActiveProtocol(handle: Long): String

    @Throws(MirageException::class)
    fun setProtectHook(handle: Long, protector: SocketProtector?)

    @Throws(MirageException::class)
    fun fetchPin(
        host: String,
        port: Int,
        sni: String,
        timeoutSec: Int,
        protector: SocketProtector?,
        camouflageTargetSni: String,
        camouflageSecret: String,
    ): String
}

/** Production bridge: thin pass-through to [MirageNative] (loads the .so). */
class RealNativeBridge : NativeBridge {
    override fun create(toml: String): Long = MirageNative.nativeCreate(toml)
    override fun validateConfig(toml: String): String? = MirageNative.nativeValidateConfig(toml)
    override fun start(handle: Long, callbacks: MirageCallbacks) =
        MirageNative.nativeStart(handle, callbacks)
    override fun stop(handle: Long) = MirageNative.nativeStop(handle)
    override fun destroy(handle: Long) = MirageNative.nativeDestroy(handle)
    override fun getStatus(handle: Long): Int = MirageNative.nativeGetStatus(handle)
    override fun getMetrics(handle: Long): LongArray = MirageNative.nativeGetMetrics(handle)
    override fun getActiveProtocol(handle: Long): String = MirageNative.nativeGetActiveProtocol(handle)
    override fun setProtectHook(handle: Long, protector: SocketProtector?) =
        MirageNative.nativeSetProtectHook(handle, protector)
    override fun fetchPin(
        host: String,
        port: Int,
        sni: String,
        timeoutSec: Int,
        protector: SocketProtector?,
        camouflageTargetSni: String,
        camouflageSecret: String,
    ): String = MirageNative.nativeFetchPin(
        host, port, sni, timeoutSec, protector, camouflageTargetSni, camouflageSecret
    )
}

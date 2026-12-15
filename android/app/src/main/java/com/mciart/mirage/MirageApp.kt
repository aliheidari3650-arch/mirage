package com.mciart.mirage

import android.app.Application
import android.util.Log

/**
 * App entry point: owns the process-wide [MirageVpnController] singleton
 * (design §6.3, single process — UI and `VpnService` share it directly, no
 * AIDL/IPC). The native library is loaded lazily by [MirageNative] on first
 * use so merely opening the app before a connect does not require the .so.
 */
class MirageApp : Application() {

    override fun onCreate() {
        super.onCreate()
        val mainPoster: (() -> Unit) -> Unit = { task ->
            android.os.Handler(android.os.Looper.getMainLooper()).post(task)
        }
        controller = MirageVpnController(
            bridge = RealNativeBridge(),
            callbackPoster = mainPoster,
            logSink = { level, message ->
                // Rust lines reach logcat in debug builds only; release
                // builds keep them in the in-app ring buffer. Messages are
                // secret-free by Rust construction (redacted Debug impls).
                if (BuildConfig.DEBUG) {
                    val tag = when (level.uppercase()) {
                        "ERROR" -> Log.ERROR
                        "WARN" -> Log.WARN
                        "DEBUG" -> Log.DEBUG
                        else -> Log.INFO
                    }
                    Log.println(tag, "MirageRust", message)
                }
            }
        )
    }

    companion object {
        @Volatile
        lateinit var controller: MirageVpnController
            private set
    }
}

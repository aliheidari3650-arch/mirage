# Mirage R8/ProGuard keep rules (design §10.5).
#
# The JNI layer resolves native methods by the exported symbol names
# Java_com_mciart_mirage_MirageNative_native*, and Rust calls back into
# Kotlin by exact method name/signature (onStatus, onTunnelConfig, onLog,
# establishTunnel, protect). Renaming or shrinking any of these silently
# breaks the tunnel, so the whole contract surface is kept verbatim.

# JNI entry class: keep the class, its name and every native method.
-keep class com.mciart.mirage.MirageNative { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}

# Callback interfaces Rust invokes by name/signature via JNI.
-keep interface com.mciart.mirage.MirageCallbacks { *; }
-keep interface com.mciart.mirage.SocketProtector { *; }
-dontwarn com.mciart.mirage.MirageCallbacks
-dontwarn com.mciart.mirage.SocketProtector

# Exception constructed from Rust via its (I,String) constructor.
-keep class com.mciart.mirage.MirageException { *; }

# The VpnService callbacks object and the controller's MirageCallbacks
# implementation are reached through the interfaces above; keep their
# overrides from being renamed away from the interface contract.
-keepclassmembers class * implements com.mciart.mirage.MirageCallbacks { *; }
-keepclassmembers class * implements com.mciart.mirage.SocketProtector { *; }

# Enums / sealed state are referenced by Compose; harmless to keep names.
-keepattributes Signature,InnerClasses,EnclosingMethod

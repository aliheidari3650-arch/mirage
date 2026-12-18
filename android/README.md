# Turbo VPN for Android

Kotlin + Jetpack Compose (Material 3) Android client (`com.mciart.mirage`) driving the shared Rust core in `libturbo_ffi.so` through the JNI layer in `turbo-ffi/src/jni.rs`. Single-process `VpnService`, universal multi-ABI APK (`arm64-v8a`, `armeabi-v7a`, `x86_64`), encrypted Android Keystore profile storage, and in-app TOFU server pin fetch.

## Toolchain

| Tool | Version |
|---|---|
| JDK | Temurin 17 |
| Android SDK | `platforms;android-34`, `build-tools;34.0.0`, `compileSdk 34 / targetSdk 34 / minSdk 26` |
| NDK | r26d (`26.3.11579264`) |
| Gradle | Wrapper **8.7** (`gradle/wrapper/`) |
| AGP / Kotlin | AGP 8.5.2, Kotlin 1.9.24, Compose BOM 2024.06.00 |
| `cargo-ndk` | `--platform 26` (`aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`) |

## Build discipline

- `GRADLE_OPTS=-Xmx1g`; `org.gradle.jvmargs` and the Kotlin daemon are capped at 1 GiB in `gradle.properties`.
- Use `./gradlew --max-workers 2 …` and `CARGO_TARGET_DIR=target/android`.
- Forbidden on Android: `--features jemalloc`.

## Rust → jniLibs pipeline

`.so` files are build artifacts (gitignored under `android/app/src/main/jniLibs/**/*.so`), produced with `cargo-ndk`:

```sh
export CARGO_TARGET_DIR=target/android
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o android/app/src/main/jniLibs \
  build -p turbo-ffi --profile android-release --platform 26
rm -f android/app/src/main/jniLibs/*/libtun_rs.so
```

Verify that each ABI exports all 10 `Java_com_mciart_mirage_MirageNative_*` symbols:

```sh
nm -D --defined-only android/app/src/main/jniLibs/arm64-v8a/libturbo_ffi.so | grep Java_
```

## Gradle builds

```sh
cd android
./gradlew --max-workers 2 testDebugUnitTest
./gradlew --max-workers 2 assembleDebug    # APK: app/build/outputs/apk/debug/
./gradlew --max-workers 2 assembleRelease  # R8 + proguard-rules.pro JNI keeps (requires signing credentials)
./gradlew --max-workers 2 lintDebug
./gradlew --stop
```

### Signing (no keys in repo)

Release signing is read only from `ANDROID_KEYSTORE_PATH` / `ANDROID_KEYSTORE_PASSWORD` / `ANDROID_KEY_ALIAS` / `ANDROID_KEY_PASSWORD` or a gitignored `keystore.properties` (template: `keystore.properties.example`). With neither configured, **`assembleRelease` fails fast** (`verifyReleaseSigning`) so a release APK is never signed with the public debug key. In GitHub Actions (`release.yaml`), when keystore secrets are configured a signed release APK is published; otherwise a clearly labeled debug preview APK (`*-android-debug-preview.apk`) is published.

## Owner decisions honoured in 7B

- **Q1** package/applicationId `com.mciart.mirage`.
- **Q2** Compose Material3 (spike record above).
- **Q3** universal APK, all three ABIs.
- **Q4** `excluded_routes` = routes-list only: excluded networks produce
  no Builder ops in v1 (exclusion is expressed by omitting networks from
  the routes list). `Builder.excludeRoute` exists on API 33+; it is
  not used in this skeleton.
- **Q5** Apple-parity DNS fallback (already applied in Rust
  `plan_android_dns`): `1.1.1.1` (+ `8.8.8.8`) v4 / `2606:4700:4700::1111`
  (+ `2001:4860:4860::8888`) v6; Kotlin re-applies the tunnel-twin subset
  only if nothing usable arrives.
- **Q6 NO LEAK (overrides the design's Q6 row).** When the tunnel lacks a
  family, that family's traffic is blocked, never sent outside the VPN.
  Per the official `VpnService.Builder` documentation
  (https://developer.android.com/reference/android/net/VpnService.Builder):
  *"By default, if no address, route or DNS server of a specific family
  (IPv4 or IPv6) is added to this VPN, then all outgoing traffic of that
  family is blocked. If any address, route or DNS server is added, that
  family is allowed"* and `allowFamily` *"allows an address family to be
  unblocked even without adding an address, route or DNS server … Traffic
  of that family will then typically fall-through to the underlying
  network"*. (API levels corrected after gate review: the SDK's
  `api-versions.xml` records `allowFamily` since API 21 and
  `excludeRoute` since API 33.) Robust approach implemented in
  `TunnelBuilder` (unit-tested for v4-only, v6-only,
  v6-primary+v4-secondary): **never** call `allowFamily`, never add an
  address/DNS server of the missing family (carried flags re-checked
  defensively in the pure mapping), and always add the missing family's
  default route (`::/0` or `0.0.0.0/0`) as a blackhole route into the
  TUN, where the Rust reader drops it (7A `packet_family_allowed`) —
  one uniform behaviour that does not rely solely on OEMs honouring the
  documented default-block. Device verification is in
  `DEVICE_CHECKLIST.md`.
- **Q7** no direct boot (`directBootAware` false): always-on starts after
  first unlock (credential-encrypted storage/Keystore unavailable before).
- **Q8** split tunnelling pending: `ProfileFields.allowedApps` /
  `disallowedApps` and `TunnelBuilder` ops are ready; no UI yet.
- **Q9** signing-ready as above (never shipped).

## Layout

```
android/
  settings.gradle.kts  build.gradle.kts  gradle.properties  gradle/wrapper/
  app/
    build.gradle.kts            # SDK 34/26, universal APK, signing env, R8
    proguard-rules.pro          # JNI keep rules (MirageNative + callbacks)
    keystore.properties.example
    src/main/
      AndroidManifest.xml       # VpnService + FGS specialUse + mirage:// link
      java/com/mciart/mirage/
        MirageApp.kt            # Application: controller singleton
        MirageNative.kt         # JNI contract, MirageException, callback ifaces
        NativeBridge.kt         # testable boundary over MirageNative
        MirageVpnController.kt  # state machine, backoff, stop order, log ring
        MirageVpnService.kt     # establish latch, protect leaf, FGS, network cb
        TunnelBuilder.kt        # pure BuilderOp mapping + Builder adapter
        model/Profile.kt        # fields ⇄ TOML (pure, snapshot-tested)
        model/ProfileJson.kt    # encrypted-blob JSON (pure, tested)
        model/SecretCrypto.kt   # AES-GCM + AndroidKeyStore provider + store
        ui/MainActivity.kt      # minimal Compose screen (no full editor; unfinished)
      jniLibs/<abi>/libmirage_ffi.so   # cargo-ndk output, gitignored
    src/test/...                # TunnelBuilder, controller, TOML, crypto
  DEVICE_CHECKLIST.md           # G-B on-device checks (no emulator here)
```

Instrumented tests are deferred (no emulator within host RAM rules,
design §11 stage 7B): `DEVICE_CHECKLIST.md` would need a physical device. No CI emulator job exists.

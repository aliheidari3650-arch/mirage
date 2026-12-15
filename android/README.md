# Mirage for Android (dropped, unfinished skeleton)

> **STATUS: DROPPED.** The owner dropped the Android app. `android/` is an
> unfinished, **unshipped and unsupported** stage 7B skeleton kept in the tree
> for reference only. There is no CI job, no release artifact and no planned
> follow-up stage (the UI editor and instrumented/emulator tests were never
> built). Do not treat anything below as a roadmap or a product promise.

Historical stage 7B notes follow.

Kotlin app (`com.mciart.mirage`, owner decision Q1) driving the shared Rust
core in `libmirage_ffi.so` through the hand-written JNI layer in
`mirage-ffi/src/jni.rs` (stage 7A). One `VpnService`, single process,
Compose Material3 UI (owner Q2). Universal APK build configuration (never published; owner Q3/Q9); no keys in this repo.

The original design document was a scratch file and is not part of this repository.

## Exact toolchain versions (this host)

| Tool | Version | Location / source |
|---|---|---|
| JDK | Temurin 17.0.21.1+2 (`openjdk 17.0.21.1`) | `/opt/jdk-17` (Adoptium API) |
| Android SDK | cmdline-tools `11076708_latest`; `platforms;android-34` (Pkg.Revision 3), `build-tools;34.0.0`, `platform-tools` 37.0.3 (adb 1.0.41) | `/opt/android-sdk` |
| NDK | r26d, Pkg.Revision `26.3.11579264` (reused, not reinstalled into the SDK) | `/opt/android-ndk-r26d` |
| Gradle | wrapper-committed **8.7** (`distributionSha256Sum=544c35d6bd849ae8a5ed0bcea39ba677dc40f49df7d1835561582da2009b961d`), generated with a local Gradle 8.7 distribution | `gradle/wrapper/` |
| AGP | 8.5.2 | root `build.gradle.kts` |
| Kotlin | 1.9.24, Compose BOM 2024.06.00, compose compiler ext 1.5.14 | `app/build.gradle.kts` |
| compileSdk / targetSdk / minSdk | 34 / 34 / 26 | |
| cargo-ndk | 4.1.2, `--platform 26` (`minSdk`) | `~/.cargo/bin/cargo-ndk` |
| Rust | 1.100.1; targets `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android` | |

`local.properties` (gitignored) points the build at this SDK/NDK:

```
sdk.dir=/opt/android-sdk
ndk.dir=/opt/android-ndk-r26d
```

On another host, create `local.properties` with your own `sdk.dir`
(or set `ANDROID_HOME`/`ANDROID_SDK_ROOT` and install
`ndk;26.3.11579264` into the SDK instead of reusing `/opt/android-ndk-r26d`).

## Compose spike record (owner Q2)

**Decision: Jetpack Compose + Material3.** Spike criterion was host
build time/RAM: `testDebugUnitTest` (which compiles the Compose UI) runs
inside the binding caps below (`GRADLE_OPTS=-Xmx1g`, daemon capped,
`--max-workers 2`) on this 8 GB host — measured first full
`compileDebugKotlin`+tests ≈ 1–2 min cold, `assembleDebug` 1m44s,
`assembleRelease` (R8) 2m16s, all with ≥3.3 GiB available RAM and no
swap pressure. If a future host cannot compile Compose under these
caps, fall back to Views — the controller/`TunnelBuilder` core is
UI-toolkit independent.

## Build discipline (binding)

- `GRADLE_OPTS=-Xmx1g`; `org.gradle.jvmargs` and the Kotlin daemon are
  capped at 1 GiB in `gradle.properties`.
- Always `./gradlew --max-workers 2 …`; `cargo` builds use
  `CARGO_BUILD_JOBS=2` and `CARGO_TARGET_DIR=target/android`.
- Never run Gradle and cargo at the same time. Before each Gradle or
  cargo build, check `free -m`: **available must be ≥ 3500 MB** (no swap),
  otherwise wait/abort.
- Stop the daemon when done: `./gradlew --stop`.
- Forbidden on Android: `--features jemalloc`.

## Rust → jniLibs pipeline

`.so` files are build artifacts (gitignored,
`android/app/src/main/jniLibs/**/*.so`), produced with cargo-ndk into a
dedicated target dir so host desktop builds are not clobbered:

```sh
export ANDROID_NDK_HOME=/opt/android-ndk-r26d
export CARGO_TARGET_DIR=target/android CARGO_BUILD_JOBS=2 CMAKE_BUILD_PARALLEL_LEVEL=2
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o android/app/src/main/jniLibs \
  build -p mirage-ffi --profile android-release --platform 26
# (android-release: thin LTO + panic=unwind, workspace Cargo.toml §10.4)
```

Note: cargo-ndk also copies the dependency cdylib `libtun_rs.so` into
each ABI dir. `libmirage_ffi.so` does **not** link against it
(`DT_NEEDED` = libdl/libm/libc only; tun-rs is statically linked), so
delete `jniLibs/*/libtun_rs.so` after copying — the APK must contain
only `lib/<abi>/libmirage_ffi.so`.

Verify (7A gate): each ABI exports the 10
`Java_com_mciart_mirage_MirageNative_*` symbols and no jemalloc symbols:

```sh
nm -D --defined-only android/app/src/main/jniLibs/arm64-v8a/libmirage_ffi.so | grep Java_
```

## Gradle builds

```sh
export JAVA_HOME=/opt/jdk-17 ANDROID_HOME=/opt/android-sdk GRADLE_OPTS=-Xmx1g
free -m                                   # available >= 3500 MB, else wait
cd android
./gradlew --max-workers 2 testDebugUnitTest
./gradlew --max-workers 2 assembleDebug   # APK: app/build/outputs/apk/debug/
./gradlew --max-workers 2 assembleRelease # R8 + proguard-rules.pro JNI keeps
./gradlew --max-workers 2 lintDebug
./gradlew --stop
```

The universal debug/release APK contains
`lib/<abi>/libmirage_ffi.so` for `arm64-v8a`, `armeabi-v7a`, `x86_64`
(no ABI splits, owner Q3).

### Signing (owner Q9: signing-ready, no keys in repo)

Release signing is read only from `ANDROID_KEYSTORE_PATH` /
`ANDROID_KEYSTORE_PASSWORD` / `ANDROID_KEY_ALIAS` / `ANDROID_KEY_PASSWORD`
or a gitignored `keystore.properties` (template:
`keystore.properties.example`). With neither configured,
**`assembleRelease` fails fast** with a clear message
(`verifyReleaseSigning`, design §10.5 / gate S-B1): a release APK is
never signed with the public debug key. Debug builds keep the debug
key. For a local R8 smoke build, create a throwaway keystore and pass
it via the environment variables above. No CI release job exists for Android.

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

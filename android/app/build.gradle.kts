import java.io.FileInputStream
import java.util.Properties

// Mirage Android app module (M7 stage 7B).
//
// Signing (design §10.5, owner Q9: GitHub sideload only, no keys in repo):
// release signing is read ONLY from environment variables
// (ANDROID_KEYSTORE_PATH / ANDROID_KEYSTORE_PASSWORD / ANDROID_KEY_ALIAS /
// ANDROID_KEY_PASSWORD) or a gitignored keystore.properties file. When
// neither is present `assembleRelease` fails fast (verifyReleaseSigning
// below): a release APK is never signed with the public debug key
// (gate S-B1). CI on release events injects the real secrets. No key
// material ever lives in this repository.

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val keystoreProps = Properties().apply {
    val f = rootProject.file("keystore.properties")
    if (f.exists()) {
        FileInputStream(f).use { load(it) }
    }
}

fun signingValue(envName: String, propName: String): String? =
    System.getenv(envName) ?: keystoreProps.getProperty(propName)?.takeIf { it.isNotBlank() }

val releaseStoreFile = signingValue("ANDROID_KEYSTORE_PATH", "storeFile")
val releaseStorePassword = signingValue("ANDROID_KEYSTORE_PASSWORD", "storePassword")
val releaseKeyAlias = signingValue("ANDROID_KEY_ALIAS", "keyAlias")
val releaseKeyPassword = signingValue("ANDROID_KEY_PASSWORD", "keyPassword")
val haveReleaseSigning =
    !releaseStoreFile.isNullOrBlank() && !releaseStorePassword.isNullOrBlank() &&
        !releaseKeyAlias.isNullOrBlank() && !releaseKeyPassword.isNullOrBlank()

android {
    namespace = "com.mciart.mirage"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.mciart.mirage"
        minSdk = 26
        targetSdk = 34
        // Workspace Cargo version is 0.1.0 (root Cargo.toml). CI may inject
        // -PmirageVersionCode=<run_number>.
        versionCode = (project.findProperty("mirageVersionCode") as String?)?.toIntOrNull() ?: 1
        versionName = "0.1.0"

        // Owner Q3: universal APK for GitHub sideload. All three ABIs are
        // built by cargo-ndk into src/main/jniLibs (gitignored .so files);
        // no ABI splits, so one APK carries every lib/<abi>/libmirage_ffi.so.
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables {
            useSupportLibrary = true
        }
    }

    signingConfigs {
        create("release") {
            if (haveReleaseSigning) {
                storeFile = file(releaseStoreFile!!)
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            // R8 keep rules for the JNI surface live in proguard-rules.pro.
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // Design §10.5 (gate S-B1): a release build with no signing
            // config FAILS (verifyReleaseSigning below) — it must never
            // silently produce a release-looking APK signed with the
            // public debug key. Debug builds keep the debug key.
            if (haveReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }
    // Compose Material3 (owner Q2). Kotlin 1.9.24 compiler extension pairing.
    composeOptions {
        kotlinCompilerExtensionVersion = "1.5.14"
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }

    lint {
        // Keep the first 7B lint pass focused on errors; warnings are triaged
        // in 7C/7D. Fatal errors still fail the lint task.
        abortOnError = true
    }
}

// Gate S-B1 (§10.5): assembleRelease must fail with a clear message when
// no release signing is configured — never fall back to the debug key.
// Debug builds/tests do not depend on this task and keep the debug key.
val verifyReleaseSigning by tasks.registering {
    group = "verification"
    description = "Fails assembleRelease when no release signing is configured."
    doLast {
        if (!haveReleaseSigning) {
            throw GradleException(
                "Release signing is not configured: set ANDROID_KEYSTORE_PATH, " +
                    "ANDROID_KEYSTORE_PASSWORD, ANDROID_KEY_ALIAS and ANDROID_KEY_PASSWORD, " +
                    "or create android/keystore.properties (see keystore.properties.example). " +
                    "Refusing to produce a release APK signed with the debug key (§10.5)."
            )
        }
    }
}
tasks.configureEach {
    if (name == "assembleRelease" || name == "bundleRelease") {
        dependsOn(verifyReleaseSigning)
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.06.00")
    implementation(composeBom)
    androidTestImplementation(composeBom)

    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")

    // Offline QR code scanner (CameraX + ZXing core; zero Google Play Services dependency)
    val cameraXVersion = "1.3.4"
    implementation("androidx.camera:camera-core:$cameraXVersion")
    implementation("androidx.camera:camera-camera2:$cameraXVersion")
    implementation("androidx.camera:camera-lifecycle:$cameraXVersion")
    implementation("androidx.camera:camera-view:$cameraXVersion")
    implementation("com.google.zxing:core:3.5.3")

    testImplementation("junit:junit:4.13.2")
    debugImplementation("androidx.compose.ui:ui-tooling")
}

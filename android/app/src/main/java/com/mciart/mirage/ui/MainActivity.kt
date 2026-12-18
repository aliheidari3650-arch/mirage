package com.mciart.mirage.ui

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.mciart.mirage.MirageApp
import com.mciart.mirage.MirageNative
import com.mciart.mirage.MirageVpnService
import com.mciart.mirage.R
import com.mciart.mirage.RealNativeBridge
import com.mciart.mirage.VpnState
import com.mciart.mirage.model.ConfigImporter
import com.mciart.mirage.model.ProfileCollection
import com.mciart.mirage.model.ProfileFields
import com.mciart.mirage.model.ProfileStore
import com.mciart.mirage.model.displayName
import com.mciart.mirage.model.toToml
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Full-featured Turbo VPN Android client.
 *
 * Capabilities:
 * - Built-in offline CameraX + ZXing QR Code scanner (live camera + torch + gallery image)
 * - Full `.toml` file import/export, clipboard `turbo://` / TOML import, and deep-link import
 * - Encrypted multi-profile store (Android Keystore AES-256-GCM) with instant server switcher
 * - Complete transport, camouflage, inner encryption, obfuscation, MTU, DNS, route, and
 *   per-app split-tunneling settings & switches
 *
 * Security invariants preserved:
 * - `FLAG_SECURE` prevents credential leakage into recent-apps screenshots.
 * - Rust `validateConfig` runs off the main thread before persisting or connecting.
 * - Secrets never enter SavedInstanceState Bundles or logs.
 */
class MainActivity : ComponentActivity() {

    private val incomingUriFlow = MutableStateFlow<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        window.statusBarColor = android.graphics.Color.parseColor("#0B0B0D")
        window.navigationBarColor = android.graphics.Color.parseColor("#161618")
        captureDeepLink(intent)

        setContent {
            MaterialTheme(colorScheme = MirageDarkColorScheme) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MirageColors.Canvas
                ) {
                    val incomingUri by incomingUriFlow.collectAsState()
                    MirageScreen(
                        incomingUri = incomingUri,
                        onConsumeIncomingUri = { incomingUriFlow.value = null }
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        captureDeepLink(intent)
    }

    private fun captureDeepLink(intent: Intent?) {
        val data = intent?.data ?: return
        if (data.scheme.equals("turbo", ignoreCase = true) ||
            data.scheme.equals("mirage", ignoreCase = true)
        ) {
            incomingUriFlow.value = data.toString()
        }
    }
}

@Composable
private fun MirageScreen(
    incomingUri: String?,
    onConsumeIncomingUri: () -> Unit,
) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    val state by MirageApp.controller.state.collectAsState()
    val logs by MirageApp.controller.logs.collectAsState()

    // Non-secret navigation state survives configuration changes.
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    var collection by remember { mutableStateOf(ProfileCollection()) }
    var fields by remember { mutableStateOf(ProfileFields()) }
    var loaded by remember { mutableStateOf(false) }

    // Text buffers for numeric & multi-line settings fields
    var portText by remember { mutableStateOf("443") }
    var pinsText by remember { mutableStateOf("") }
    var routesText by remember { mutableStateOf("") }
    var excludedRoutesText by remember { mutableStateOf("") }
    var dnsText by remember { mutableStateOf("") }
    var mtuText by remember { mutableStateOf("1280") }
    var portHopText by remember { mutableStateOf("0") }
    var maxLifetimeText by remember { mutableStateOf("300") }
    var paddingMinText by remember { mutableStateOf("40") }
    var paddingMaxText by remember { mutableStateOf("1200") }
    var jitterMinText by remember { mutableStateOf("0") }
    var jitterMaxText by remember { mutableStateOf("0") }

    var validating by remember { mutableStateOf(false) }
    var fetchingPin by remember { mutableStateOf(false) }
    var pendingPinTofu by remember { mutableStateOf<String?>(null) }
    var pendingImportProfile by remember { mutableStateOf<ProfileFields?>(null) }
    var pendingExportProfile by remember { mutableStateOf<ProfileFields?>(null) }
    var errorText by remember { mutableStateOf<String?>(null) }
    var statusNotice by remember { mutableStateOf<String?>(null) }

    fun loadIntoEditor(p: ProfileFields) {
        fields = p
        portText = p.port.toString()
        pinsText = p.serverPins.joinToString("\n")
        routesText = p.routes.joinToString("\n")
        excludedRoutesText = p.excludedRoutes.joinToString("\n")
        dnsText = p.dnsServers.joinToString("\n")
        mtuText = p.mtu.toString()
        portHopText = p.portHoppingIntervalS.toString()
        maxLifetimeText = p.maxLifetimeS.toString()
        paddingMinText = p.paddingMin.toString()
        paddingMaxText = p.paddingMax.toString()
        jitterMinText = p.jitterMinMs.toString()
        jitterMaxText = p.jitterMaxMs.toString()
    }

    LaunchedEffect(Unit) {
        val stored = withContext(Dispatchers.IO) { ProfileStore(context.filesDir).loadCollection() }
        collection = stored
        stored.activeProfile()?.let { loadIntoEditor(it) }
        loaded = true
    }

    // Handle incoming turbo:// / mirage:// deep links with user confirmation
    LaunchedEffect(incomingUri) {
        if (incomingUri != null) {
            onConsumeIncomingUri()
            try {
                val parsed = ConfigImporter.parseTurboUri(incomingUri)
                pendingImportProfile = parsed
                errorText = null
            } catch (e: Exception) {
                errorText = e.message ?: "Invalid turbo:// link"
            }
        }
    }

    var notifPermissionAsked by rememberSaveable { mutableStateOf(false) }
    val notifLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { notifPermissionAsked = true }
    LaunchedEffect(state is VpnState.Connected) {
        if (state is VpnState.Connected && !notifPermissionAsked &&
            Build.VERSION.SDK_INT >= 33
        ) {
            val granted = ContextCompat.checkSelfPermission(
                context, Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermissionAsked = true
                notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                notifPermissionAsked = true
            }
        }
    }

    fun currentFields(): ProfileFields = fields.copy(
        port = portText.trim().toIntOrNull() ?: 0,
        serverPins = pinsText.lines().map { it.trim() }.filter { it.isNotEmpty() },
        routes = routesText.lines().map { it.trim() }.filter { it.isNotEmpty() },
        excludedRoutes = excludedRoutesText.lines().map { it.trim() }.filter { it.isNotEmpty() },
        dnsServers = dnsText.lines().map { it.trim() }.filter { it.isNotEmpty() },
        mtu = mtuText.trim().toIntOrNull() ?: 1280,
        portHoppingIntervalS = portHopText.trim().toIntOrNull() ?: 0,
        maxLifetimeS = maxLifetimeText.trim().toIntOrNull() ?: 300,
        paddingMin = paddingMinText.trim().toIntOrNull() ?: 40,
        paddingMax = paddingMaxText.trim().toIntOrNull() ?: 1200,
        jitterMinMs = jitterMinText.trim().toIntOrNull() ?: 0,
        jitterMaxMs = jitterMaxText.trim().toIntOrNull() ?: 0,
    )

    fun launchVpnService(profileId: String) {
        val intent = MirageVpnService.startIntent(context, profileId)
        context.startForegroundService(intent)
    }

    // Survives Activity recreation while the Android system VPN consent dialog is visible.
    var pendingConnectProfileId by rememberSaveable { mutableStateOf<String?>(null) }
    val consentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val profileId = pendingConnectProfileId
        pendingConnectProfileId = null
        if (result.resultCode == Activity.RESULT_OK) {
            if (profileId != null) launchVpnService(profileId)
        } else {
            errorText = "VPN permission denied"
        }
    }

    fun startVpnWithConsent(profileId: String) {
        val consent = VpnService.prepare(context)
        if (consent == null) {
            launchVpnService(profileId)
        } else {
            pendingConnectProfileId = profileId
            consentLauncher.launch(consent)
        }
    }

    fun requestDisconnect() {
        val stopIntent = Intent(context, MirageVpnService::class.java).apply {
            action = MirageVpnService.ACTION_DISCONNECT
        }
        try {
            context.startService(stopIntent)
        } catch (_: Exception) {
            MirageApp.controller.disconnect()
        }
    }

    val tunnelActive = state !is VpnState.Disconnected && state !is VpnState.Error

    fun importConfigString(raw: String, fallbackName: String = "") {
        errorText = null
        statusNotice = null
        try {
            val imported = ConfigImporter.importText(raw, fallbackName)
            pendingImportProfile = imported
        } catch (e: Exception) {
            errorText = e.message ?: "Could not parse configuration"
        }
    }

    // Built-in QR Scanner launcher
    val qrScannerLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            val payload = result.data?.getStringExtra(QrScannerActivity.EXTRA_QR_RESULT)
            if (!payload.isNullOrBlank()) {
                importConfigString(payload)
            }
        }
    }

    // .toml file importer launcher (SAF)
    val importFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            try {
                val (content, name) = withContext(Dispatchers.IO) {
                    val fileName = resolveDisplayName(context, uri)
                        .removeSuffix(".toml")
                        .removeSuffix(".txt")
                    val text = context.contentResolver.openInputStream(uri)?.use { stream ->
                        val bytes = stream.readBytes()
                        if (bytes.size > 512 * 1024) {
                            throw IllegalArgumentException("Config file is too large (max 512 KiB)")
                        }
                        String(bytes, Charsets.UTF_8)
                    } ?: throw IllegalArgumentException("Cannot read selected file")
                    text to fileName
                }
                importConfigString(content, fallbackName = name)
            } catch (e: Exception) {
                errorText = e.message ?: "Failed to read config file"
            }
        }
    }

    // .toml file exporter launcher (SAF)
    val exportFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri: Uri? ->
        val profile = pendingExportProfile
        pendingExportProfile = null
        if (uri == null || profile == null) return@rememberLauncherForActivityResult
        scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(profile.toToml().toByteArray(Charsets.UTF_8))
                    } ?: throw IllegalStateException("Cannot open destination file")
                }
                statusNotice = "Exported ${profile.displayName()}.toml"
                errorText = null
            } catch (e: Exception) {
                errorText = e.message ?: "Failed to export config file"
            }
        }
    }

    fun copyToClipboard(label: String, text: String, notice: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        statusNotice = notice
        errorText = null
    }

    fun pasteFromClipboard() {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
        if (clip.isBlank()) {
            errorText = "Clipboard is empty"
            return
        }
        importConfigString(clip)
    }

    fun persistImportedProfile(profile: ProfileFields, openEditor: Boolean) {
        scope.launch {
            try {
                val updated = withContext(Dispatchers.IO) {
                    ProfileStore(context.filesDir).upsert(profile, select = true)
                }
                collection = updated
                loadIntoEditor(profile)
                errorText = null
                statusNotice = "Imported \"${profile.displayName()}\" securely."
                selectedTab = if (openEditor) 2 else 0
            } catch (e: Exception) {
                errorText = e.message ?: "Failed to save imported profile"
            }
        }
    }

    fun fetchServerPin() {
        if (fetchingPin || validating || tunnelActive) return
        val profile = currentFields()
        if (profile.host.isBlank() || profile.port !in 1..65535) {
            errorText = "Enter a valid server host and port before fetching its pin."
            statusNotice = null
            return
        }
        errorText = null
        statusNotice = null
        fetchingPin = true
        scope.launch {
            try {
                val pin = withContext(Dispatchers.IO) {
                    val useCamouflage = !profile.mode.equals("none", ignoreCase = true)
                    MirageNative.nativeFetchPin(
                        host = profile.host.trim(),
                        port = profile.port,
                        sni = profile.targetSni.trim(),
                        timeoutSec = 10,
                        protector = null,
                        camouflageTargetSni = if (useCamouflage) profile.targetSni.trim() else "",
                        camouflageSecret = if (useCamouflage) profile.secret else "",
                    )
                }
                pendingPinTofu = pin
            } catch (e: LinkageError) {
                errorText = e.message ?: "native library failed to load"
            } catch (e: Exception) {
                errorText = e.message ?: "failed to fetch server pin"
            } finally {
                fetchingPin = false
            }
        }
    }

    fun saveAndMaybeConnect(connectAfterSave: Boolean) {
        if (validating) return
        val profile = currentFields()
        val fastFail = profile.fastFailError()
        if (fastFail != null) {
            errorText = fastFail
            statusNotice = null
            if (connectAfterSave && selectedTab == 0) selectedTab = 2
            return
        }
        errorText = null
        statusNotice = null
        validating = true
        scope.launch {
            try {
                val validationError = withContext(Dispatchers.IO) {
                    try {
                        RealNativeBridge().validateConfig(profile.toToml())
                    } catch (e: LinkageError) {
                        e.message ?: "native library failed to load"
                    } catch (e: Exception) {
                        e.message ?: "validation failed"
                    }
                }
                if (validationError != null) {
                    errorText = validationError
                    return@launch
                }
                val updated = withContext(Dispatchers.IO) {
                    ProfileStore(context.filesDir).upsert(profile, select = true)
                }
                collection = updated
                loadIntoEditor(profile)
                if (connectAfterSave) {
                    selectedTab = 0
                    startVpnWithConsent(profile.id)
                } else {
                    statusNotice = "Configuration validated and saved securely."
                }
            } catch (e: Exception) {
                errorText = e.message ?: "failed to save profile"
            } finally {
                validating = false
            }
        }
    }

    // Confirm imported profile dialog (from QR, .toml file, clipboard, or deep link)
    val importedCandidate = pendingImportProfile
    if (importedCandidate != null) {
        AlertDialog(
            onDismissRequest = { pendingImportProfile = null },
            containerColor = MirageColors.Card,
            title = {
                Text("Import Configuration", color = MirageColors.TextPrimary, fontWeight = FontWeight.Bold)
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        "Review server details before saving to encrypted storage:",
                        color = MirageColors.TextSecondary,
                        fontSize = 13.sp
                    )
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MirageColors.Surface,
                        border = BorderStroke(1.dp, MirageColors.Border)
                    ) {
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text("Name: ${importedCandidate.displayName()}", color = MirageColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                            Text("Server: ${importedCandidate.host}:${importedCandidate.port}", color = MirageColors.TextSecondary, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                            Text("User: ${importedCandidate.username.ifBlank { "(none)" }}", color = MirageColors.TextSecondary, fontSize = 12.sp)
                            Text(
                                "Mode: ${importedCandidate.mode.uppercase()} · ${importedCandidate.protocols.joinToString(", ").uppercase()}",
                                color = MirageColors.Emerald,
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(
                                "Pins: ${importedCandidate.serverPins.size} · Inner Enc: ${if (importedCandidate.innerEncryption) "ON" else "OFF"}",
                                color = MirageColors.TextMuted,
                                fontSize = 11.sp
                            )
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingImportProfile = null
                        persistImportedProfile(importedCandidate, openEditor = false)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MirageColors.AccentBlue)
                ) {
                    Text("Save & Use", color = Color.White)
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    TextButton(onClick = { pendingImportProfile = null }) {
                        Text("Cancel", color = MirageColors.TextSecondary)
                    }
                    TextButton(onClick = {
                        pendingImportProfile = null
                        persistImportedProfile(importedCandidate, openEditor = true)
                    }) {
                        Text("Edit First", color = MirageColors.AccentCyan)
                    }
                }
            }
        )
    }

    // TOFU server pin confirmation dialog
    val pinToConfirm = pendingPinTofu
    if (pinToConfirm != null) {
        AlertDialog(
            onDismissRequest = { pendingPinTofu = null },
            containerColor = MirageColors.Card,
            title = {
                Text("Trust Server Pin (TOFU)", color = MirageColors.TextPrimary, fontWeight = FontWeight.Bold)
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "Verify this SHA-256 SPKI fingerprint against your Turbo server's output before trusting it:",
                        color = MirageColors.TextSecondary,
                        fontSize = 13.sp
                    )
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MirageColors.Surface,
                        border = BorderStroke(1.dp, MirageColors.Border)
                    ) {
                        Text(
                            text = pinToConfirm,
                            color = MirageColors.Emerald,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val existing = pinsText.lines().map { it.trim() }.filter { it.isNotEmpty() }
                        val updated = if (pinToConfirm in existing) existing else existing + pinToConfirm
                        pinsText = updated.joinToString("\n")
                        pendingPinTofu = null
                        statusNotice = "Server pin added. Tap Save to persist."
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MirageColors.AccentBlue)
                ) {
                    Text("Trust & Add Pin", color = Color.White)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingPinTofu = null }) {
                    Text("Cancel", color = MirageColors.TextSecondary)
                }
            }
        )
    }

    val navColors = NavigationBarItemDefaults.colors(
        selectedIconColor = MirageColors.AccentCyan,
        selectedTextColor = MirageColors.AccentCyan,
        unselectedIconColor = MirageColors.TextMuted,
        unselectedTextColor = MirageColors.TextMuted,
        indicatorColor = MirageColors.AccentCyan.copy(alpha = 0.14f)
    )

    Scaffold(
        containerColor = MirageColors.Canvas,
        bottomBar = {
            NavigationBar(
                containerColor = MirageColors.Surface,
                tonalElevation = 0.dp
            ) {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Default.Home, contentDescription = "Connect") },
                    label = { Text("Connect") },
                    colors = navColors
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Default.Dns, contentDescription = "Configs") },
                    label = { Text("Configs") },
                    colors = navColors
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Default.Settings, contentDescription = "Settings") },
                    label = { Text("Settings") },
                    colors = navColors
                )
                NavigationBarItem(
                    selected = selectedTab == 3,
                    onClick = { selectedTab = 3 },
                    icon = { Icon(Icons.Default.Info, contentDescription = "Logs") },
                    label = { Text("Logs") },
                    colors = navColors
                )
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            when (selectedTab) {
                0 -> ConnectTab(
                    state = state,
                    profile = currentFields(),
                    profileCount = collection.profiles.size,
                    loaded = loaded,
                    validating = validating,
                    errorText = errorText,
                    onConnect = { saveAndMaybeConnect(connectAfterSave = true) },
                    onDisconnect = { requestDisconnect() },
                    onOpenConfigs = { selectedTab = 1 },
                    onScanQr = { qrScannerLauncher.launch(Intent(context, QrScannerActivity::class.java)) },
                    onImportFile = { importFileLauncher.launch(arrayOf("*/*")) }
                )
                1 -> ProfilesTab(
                    profiles = collection.profiles,
                    activeId = collection.activeId,
                    tunnelActive = tunnelActive,
                    errorText = errorText,
                    statusNotice = statusNotice,
                    onScanQr = { qrScannerLauncher.launch(Intent(context, QrScannerActivity::class.java)) },
                    onImportFile = { importFileLauncher.launch(arrayOf("*/*")) },
                    onPasteClipboard = { pasteFromClipboard() },
                    onNewProfile = {
                        loadIntoEditor(ProfileFields(id = ProfileFields.newId(), mode = "turbo"))
                        errorText = null
                        statusNotice = null
                        selectedTab = 2
                    },
                    onSelectProfile = { selected ->
                        scope.launch {
                            val updated = withContext(Dispatchers.IO) {
                                ProfileStore(context.filesDir).setActive(selected.id)
                            }
                            collection = updated
                            loadIntoEditor(selected)
                            statusNotice = "Switched active server to ${selected.displayName()}"
                            errorText = null
                        }
                    },
                    onEditProfile = { target ->
                        loadIntoEditor(target)
                        errorText = null
                        statusNotice = null
                        selectedTab = 2
                    },
                    onDuplicateProfile = { target ->
                        val copy = target.copy(
                            id = ProfileFields.newId(),
                            name = "${target.displayName()} (Copy)"
                        )
                        scope.launch {
                            val updated = withContext(Dispatchers.IO) {
                                ProfileStore(context.filesDir).upsert(copy, select = false)
                            }
                            collection = updated
                            statusNotice = "Duplicated ${target.displayName()}"
                        }
                    },
                    onCopyUri = { target ->
                        copyToClipboard("Turbo URI", ConfigImporter.toTurboUri(target), "Copied turbo:// link to clipboard")
                    },
                    onExportToml = { target ->
                        pendingExportProfile = target
                        val safeName = target.displayName().replace(Regex("[^A-Za-z0-9._-]"), "_")
                        exportFileLauncher.launch("$safeName.toml")
                    },
                    onDeleteProfile = { target ->
                        scope.launch {
                            val updated = withContext(Dispatchers.IO) {
                                ProfileStore(context.filesDir).deleteProfile(target.id)
                            }
                            collection = updated
                            val next = updated.activeProfile()
                            if (next != null) loadIntoEditor(next)
                            else loadIntoEditor(ProfileFields(mode = "turbo"))
                            statusNotice = "Deleted ${target.displayName()}"
                        }
                    }
                )
                2 -> SettingsTab(
                    fields = fields,
                    portText = portText,
                    pinsText = pinsText,
                    routesText = routesText,
                    excludedRoutesText = excludedRoutesText,
                    dnsText = dnsText,
                    mtuText = mtuText,
                    portHopText = portHopText,
                    maxLifetimeText = maxLifetimeText,
                    paddingMinText = paddingMinText,
                    paddingMaxText = paddingMaxText,
                    jitterMinText = jitterMinText,
                    jitterMaxText = jitterMaxText,
                    errorText = errorText,
                    statusNotice = statusNotice,
                    validating = validating,
                    fetchingPin = fetchingPin,
                    tunnelActive = tunnelActive,
                    onFieldsChange = { fields = it },
                    onPortChange = { portText = it },
                    onPinsChange = { pinsText = it },
                    onRoutesChange = { routesText = it },
                    onExcludedRoutesChange = { excludedRoutesText = it },
                    onDnsChange = { dnsText = it },
                    onMtuChange = { mtuText = it },
                    onPortHopChange = { portHopText = it },
                    onMaxLifetimeChange = { maxLifetimeText = it },
                    onPaddingMinChange = { paddingMinText = it },
                    onPaddingMaxChange = { paddingMaxText = it },
                    onJitterMinChange = { jitterMinText = it },
                    onJitterMaxChange = { jitterMaxText = it },
                    onFetchPin = { fetchServerPin() },
                    onExportToml = {
                        val p = currentFields()
                        pendingExportProfile = p
                        val safeName = p.displayName().replace(Regex("[^A-Za-z0-9._-]"), "_")
                        exportFileLauncher.launch("$safeName.toml")
                    },
                    onCopyUri = {
                        val p = currentFields()
                        copyToClipboard("Turbo URI", ConfigImporter.toTurboUri(p), "Copied turbo:// link to clipboard")
                    },
                    onDisconnect = { requestDisconnect() },
                    onSaveOnly = { saveAndMaybeConnect(connectAfterSave = false) },
                    onSaveAndConnect = { saveAndMaybeConnect(connectAfterSave = true) }
                )
                3 -> LogsTab(
                    logs = logs,
                    onCopyLogs = {
                        copyToClipboard("Turbo Logs", logs.joinToString("\n"), "Copied tunnel logs")
                    },
                    onClearLogs = {
                        MirageApp.controller.clearLogs()
                    }
                )
            }
        }
    }
}

@Composable
private fun ConnectTab(
    state: VpnState,
    profile: ProfileFields,
    profileCount: Int,
    loaded: Boolean,
    validating: Boolean,
    errorText: String?,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onOpenConfigs: () -> Unit,
    onScanQr: () -> Unit,
    onImportFile: () -> Unit,
) {
    val isConnected = state is VpnState.Connected
    val isBusy = validating || state is VpnState.Connecting ||
        state is VpnState.Preparing || state is VpnState.Disconnecting ||
        state is VpnState.Reconnecting

    val accent = when (state) {
        is VpnState.Connected -> MirageColors.Emerald
        is VpnState.Connecting, is VpnState.Preparing,
        is VpnState.Disconnecting, is VpnState.Reconnecting -> MirageColors.Amber
        is VpnState.Error -> MirageColors.Coral
        VpnState.Disconnected -> MirageColors.AccentCyan
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 18.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Top Brand Bar
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Image(
                    painter = painterResource(id = R.drawable.turbo_brand_logo),
                    contentDescription = "Turbo VPN logo",
                    contentScale = ContentScale.Fit,
                    modifier = Modifier
                        .size(44.dp)
                        .clip(RoundedCornerShape(12.dp))
                )
                Column {
                    Text(
                        text = "TURBO",
                        color = MirageColors.TextPrimary,
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 2.sp
                    )
                    Text(
                        text = "Stealth Multi-Transport VPN",
                        color = MirageColors.TextMuted,
                        fontSize = 12.sp
                    )
                }
            }
            StatusPill(text = shortStatus(state), accent = accent)
        }

        // Hero Glowing Power Ring Card
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            color = MirageColors.Card,
            border = BorderStroke(
                width = if (isConnected) 1.5.dp else 1.dp,
                color = if (isConnected) MirageColors.Emerald.copy(alpha = 0.6f) else MirageColors.Border
            )
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 26.dp, horizontal = 20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(168.dp)
                        .clip(CircleShape)
                        .clickable(enabled = loaded && !validating) {
                            if (isConnected || isBusy) onDisconnect() else onConnect()
                        }
                ) {
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        drawCircle(
                            brush = Brush.radialGradient(
                                colors = listOf(accent.copy(alpha = 0.30f), Color.Transparent),
                                center = center,
                                radius = size.minDimension / 2f
                            )
                        )
                        drawCircle(
                            color = MirageColors.Surface,
                            radius = size.minDimension * 0.36f
                        )
                        drawCircle(
                            color = accent,
                            radius = size.minDimension * 0.36f,
                            style = Stroke(width = 4.dp.toPx(), cap = StrokeCap.Round)
                        )
                    }

                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        if (isBusy) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(32.dp),
                                color = accent,
                                strokeWidth = 3.dp
                            )
                        } else {
                            Icon(
                                imageVector = Icons.Default.Lock,
                                contentDescription = if (isConnected) "Disconnect" else "Connect",
                                tint = accent,
                                modifier = Modifier.size(34.dp)
                            )
                        }
                        Text(
                            text = when {
                                isConnected -> "DISCONNECT"
                                isBusy -> "CANCEL"
                                else -> "CONNECT"
                            },
                            color = MirageColors.TextSecondary,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 1.sp
                        )
                    }
                }

                // Active Server Switcher Row
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(onClick = onOpenConfigs),
                    shape = RoundedCornerShape(14.dp),
                    color = MirageColors.Surface,
                    border = BorderStroke(1.dp, MirageColors.Border)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = profile.displayName().ifBlank { "No Config Selected" },
                                color = MirageColors.TextPrimary,
                                fontSize = 16.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = if (profile.host.isNotBlank()) {
                                    "${profile.host}:${profile.port} · ${profile.protocols.joinToString("/").uppercase()}"
                                } else {
                                    "Scan QR or import a .toml config to start"
                                },
                                color = MirageColors.TextSecondary,
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            if (profileCount > 1) {
                                Text("$profileCount", color = MirageColors.TextMuted, fontSize = 12.sp)
                            }
                            Icon(
                                Icons.Default.SwapHoriz,
                                contentDescription = "Switch Config",
                                tint = MirageColors.AccentCyan,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                    }
                }

                // Instant QR Scan & Import Shortcuts
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedButton(
                        onClick = onScanQr,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, MirageColors.AccentCyan.copy(alpha = 0.55f))
                    ) {
                        Icon(Icons.Default.QrCodeScanner, contentDescription = null, tint = MirageColors.AccentCyan, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text("Scan QR", color = MirageColors.AccentCyan, fontSize = 13.sp)
                    }
                    OutlinedButton(
                        onClick = onImportFile,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, MirageColors.Border)
                    ) {
                        Icon(Icons.Default.FileOpen, contentDescription = null, tint = MirageColors.TextPrimary, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text("Import .toml", color = MirageColors.TextPrimary, fontSize = 13.sp)
                    }
                }
            }
        }

        // Error banner
        val displayError = errorText ?: (state as? VpnState.Error)?.let {
            "Error (${it.code}): ${it.message}"
        }
        if (displayError != null) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = MirageColors.Coral.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, MirageColors.Coral.copy(alpha = 0.45f))
            ) {
                Text(
                    text = displayError,
                    color = MirageColors.Coral,
                    fontSize = 13.sp,
                    modifier = Modifier.padding(14.dp)
                )
            }
        }

        // Live Telemetry 2x2 Grid
        if (state is VpnState.Connected) {
            val m = state.metrics
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "LIVE TELEMETRY",
                    color = MirageColors.TextMuted,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 1.sp
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    MetricTile(
                        label = "DOWNLOAD",
                        value = formatBytes(m.bytesReceived),
                        accent = MirageColors.AccentCyan,
                        modifier = Modifier.weight(1f)
                    )
                    MetricTile(
                        label = "UPLOAD",
                        value = formatBytes(m.bytesSent),
                        accent = MirageColors.Emerald,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    MetricTile(
                        label = "UPTIME",
                        value = formatUptime(m.uptimeSeconds),
                        accent = MirageColors.TextPrimary,
                        modifier = Modifier.weight(1f)
                    )
                    MetricTile(
                        label = "TRANSPORT",
                        value = m.activeProtocol.ifBlank { profile.protocols.joinToString(",") },
                        accent = MirageColors.Amber,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }
    }
}

@Composable
private fun LogsTab(
    logs: List<String>,
    onCopyLogs: () -> Unit,
    onClearLogs: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 18.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Tunnel Logs",
                    color = MirageColors.TextPrimary,
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold
                )
                StatusPill(text = "${logs.size}", accent = MirageColors.AccentCyan)
            }
            Row {
                IconButton(onClick = onCopyLogs, enabled = logs.isNotEmpty()) {
                    Icon(Icons.Default.ContentCopy, contentDescription = "Copy Logs", tint = MirageColors.TextSecondary)
                }
                IconButton(onClick = onClearLogs, enabled = logs.isNotEmpty()) {
                    Icon(Icons.Default.DeleteSweep, contentDescription = "Clear Logs", tint = MirageColors.Coral)
                }
            }
        }

        Surface(
            modifier = Modifier.fillMaxSize(),
            shape = RoundedCornerShape(16.dp),
            color = MirageColors.Surface,
            border = BorderStroke(1.dp, MirageColors.Border)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(14.dp)
            ) {
                Text(
                    text = logs.takeLast(120).joinToString("\n")
                        .ifBlank { "No tunnel log lines recorded yet." },
                    color = MirageColors.TextSecondary,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    lineHeight = 18.sp
                )
            }
        }
    }
}

private fun resolveDisplayName(context: Context, uri: Uri): String {
    return try {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            }
    } catch (_: Exception) {
        null
    } ?: uri.lastPathSegment?.substringAfterLast('/') ?: "imported"
}

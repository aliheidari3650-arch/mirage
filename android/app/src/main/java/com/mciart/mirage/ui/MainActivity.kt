package com.mciart.mirage.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import com.mciart.mirage.R
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.mciart.mirage.MirageApp
import com.mciart.mirage.MirageNative
import com.mciart.mirage.MirageVpnService
import com.mciart.mirage.RealNativeBridge
import com.mciart.mirage.VpnState
import com.mciart.mirage.model.ProfileFields
import com.mciart.mirage.model.ProfileStore
import com.mciart.mirage.model.displayName
import com.mciart.mirage.model.toToml
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.math.ln
import kotlin.math.pow

private object MirageColors {
    val Canvas = Color(0xFF0B0B0D)
    val Surface = Color(0xFF161618)
    val Card = Color(0xFF1C1C1E)
    val Control = Color(0xFF2C2C2E)
    val Border = Color(0x16FFFFFF)
    val AccentBlue = Color(0xFFE11D2E)
    val AccentCyan = Color(0xFFE11D2E)
    val Emerald = Color(0xFF34C759)
    val Amber = Color(0xFFFF9F0A)
    val Coral = Color(0xFFFF453A)
    val TextPrimary = Color(0xFFFFFFFF)
    val TextSecondary = Color(0xFF98989F)
    val TextMuted = Color(0xFF6E6E73)
}

private val MirageDarkColorScheme = darkColorScheme(
    primary = MirageColors.AccentCyan,
    onPrimary = Color.White,
    secondary = MirageColors.AccentBlue,
    background = MirageColors.Canvas,
    onBackground = MirageColors.TextPrimary,
    surface = MirageColors.Surface,
    onSurface = MirageColors.TextPrimary,
    surfaceVariant = MirageColors.Card,
    onSurfaceVariant = MirageColors.TextSecondary,
    error = MirageColors.Coral,
    outline = MirageColors.Border,
)

/**
 * Minimal Turbo VPN Compose client for Android matching the unified multi-platform design.
 *
 * Security invariants preserved:
 * - `FLAG_SECURE` prevents credential leakage into recent-apps screenshots.
 * - Rust `validateConfig` runs off the main thread before persisting or connecting.
 * - Profile secrets are stored AES-256-GCM encrypted in Android Keystore (`ProfileStore`)
 *   and are never persisted in Activity saved-instance Bundles.
 * - Secrets are never logged.
 */
class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        window.statusBarColor = android.graphics.Color.parseColor("#0B0B0D")
        window.navigationBarColor = android.graphics.Color.parseColor("#161618")
        setContent {
            MaterialTheme(colorScheme = MirageDarkColorScheme) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MirageColors.Canvas
                ) {
                    MirageScreen()
                }
            }
        }
    }
}

@Composable
private fun MirageScreen() {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    val state by MirageApp.controller.state.collectAsState()
    val logs by MirageApp.controller.logs.collectAsState()

    // Non-secret UI state survives configuration changes (rotation / fold) via rememberSaveable.
    // Secret credentials stay exclusively in encrypted ProfileStore + in-memory state.
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    var fields by remember { mutableStateOf(ProfileFields()) }
    var portText by rememberSaveable { mutableStateOf("443") }
    var loaded by remember { mutableStateOf(false) }
    var validating by remember { mutableStateOf(false) }
    var fetchingPin by remember { mutableStateOf(false) }
    var pendingPinTofu by remember { mutableStateOf<String?>(null) }
    var errorText by remember { mutableStateOf<String?>(null) }
    var statusNotice by remember { mutableStateOf<String?>(null) }
    var pinsText by rememberSaveable { mutableStateOf("") }
    var pinsDirty by rememberSaveable { mutableStateOf(false) }
    var portDirty by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        val stored = withContext(Dispatchers.IO) { ProfileStore(context.filesDir).load() }
        if (stored != null) {
            fields = stored
            if (!portDirty) portText = stored.port.toString()
            if (!pinsDirty) pinsText = stored.serverPins.joinToString("\n")
        }
        loaded = true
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
        serverPins = pinsText.lines().map { it.trim() }.filter { it.isNotEmpty() }
    )

    fun launchVpnService() {
        val intent = MirageVpnService.startIntent(
            context, MirageVpnService.PRIMARY_PROFILE_ID
        )
        context.startForegroundService(intent)
    }

    // Survives Activity recreation while the Android system VPN consent dialog is on screen.
    var pendingConnectAfterConsent by rememberSaveable { mutableStateOf(false) }
    val consentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val shouldConnect = pendingConnectAfterConsent
        pendingConnectAfterConsent = false
        if (result.resultCode == android.app.Activity.RESULT_OK) {
            if (shouldConnect) launchVpnService()
        } else {
            errorText = "VPN permission denied"
        }
    }

    fun startVpnWithConsent() {
        val consent = VpnService.prepare(context)
        if (consent == null) {
            launchVpnService()
        } else {
            pendingConnectAfterConsent = true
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
            if (connectAfterSave && selectedTab == 0) selectedTab = 1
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
                val saveError = withContext(Dispatchers.IO) {
                    try {
                        ProfileStore(context.filesDir).save(profile)
                        null
                    } catch (e: Exception) {
                        e.message ?: "failed to save profile"
                    }
                }
                if (saveError != null) {
                    errorText = saveError
                    return@launch
                }
                fields = profile
                portDirty = false
                pinsDirty = false
                if (connectAfterSave) {
                    selectedTab = 0
                    startVpnWithConsent()
                } else {
                    statusNotice = "Configuration validated and saved securely."
                }
            } finally {
                validating = false
            }
        }
    }

    // TOFU server pin confirmation dialog
    val pinToConfirm = pendingPinTofu
    if (pinToConfirm != null) {
        AlertDialog(
            onDismissRequest = { pendingPinTofu = null },
            containerColor = MirageColors.Card,
            title = {
                Text(
                    "Trust Server Pin (TOFU)",
                    color = MirageColors.TextPrimary,
                    fontWeight = FontWeight.Bold
                )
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
                        pinsDirty = true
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
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = MirageColors.AccentCyan,
                        selectedTextColor = MirageColors.AccentCyan,
                        unselectedIconColor = MirageColors.TextMuted,
                        unselectedTextColor = MirageColors.TextMuted,
                        indicatorColor = MirageColors.AccentCyan.copy(alpha = 0.14f)
                    )
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Default.Settings, contentDescription = "Profile") },
                    label = { Text("Profile") },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = MirageColors.AccentCyan,
                        selectedTextColor = MirageColors.AccentCyan,
                        unselectedIconColor = MirageColors.TextMuted,
                        unselectedTextColor = MirageColors.TextMuted,
                        indicatorColor = MirageColors.AccentCyan.copy(alpha = 0.14f)
                    )
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Default.Info, contentDescription = "Logs") },
                    label = { Text("Logs") },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = MirageColors.AccentCyan,
                        selectedTextColor = MirageColors.AccentCyan,
                        unselectedIconColor = MirageColors.TextMuted,
                        unselectedTextColor = MirageColors.TextMuted,
                        indicatorColor = MirageColors.AccentCyan.copy(alpha = 0.14f)
                    )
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
                    loaded = loaded,
                    validating = validating,
                    errorText = errorText,
                    onConnect = { saveAndMaybeConnect(connectAfterSave = true) },
                    onDisconnect = { requestDisconnect() },
                    onEditProfile = { selectedTab = 1 }
                )
                1 -> ProfileTab(
                    fields = fields,
                    portText = portText,
                    pinsText = pinsText,
                    errorText = errorText,
                    statusNotice = statusNotice,
                    validating = validating,
                    fetchingPin = fetchingPin,
                    tunnelActive = tunnelActive,
                    onFieldsChange = { fields = it },
                    onPortChange = {
                        portText = it
                        portDirty = true
                    },
                    onPinsChange = {
                        pinsText = it
                        pinsDirty = true
                    },
                    onFetchPin = { fetchServerPin() },
                    onDisconnect = { requestDisconnect() },
                    onSaveOnly = { saveAndMaybeConnect(connectAfterSave = false) },
                    onSaveAndConnect = { saveAndMaybeConnect(connectAfterSave = true) }
                )
                2 -> LogsTab(logs = logs)
            }
        }
    }
}

@Composable
private fun ConnectTab(
    state: VpnState,
    profile: ProfileFields,
    loaded: Boolean,
    validating: Boolean,
    errorText: String?,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onEditProfile: () -> Unit,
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
        verticalArrangement = Arrangement.spacedBy(18.dp)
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
                    .padding(vertical = 28.dp, horizontal = 20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(18.dp)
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

                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        text = profile.displayName().ifBlank { "No Profile Configured" },
                        color = MirageColors.TextPrimary,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = if (profile.host.isNotBlank()) {
                            "${profile.host}:${profile.port} · ${profile.mode.uppercase()}"
                        } else {
                            "Tap Profile below to configure your server"
                        },
                        color = MirageColors.TextSecondary,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }

                if (profile.host.isBlank()) {
                    OutlinedButton(
                        onClick = onEditProfile,
                        border = BorderStroke(1.dp, MirageColors.AccentCyan),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Text("Configure Server", color = MirageColors.AccentCyan)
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ProfileTab(
    fields: ProfileFields,
    portText: String,
    pinsText: String,
    errorText: String?,
    statusNotice: String?,
    validating: Boolean,
    fetchingPin: Boolean,
    tunnelActive: Boolean,
    onFieldsChange: (ProfileFields) -> Unit,
    onPortChange: (String) -> Unit,
    onPinsChange: (String) -> Unit,
    onFetchPin: () -> Unit,
    onDisconnect: () -> Unit,
    onSaveOnly: () -> Unit,
    onSaveAndConnect: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text(
            text = "Tunnel Profile",
            color = MirageColors.TextPrimary,
            fontSize = 22.sp,
            fontWeight = FontWeight.Bold
        )

        // Server Section Card
        SectionCard(title = "SERVER") {
            ModernField("Profile name", fields.name) { onFieldsChange(fields.copy(name = it)) }
            ModernField("Server host", fields.host) { onFieldsChange(fields.copy(host = it)) }
            ModernField("Port", portText, KeyboardType.Number) { onPortChange(it) }
            ModernField("Target SNI", fields.targetSni) { onFieldsChange(fields.copy(targetSni = it)) }

            Text("Camouflage Mode", color = MirageColors.TextSecondary, fontSize = 12.sp)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("turbo", "none").forEach { modeOpt ->
                    val selected = fields.mode.equals(modeOpt, ignoreCase = true) ||
                        (modeOpt == "turbo" && fields.mode.equals("mirage", ignoreCase = true))
                    FilterChip(
                        selected = selected,
                        onClick = { onFieldsChange(fields.copy(mode = modeOpt)) },
                        label = { Text(modeOpt.uppercase()) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = MirageColors.AccentCyan.copy(alpha = 0.2f),
                            selectedLabelColor = MirageColors.AccentCyan
                        )
                    )
                }
            }

            Text("Transports", color = MirageColors.TextSecondary, fontSize = 12.sp)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("tcp", "udp", "websocket", "grpc").forEach { proto ->
                    val selected = fields.protocols.any { it.equals(proto, ignoreCase = true) }
                    FilterChip(
                        selected = selected,
                        onClick = {
                            val next = if (selected) {
                                fields.protocols.filterNot { it.equals(proto, ignoreCase = true) }
                            } else {
                                fields.protocols + proto
                            }
                            if (next.isNotEmpty()) {
                                onFieldsChange(fields.copy(protocols = next))
                            }
                        },
                        label = { Text(proto.uppercase()) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = MirageColors.AccentCyan.copy(alpha = 0.2f),
                            selectedLabelColor = MirageColors.AccentCyan
                        )
                    )
                }
            }
        }

        // Credentials Section Card
        SectionCard(title = "CREDENTIALS") {
            ModernField("Username", fields.username) { onFieldsChange(fields.copy(username = it)) }
            ModernSecretField("Password", fields.password) { onFieldsChange(fields.copy(password = it)) }
        }

        // Camouflage & Identity Card
        SectionCard(title = "CAMOUFLAGE & SERVER PINS") {
            ModernSecretField("Camouflage secret (≥ 32 bytes)", fields.secret) {
                onFieldsChange(fields.copy(secret = it))
            }
            OutlinedTextField(
                value = pinsText,
                onValueChange = onPinsChange,
                label = { Text("Server pins (one sha256/… per line)") },
                modifier = Modifier.fillMaxWidth(),
                minLines = 2,
                shape = RoundedCornerShape(12.dp),
                colors = mirageTextFieldColors()
            )
            OutlinedButton(
                onClick = onFetchPin,
                enabled = !fetchingPin && !validating && !tunnelActive,
                modifier = Modifier.fillMaxWidth().height(44.dp),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, MirageColors.AccentCyan.copy(alpha = 0.5f))
            ) {
                Text(
                    text = if (fetchingPin) "Fetching Server Pin…" else "Fetch Server Pin (TOFU)",
                    color = MirageColors.AccentCyan,
                    fontWeight = FontWeight.Medium
                )
            }
        }

        if (errorText != null) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
                color = MirageColors.Coral.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, MirageColors.Coral.copy(alpha = 0.45f))
            ) {
                Text(errorText, color = MirageColors.Coral, fontSize = 13.sp, modifier = Modifier.padding(12.dp))
            }
        }

        if (statusNotice != null) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
                color = MirageColors.Emerald.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, MirageColors.Emerald.copy(alpha = 0.45f))
            ) {
                Text(statusNotice, color = MirageColors.Emerald, fontSize = 13.sp, modifier = Modifier.padding(12.dp))
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            OutlinedButton(
                onClick = onSaveOnly,
                enabled = !validating && !tunnelActive,
                modifier = Modifier.weight(1f).height(48.dp),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, MirageColors.Border)
            ) {
                Text("Save", color = MirageColors.TextPrimary)
            }
            Button(
                onClick = onSaveAndConnect,
                enabled = !validating && !tunnelActive,
                modifier = Modifier.weight(1.4f).height(48.dp),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MirageColors.AccentBlue,
                    contentColor = MirageColors.TextPrimary
                )
            ) {
                Text(if (validating) "Validating…" else "Save & Connect", fontWeight = FontWeight.SemiBold)
            }
        }

        if (tunnelActive) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Disconnect or cancel active tunnel before saving edits.",
                    color = MirageColors.TextMuted,
                    fontSize = 12.sp,
                    modifier = Modifier.weight(1f)
                )
                TextButton(onClick = onDisconnect) {
                    Text("Disconnect", color = MirageColors.Coral, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

@Composable
private fun LogsTab(logs: List<String>) {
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
            Text(
                text = "Tunnel Logs",
                color = MirageColors.TextPrimary,
                fontSize = 22.sp,
                fontWeight = FontWeight.Bold
            )
            StatusPill(text = "${logs.size} lines", accent = MirageColors.AccentCyan)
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
                    text = logs.takeLast(80).joinToString("\n")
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

@Composable
private fun StatusPill(text: String, accent: Color) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .clip(RoundedCornerShape(999.dp))
            .background(accent.copy(alpha = 0.14f))
            .border(1.dp, accent.copy(alpha = 0.45f), RoundedCornerShape(999.dp))
            .padding(horizontal = 12.dp, vertical = 5.dp)
    ) {
        Box(
            modifier = Modifier
                .size(7.dp)
                .clip(CircleShape)
                .background(accent)
        )
        Spacer(Modifier.width(7.dp))
        Text(
            text = text,
            color = accent,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}

@Composable
private fun MetricTile(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(14.dp),
        color = MirageColors.Card,
        border = BorderStroke(1.dp, MirageColors.Border)
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(label, color = MirageColors.TextMuted, fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
            Text(
                text = value,
                color = accent,
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace,
                maxLines = 1
            )
        }
    }
}

@Composable
private fun SectionCard(title: String, content: @Composable () -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = MirageColors.Card,
        border = BorderStroke(1.dp, MirageColors.Border)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                text = title,
                color = MirageColors.TextMuted,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 1.sp
            )
            content()
        }
    }
}

@Composable
private fun mirageTextFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = MirageColors.AccentCyan,
    unfocusedBorderColor = MirageColors.Border,
    focusedLabelColor = MirageColors.AccentCyan,
    unfocusedLabelColor = MirageColors.TextSecondary,
    focusedContainerColor = MirageColors.Control,
    unfocusedContainerColor = MirageColors.Surface,
    cursorColor = MirageColors.AccentCyan,
)

@Composable
private fun ModernField(
    label: String,
    value: String,
    keyboardType: KeyboardType = KeyboardType.Text,
    onChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
        shape = RoundedCornerShape(12.dp),
        colors = mirageTextFieldColors(),
        modifier = Modifier.fillMaxWidth()
    )
}

@Composable
private fun ModernSecretField(label: String, value: String, onChange: (String) -> Unit) {
    var visible by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        trailingIcon = {
            TextButton(onClick = { visible = !visible }) {
                Text(
                    text = if (visible) "Hide" else "Show",
                    color = MirageColors.AccentCyan,
                    fontSize = 12.sp
                )
            }
        },
        shape = RoundedCornerShape(12.dp),
        colors = mirageTextFieldColors(),
        modifier = Modifier.fillMaxWidth()
    )
}

private fun shortStatus(state: VpnState): String = when (state) {
    VpnState.Disconnected -> "Standby"
    VpnState.Preparing -> "Preparing…"
    VpnState.Connecting -> "Connecting…"
    is VpnState.Connected -> "Protected"
    VpnState.Disconnecting -> "Stopping…"
    is VpnState.Error -> "Error"
    is VpnState.Reconnecting -> "Retry #${state.attempt}"
}

private fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val units = arrayOf("B", "KB", "MB", "GB", "TB")
    val exp = (ln(bytes.toDouble()) / ln(1024.0)).toInt().coerceIn(0, units.lastIndex)
    val value = bytes.toDouble() / 1024.0.pow(exp)
    return if (exp == 0) "$bytes B" else String.format("%.1f %s", value, units[exp])
}

private fun formatUptime(seconds: Long): String {
    if (seconds <= 0L) return "0s"
    val h = seconds / 3600
    val m = (seconds % 3600) / 60
    val s = seconds % 60
    return when {
        h > 0 -> "${h}h %02dm".format(m)
        m > 0 -> "${m}m %02ds".format(s)
        else -> "${s}s"
    }
}

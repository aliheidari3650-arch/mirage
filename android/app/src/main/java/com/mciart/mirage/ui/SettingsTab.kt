package com.mciart.mirage.ui

import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mciart.mirage.model.ProfileFields
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private enum class SplitAppMode { ALL_APPS, BYPASS_SELECTED, ONLY_SELECTED }

private data class InstalledAppEntry(
    val packageName: String,
    val label: String,
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun SettingsTab(
    fields: ProfileFields,
    portText: String,
    pinsText: String,
    routesText: String,
    excludedRoutesText: String,
    dnsText: String,
    mtuText: String,
    portHopText: String,
    maxLifetimeText: String,
    paddingMinText: String,
    paddingMaxText: String,
    jitterMinText: String,
    jitterMaxText: String,
    errorText: String?,
    statusNotice: String?,
    validating: Boolean,
    fetchingPin: Boolean,
    tunnelActive: Boolean,
    onFieldsChange: (ProfileFields) -> Unit,
    onPortChange: (String) -> Unit,
    onPinsChange: (String) -> Unit,
    onRoutesChange: (String) -> Unit,
    onExcludedRoutesChange: (String) -> Unit,
    onDnsChange: (String) -> Unit,
    onMtuChange: (String) -> Unit,
    onPortHopChange: (String) -> Unit,
    onMaxLifetimeChange: (String) -> Unit,
    onPaddingMinChange: (String) -> Unit,
    onPaddingMaxChange: (String) -> Unit,
    onJitterMinChange: (String) -> Unit,
    onJitterMaxChange: (String) -> Unit,
    onFetchPin: () -> Unit,
    onExportToml: () -> Unit,
    onCopyUri: () -> Unit,
    onDisconnect: () -> Unit,
    onSaveOnly: () -> Unit,
    onSaveAndConnect: () -> Unit,
) {
    val context = LocalContext.current
    var showAppPicker by remember { mutableStateOf(false) }

    val lowerProtos = fields.protocols.map { it.lowercase() }
    val splitMode = when {
        fields.allowedApps.isNotEmpty() -> SplitAppMode.ONLY_SELECTED
        fields.disallowedApps.isNotEmpty() -> SplitAppMode.BYPASS_SELECTED
        else -> SplitAppMode.ALL_APPS
    }

    if (showAppPicker) {
        InstalledAppsPickerDialog(
            isAllowMode = splitMode == SplitAppMode.ONLY_SELECTED,
            selectedPackages = if (splitMode == SplitAppMode.ONLY_SELECTED) {
                fields.allowedApps.toSet()
            } else {
                fields.disallowedApps.toSet()
            },
            onDismiss = { showAppPicker = false },
            onConfirm = { chosen ->
                val sorted = chosen.sorted()
                if (splitMode == SplitAppMode.ONLY_SELECTED) {
                    onFieldsChange(fields.copy(allowedApps = sorted, disallowedApps = emptyList()))
                } else {
                    onFieldsChange(fields.copy(disallowedApps = sorted, allowedApps = emptyList()))
                }
                showAppPicker = false
            }
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text(
            text = "Full Config & Settings",
            color = MirageColors.TextPrimary,
            fontSize = 22.sp,
            fontWeight = FontWeight.Bold
        )

        // 1. Server & Transports
        SectionCard(title = "SERVER & TRANSPORTS") {
            ModernField("Profile name", fields.name) { onFieldsChange(fields.copy(name = it)) }
            ModernField("Server host (domain, IPv4, or IPv6)", fields.host) {
                onFieldsChange(fields.copy(host = it))
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Column(modifier = Modifier.weight(1f)) {
                    ModernField("Port", portText, KeyboardType.Number, onValueChange = onPortChange)
                }
                Column(modifier = Modifier.weight(1.6f)) {
                    ModernField("Target SNI", fields.targetSni) {
                        onFieldsChange(fields.copy(targetSni = it))
                    }
                }
            }
            ModernField(
                label = "Custom TLS SNI (optional override)",
                value = fields.customSni,
                placeholder = "Leave blank to use server host"
            ) { onFieldsChange(fields.copy(customSni = it)) }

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

            Text("Transport Priority", color = MirageColors.TextSecondary, fontSize = 12.sp)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("tcp", "udp", "websocket", "grpc").forEach { proto ->
                    val selected = proto in lowerProtos
                    FilterChip(
                        selected = selected,
                        onClick = {
                            val next = if (selected) {
                                fields.protocols.filterNot { it.equals(proto, ignoreCase = true) }
                            } else {
                                fields.protocols + proto
                            }
                            if (next.isNotEmpty()) onFieldsChange(fields.copy(protocols = next))
                        },
                        label = { Text(proto.uppercase()) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = MirageColors.AccentCyan.copy(alpha = 0.2f),
                            selectedLabelColor = MirageColors.AccentCyan
                        )
                    )
                }
            }

            // WebSocket sub-options
            if ("websocket" in lowerProtos) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MirageColors.Surface,
                    border = BorderStroke(1.dp, MirageColors.Border)
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text("WEBSOCKET OPTIONS", color = MirageColors.TextMuted, fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
                        ModernField("WebSocket path", fields.wsPath) {
                            onFieldsChange(fields.copy(wsPath = it))
                        }
                        ModernField("WebSocket Host header (required for CDN)", fields.wsHost) {
                            onFieldsChange(fields.copy(wsHost = it))
                        }
                        SettingSwitchRow(
                            title = "WebSocket CDN Mode",
                            subtitle = "Verify TLS via WebPKI against CDN Host instead of server pin",
                            checked = fields.wsCdn,
                            onCheckedChange = { onFieldsChange(fields.copy(wsCdn = it)) }
                        )
                    }
                }
            }

            // gRPC sub-options
            if ("grpc" in lowerProtos) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MirageColors.Surface,
                    border = BorderStroke(1.dp, MirageColors.Border)
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text("GRPC OPTIONS", color = MirageColors.TextMuted, fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
                        ModernField("gRPC path", fields.grpcPath) {
                            onFieldsChange(fields.copy(grpcPath = it))
                        }
                        ModernField("gRPC :authority (required for CDN)", fields.grpcAuthority) {
                            onFieldsChange(fields.copy(grpcAuthority = it))
                        }
                        SettingSwitchRow(
                            title = "gRPC CDN Mode",
                            subtitle = "Verify TLS via WebPKI against CDN :authority instead of server pin",
                            checked = fields.grpcCdn,
                            onCheckedChange = { onFieldsChange(fields.copy(grpcCdn = it)) }
                        )
                    }
                }
            }

            Text("Parallel Connections (${fields.parallelConnections})", color = MirageColors.TextSecondary, fontSize = 12.sp)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                (1..4).forEach { count ->
                    FilterChip(
                        selected = fields.parallelConnections == count,
                        onClick = { onFieldsChange(fields.copy(parallelConnections = count)) },
                        label = { Text("${count}x") },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = MirageColors.AccentCyan.copy(alpha = 0.2f),
                            selectedLabelColor = MirageColors.AccentCyan
                        )
                    )
                }
            }

            SettingSwitchRow(
                title = "Dual-Stack Aggregation",
                subtitle = "Load-balance over IPv4 and IPv6 simultaneously",
                checked = fields.dualStack,
                onCheckedChange = { onFieldsChange(fields.copy(dualStack = it)) }
            )
            SettingSwitchRow(
                title = "TCP_NODELAY (Low Latency)",
                subtitle = "Disable Nagle's algorithm for faster interactive packets",
                checked = fields.tcpNodelay,
                onCheckedChange = { onFieldsChange(fields.copy(tcpNodelay = it)) }
            )
            if ("udp" in lowerProtos) {
                ModernField(
                    label = "QUIC Port Hopping Interval (sec, 0 = off)",
                    value = portHopText,
                    keyboardType = KeyboardType.Number,
                    onValueChange = onPortHopChange
                )
            }
            SettingSwitchRow(
                title = "Skip TLS Verification (Insecure)",
                subtitle = "Testing only — disables certificate/pin verification",
                checked = fields.insecure,
                accent = MirageColors.Amber,
                onCheckedChange = { onFieldsChange(fields.copy(insecure = it)) }
            )
        }

        // 2. Credentials
        SectionCard(title = "CREDENTIALS") {
            ModernField("Username", fields.username) { onFieldsChange(fields.copy(username = it)) }
            ModernSecretField("Password", fields.password) { onFieldsChange(fields.copy(password = it)) }
        }

        // 3. Camouflage, Server Pins & Inner Encryption
        SectionCard(title = "CAMOUFLAGE, PINS & INNER ENCRYPTION") {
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

            if ("udp" in lowerProtos) {
                ModernSecretField("QUIC JLS Password (optional)", fields.jlsPassword) {
                    onFieldsChange(fields.copy(jlsPassword = it))
                }
                ModernField("QUIC JLS IV (optional)", fields.jlsIv) {
                    onFieldsChange(fields.copy(jlsIv = it))
                }
            }

            SettingSwitchRow(
                title = "Inner Encryption (ChaCha20-Poly1305)",
                subtitle = "Encrypts tunnel payload end-to-end even behind a TLS-terminating CDN",
                checked = fields.innerEncryption,
                accent = MirageColors.Emerald,
                onCheckedChange = { onFieldsChange(fields.copy(innerEncryption = it)) }
            )
            if (fields.innerEncryption) {
                ModernSecretField("Inner Encryption Key (≥ 32 bytes)", fields.innerKey) {
                    onFieldsChange(fields.copy(innerKey = it))
                }
            }
        }

        // 4. Traffic Obfuscation & Shaping
        SectionCard(title = "OBFUSCATION & TRAFFIC SHAPING") {
            SettingSwitchRow(
                title = "Traffic Obfuscation",
                subtitle = "Weighted random packet padding and timing camouflage",
                checked = fields.obfuscationEnabled,
                onCheckedChange = { onFieldsChange(fields.copy(obfuscationEnabled = it)) }
            )
            SettingSwitchRow(
                title = "TLS Record Padding",
                subtitle = "Pad TLS writes to uniform size tiers (higher resistance, slight overhead)",
                checked = fields.tlsRecordPadding,
                onCheckedChange = { onFieldsChange(fields.copy(tlsRecordPadding = it)) }
            )
            if (fields.obfuscationEnabled) {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Column(modifier = Modifier.weight(1f)) {
                        ModernField("Padding Min (B)", paddingMinText, KeyboardType.Number, onValueChange = onPaddingMinChange)
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        ModernField("Padding Max (B)", paddingMaxText, KeyboardType.Number, onValueChange = onPaddingMaxChange)
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Column(modifier = Modifier.weight(1f)) {
                        ModernField("Jitter Min (ms)", jitterMinText, KeyboardType.Number, onValueChange = onJitterMinChange)
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        ModernField("Jitter Max (ms)", jitterMaxText, KeyboardType.Number, onValueChange = onJitterMaxChange)
                    }
                }
            }
        }

        // 5. Connection & Multiplexing
        SectionCard(title = "CONNECTION & MULTIPLEXING") {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Column(modifier = Modifier.weight(1f)) {
                    ModernField("Tunnel MTU", mtuText, KeyboardType.Number, onValueChange = onMtuChange)
                }
                Column(modifier = Modifier.weight(1f)) {
                    ModernField("Max Lifetime (s, 0=off)", maxLifetimeText, KeyboardType.Number, onValueChange = onMaxLifetimeChange)
                }
            }
            Text("Multiplexing Mode", color = MirageColors.TextSecondary, fontSize = 12.sp)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("round_robin" to "ROUND ROBIN", "active_standby" to "ACTIVE STANDBY").forEach { (key, label) ->
                    FilterChip(
                        selected = fields.muxMode == key,
                        onClick = { onFieldsChange(fields.copy(muxMode = key)) },
                        label = { Text(label, fontSize = 11.sp) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = MirageColors.AccentCyan.copy(alpha = 0.2f),
                            selectedLabelColor = MirageColors.AccentCyan
                        )
                    )
                }
            }
        }

        // 6. Network, DNS & Per-App Split Tunneling
        SectionCard(title = "NETWORK, DNS & SPLIT TUNNELING") {
            OutlinedTextField(
                value = dnsText,
                onValueChange = onDnsChange,
                label = { Text("Custom DNS servers (one IP per line; blank = auto)") },
                modifier = Modifier.fillMaxWidth(),
                minLines = 2,
                shape = RoundedCornerShape(12.dp),
                colors = mirageTextFieldColors()
            )
            OutlinedTextField(
                value = routesText,
                onValueChange = onRoutesChange,
                label = { Text("Custom routes (CIDR per line; blank = full tunnel)") },
                modifier = Modifier.fillMaxWidth(),
                minLines = 2,
                shape = RoundedCornerShape(12.dp),
                colors = mirageTextFieldColors()
            )
            OutlinedTextField(
                value = excludedRoutesText,
                onValueChange = onExcludedRoutesChange,
                label = { Text("Excluded routes (CIDR per line, e.g. 192.168.0.0/16)") },
                modifier = Modifier.fillMaxWidth(),
                minLines = 2,
                shape = RoundedCornerShape(12.dp),
                colors = mirageTextFieldColors()
            )

            Text("Per-App Split Tunneling", color = MirageColors.TextSecondary, fontSize = 12.sp)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(
                    SplitAppMode.ALL_APPS to "All Apps",
                    SplitAppMode.BYPASS_SELECTED to "Bypass Selected",
                    SplitAppMode.ONLY_SELECTED to "Only Selected"
                ).forEach { (mode, label) ->
                    FilterChip(
                        selected = splitMode == mode,
                        onClick = {
                            when (mode) {
                                SplitAppMode.ALL_APPS -> onFieldsChange(
                                    fields.copy(allowedApps = emptyList(), disallowedApps = emptyList())
                                )
                                SplitAppMode.BYPASS_SELECTED -> {
                                    val moved = fields.disallowedApps.ifEmpty { fields.allowedApps }
                                    onFieldsChange(fields.copy(disallowedApps = moved, allowedApps = emptyList()))
                                    showAppPicker = true
                                }
                                SplitAppMode.ONLY_SELECTED -> {
                                    val moved = fields.allowedApps.ifEmpty { fields.disallowedApps }
                                    onFieldsChange(fields.copy(allowedApps = moved, disallowedApps = emptyList()))
                                    showAppPicker = true
                                }
                            }
                        },
                        label = { Text(label) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = MirageColors.AccentCyan.copy(alpha = 0.2f),
                            selectedLabelColor = MirageColors.AccentCyan
                        )
                    )
                }
            }
            if (splitMode != SplitAppMode.ALL_APPS) {
                val count = if (splitMode == SplitAppMode.ONLY_SELECTED) fields.allowedApps.size else fields.disallowedApps.size
                OutlinedButton(
                    onClick = { showAppPicker = true },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, MirageColors.Border)
                ) {
                    Text(
                        text = if (splitMode == SplitAppMode.ONLY_SELECTED) {
                            "Choose Allowed Apps ($count selected)"
                        } else {
                            "Choose Bypassed Apps ($count selected)"
                        },
                        color = MirageColors.TextPrimary
                    )
                }
            }
        }

        // 7. System, Kill-Switch & Logging
        SectionCard(title = "SYSTEM, KILL-SWITCH & LOGGING") {
            Text("Log Level", color = MirageColors.TextSecondary, fontSize = 12.sp)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("error", "warn", "info", "debug").forEach { lvl ->
                    FilterChip(
                        selected = fields.logLevel.equals(lvl, ignoreCase = true),
                        onClick = { onFieldsChange(fields.copy(logLevel = lvl)) },
                        label = { Text(lvl.uppercase()) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = MirageColors.AccentCyan.copy(alpha = 0.2f),
                            selectedLabelColor = MirageColors.AccentCyan
                        )
                    )
                }
            }
            OutlinedButton(
                onClick = {
                    try {
                        context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                    } catch (_: Exception) {
                        // Some OEM builds restrict direct VPN settings intent
                    }
                },
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, MirageColors.Border)
            ) {
                Text("Android Always-On VPN & Kill-Switch Settings", color = MirageColors.TextPrimary, fontSize = 13.sp)
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = onCopyUri,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, MirageColors.Border)
                ) {
                    Text("Copy turbo://", color = MirageColors.TextSecondary, fontSize = 12.sp)
                }
                OutlinedButton(
                    onClick = onExportToml,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, MirageColors.Border)
                ) {
                    Text("Export .toml", color = MirageColors.TextSecondary, fontSize = 12.sp)
                }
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
        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun InstalledAppsPickerDialog(
    isAllowMode: Boolean,
    selectedPackages: Set<String>,
    onDismiss: () -> Unit,
    onConfirm: (Set<String>) -> Unit,
) {
    val context = LocalContext.current
    var allApps by remember { mutableStateOf<List<InstalledAppEntry>>(emptyList()) }
    var search by remember { mutableStateOf("") }
    var chosen by remember { mutableStateOf(selectedPackages) }

    LaunchedEffect(Unit) {
        allApps = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val resolved = pm.queryIntentActivities(launcherIntent, PackageManager.MATCH_ALL)
            resolved
                .mapNotNull { info ->
                    val pkg = info.activityInfo?.packageName ?: return@mapNotNull null
                    if (pkg == context.packageName) return@mapNotNull null
                    val label = info.loadLabel(pm)?.toString().orEmpty().ifBlank { pkg }
                    InstalledAppEntry(pkg, label)
                }
                .distinctBy { it.packageName }
                .sortedBy { it.label.lowercase() }
        }
    }

    val filtered = remember(allApps, search) {
        val q = search.trim().lowercase()
        if (q.isEmpty()) allApps
        else allApps.filter { it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q) }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MirageColors.Card,
        title = {
            Text(
                text = if (isAllowMode) "Only Selected Apps Use VPN" else "Bypass VPN for Selected Apps",
                color = MirageColors.TextPrimary,
                fontSize = 17.sp,
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                ModernField("Search apps", search) { search = it }
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    items(filtered, key = { it.packageName }) { app ->
                        val checked = app.packageName in chosen
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                Text(app.label, color = MirageColors.TextPrimary, fontSize = 14.sp)
                                Text(
                                    app.packageName,
                                    color = MirageColors.TextMuted,
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                            Switch(
                                checked = checked,
                                onCheckedChange = { on ->
                                    chosen = if (on) chosen + app.packageName else chosen - app.packageName
                                },
                                colors = SwitchDefaults.colors(
                                    checkedThumbColor = Color.White,
                                    checkedTrackColor = MirageColors.AccentCyan
                                )
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(chosen) },
                colors = ButtonDefaults.buttonColors(containerColor = MirageColors.AccentBlue)
            ) {
                Text("Apply (${chosen.size})", color = Color.White)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = MirageColors.TextSecondary)
            }
        }
    )
}

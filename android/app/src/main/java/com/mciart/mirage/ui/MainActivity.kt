package com.mciart.mirage.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.mciart.mirage.MirageApp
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

/**
 * Minimal 7B screen (design §11 stage 7B): profile name/host/port/username/
 * password/secret/pins → TOML → validated, encrypted at rest, connect.
 * The full editor is 7C (§8.2). Secrets are never logged; the TOML is only
 * handed to Rust / the encrypted store.
 */
class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Keep the credential/profile screen out of recent-apps snapshots
        // and screenshots (gate note N9).
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        handleDeepLink(intent)
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    MirageScreen()
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleDeepLink(intent)
    }

    private fun handleDeepLink(intent: Intent?) {
        // Cold start (onCreate intent) and warm start (onNewIntent) alike
        // (gate note M7). Deep-link import (design §8.4) lands in 7C.
        // Never log the URI: the full form may carry secrets in its fragment.
        if (intent?.data?.scheme == "mirage") {
            Toast.makeText(
                this,
                "Import via link arrives in a later update",
                Toast.LENGTH_LONG
            ).show()
        }
    }
}

@Composable
private fun MirageScreen() {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    val state by MirageApp.controller.state.collectAsState()
    val logs by MirageApp.controller.logs.collectAsState()

    var fields by remember { mutableStateOf(ProfileFields()) }
    var loaded by remember { mutableStateOf(false) }
    var errorText by remember { mutableStateOf<String?>(null) }
    var pinsText by remember { mutableStateOf("") }

    // Load the stored (encrypted) profile once, off the main thread.
    LaunchedEffect(Unit) {
        val stored = withContext(Dispatchers.IO) { ProfileStore(context.filesDir).load() }
        if (stored != null) {
            fields = stored
            pinsText = stored.serverPins.joinToString("\n")
        }
        loaded = true
    }

    // POST_NOTIFICATIONS after first successful connect (design §9.5),
    // asked at most once per activity lifetime (gate note M4: the state
    // changes every metrics tick while Connected).
    var notifPermissionAsked by remember { mutableStateOf(false) }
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
        serverPins = pinsText.lines().map { it.trim() }.filter { it.isNotEmpty() }
    )

    // VpnService.prepare() consent (design §9.4): non-null intent = ask first.
    var pendingStart by remember { mutableStateOf<(() -> Unit)?>(null) }
    val consentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val start = pendingStart
        pendingStart = null
        if (result.resultCode == android.app.Activity.RESULT_OK) {
            start?.invoke()
        } else {
            errorText = "VPN permission denied"
        }
    }

    fun startVpnWithConsent(start: () -> Unit) {
        val consent = VpnService.prepare(context)
        if (consent == null) {
            start()
        } else {
            pendingStart = start
            consentLauncher.launch(consent)
        }
    }

    fun saveAndConnect() {
        val profile = currentFields()
        val fastFail = profile.fastFailError()
        if (fastFail != null) {
            errorText = fastFail
            return
        }
        errorText = null
        scope.launch {
            // Rust is the source of truth: validate before saving/connecting.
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
            startVpnWithConsent {
                // minSdk is 26, so startForegroundService always exists.
                val intent = MirageVpnService.startIntent(
                    context, MirageVpnService.PRIMARY_PROFILE_ID
                )
                context.startForegroundService(intent)
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Mirage", style = MaterialTheme.typography.headlineMedium)
        Text(statusLine(state), style = MaterialTheme.typography.bodyMedium)
        if (state is VpnState.Error) {
            Text(
                "Error: ${(state as VpnState.Error).message}",
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall
            )
        }

        Field("Profile name", fields.name) { fields = fields.copy(name = it) }
        Field("Server host", fields.host) { fields = fields.copy(host = it) }
        Field("Port", fields.port.toString(), KeyboardType.Number) { text ->
            fields = fields.copy(port = text.toIntOrNull() ?: 0)
        }
        Field("Username", fields.username) { fields = fields.copy(username = it) }
        SecretField("Password", fields.password) { fields = fields.copy(password = it) }
        SecretField("Camouflage secret", fields.secret) { fields = fields.copy(secret = it) }
        OutlinedTextField(
            value = pinsText,
            onValueChange = { pinsText = it },
            label = { Text("Server pins (one sha256/… per line)") },
            modifier = Modifier.fillMaxWidth(),
            minLines = 2
        )

        errorText?.let {
            Text(it, color = MaterialTheme.colorScheme.error)
        }

        val busy = state is VpnState.Connecting || state is VpnState.Preparing ||
            state is VpnState.Disconnecting
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(
                onClick = { saveAndConnect() },
                enabled = loaded && !busy && state !is VpnState.Connected
            ) {
                Text("Connect")
            }
            OutlinedButton(
                onClick = {
                    val stopIntent = Intent(context, MirageVpnService::class.java).apply {
                        action = MirageVpnService.ACTION_DISCONNECT
                    }
                    try {
                        context.startService(stopIntent)
                    } catch (_: Exception) {
                        MirageApp.controller.disconnect()
                    }
                },
                enabled = state !is VpnState.Disconnected
            ) {
                Text("Disconnect")
            }
        }

        Spacer(Modifier.height(8.dp))
        Text("Logs", style = MaterialTheme.typography.titleMedium)
        // Ring-buffer preview (full Logs screen is 7C). Newest last.
        Text(
            logs.takeLast(40).joinToString("\n").ifBlank { "(no log lines yet)" },
            style = MaterialTheme.typography.bodySmall
        )
    }
}

@Composable
private fun Field(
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
        modifier = Modifier.fillMaxWidth()
    )
}

@Composable
private fun SecretField(label: String, value: String, onChange: (String) -> Unit) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        modifier = Modifier.fillMaxWidth()
    )
}

private fun statusLine(state: VpnState): String = when (state) {
    VpnState.Disconnected -> "Disconnected"
    VpnState.Preparing -> "Preparing…"
    VpnState.Connecting -> "Connecting…"
    is VpnState.Connected -> {
        val m = state.metrics
        "Connected · proto=${m.activeProtocol.ifBlank { "-" }} · " +
            "↓${m.bytesReceived}B ↑${m.bytesSent}B · up ${m.uptimeSeconds}s"
    }
    VpnState.Disconnecting -> "Disconnecting…"
    is VpnState.Error -> "Error (${state.code}): ${state.message}"
    is VpnState.Reconnecting -> "Reconnecting in ${state.nextDelayMs} ms (attempt ${state.attempt})"
}

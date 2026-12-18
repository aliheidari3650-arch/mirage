package com.mciart.mirage.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mciart.mirage.model.ProfileFields
import com.mciart.mirage.model.displayName

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ProfilesTab(
    profiles: List<ProfileFields>,
    activeId: String,
    tunnelActive: Boolean,
    errorText: String?,
    statusNotice: String?,
    onScanQr: () -> Unit,
    onImportFile: () -> Unit,
    onPasteClipboard: () -> Unit,
    onNewProfile: () -> Unit,
    onSelectProfile: (ProfileFields) -> Unit,
    onEditProfile: (ProfileFields) -> Unit,
    onDuplicateProfile: (ProfileFields) -> Unit,
    onCopyUri: (ProfileFields) -> Unit,
    onExportToml: (ProfileFields) -> Unit,
    onDeleteProfile: (ProfileFields) -> Unit,
) {
    var profileToDelete by remember { mutableStateOf<ProfileFields?>(null) }

    val deleting = profileToDelete
    if (deleting != null) {
        AlertDialog(
            onDismissRequest = { profileToDelete = null },
            containerColor = MirageColors.Card,
            title = { Text("Delete Profile", color = MirageColors.TextPrimary, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    "Remove \"${deleting.displayName()}\" from encrypted storage?",
                    color = MirageColors.TextSecondary
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        onDeleteProfile(deleting)
                        profileToDelete = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MirageColors.Coral)
                ) {
                    Text("Delete", color = Color.White)
                }
            },
            dismissButton = {
                TextButton(onClick = { profileToDelete = null }) {
                    Text("Cancel", color = MirageColors.TextSecondary)
                }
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
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text(
                    text = "Configs & Servers",
                    color = MirageColors.TextPrimary,
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Scan QR, import .toml, or switch active server",
                    color = MirageColors.TextMuted,
                    fontSize = 12.sp
                )
            }
            StatusPill(text = "${profiles.size} saved", accent = MirageColors.AccentCyan)
        }

        // Quick Import & Add Grid
        SectionCard(title = "QUICK IMPORT") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                QuickActionTile(
                    icon = Icons.Default.QrCodeScanner,
                    label = "Scan QR",
                    accent = MirageColors.AccentCyan,
                    modifier = Modifier.weight(1f),
                    onClick = onScanQr
                )
                QuickActionTile(
                    icon = Icons.Default.FileOpen,
                    label = "Import .toml",
                    accent = MirageColors.Emerald,
                    modifier = Modifier.weight(1f),
                    onClick = onImportFile
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                QuickActionTile(
                    icon = Icons.Default.ContentPaste,
                    label = "Paste Link/TOML",
                    accent = MirageColors.Amber,
                    modifier = Modifier.weight(1f),
                    onClick = onPasteClipboard
                )
                QuickActionTile(
                    icon = Icons.Default.Add,
                    label = "New Manual",
                    accent = MirageColors.TextPrimary,
                    modifier = Modifier.weight(1f),
                    onClick = onNewProfile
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

        if (profiles.isEmpty()) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = MirageColors.Card,
                border = BorderStroke(1.dp, MirageColors.Border)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "No configs saved yet",
                        color = MirageColors.TextPrimary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Scan a QR code from your Turbo Web Panel or import a .toml file above.",
                        color = MirageColors.TextSecondary,
                        fontSize = 13.sp
                    )
                }
            }
        } else {
            profiles.forEach { profile ->
                val isSelected = profile.id == activeId
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !tunnelActive) { onSelectProfile(profile) },
                    shape = RoundedCornerShape(18.dp),
                    color = MirageColors.Card,
                    border = BorderStroke(
                        width = if (isSelected) 1.5.dp else 1.dp,
                        color = if (isSelected) MirageColors.AccentCyan else MirageColors.Border
                    )
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                modifier = Modifier.weight(1f),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                if (isSelected) {
                                    Icon(
                                        Icons.Default.CheckCircle,
                                        contentDescription = "Active",
                                        tint = MirageColors.Emerald,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                                Column {
                                    Text(
                                        text = profile.displayName(),
                                        color = MirageColors.TextPrimary,
                                        fontSize = 16.sp,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                    Text(
                                        text = "${profile.host}:${profile.port}",
                                        color = MirageColors.TextSecondary,
                                        fontSize = 12.sp,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            }
                            if (isSelected) {
                                StatusPill(text = "ACTIVE", accent = MirageColors.Emerald)
                            }
                        }

                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            MiniBadge(profile.mode.uppercase(), MirageColors.AccentCyan)
                            profile.protocols.forEach { proto ->
                                MiniBadge(proto.uppercase(), MirageColors.TextSecondary)
                            }
                            if (profile.innerEncryption) {
                                MiniBadge("INNER-ENC", MirageColors.Emerald)
                            }
                            if (profile.dualStack) {
                                MiniBadge("DUAL-STACK", MirageColors.Amber)
                            }
                            if (profile.allowedApps.isNotEmpty() || profile.disallowedApps.isNotEmpty()) {
                                MiniBadge("SPLIT-APP", MirageColors.Amber)
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            if (!isSelected) {
                                OutlinedButton(
                                    onClick = { onSelectProfile(profile) },
                                    enabled = !tunnelActive,
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, MirageColors.AccentCyan.copy(alpha = 0.6f))
                                ) {
                                    Text("Switch", color = MirageColors.AccentCyan, fontSize = 12.sp)
                                }
                            } else {
                                Spacer(Modifier.width(4.dp))
                            }

                            Row(horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                                IconButton(onClick = { onEditProfile(profile) }) {
                                    Icon(Icons.Default.Edit, contentDescription = "Edit", tint = MirageColors.TextPrimary, modifier = Modifier.size(19.dp))
                                }
                                IconButton(onClick = { onCopyUri(profile) }) {
                                    Icon(Icons.Default.ContentCopy, contentDescription = "Copy turbo:// link", tint = MirageColors.TextSecondary, modifier = Modifier.size(19.dp))
                                }
                                IconButton(onClick = { onExportToml(profile) }) {
                                    Icon(Icons.Default.Share, contentDescription = "Export TOML", tint = MirageColors.TextSecondary, modifier = Modifier.size(19.dp))
                                }
                                IconButton(onClick = { onDuplicateProfile(profile) }) {
                                    Icon(Icons.Default.Add, contentDescription = "Duplicate", tint = MirageColors.TextSecondary, modifier = Modifier.size(19.dp))
                                }
                                IconButton(
                                    enabled = !(tunnelActive && isSelected),
                                    onClick = { profileToDelete = profile }
                                ) {
                                    Icon(
                                        Icons.Default.Delete,
                                        contentDescription = "Delete",
                                        tint = if (tunnelActive && isSelected) MirageColors.TextMuted else MirageColors.Coral,
                                        modifier = Modifier.size(19.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun QuickActionTile(
    icon: ImageVector,
    label: String,
    accent: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    Surface(
        modifier = modifier.clickable(onClick = onClick),
        shape = RoundedCornerShape(14.dp),
        color = MirageColors.Surface,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.35f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(icon, contentDescription = label, tint = accent, modifier = Modifier.size(20.dp))
            Text(
                text = label,
                color = MirageColors.TextPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium
            )
        }
    }
}

@Composable
private fun MiniBadge(text: String, color: Color) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = color.copy(alpha = 0.14f)
    ) {
        Text(
            text = text,
            color = color,
            fontSize = 10.sp,
            fontWeight = FontWeight.SemiBold,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp)
        )
    }
}

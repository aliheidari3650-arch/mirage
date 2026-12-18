package com.mciart.mirage.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mciart.mirage.VpnState
import kotlin.math.ln
import kotlin.math.pow

internal object MirageColors {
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

internal val MirageDarkColorScheme = darkColorScheme(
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

@Composable
internal fun SectionCard(
    title: String,
    subtitle: String? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = MirageColors.Card,
        border = BorderStroke(1.dp, MirageColors.Border)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = title,
                    color = MirageColors.TextMuted,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 1.sp
                )
                if (subtitle != null) {
                    Text(
                        text = subtitle,
                        color = MirageColors.TextSecondary,
                        fontSize = 12.sp
                    )
                }
            }
            content()
        }
    }
}

@Composable
internal fun SettingSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    accent: Color = MirageColors.AccentCyan,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(end = 12.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = title,
                color = MirageColors.TextPrimary,
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium
            )
            Text(
                text = subtitle,
                color = MirageColors.TextSecondary,
                fontSize = 12.sp,
                lineHeight = 16.sp
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = accent,
                uncheckedThumbColor = MirageColors.TextSecondary,
                uncheckedTrackColor = MirageColors.Control,
                uncheckedBorderColor = MirageColors.Border
            )
        )
    }
}

@Composable
internal fun ModernField(
    label: String,
    value: String,
    keyboardType: KeyboardType = KeyboardType.Text,
    placeholder: String? = null,
    onValueChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        placeholder = placeholder?.let { { Text(it, color = MirageColors.TextMuted) } },
        singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        colors = mirageTextFieldColors()
    )
}

@Composable
internal fun ModernSecretField(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
) {
    var visible by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            TextButton(onClick = { visible = !visible }) {
                Text(
                    if (visible) "Hide" else "Show",
                    color = MirageColors.AccentCyan,
                    fontSize = 12.sp
                )
            }
        },
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        colors = mirageTextFieldColors()
    )
}

@Composable
internal fun mirageTextFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = MirageColors.AccentCyan,
    unfocusedBorderColor = MirageColors.Border,
    focusedLabelColor = MirageColors.AccentCyan,
    unfocusedLabelColor = MirageColors.TextSecondary,
    focusedTextColor = MirageColors.TextPrimary,
    unfocusedTextColor = MirageColors.TextPrimary,
    cursorColor = MirageColors.AccentCyan,
    focusedContainerColor = MirageColors.Surface,
    unfocusedContainerColor = MirageColors.Surface,
)

@Composable
internal fun StatusPill(text: String, accent: Color) {
    Surface(
        shape = RoundedCornerShape(999.dp),
        color = accent.copy(alpha = 0.16f),
        border = BorderStroke(1.dp, accent.copy(alpha = 0.45f))
    ) {
        Text(
            text = text,
            color = accent,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp)
        )
    }
}

@Composable
internal fun MetricTile(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(16.dp),
        color = MirageColors.Card,
        border = BorderStroke(1.dp, MirageColors.Border)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(
                text = label,
                color = MirageColors.TextMuted,
                fontSize = 10.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.8.sp
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = value,
                color = accent,
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace
            )
        }
    }
}

internal fun shortStatus(state: VpnState): String = when (state) {
    VpnState.Disconnected -> "DISCONNECTED"
    VpnState.Preparing -> "PREPARING"
    VpnState.Connecting -> "CONNECTING"
    is VpnState.Connected -> "PROTECTED"
    VpnState.Disconnecting -> "STOPPING"
    is VpnState.Error -> "ERROR"
    is VpnState.Reconnecting -> "RETRY #${state.attempt}"
}

internal fun formatBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val exp = (ln(bytes.toDouble()) / ln(1024.0)).toInt().coerceAtMost(4)
    val unit = "KMGT"[exp - 1]
    val value = bytes / 1024.0.pow(exp.toDouble())
    return String.format("%.1f %sB", value, unit)
}

internal fun formatUptime(seconds: Long): String {
    val h = seconds / 3600
    val m = (seconds % 3600) / 60
    val s = seconds % 60
    return if (h > 0) String.format("%d:%02d:%02d", h, m, s) else String.format("%02d:%02d", m, s)
}

package com.ambry.nhcommander.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val NhGreen = Color(0xFF39D353)
val NhTeal = Color(0xFF2DD4BF)
val NhBlue = Color(0xFF60A5FA)
val NhSurface = Color(0xFF10171F)
val NhSurfaceElevated = Color(0xFF17222E)
val NhBackground = Color(0xFF090D12)
val NhOutline = Color(0xFF26384B)
val NhRed = Color(0xFFF87171)
val NhAmber = Color(0xFFFBBF24)

private val NhColors = darkColorScheme(
    primary = NhGreen,
    onPrimary = Color(0xFF00210B),
    primaryContainer = Color(0xFF0E3320),
    onPrimaryContainer = Color(0xFF9EF5B2),
    secondary = NhBlue,
    onSecondary = Color(0xFF061B33),
    secondaryContainer = Color(0xFF132944),
    onSecondaryContainer = Color(0xFFBFDBFE),
    tertiary = NhTeal,
    background = NhBackground,
    onBackground = Color(0xFFE5EDF5),
    surface = NhSurface,
    onSurface = Color(0xFFDCE6F2),
    surfaceVariant = NhSurfaceElevated,
    onSurfaceVariant = Color(0xFF94A8BF),
    outline = NhOutline,
    outlineVariant = Color(0xFF1B2836),
    error = NhRed,
    onError = Color(0xFF2B0000),
    errorContainer = Color(0xFF3B1518),
    onErrorContainer = Color(0xFFFECACA),
)

@Composable
fun NHTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = NhColors, typography = Typography(), content = content)
}

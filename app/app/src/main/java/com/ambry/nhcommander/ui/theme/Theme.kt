package com.ambry.nhcommander.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val NhColors = darkColorScheme(
    primary = Color(0xFF00FF00),
    onPrimary = Color(0xFF001400),
    secondary = Color(0xFF00CC55),
    onSecondary = Color(0xFF001400),
    background = Color(0xFF000000),
    onBackground = Color(0xFF00FF66),
    surface = Color(0xFF0A0A0A),
    onSurface = Color(0xFF00FF66),
    surfaceVariant = Color(0xFF111111),
    onSurfaceVariant = Color(0xFF00CC55),
    error = Color(0xFFFF3030),
    onError = Color(0xFF140000),
)

@Composable
fun NHTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = NhColors, content = content)
}

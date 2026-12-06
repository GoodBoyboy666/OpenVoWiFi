package com.furwolf.openvowifi.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

private val LightColors = lightColorScheme(
    primary = Color(0xFF0A66C2),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD6E9FF),
    onPrimaryContainer = Color(0xFF001D36),
    secondary = Color(0xFF198754),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFD1F2E1),
    onSecondaryContainer = Color(0xFF002111),
    tertiary = Color(0xFF5E5CE6),
    background = Color(0xFFF6F8FB),
    onBackground = Color(0xFF171C22),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF171C22),
    surfaceVariant = Color(0xFFE9EEF5),
    onSurfaceVariant = Color(0xFF4C5664),
    outline = Color(0xFFD0D7E2),
    error = Color(0xFFD93025),
    onError = Color.White,
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF410002)
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF7BB8FF),
    onPrimary = Color(0xFF00325A),
    primaryContainer = Color(0xFF004980),
    onPrimaryContainer = Color(0xFFD6E9FF),
    secondary = Color(0xFF6DD5A0),
    onSecondary = Color(0xFF003820),
    secondaryContainer = Color(0xFF005232),
    onSecondaryContainer = Color(0xFFD1F2E1),
    tertiary = Color(0xFFA7A6FF),
    background = Color(0xFF0F131A),
    onBackground = Color(0xFFE6ECF5),
    surface = Color(0xFF161C26),
    onSurface = Color(0xFFE6ECF5),
    surfaceVariant = Color(0xFF222A38),
    onSurfaceVariant = Color(0xFF9AA6B8),
    outline = Color(0xFF333E52),
    error = Color(0xFFFF897D),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A),
    onErrorContainer = Color(0xFFFFDAD6)
)

@Composable
fun OpenVoWiFiTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = true,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> DarkColors
        else -> LightColors
    }

    MaterialTheme(
        colorScheme = colorScheme,
        content = content
    )
}

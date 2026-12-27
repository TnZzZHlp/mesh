package io.mesh.android.ui.theme

import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

data class MeshStatusColors(
    val connected: Color, val connectedContainer: Color, val onConnectedContainer: Color,
    val warning: Color, val warningContainer: Color, val onWarningContainer: Color,
    val relay: Color, val relayContainer: Color, val onRelayContainer: Color
)

internal val DayStatus = MeshStatusColors(
    connected = Color(0xFF047857), connectedContainer = Color(0xFFD1FAE5), onConnectedContainer = Color(0xFF064E3B),
    warning = Color(0xFFB45309), warningContainer = Color(0xFFFEF3C7), onWarningContainer = Color(0xFF78350F),
    relay = Color(0xFF6D28D9), relayContainer = Color(0xFFEDE9FE), onRelayContainer = Color(0xFF4C1D95)
)

internal val NightStatus = MeshStatusColors(
    connected = Color(0xFF34D399), connectedContainer = Color(0xFF063E2E), onConnectedContainer = Color(0xFFA7F3D0),
    warning = Color(0xFFFBBF24), warningContainer = Color(0xFF452B06), onWarningContainer = Color(0xFFFDE68A),
    relay = Color(0xFFC4B5FD), relayContainer = Color(0xFF322361), onRelayContainer = Color(0xFFEDE9FE)
)

internal val LocalMeshStatusColors = staticCompositionLocalOf { DayStatus }

val MeshStatus: MeshStatusColors
    @Composable @ReadOnlyComposable get() = LocalMeshStatusColors.current

internal val MeshLightColorScheme = lightColorScheme(
    primary = Color(0xFF1D4ED8), onPrimary = Color.White,
    primaryContainer = Color(0xFFDBEAFE), onPrimaryContainer = Color(0xFF173A89),
    secondary = Color(0xFF425B80), onSecondary = Color.White,
    secondaryContainer = Color(0xFFE1EAFE), onSecondaryContainer = Color(0xFF193C80),
    tertiary = DayStatus.relay, onTertiary = Color.White,
    tertiaryContainer = DayStatus.relayContainer, onTertiaryContainer = DayStatus.onRelayContainer,
    background = Color(0xFFF5F7FA), onBackground = Color(0xFF111827),
    surface = Color(0xFFF5F7FA), onSurface = Color(0xFF111827),
    surfaceVariant = Color(0xFFEEF2F6), onSurfaceVariant = Color(0xFF475569),
    surfaceTint = Color(0xFF1D4ED8), surfaceBright = Color.White, surfaceDim = Color(0xFFDCE2EA),
    surfaceContainerLowest = Color.White, surfaceContainerLow = Color.White,
    surfaceContainer = Color(0xFFEEF2F6), surfaceContainerHigh = Color(0xFFE7EDF5),
    surfaceContainerHighest = Color(0xFFDCE4EE),
    outline = Color(0xFF6B798F), outlineVariant = Color(0xFFDCE2EA),
    inverseSurface = Color(0xFF1B2332), inverseOnSurface = Color(0xFFF5F7FA), inversePrimary = Color(0xFF93C5FD)
)

internal val MeshDarkColorScheme = darkColorScheme(
    primary = Color(0xFF60A5FA), onPrimary = Color(0xFF071E42),
    primaryContainer = Color(0xFF183764), onPrimaryContainer = Color(0xFFDBEAFE),
    secondary = Color(0xFFAFC9EF), onSecondary = Color(0xFF10223A),
    secondaryContainer = Color(0xFF22385C), onSecondaryContainer = Color(0xFFDCEAFF),
    tertiary = NightStatus.relay, onTertiary = Color(0xFF28184B),
    tertiaryContainer = NightStatus.relayContainer, onTertiaryContainer = NightStatus.onRelayContainer,
    background = Color(0xFF0B0F17), onBackground = Color(0xFFF1F5F9),
    surface = Color(0xFF0B0F17), onSurface = Color(0xFFF1F5F9),
    surfaceVariant = Color(0xFF1B2332), onSurfaceVariant = Color(0xFFB0BFD4),
    surfaceTint = Color(0xFF60A5FA), surfaceBright = Color(0xFF303C50), surfaceDim = Color(0xFF0B0F17),
    surfaceContainerLowest = Color(0xFF070B11), surfaceContainerLow = Color(0xFF131924),
    surfaceContainer = Color(0xFF1B2332), surfaceContainerHigh = Color(0xFF222E41),
    surfaceContainerHighest = Color(0xFF2B384C),
    outline = Color(0xFF8493AA), outlineVariant = Color(0xFF283449),
    inverseSurface = Color(0xFFE7EDF5), inverseOnSurface = Color(0xFF111827), inversePrimary = Color(0xFF1D4ED8)
)

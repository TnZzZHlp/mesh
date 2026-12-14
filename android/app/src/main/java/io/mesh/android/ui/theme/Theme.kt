package io.mesh.android.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

private val light = lightColorScheme(
    primary = Color(0xff006779), primaryContainer = Color(0xffaceeff), onPrimaryContainer = Color(0xff003640),
    secondary = Color(0xff486269), secondaryContainer = Color(0xffcee7ef), onSecondaryContainer = Color(0xff15353d),
    background = Color(0xfff6fafb), surface = Color(0xfff6fafb), surfaceTint = Color(0xff006779),
    surfaceContainerLow = Color(0xffeff5f7), surfaceContainer = Color(0xffe8eff2),
    surfaceContainerHigh = Color(0xffe1ebef), surfaceContainerHighest = Color(0xffdce6ea)
)
private val dark = darkColorScheme(
    primary = Color(0xff80d4e8), onPrimary = Color(0xff003640),
    primaryContainer = Color(0xff004e5c), onPrimaryContainer = Color(0xffaceeff),
    secondary = Color(0xffb2cbd2), onSecondary = Color(0xff18343b),
    secondaryContainer = Color(0xff304950), onSecondaryContainer = Color(0xffcee7ef),
    background = Color(0xff0e1417), surface = Color(0xff0e1417), surfaceTint = Color(0xff80d4e8),
    surfaceContainerLow = Color(0xff161d20), surfaceContainer = Color(0xff1c2528),
    surfaceContainerHigh = Color(0xff253034), surfaceContainerHighest = Color(0xff303b40)
)

@Composable
fun MeshTheme(content: @Composable () -> Unit) {
    val night = isSystemInDarkTheme()
    val context = LocalContext.current
    val scheme = when {
        Build.VERSION.SDK_INT < Build.VERSION_CODES.S -> if (night) dark else light
        night -> dynamicDarkColorScheme(context)
        else -> dynamicLightColorScheme(context)
    }
    CompositionLocalProvider(LocalMeshStatusColors provides if (night) NightStatus else DayStatus) {
        MaterialTheme(
            colorScheme = scheme, typography = MeshTypography,
            shapes = Shapes(small = RoundedCornerShape(12.dp), large = RoundedCornerShape(16.dp)),
            content = content
        )
    }
}

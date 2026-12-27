package io.mesh.android.ui.theme

import androidx.compose.material3.Typography
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

private val base = Typography()
val MeshTypography = base.copy(
    titleLarge = base.titleLarge.copy(fontWeight = FontWeight.SemiBold, fontFeatureSettings = "tnum"),
    titleMedium = base.titleMedium.copy(fontWeight = FontWeight.SemiBold, fontFeatureSettings = "tnum"),
    titleSmall = base.titleSmall.copy(fontFeatureSettings = "tnum"),
    bodyLarge = base.bodyLarge.copy(fontFeatureSettings = "tnum"),
    bodyMedium = base.bodyMedium.copy(fontFeatureSettings = "tnum"),
    bodySmall = base.bodySmall.copy(fontFeatureSettings = "tnum"),
    labelLarge = base.labelLarge.copy(fontFeatureSettings = "tnum"),
    labelMedium = base.labelMedium.copy(fontFeatureSettings = "tnum"),
    labelSmall = base.labelSmall.copy(fontFeatureSettings = "tnum")
)

private fun TextStyle.numeric() = copy(
    fontFamily = FontFamily.Monospace,
    fontFeatureSettings = "tnum",
    letterSpacing = 0.sp
)

val Numeric = base.bodyMedium.numeric()
val NumericSmall = base.bodySmall.numeric()
val NumericTitle = MeshTypography.titleMedium.numeric()
val NumericHero = base.headlineSmall.numeric().copy(fontSize = 26.sp, fontWeight = FontWeight.Bold)

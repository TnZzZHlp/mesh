package io.mesh.android.ui.theme

import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

data class MeshStatusColors(
    val connected: Color, val connectedContainer: Color, val onConnectedContainer: Color,
    val warning: Color, val warningContainer: Color, val onWarningContainer: Color,
    val relay: Color, val relayContainer: Color
)

internal val DayStatus = MeshStatusColors(
    Color(0xff006849), Color(0xffc2f5de), Color(0xff003826),
    Color(0xff815500), Color(0xffffe2aa), Color(0xff452b00),
    Color(0xff554188), Color(0xffebe1ff)
)
internal val NightStatus = MeshStatusColors(
    Color(0xff83dbb6), Color(0xff114e3c), Color(0xffb3f6d9),
    Color(0xffffc35c), Color(0xff604200), Color(0xffffe2aa),
    Color(0xffe1d5ff), Color(0xff463665)
)
val LocalMeshStatusColors = staticCompositionLocalOf { DayStatus }

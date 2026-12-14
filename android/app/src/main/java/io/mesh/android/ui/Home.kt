package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.mesh.android.ui.theme.*
import androidx.compose.animation.animateColorAsState
import androidx.compose.ui.unit.sp
import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.ui.platform.LocalContext
import io.mesh.android.vpn.*

@Composable
private fun Connect(vm: MeshViewModel, state: TunnelState) {
    val context = LocalContext.current
    val vpn = rememberLauncherForActivityResult(StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) vm.connect() else vm.error = "未授权 VPN，无法连接"
    }
    val prepare = {
        runCatching {
            val request = VpnService.prepare(context)
            if (request == null) vm.connect() else vpn.launch(request)
        }.onFailure { vm.error = "系统无法授权 VPN" }
    }
    val notifications = rememberLauncherForActivityResult(RequestPermission()) { prepare() }
    val running = state.status == TunnelStatus.RUNNING
    Button(onClick = {
        if (running) vm.disconnect()
        else if (Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else prepare()
    }, enabled = !state.changing && !vm.busy, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
        if (state.changing) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
        else Icon(Icons.Default.PowerSettingsNew, null)
        Spacer(Modifier.width(8.dp))
        Text(when (state.status) {
            TunnelStatus.STARTING -> "正在连接…"
            TunnelStatus.STOPPING -> "正在断开…"
            TunnelStatus.RUNNING -> "断开"
            else -> "连接"
        })
    }
}

val TunnelState.changing get() = status == TunnelStatus.STARTING || status == TunnelStatus.STOPPING
fun TunnelState.running(id: String) = status == TunnelStatus.RUNNING && profile?.id == id

@Composable
fun Home(vm: MeshViewModel, state: TunnelState) {
    val active = vm.active ?: return EmptyNetwork(vm)
    val connected = state.running(active.id)
    val data = state.snapshot.takeIf { connected }
    val failed = state.status == TunnelStatus.ERROR && (state.profile == null || state.profile.id == active.id)
    val colors = MaterialTheme.colorScheme
    val status = LocalMeshStatusColors.current
    val (label, background, ink) = when {
        connected -> Triple("已连接", status.connectedContainer, status.onConnectedContainer)
        failed -> Triple("连接异常", colors.errorContainer, colors.onErrorContainer)
        state.changing -> Triple(if (state.status == TunnelStatus.STARTING) "正在连接" else "正在断开",
            colors.secondaryContainer, colors.onSecondaryContainer)
        else -> Triple("未连接", colors.surfaceContainerHigh, colors.onSurface)
    }
    val color by animateColorAsState(background, label = "连接状态")
    PageColumn {
        Section(color = color, ink = ink) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Tag(label, ink.copy(alpha = .1f), ink)
                if (connected) Tag(if (state.idle) "节能" else "活跃", status.connected, status.connectedContainer)
            }
            BoxWithConstraints(Modifier.fillMaxWidth().padding(vertical = 12.dp)) {
                val ip = data?.optStringOrNull("local_ip") ?: "—"
                val size = (maxWidth.value / (ip.length * .64f)).coerceIn(18f, 32f)
                Text(ip, style = Numeric.copy(fontSize = size.sp, lineHeight = (size * 1.25f).sp))
            }
            if (failed) state.lastError?.let { Text(it) }
            Connect(vm, state)
        }
        ExitCard(vm, state)
        Section("身份与路由") {
            IdentifierRow(vm, "Node ID", data?.optStringOrNull("local_node_id") ?: active.nodeId)
            if (!connected) IdentifierRow(vm, "Request ID", active.requestId)
            Routes(state.subnets.takeIf { connected }.orEmpty())
        }
    }
}

@Composable
fun Routes(routes: List<String>) {
    HorizontalDivider()
    Text("子网路由", style = MaterialTheme.typography.labelLarge)
    if (routes.isEmpty()) Text("暂无路由", color = MaterialTheme.colorScheme.onSurfaceVariant)
    routes.forEach { Text(it, style = Numeric) }
}

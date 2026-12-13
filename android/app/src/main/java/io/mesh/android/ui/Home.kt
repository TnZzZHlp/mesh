package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import io.mesh.android.storage.Profile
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
    Action(if (running) "断开" else "连接", true, !state.changing, Modifier.fillMaxWidth()) {
        if (running) vm.disconnect()
        else if (Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else prepare()
    }
}

private val TunnelState.changing get() = status == TunnelStatus.STARTING || status == TunnelStatus.STOPPING

@Composable
fun Routes(state: TunnelState) {
    Text("子网路由", style = MaterialTheme.typography.titleMedium)
    Data(state.subnets.joinToString("\n").ifBlank { "—" })
}

@Composable
fun Home(vm: MeshViewModel, state: TunnelState) {
    val context = LocalContext.current
    var deleting by remember { mutableStateOf<Profile?>(null) }
    val active = vm.active
    val data = state.snapshot
    val status = when (state.status) {
        TunnelStatus.STOPPED -> "未连接"
        TunnelStatus.STARTING -> "正在连接"
        TunnelStatus.RUNNING -> "已连接"
        TunnelStatus.STOPPING -> "正在断开"
        TunnelStatus.ERROR -> if (state.profile == null || state.profile.id == active?.id) "连接异常" else "未连接"
    }
    if (active != null) {
        Panel {
            Text(active.name, style = MaterialTheme.typography.headlineSmall)
            Data("$status  /  ${data?.optString("local_ip") ?: "—"}")
            if (state.status == TunnelStatus.RUNNING) {
                Text(if (state.idle) "功耗模式 · 节能" else "功耗模式 · 活跃")
            }
            if (state.status == TunnelStatus.ERROR && (state.profile == null || state.profile.id == active.id)) {
                state.lastError?.let { Text(it) }
            }
            Connect(vm, state)
            Identifier("Node ID", data?.optString("local_node_id") ?: active.nodeId)
            if (data == null) Identifier("Request ID", active.requestId)
            Routes(state)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action("节点与路径") { vm.page = Page.DIAGNOSTICS }
                Action("网络设置", enabled = !state.changing) { vm.settings() }
            }
            Action("系统电池优化") {
                runCatching { context.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
                    .onFailure { vm.error = "请在系统设置中手动打开电池优化" }
            }
        }
    }
    Text("网络  /  ${vm.profiles.size}", style = MaterialTheme.typography.titleLarge)
    Action("新建 Profile", active == null, !state.changing, Modifier.fillMaxWidth()) { vm.page = Page.JOIN }
    vm.profiles.forEach { p ->
        val selected = p.id == active?.id
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(if (selected) "当前 · ${p.name}" else p.name, selected, !state.changing, Modifier.weight(1f)) {
                if (!selected) vm.select(p.id)
            }
            Action("删除", enabled = !state.changing) { deleting = p }
        }
    }
    deleting?.let { p ->
        AlertDialog(onDismissRequest = { deleting = null }, containerColor = Color.White,
            title = { Text("删除 ${p.name}？") },
            text = { Text("将永久删除此网络的本机身份。若已连接，将先断开 VPN。") },
            dismissButton = { Action("取消") { deleting = null } },
            confirmButton = { Action("确认删除", true) { deleting = null; vm.delete(p.id) } })
    }
}

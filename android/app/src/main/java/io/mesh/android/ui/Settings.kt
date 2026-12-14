package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.mesh.android.ui.theme.Numeric
import android.content.Intent
import android.provider.Settings as SystemSettings
import androidx.compose.foundation.clickable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import io.mesh.android.storage.*
import io.mesh.android.vpn.TunnelState

@Composable
private fun SettingRow(title: String, detail: String? = null, click: () -> Unit) {
    ListItem(
        modifier = Modifier.clickable(onClick = click),
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        headlineContent = { Text(title) },
        supportingContent = detail?.let { { Text(it) } },
        trailingContent = { Icon(Icons.Default.ChevronRight, null) }
    )
}

@Composable
private fun SwitchRow(title: String, checked: Boolean, hint: String? = null, change: (Boolean) -> Unit) {
    ListItem(
        modifier = Modifier.toggleable(checked, role = Role.Switch, onValueChange = change),
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        headlineContent = { Text(title) },
        supportingContent = hint?.let { { Text(it) } },
        trailingContent = { Switch(checked, null) }
    )
}

@Composable
fun Settings(vm: MeshViewModel, state: TunnelState) {
    val profile = vm.draft ?: return EmptyNetwork(vm, "请先加入网络，再配置传输与分流")
    val context = LocalContext.current
    val members = remember(state, profile.id) { state.members(profile.id) }
    var choosing by remember { mutableStateOf(false) }
    PageColumn {
        Section("出口节点与传输") {
            val exit = profile.exitNodeId
            SettingRow("全局出口节点", members.find { it.id == exit }?.name ?: exit?.abbreviated() ?: "关闭") {
                choosing = true
            }
            SwitchRow("允许 Relay 中继", profile.allowRelay, "重连生效") {
                vm.draft = profile.copy(allowRelay = it)
            }
            OutlinedTextField(vm.excluded, { vm.excluded = it }, Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.small, textStyle = Numeric,
                label = { Text("排除路径网段 (CIDR)") },
                supportingText = { Text("多个网段用逗号分隔，重连生效") })
        }
        DnsSettings(vm, profile)
        Section("分应用分流") {
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                SplitTunnelMode.entries.forEachIndexed { index, mode ->
                    SegmentedButton(
                        selected = profile.splitTunnelMode == mode,
                        onClick = { vm.draft = profile.copy(splitTunnelMode = mode) },
                        shape = SegmentedButtonDefaults.itemShape(index, SplitTunnelMode.entries.size)
                    ) { Text(if (mode == SplitTunnelMode.EXCLUDE) "排除 · 黑名单" else "仅允许 · 白名单") }
                }
            }
            SettingRow("已选 ${profile.splitTunnelPackages.size} 个应用") { vm.page = Page.APP_PICKER }
        }
        Section("系统与维护") {
            SettingRow("系统电池优化") {
                runCatching { context.startActivity(Intent(SystemSettings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
                    .onFailure { vm.error = "请在系统设置中手动打开电池优化" }
            }
        }
    }
    if (choosing) ExitSheet(profile, members.sortedByDescending { it.online }, { choosing = false }) { id ->
        if (id != null && profile.dnsEnabled) vm.message = "已关闭本地 DNS"
        vm.draft = profile.copy(exitNodeId = id, dnsEnabled = id == null && profile.dnsEnabled)
        choosing = false
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DnsSettings(vm: MeshViewModel, profile: Profile) {
    val servers = profile.dnsUpstreams
    val ip = vm.dnsInput.trim()
    val error = when {
        ip.isEmpty() -> null
        !validDns(ip) -> "请输入有效的 DNS 服务器 IP"
        ip in servers -> "此地址已添加"
        servers.size >= 8 -> "最多 8 个上游"
        else -> null
    }
    Section("本地 DNS") {
        SwitchRow("启用本地 DNS (.mesh)", profile.dnsEnabled) { enable ->
            if (enable && profile.exitNodeId != null) vm.message = "已关闭全局出口节点"
            vm.draft = profile.copy(dnsEnabled = enable, exitNodeId = if (enable) null else profile.exitNodeId)
        }
        if (servers.isNotEmpty()) FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            servers.forEach { server ->
                InputChip(false, { vm.draft = profile.copy(dnsUpstreams = servers - server) },
                    label = { Text(server, style = Numeric) },
                    trailingIcon = { Icon(Icons.Default.Close, "移除 $server", Modifier.size(18.dp)) })
            }
        }
        OutlinedTextField(vm.dnsInput, { vm.dnsInput = it }, Modifier.fillMaxWidth(),
            singleLine = true, shape = MaterialTheme.shapes.small, textStyle = Numeric,
            label = { Text("上游 DNS") }, isError = error != null,
            supportingText = { Text(error ?: "IPv4 或 IPv6，最多 8 个") },
            trailingIcon = {
                IconButton({
                    vm.draft = profile.copy(dnsUpstreams = servers + ip)
                    vm.dnsInput = ""
                }, enabled = ip.isNotEmpty() && error == null) { Icon(Icons.Default.Add, "添加上游") }
            })
    }
}

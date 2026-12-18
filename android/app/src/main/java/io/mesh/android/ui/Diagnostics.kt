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
import androidx.compose.foundation.background
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.text.style.TextOverflow
import io.mesh.android.vpn.*
import androidx.compose.foundation.clickable
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.text.TextStyle
import kotlinx.serialization.json.JsonObject

fun TunnelState.members(id: String) = if (running(id)) members else emptyList()

@Composable
fun CopyIp(vm: MeshViewModel, ip: String, style: TextStyle = Numeric) {
    if (ip.isBlank()) return Text("—", style = style)
    Row(Modifier.clickable(onClick = copyAction(vm, "虚拟 IP", ip)).heightIn(min = 40.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text(ip, style = style)
        Icon(Icons.Default.ContentCopy, "复制虚拟 IP", Modifier.padding(start = 6.dp).size(18.dp))
    }
}

@Composable
fun ExitCard(vm: MeshViewModel, state: TunnelState) {
    val active = vm.active ?: return
    val data = state.snapshot.takeIf { state.running(active.id) }
    val id = data?.optStringOrNull("configured_exit_node") ?: active.exitNodeId ?: return
    val member = state.members(active.id).find { it.id == id }
    val status = data?.optStringOrNull("exit_status")
    val reason = when (status) {
        "unreachable" -> "对端不可达，公网 IPv4 已阻断"
        "not_member" -> "节点已移出网络，公网 IPv4 已阻断"
        "policy_expired" -> "策略已过期，流量已阻断"
        else -> null
    }
    val colors = MaterialTheme.colorScheme
    Section("全局出口节点 · IPv4",
        if (reason == null) colors.surfaceContainer else colors.errorContainer,
        if (reason == null) colors.onSurface else colors.onErrorContainer) {
        Text(member?.let { "${it.name} · ${it.ip}" } ?: id.abbreviated(), style = Numeric)
        Text("生效直连规则：${data?.get("exit_bypass_count") ?: 0} 条")
        Text(reason ?: if (status == "active") "已生效" else "已配置，等待生效")
        FilledTonalButton({ vm.setExitNode(active.id, null) }, enabled = !vm.busy && !state.changing) {
            Text("关闭全局出口")
        }
    }
}

@Composable
fun Diagnostics(vm: MeshViewModel, state: TunnelState) {
    val active = vm.active
    val data = state.snapshot
    if (active == null || !state.running(active.id) || data == null) {
        PageColumn {
            Section {
                Icon(Icons.Default.Hub, null, Modifier.size(44.dp).align(Alignment.CenterHorizontally),
                    tint = MaterialTheme.colorScheme.primary)
                Text("连接当前网络后查看节点与路径", Modifier.align(Alignment.CenterHorizontally))
            }
            ExitCard(vm, state)
        }
        return
    }
    var query by rememberSaveable(active.id) { mutableStateOf("") }
    val members = state.members.filter { it.matches(query.trim()) }
    val names = remember(state.members) { state.members.associate { it.ip to it.name } }
    val exit = data.optStringOrNull("configured_exit_node") ?: active.exitNodeId
    LazyColumn(verticalArrangement = Arrangement.spacedBy(14.dp), contentPadding = PaddingValues(16.dp)) {
        item {
            Section("本机") {
                CopyIp(vm, data.optStringOrNull("local_ip").orEmpty(), Numeric.copy(fontSize = MaterialTheme.typography.titleLarge.fontSize))
                Text("Revision ${data.optStringOrNull("revision") ?: "—"} · MTU ${data.optStringOrNull("mtu") ?: "—"}", style = Numeric)
                IdentifierRow(vm, "Node ID", data.optStringOrNull("local_node_id") ?: active.nodeId)
                Routes(state.subnets)
            }
            if (exit != null) {
                Spacer(Modifier.height(12.dp))
                ExitCard(vm, state)
            }
        }
        item { Text("成员节点 (${members.size})", style = MaterialTheme.typography.titleLarge) }
        item {
            OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), singleLine = true,
                label = { Text("搜索昵称、IP 或 Node ID") }, leadingIcon = { Icon(Icons.Default.Search, null) },
                trailingIcon = {
                    if (query.isNotEmpty()) IconButton({ query = "" }) { Icon(Icons.Default.Clear, "清除") }
                })
        }
        if (members.isEmpty()) {
            item {
                Text(
                    if (query.isNotBlank()) "没有匹配的节点" else "暂无其他成员节点",
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        items(members, key = { it.id }) { peer ->
            PeerCard(vm, peer, names, peer.id == exit) {
                vm.setExitNode(active.id, if (peer.id == exit) null else peer.id)
            }
        }
    }
}

@Composable
private fun PeerCard(vm: MeshViewModel, peer: Member, names: Map<String, String>, selected: Boolean, toggle: () -> Unit) {
    val status = LocalMeshStatusColors.current
    Section {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Box(Modifier.size(9.dp).background(if (peer.online) status.connected else MaterialTheme.colorScheme.outline, CircleShape))
            Text(peer.name, Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.titleMedium)
            Tag(peer.connection, MaterialTheme.colorScheme.surfaceContainerHigh, MaterialTheme.colorScheme.onSurface)
        }
        CopyIp(vm, peer.ip)
        peer.route?.let { route ->
            val chain = route.hops.ifEmpty { listOf(peer.ip) }.joinToString(" → ") { names[it] ?: it }
            Text("本机 → $chain" + (route.costMs?.takeIf { it.isFinite() }?.let { " · %.1f ms".format(it) } ?: ""))
        }
        IdentifierRow(vm, "Node ID", peer.id)
        FilterChip(selected, toggle, label = { Text("全局出口节点") }, enabled = !vm.busy && peer.id.isNotBlank(),
            leadingIcon = if (selected) ({ Icon(Icons.Default.Check, null, Modifier.size(18.dp)) }) else null)
        if (peer.paths.isEmpty()) Text("暂无活跃直连路径", color = MaterialTheme.colorScheme.onSurfaceVariant)
        peer.paths.forEach { PathRow(it) }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PathRow(path: JsonObject) {
    val status = LocalMeshStatusColors.current
    val kind = (path["identity"] as? JsonObject)?.optStringOrNull("transport")
    val rtt = path.optStringOrNull("rtt_ms")?.toDoubleOrNull() ?: Double.NaN
    val loss = path.optStringOrNull("loss_rate")?.toDoubleOrNull() ?: Double.NaN
    HorizontalDivider()
    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
        verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (kind == "RelayTcp") Tag("Relay TCP", status.relayContainer, status.relay)
            else Tag(kind?.uppercase() ?: "—", status.connectedContainer, status.onConnectedContainer)
            Text(when (val state = path.optStringOrNull("state")) {
                "Healthy" -> "健康"
                "Degraded" -> "降级"
                "Probing" -> "探测中"
                "Down" -> "失效"
                else -> state ?: "未知"
            }, Modifier.padding(horizontal = 6.dp), style = MaterialTheme.typography.labelSmall)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Metric("RTT", if (rtt.isFinite()) "%.1f ms".format(rtt) else "—")
            Metric("丢包率", if (loss.isFinite()) "%.2f%%".format(loss * 100) else "—")
        }
    }
}

@Composable
private fun Metric(label: String, value: String) {
    Column(Modifier.widthIn(min = 62.dp), horizontalAlignment = Alignment.End) {
        Text(label, style = MaterialTheme.typography.labelSmall)
        Text(value, style = Numeric)
    }
}

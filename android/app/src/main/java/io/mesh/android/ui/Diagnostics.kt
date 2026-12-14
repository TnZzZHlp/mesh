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
import org.json.JSONObject

private fun JSONObject.objects(key: String): List<JSONObject> {
    val array = optJSONArray(key) ?: return emptyList()
    return List(array.length()) { array.optJSONObject(it) }.filterNotNull()
}

class Member(peer: JSONObject) {
    val id = peer.optString("node_id")
    val name = peer.optString("nickname").ifBlank { id.abbreviated() }
    val ip = peer.optString("virtual_ip")
    val paths = peer.objects("paths").filter { it.optString("state") != "Down" }
    val online = paths.any { it.optString("state") in listOf("Healthy", "Degraded") }
}

fun TunnelState.members(id: String) = if (running(id)) snapshot?.objects("peers").orEmpty().map(::Member)
    else emptyList()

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
    val members = remember(data) { state.members(active.id) }
    val exit = data.optStringOrNull("configured_exit_node") ?: active.exitNodeId
    LazyColumn(verticalArrangement = Arrangement.spacedBy(14.dp), contentPadding = PaddingValues(16.dp)) {
        item {
            Section("本机") {
                Text(data.optString("local_ip"), style = Numeric.copy(fontSize = MaterialTheme.typography.titleLarge.fontSize))
                IdentifierRow(vm, "Node ID", data.optStringOrNull("local_node_id") ?: active.nodeId)
                Routes(state.subnets)
            }
            if (exit != null) {
                Spacer(Modifier.height(12.dp))
                ExitCard(vm, state)
            }
        }
        item { Text("成员节点 (${members.size})", style = MaterialTheme.typography.titleLarge) }
        items(members, key = { it.id }) { peer ->
            PeerCard(vm, peer, peer.id == exit) {
                vm.setExitNode(active.id, if (peer.id == exit) null else peer.id)
            }
        }
    }
}

@Composable
private fun PeerCard(vm: MeshViewModel, peer: Member, selected: Boolean, toggle: () -> Unit) {
    val status = LocalMeshStatusColors.current
    Section {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Box(Modifier.size(9.dp).background(if (peer.online) status.connected else MaterialTheme.colorScheme.outline, CircleShape))
            Text(peer.name, Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.titleMedium)
            Text(peer.ip, style = Numeric)
        }
        IdentifierRow(vm, "Node ID", peer.id)
        FilterChip(selected, toggle, label = { Text("全局出口节点") }, enabled = !vm.busy && peer.id.isNotBlank(),
            leadingIcon = if (selected) ({ Icon(Icons.Default.Check, null, Modifier.size(18.dp)) }) else null)
        if (peer.paths.isEmpty()) Text("暂无活跃路径", color = MaterialTheme.colorScheme.onSurfaceVariant)
        peer.paths.forEach { PathRow(it) }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PathRow(path: JSONObject) {
    val status = LocalMeshStatusColors.current
    val kind = path.optJSONObject("identity")?.optString("transport")
    val rtt = path.optDouble("rtt_ms")
    val loss = path.optDouble("loss_rate")
    HorizontalDivider()
    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
        verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (kind == "RelayTcp") Tag("Relay TCP", status.relayContainer, status.relay)
            else Tag(kind?.uppercase() ?: "—", status.connectedContainer, status.onConnectedContainer)
            Text(path.optString("state"), Modifier.padding(horizontal = 6.dp), style = MaterialTheme.typography.labelSmall)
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

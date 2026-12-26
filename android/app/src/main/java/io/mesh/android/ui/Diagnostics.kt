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
import android.os.Build
import androidx.compose.ui.platform.LocalContext
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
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
    val id = data?.optStringOrNull("configured_exit_node") ?: active.exitNodeId
    var choose by rememberSaveable(active.id) { mutableStateOf(false) }
    if (choose) {
        ExitSheet(active, state.members(active.id), { choose = false }) {
            choose = false
            vm.setExitNode(active.id, it)
        }
    }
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
        if (id != null) {
            Text(member?.let { "${it.name} · ${it.ip}" } ?: id.abbreviated(), style = Numeric)
            member?.bestRttMs?.let { Text("%.1f ms".format(it), style = Numeric) }
            if (data != null && !state.vpnPaused) {
                Text("生效直连规则：${data["exit_bypass_count"] ?: 0} 条")
            }
            if (state.running(active.id) && state.droppedBypassCount > 0) {
                Text("已自动裁剪 ${state.droppedBypassCount} 条规则")
            }
            Text(reason ?: when {
                state.vpnPaused -> "VPN 已暂停"
                status == "active" -> "已生效"
                else -> "已配置，等待生效"
            })
        }
        val enabled = !vm.working && !state.changing
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilledTonalButton({ choose = true }, enabled = enabled) {
                Text(if (id == null) "选择出口节点" else "切换节点")
            }
            if (id != null) TextButton({ vm.setExitNode(active.id, null) }, enabled = enabled) {
                Text("关闭全局出口")
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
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
    var filter by rememberSaveable(active.id) { mutableStateOf("全部") }
    val members = state.members.filter {
        it.matches(query.trim()) && when (filter) {
            "在线" -> it.online
            "直连" -> it.online && !it.isRelay
            "中继" -> it.online && it.isRelay
            else -> true
        }
    }
    val context = LocalContext.current
    val names = remember(state.members) { state.members.associate { it.ip to it.name } }
    val exit = data.optStringOrNull("configured_exit_node") ?: active.exitNodeId
    var refreshing by remember { mutableStateOf(false) }
    LaunchedEffect(refreshing) {
        if (refreshing) {
            kotlinx.coroutines.delay(3000)
            refreshing = false
        }
    }
    LaunchedEffect(state.sampledAtElapsedMs) { refreshing = false }
    PullToRefreshBox(isRefreshing = refreshing, onRefresh = {
        refreshing = true
        vm.refreshNow()
    }) {
        LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(14.dp), contentPadding = PaddingValues(16.dp)) {
            item {
                Section("本机") {
                    CopyIp(vm, data.optStringOrNull("local_ip").orEmpty(), Numeric.copy(fontSize = MaterialTheme.typography.titleLarge.fontSize))
                    Text("Revision ${data.optStringOrNull("revision") ?: "—"} · MTU ${data.optStringOrNull("mtu") ?: "—"}", style = Numeric)
                    IdentifierRow(vm, "Node ID", data.optStringOrNull("local_node_id") ?: active.nodeId)
                    Routes(state.subnets)
                    OutlinedButton(copyAction(vm, "诊断报告") {
                        val version = context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty()
                        state.diagnosticReport(version, Build.VERSION.SDK_INT, Build.SUPPORTED_ABIS.firstOrNull().orEmpty())
                    }) {
                        Icon(Icons.Default.ContentCopy, null)
                        Spacer(Modifier.width(8.dp))
                        Text("复制诊断报告")
                    }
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
            item {
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("全部", "在线", "直连", "中继").forEach { label ->
                        FilterChip(filter == label, { filter = label }, label = { Text(label) })
                    }
                }
            }
            if (members.isEmpty()) {
                item {
                    Text(
                        if (query.isNotBlank() || filter != "全部") "没有匹配的节点" else "暂无其他成员节点",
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
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            peer.bestRttMs?.let {
                Tag("%.1f ms".format(it), MaterialTheme.colorScheme.secondaryContainer, MaterialTheme.colorScheme.onSecondaryContainer)
            }
            Text("↑ ${formatBytes(peer.txBytes)} · ↓ ${formatBytes(peer.rxBytes)}", style = Numeric)
        }
        CopyIp(vm, peer.ip)
        peer.route?.let { route ->
            val chain = route.hops.ifEmpty { listOf(peer.ip) }.joinToString(" → ") { names[it] ?: it }
            Text("本机 → $chain")
        }
        IdentifierRow(vm, "Node ID", peer.id)
        FilterChip(selected, toggle, label = { Text("全局出口节点") }, enabled = !vm.working && peer.id.isNotBlank(),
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
            path.optStringOrNull("jitter_ms")?.toDoubleOrNull()?.takeIf { it.isFinite() }?.let { Metric("抖动", "%.1f ms".format(it)) }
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

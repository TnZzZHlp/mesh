package io.mesh.android.ui

import android.os.Build
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.mesh.android.ui.theme.*
import io.mesh.android.vpn.*
import java.util.Locale
import kotlinx.coroutines.delay

fun TunnelState.members(id: String) = if (running(id)) members else emptyList()

@Composable
fun CopyIp(vm: MeshViewModel, ip: String, style: TextStyle = Numeric) {
    if (ip.isNotBlank()) CopyAddress(vm, "虚拟 IP", ip.substringBefore('/')) {
        VirtualIpLabel(ip, style = style)
    }
}

@Composable
private fun CopyAddress(vm: MeshViewModel, label: String, value: String, content: @Composable () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClickLabel = "复制$label", onClick = copyAction(vm, label, value)),
        verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.weight(1f)) { content() }
        Icon(Icons.Default.ContentCopy, null, Modifier.size(48.dp).padding(14.dp), tint = MaterialTheme.colorScheme.primary)
    }
}

private enum class PeerFilter(val label: String, val accepts: (Member) -> Boolean) {
    ALL("全部", { true }),
    ONLINE("在线", { it.online }),
    DIRECT("直连", { it.online && !it.isRelay }),
    RELAY("中继", { it.online && it.isRelay })
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Diagnostics(vm: MeshViewModel, state: TunnelState) {
    val active = vm.active ?: return EmptyNetwork(vm, "加入网络后即可查看节点与路径")
    if (!state.running(active.id) || state.snapshot == null) {
        PageColumn {
            MeshCard {
                Icon(Icons.Default.Hub, null, Modifier.size(40.dp).align(Alignment.CenterHorizontally),
                    tint = MaterialTheme.colorScheme.primary)
                Text(if (state.running(active.id)) "正在获取节点与路径…" else "连接当前网络后查看节点与路径",
                    Modifier.align(Alignment.CenterHorizontally), style = MaterialTheme.typography.titleMedium)
                FilledTonalButton({ vm.page = Page.HOME }, Modifier.align(Alignment.CenterHorizontally)) {
                    Text("返回连接")
                }
            }
            ExitCard(vm, state)
        }
        return
    }
    var query by rememberSaveable(active.id) { mutableStateOf("") }
    var filter by rememberSaveable(active.id) { mutableStateOf(PeerFilter.ALL) }
    val matching = remember(state.members, query) {
        val term = query.trim()
        state.members.filter { it.matches(term) }
    }
    val members = remember(matching, filter) { matching.filter(filter.accepts) }
    val names = remember(state.members) { state.members.filter { it.ip.isNotBlank() }.associate { it.ip to it.name } }
    val exit = state.exitNodeId
    var refreshing by remember { mutableStateOf(false) }
    LaunchedEffect(refreshing) {
        if (refreshing) {
            delay(3000)
            refreshing = false
        }
    }
    LaunchedEffect(state.sampledAtElapsedMs) { refreshing = false }
    PullToRefreshBox(isRefreshing = refreshing, onRefresh = {
        refreshing = true
        vm.refreshNow()
    }) {
        LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(12.dp),
            contentPadding = PaddingValues(16.dp)) {
            item { LocalSummary(vm, state, active.nodeId) }
            if (exit != null) item { ExitCard(vm, state) }
            item {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), singleLine = true,
                        label = { Text("搜索昵称、IP 或 Node ID") }, leadingIcon = { Icon(Icons.Default.Search, null) },
                        trailingIcon = {
                            if (query.isNotEmpty()) IconButton({ query = "" }) { Icon(Icons.Default.Clear, "清除") }
                        })
                    BoxWithConstraints(Modifier.fillMaxWidth()) {
                        val style = MaterialTheme.typography.labelLarge
                        val measurer = rememberTextMeasurer()
                        val labels = PeerFilter.entries.map { it to "${it.label} (${matching.count(it.accepts)})" }
                        val available = with(LocalDensity.current) { ((maxWidth - 24.dp) / 4 - 16.dp).roundToPx() }
                        val fits = labels.all { (_, label) -> measurer.measure(label, style).size.width <= available }
                        Column {
                            labels.chunked(if (fits) 4 else 2).forEach { group ->
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    group.forEach { (option, label) ->
                                        FilterChip(filter == option, { filter = option }, modifier = Modifier.weight(1f),
                                            label = {
                                                Text(label, Modifier.fillMaxWidth().wrapContentWidth(unbounded = true),
                                                    style = style, textAlign = TextAlign.Center, maxLines = 1, softWrap = false)
                                            })
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if (members.isEmpty()) item {
                Text(if (query.isNotBlank() || filter != PeerFilter.ALL) "没有匹配的节点" else "暂无其他成员节点",
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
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
private fun LocalSummary(vm: MeshViewModel, state: TunnelState, nodeId: String) {
    val context = LocalContext.current
    val data = state.snapshot ?: return
    MeshCard(title = "本机网络") {
        Column {
            state.localIps.forEach { CopyIp(vm, it) }
            Text("Revision ${data.optStringOrNull("revision") ?: "—"} · MTU ${data.optStringOrNull("mtu") ?: "—"}",
                style = NumericSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        IdentifierRow(vm, "Node ID", data.optStringOrNull("local_node_id") ?: nodeId)
        CollapsibleRoutes(vm, state.subnets)
        OutlinedButton(copyAction(vm, "脱敏诊断报告") {
            val version = context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty()
            state.diagnosticReport(version, Build.VERSION.SDK_INT, Build.SUPPORTED_ABIS.firstOrNull().orEmpty())
        }) {
            Icon(Icons.Default.ContentCopy, null, Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("复制脱敏诊断报告")
        }
    }
}

private val PeerPath.protocol: String
    get() = listOf(if (transport == "RelayTcp") "Relay TCP" else transport, family)
        .filter(String::isNotBlank).joinToString(" ")

private fun Double?.milliseconds() = this?.let { "%.1f ms".format(Locale.ROOT, it) } ?: "—"

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PeerCard(vm: MeshViewModel, peer: Member, names: Map<String, String>, selected: Boolean, toggle: () -> Unit) {
    var expanded by rememberSaveable(peer.id) { mutableStateOf(false) }
    val tone = when {
        !peer.online -> if (peer.route?.mode == "manual") Tone.Warning else Tone.Neutral
        peer.isRelay -> Tone.Relay
        else -> Tone.Connected
    }
    MeshCard(modifier = Modifier.clip(MaterialTheme.shapes.medium)
        .clickable(onClickLabel = if (expanded) "收起节点详情" else "展开节点详情") { expanded = !expanded }) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                StatusDot(tone)
                Text(peer.name, Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis,
                    style = MaterialTheme.typography.titleMedium)
                if (selected) StatusBadge("出口", Tone.Primary)
                peer.bestRttMs?.let { ms ->
                    Text(ms.milliseconds(), style = Numeric, color = when {
                        ms < 80 -> MeshStatus.connected
                        ms < 200 -> MeshStatus.warning
                        else -> MaterialTheme.colorScheme.error
                    })
                }
                Icon(if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore, null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (peer.ip.isNotEmpty()) Text(peer.ip, Modifier.align(Alignment.CenterVertically), style = NumericSmall)
                StatusBadge(peer.connection, tone)
                val protocol = peer.primaryPath?.protocol.orEmpty()
                if (peer.online && protocol.isNotBlank()) Text(protocol, Modifier.align(Alignment.CenterVertically),
                    style = NumericSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            AnimatedVisibility(expanded,
                enter = expandVertically(tween(200, easing = MeshEaseOut), expandFrom = Alignment.Top) + fadeIn(tween(200)),
                exit = shrinkVertically(tween(200, easing = MeshEaseOut), shrinkTowards = Alignment.Top) + fadeOut(tween(200))) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    HorizontalDivider()
                    Column {
                        peer.managedIps.ifEmpty { listOf(peer.ip) }.forEach { CopyIp(vm, it) }
                        IdentifierRow(vm, "Node ID", peer.id, expandedByDefault = true)
                    }
                    if (peer.route?.mode == "manual" && !peer.route.available) {
                        Surface(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.small,
                            color = MeshStatus.warningContainer, contentColor = MeshStatus.onWarningContainer) {
                            Text("手动指定路由当前不可达（严格模式下不会回退直连）", Modifier.padding(12.dp),
                                style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                    peer.route?.takeIf { !it.isDirect && it.hops.isNotEmpty() }?.let { route ->
                        val chain = route.hops.joinToString(" → ") { names[it] ?: it }
                        Text("本机 → $chain", style = MaterialTheme.typography.bodySmall)
                    }
                    TrafficSummaryRow(peer.txBytes, peer.rxBytes)
                    if (peer.paths.isEmpty()) Text("暂无活跃路径", color = MaterialTheme.colorScheme.onSurfaceVariant)
                    peer.paths.forEach { PathItem(vm, it) }
                    OutlinedButton(toggle, Modifier.fillMaxWidth(), enabled = !vm.blockingBusy && peer.id.isNotBlank()) {
                        Text(if (selected) "关闭全局出口" else "设为全局出口节点")
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PathItem(vm: MeshViewModel, path: PeerPath) {
    val colors = MaterialTheme.colorScheme
    Surface(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.small, color = colors.surfaceContainer) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(path.protocol.ifBlank { "未知协议" }, Modifier.align(Alignment.CenterVertically),
                    style = MaterialTheme.typography.labelLarge)
                if (path.isPrimary) StatusBadge("BEST", Tone.Primary)
                when (path.state) {
                    "Healthy" -> StatusBadge("健康", Tone.Connected)
                    "Degraded" -> StatusBadge("降级", Tone.Warning)
                    "Probing" -> StatusBadge("探测中")
                    else -> StatusBadge("未知")
                }
                if (path.pathId.isNotEmpty()) Text("#${path.pathId}", Modifier.align(Alignment.CenterVertically),
                    style = NumericSmall, color = colors.onSurfaceVariant)
            }
            if (path.remoteAddr.isNotBlank()) CopyAddress(vm, "远端地址", path.remoteAddr) {
                Text(path.remoteAddr, style = NumericSmall)
            }
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Metric("RTT", path.rttMs.milliseconds())
                Metric("抖动", path.jitterMs.milliseconds())
                Metric("丢包率", path.lossRate?.let { "%.2f%%".format(Locale.ROOT, it * 100) } ?: "—")
                Metric("有效带宽", path.effectiveMbps?.let { "%.2f Mbps".format(Locale.ROOT, it) } ?: "—")
                Metric("排队延迟", path.queueDelayMs.milliseconds())
            }
            TrafficSummaryRow(path.txBytes, path.rxBytes, small = true)
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("流量占比", style = MaterialTheme.typography.labelSmall, color = colors.onSurfaceVariant)
                LinearProgressIndicator(progress = { (path.sharePercent / 100).toFloat() }, modifier = Modifier.weight(1f),
                    trackColor = colors.outlineVariant)
                Text("%.1f%%".format(Locale.ROOT, path.sharePercent), style = NumericSmall)
            }
        }
    }
}

@Composable
private fun Metric(label: String, value: String) {
    Column(Modifier.widthIn(min = 68.dp)) {
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = NumericSmall)
    }
}

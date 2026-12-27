package io.mesh.android.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import io.mesh.android.storage.Profile
import io.mesh.android.ui.theme.*
import io.mesh.android.vpn.*
import java.util.Locale
import kotlinx.coroutines.delay

val TunnelState.changing get() = status == TunnelStatus.STARTING || status == TunnelStatus.STOPPING
fun TunnelState.running(id: String) = status == TunnelStatus.RUNNING && profile?.id == id

@Composable
fun Home(
    vm: MeshViewModel,
    state: TunnelState,
    autoConnectTrigger: Int = 0,
    onAutoConnectHandled: () -> Unit = {}
) {
    val active = vm.active ?: return EmptyNetwork(vm)
    val connected = state.running(active.id)
    PageColumn {
        HomeNotices(vm, state, connected)
        ConnectionCard(vm, active, state, autoConnectTrigger, onAutoConnectHandled)
        if (connected && !state.vpnPaused) Traffic(vm, state)
        ExitCard(vm, state)
        MeshCard(title = "本机身份与路由") {
            val data = state.snapshot.takeIf { connected }
            IdentifierRow(vm, "Node ID", data?.optStringOrNull("local_node_id") ?: active.nodeId)
            if (!connected) IdentifierRow(vm, "Request ID", active.requestId)
            if (connected) CollapsibleRoutes(vm, state.subnets)
            else {
                HorizontalDivider()
                Text("连接后同步已审批子网路由", style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun HomeNotices(vm: MeshViewModel, state: TunnelState, connected: Boolean) {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var readiness by remember { mutableStateOf(checkWifiSsidReadiness(context)) }
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) readiness = checkWifiSsidReadiness(context)
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }
    val colors = MaterialTheme.colorScheme
    state.availableUpdate?.takeUnless { vm.updateBannerDismissed }?.let { update ->
        Surface(Modifier.fillMaxWidth(), MaterialTheme.shapes.medium, colors.primaryContainer) {
            Row(Modifier.padding(start = 16.dp, end = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f).padding(vertical = 10.dp)) {
                    Text("发现新版本 ${update.version}", style = MaterialTheme.typography.titleMedium)
                    update.notes?.takeIf { it.isNotBlank() }?.let {
                        Text(it, style = MaterialTheme.typography.bodySmall, maxLines = 3, overflow = TextOverflow.Ellipsis)
                    }
                }
                IconButton(vm::dismissUpdateBanner) { Icon(Icons.Default.Close, "关闭更新提示") }
            }
        }
    }
    if (connected && state.snapshot?.optStringOrNull("policy_expired") == "true") {
        Surface(Modifier.fillMaxWidth(), MaterialTheme.shapes.medium, colors.errorContainer) {
            Text("策略已过期，流量可能受限", Modifier.padding(16.dp), style = MaterialTheme.typography.bodyMedium)
        }
    }
    if (connected && state.needsReconnect) {
        Notice("配置已保存，重连后生效", "立即重连", !vm.working, vm::connect)
    }
    if (vm.trustedSsids.isNotEmpty() && !readiness.canReadInBackground) {
        val reason = when {
            !readiness.hasFineLocation -> "受信任 Wi-Fi 自动暂停需要精确位置权限。"
            !readiness.locationServiceEnabled -> "请打开系统位置信息，以识别受信任 Wi-Fi。"
            else -> "请将位置权限设为「始终允许」，以便在后台识别受信任 Wi-Fi。"
        }
        Notice(reason, "前往设置") { vm.openSettings(SettingsTarget.AUTOMATION) }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ConnectionCard(
    vm: MeshViewModel, active: Profile, state: TunnelState, autoConnectTrigger: Int, onAutoConnectHandled: () -> Unit
) {
    val connected = state.running(active.id)
    val failed = state.status == TunnelStatus.ERROR && (state.profile == null || state.profile.id == active.id)
    val colors = MaterialTheme.colorScheme
    MeshCard {
        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
            verticalArrangement = Arrangement.spacedBy(6.dp)) {
            when {
                connected && state.vpnPaused -> StatusBadge("VPN 已暂停", Tone.Warning)
                connected -> StatusBadge("已连接", Tone.Connected)
                failed -> StatusBadge("连接异常", Tone.Error)
                state.status == TunnelStatus.STARTING -> StatusBadge("正在连接", Tone.Primary)
                state.status == TunnelStatus.STOPPING -> StatusBadge("正在断开", Tone.Warning)
                else -> StatusBadge("未连接")
            }
            if (connected) {
                state.connectedSinceElapsedMs?.let { ConnectionDuration(it) }
                StatusBadge(if (state.idle) "节能" else "活跃")
            }
        }
        if (connected) {
            LocalAddresses(vm, state)
            Text(state.reachability, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant)
            if (state.vpnPaused) {
                Text("当前连接受信任 Wi-Fi「${state.pausedSsid ?: "未知网络"}」，后台连接保持在线。",
                    style = MaterialTheme.typography.bodyMedium)
                FilledTonalButton(vm::resumeVpnOnce, Modifier.fillMaxWidth(), enabled = !vm.blockingBusy) {
                    Text("临时开启 VPN")
                }
            } else if (state.overrideSsid != null) {
                Text("已在「${state.overrideSsid}」临时开启 VPN，离开后自动恢复暂停规则。",
                    style = MaterialTheme.typography.bodyMedium)
                FilledTonalButton(vm::repauseTrusted, Modifier.fillMaxWidth(), enabled = !vm.blockingBusy) {
                    Text("恢复自动暂停")
                }
            }
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(active.nickname.ifBlank { Build.MODEL.orEmpty().ifBlank { "本机" } },
                    style = MaterialTheme.typography.headlineSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(active.name, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(active.networkId.abbreviated(), style = NumericSmall, color = colors.onSurfaceVariant)
            }
            if (active.requestId.isNotBlank() && !state.changing) {
                TextButton(copyAction(vm, "审批信息", active.approvalInfo())) {
                    Icon(Icons.Default.ContentCopy, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("复制审批信息")
                }
            }
            if (failed) state.lastError?.let { Text(it, color = colors.error, style = MaterialTheme.typography.bodyMedium) }
        }
        Connect(vm, state, autoConnectTrigger, onAutoConnectHandled)
    }
}

@Composable
private fun LocalAddresses(vm: MeshViewModel, state: TunnelState) {
    val primary = state.primaryLocalIp
    if (primary == null) {
        Text("正在获取虚拟 IP…", color = MaterialTheme.colorScheme.onSurfaceVariant)
        return
    }
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val available = with(LocalDensity.current) { (maxWidth - 32.dp).toSp().value }
        val size = (available / (.62f * primary.length)).coerceIn(18f, NumericHero.fontSize.value)
        Row(Modifier.clickable(onClick = copyAction(vm, "虚拟 IP", primary)).heightIn(min = 48.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(primary, Modifier.weight(1f, fill = false), style = NumericHero.copy(fontSize = size.sp, lineHeight = (size * 1.25f).sp))
            Icon(Icons.Default.ContentCopy, "复制虚拟 IP", Modifier.size(20.dp), tint = MaterialTheme.colorScheme.primary)
        }
    }
    state.localIps.filter { it.substringBefore('/') != primary }.forEach { ip ->
        Surface(
            onClick = copyAction(vm, "虚拟 IP", ip.substringBefore('/')),
            shape = MaterialTheme.shapes.small,
            color = MaterialTheme.colorScheme.surfaceContainer,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = .5f))
        ) {
            Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                VirtualIpLabel(ip, Modifier.weight(1f), NumericSmall)
                Icon(Icons.Default.ContentCopy, "复制虚拟 IP", Modifier.size(18.dp), tint = MaterialTheme.colorScheme.primary)
            }
        }
    }
}

@Composable
private fun Connect(
    vm: MeshViewModel, state: TunnelState, autoConnectTrigger: Int, onAutoConnectHandled: () -> Unit
) {
    val context = LocalContext.current
    val vpn = rememberLauncherForActivityResult(StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) vm.connect() else vm.error = "未授权 VPN，无法连接"
    }
    fun prepare() {
        runCatching {
            val request = VpnService.prepare(context)
            if (request == null) vm.connect() else vpn.launch(request)
        }.onFailure { vm.error = "系统无法授权 VPN" }
    }
    val notifications = rememberLauncherForActivityResult(RequestPermission()) { prepare() }
    fun requestConnection() {
        if (Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else prepare()
    }
    val running = state.status == TunnelStatus.RUNNING
    LaunchedEffect(autoConnectTrigger, running, state.changing, vm.working) {
        if (autoConnectTrigger > 0 && !state.changing && !vm.working) {
            onAutoConnectHandled()
            if (!running) requestConnection()
        }
    }
    val modifier = Modifier.fillMaxWidth().heightIn(min = 54.dp)
    if (running) {
        OutlinedButton(vm::disconnect, modifier, enabled = !vm.working) {
            Icon(Icons.Default.PowerSettingsNew, null)
            Spacer(Modifier.width(8.dp))
            Text("断开连接")
        }
    } else {
        Button(::requestConnection, modifier, enabled = !state.changing && !vm.working) {
            if (state.changing) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
            else Icon(Icons.Default.PowerSettingsNew, null)
            Spacer(Modifier.width(8.dp))
            Text(when (state.status) {
                TunnelStatus.STARTING -> "正在连接…"
                TunnelStatus.STOPPING -> "正在断开…"
                else -> "连接网络"
            })
        }
    }
}

@Composable
private fun ConnectionDuration(since: Long) {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    fun elapsedMs() = (SystemClock.elapsedRealtime() - since).coerceAtLeast(0L)
    val elapsed by produceState(elapsedMs(), since, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                value = elapsedMs()
                delay(1000L - value % 1000L)
            }
        }
    }
    Text(formatDuration(elapsed), style = NumericTitle)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun Traffic(vm: MeshViewModel, state: TunnelState) {
    val current = state.profile ?: return
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            MetricTile("实时速率", formatRate(state.txBytesPerSec), formatRate(state.rxBytesPerSec), Modifier.weight(1f))
            MetricTile("累计流量", formatBytes(state.txBytes), formatBytes(state.rxBytes), Modifier.weight(1f))
        }
        val policies = buildList {
            if (current.dnsEnabled) add("本地 DNS" to SettingsTarget.DNS)
            if (state.exitStatus == "active") add("全局出口" to SettingsTarget.TRANSPORT)
            if (current.splitTunnelPackages.isNotEmpty()) add("应用分流" to SettingsTarget.DNS)
            if (current.allowRelay) add("Relay" to SettingsTarget.TRANSPORT)
        }
        if (policies.isNotEmpty()) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                policies.forEach { (policy, target) ->
                    SuggestionChip({ vm.openSettings(target) }, label = { Text(policy) },
                        colors = SuggestionChipDefaults.suggestionChipColors(labelColor = MaterialTheme.colorScheme.primary))
                }
            }
        }
    }
}

@Composable
fun ExitCard(vm: MeshViewModel, state: TunnelState) {
    val active = vm.active ?: return
    val connected = state.running(active.id)
    val data = state.snapshot.takeIf { connected }
    val id = data?.optStringOrNull("configured_exit_node") ?: active.exitNodeId
    val members = state.members(active.id)
    var choose by rememberSaveable(active.id) { mutableStateOf(false) }
    if (choose) {
        ExitSheet(active, members, { choose = false }) {
            choose = false
            vm.setExitNode(active.id, it)
        }
    }
    val member = members.find { it.id == id }
    val blocked = connected && !state.vpnPaused && state.exitFailed
    val enabled = !vm.blockingBusy && !state.changing
    MeshCard(title = "全局出口节点", action = {
        TextButton({ choose = true }, enabled = enabled) {
            Text(if (id == null) "选择出口节点" else "切换节点")
        }
    }) {
        if (id == null) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                StatusBadge("未启用")
                Text("仅路由 Mesh 内网与子网，公网流量走本机直连", Modifier.weight(1f),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        } else {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (member == null) Text(id.abbreviated(), style = Numeric)
                    else {
                        Text(member.name, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        val rtt = member.bestRttMs?.let { "%.1f ms".format(Locale.ROOT, it) }
                        Text(listOfNotNull(member.ip.takeIf { it.isNotBlank() }, rtt).joinToString(" · "), style = Numeric,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                when {
                    blocked -> StatusBadge("已阻断", Tone.Error)
                    connected && state.vpnPaused -> StatusBadge("已暂停", Tone.Warning)
                    connected && state.exitStatus == "active" -> StatusBadge("已生效", Tone.Connected)
                    else -> StatusBadge("待生效")
                }
            }
            if (blocked) {
                val reason = when (state.exitStatus) {
                    "not_member" -> "出口节点已移出网络"
                    "policy_expired" -> "网络策略已过期"
                    else -> "出口节点不可达"
                }
                Text("$reason，公网 IPv4 流量已阻断。", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
            }
            if (data != null && !state.vpnPaused) {
                val dropped = if (state.droppedBypassCount > 0) " · 已裁剪 ${state.droppedBypassCount} 条" else ""
                Text("生效直连规则 ${data["exit_bypass_count"] ?: 0} 条$dropped", style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            OutlinedButton({ vm.setExitNode(active.id, null) }, enabled = enabled) { Text("关闭全局出口") }
        }
    }
}

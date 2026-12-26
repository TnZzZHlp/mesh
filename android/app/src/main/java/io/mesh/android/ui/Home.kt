package io.mesh.android.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import kotlinx.coroutines.delay
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import io.mesh.android.ui.theme.*
import io.mesh.android.vpn.*

@Composable
private fun Connect(
    vm: MeshViewModel,
    state: TunnelState,
    autoConnectTrigger: Int,
    onAutoConnectHandled: () -> Unit
) {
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

    LaunchedEffect(autoConnectTrigger, running, state.changing, vm.working) {
        if (autoConnectTrigger > 0 && !running && !state.changing && !vm.working) {
            onAutoConnectHandled()
            if (Build.VERSION.SDK_INT >= 33 &&
                context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            ) {
                notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                prepare()
            }
        }
    }

    if (running && state.vpnPaused) {
        OutlinedButton(
            onClick = { vm.resumeVpnOnce() },
            enabled = !vm.working,
            modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp)
        ) {
            Icon(Icons.Default.VpnKey, null)
            Spacer(Modifier.width(8.dp))
            Text("临时开启 VPN")
        }
    }

    val modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)
    if (running) {
        FilledTonalButton({ vm.disconnect() }, modifier, enabled = !vm.working) {
            Icon(Icons.Default.PowerSettingsNew, null)
            Spacer(Modifier.width(8.dp))
            Text("断开")
        }
        return
    }
    Button(onClick = {
        if (Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else prepare()
    }, enabled = !state.changing && !vm.working, modifier = modifier) {
        if (state.changing) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
        else Icon(Icons.Default.PowerSettingsNew, null)
        Spacer(Modifier.width(8.dp))
        Text(when (state.status) {
            TunnelStatus.STARTING -> "正在连接…"
            TunnelStatus.STOPPING -> "正在断开…"
            else -> "连接"
        })
    }
}

val TunnelState.changing get() = status == TunnelStatus.STARTING || status == TunnelStatus.STOPPING
fun TunnelState.running(id: String) = status == TunnelStatus.RUNNING && profile?.id == id

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun Home(
    vm: MeshViewModel,
    state: TunnelState,
    autoConnectTrigger: Int = 0,
    onAutoConnectHandled: () -> Unit = {}
) {
    val active = vm.active ?: return EmptyNetwork(vm)
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var readiness by remember { mutableStateOf(checkWifiSsidReadiness(context)) }
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                readiness = checkWifiSsidReadiness(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val connected = state.running(active.id)
    val paused = connected && state.vpnPaused
    val data = state.snapshot.takeIf { connected }
    val failed = state.status == TunnelStatus.ERROR && (state.profile == null || state.profile.id == active.id)
    val colors = MaterialTheme.colorScheme
    val status = LocalMeshStatusColors.current
    val (label, background, ink) = when {
        paused -> Triple("后台已连接 · VPN 已暂停", colors.tertiaryContainer, colors.onTertiaryContainer)
        connected -> Triple("已连接", status.connectedContainer, status.onConnectedContainer)
        failed -> Triple("连接异常", colors.errorContainer, colors.onErrorContainer)
        state.changing -> Triple(if (state.status == TunnelStatus.STARTING) "正在连接" else "正在断开",
            colors.secondaryContainer, colors.onSecondaryContainer)
        else -> Triple("未连接", colors.surfaceContainerHigh, colors.onSurface)
    }
    val color by animateColorAsState(background, label = "连接状态")
    PageColumn {
        state.availableUpdate?.takeUnless { vm.updateBannerDismissed }?.let { update ->
            Section(color = colors.primaryContainer, ink = colors.onPrimaryContainer) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("发现新版本 ${update.version}", Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                    IconButton({ vm.dismissUpdateBanner() }) { Icon(Icons.Default.Close, "关闭更新提示") }
                }
                update.notes?.takeIf { it.isNotBlank() }?.let { Text(it, maxLines = 4) }
            }
        }
        if (data?.optStringOrNull("policy_expired") == "true") {
            Section(color = colors.errorContainer, ink = colors.onErrorContainer) {
                Text("策略已过期，流量可能受限", style = MaterialTheme.typography.titleMedium)
            }
        }
        Section(color = color, ink = ink) {
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Tag(label, ink.copy(alpha = .1f), ink)
                if (connected) state.connectedSinceElapsedMs?.let { ConnectionDuration(it) }
                if (connected) Tag(
                    if (state.idle) "节能" else "活跃",
                    if (paused) ink.copy(alpha = .15f) else status.connected,
                    if (paused) ink else status.connectedContainer
                )
            }
            if (paused) {
                Text(
                    "受信任 Wi-Fi：${state.pausedSsid ?: "当前 Wi-Fi"}（后台保活中）",
                    style = MaterialTheme.typography.bodyMedium,
                    color = ink.copy(alpha = .85f)
                )
            }
            BoxWithConstraints(Modifier.fillMaxWidth().padding(vertical = 12.dp)) {
                val ip = data?.optStringOrNull("local_ip") ?: ""
                val size = ((maxWidth.value - 26) / (ip.length.coerceAtLeast(1) * .64f)).coerceIn(18f, 32f)
                CopyIp(vm, ip, Numeric.copy(fontSize = size.sp, lineHeight = (size * 1.25f).sp))
            }
            if (connected) {
                Text(state.reachability)
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Column(Modifier.weight(1f)) {
                        Text("实时速率", style = MaterialTheme.typography.labelMedium)
                        Text("↑ ${formatRate(state.txBytesPerSec)}", style = Numeric)
                        Text("↓ ${formatRate(state.rxBytesPerSec)}", style = Numeric)
                    }
                    Column(Modifier.weight(1f)) {
                        Text("累计流量", style = MaterialTheme.typography.labelMedium)
                        Text("↑ ${formatBytes(state.txBytes)}", style = Numeric)
                        Text("↓ ${formatBytes(state.rxBytes)}", style = Numeric)
                    }
                }
                val rules = buildList {
                    if (!paused && state.profile?.dnsEnabled == true) add("本地 DNS")
                    if (!paused && !state.profile?.splitTunnelPackages.isNullOrEmpty()) add("分应用分流")
                    if (!paused && data?.optStringOrNull("exit_status") == "active") add("全局出口")
                }
                if (rules.isNotEmpty()) Tag(rules.joinToString(" · "), ink.copy(alpha = .1f), ink)
            } else if (active.requestId.isNotBlank()) {
                OutlinedButton(copyAction(vm, "审批信息", active.approvalInfo())) { Text("复制审批信息") }
            }
            if (failed) state.lastError?.let { Text(it) }
            Connect(vm, state, autoConnectTrigger, onAutoConnectHandled)
        }
        if (connected && state.needsReconnect) {
            Section("配置已保存，重连后生效") {
                FilledTonalButton({ vm.connect() }, enabled = !vm.working && !state.changing) { Text("立即重连") }
            }
        }
        if (connected && state.overrideSsid != null) {
            Section("已临时开启 VPN · ${state.overrideSsid}") {
                Text("正在临时覆盖受信任 Wi-Fi，离开后自动恢复暂停规则。")
                OutlinedButton({ vm.repauseTrusted() }, enabled = !vm.working && !state.changing) { Text("恢复暂停") }
            }
        }
        if (vm.trustedSsids.isNotEmpty() && !readiness.canReadInBackground) {
            Section(color = colors.secondaryContainer, ink = colors.onSecondaryContainer) {
                Text(
                    when {
                        !readiness.hasFineLocation -> "已配置受信任 Wi-Fi，但缺少精确定位权限，自动暂停暂未生效（当前安全保持 VPN 开启）。"
                        !readiness.hasBackgroundLocation -> "已配置受信任 Wi-Fi，建议授予「始终允许」位置权限，以确保后台/锁屏时自动切换。"
                        else -> "系统「位置信息」开关已关闭，Android 无法读取 Wi-Fi 名称（当前安全保持 VPN 开启）。"
                    },
                    style = MaterialTheme.typography.bodyMedium
                )
                TextButton(onClick = { vm.settings() }) {
                    Text("前往设置处理")
                }
            }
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
    Text(formatDuration(elapsed), style = Numeric)
}

@Composable
fun Routes(routes: List<String>) {
    HorizontalDivider()
    Text("子网路由", style = MaterialTheme.typography.labelLarge)
    if (routes.isEmpty()) Text("暂无路由", color = MaterialTheme.colorScheme.onSurfaceVariant)
    routes.forEach { Text(it, style = Numeric) }
}

package io.mesh.android.ui

import android.Manifest
import android.app.StatusBarManager
import android.content.ComponentName
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.ImeAction
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import android.provider.Settings as SystemSettings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import io.mesh.android.R
import io.mesh.android.storage.*
import io.mesh.android.ui.theme.Numeric
import io.mesh.android.vpn.*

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
internal fun SwitchRow(
    title: String, checked: Boolean, hint: String? = null, enabled: Boolean = true, change: (Boolean) -> Unit
) {
    ListItem(
        modifier = Modifier.toggleable(checked, enabled = enabled, role = Role.Switch, onValueChange = change),
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        headlineContent = { Text(title) },
        supportingContent = hint?.let { { Text(it) } },
        trailingContent = { Switch(checked, null, enabled = enabled) }
    )
}

@Composable
fun Settings(vm: MeshViewModel, state: TunnelState) {
    val profile = vm.draft
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var exempt by remember { mutableStateOf(false) }
    LaunchedEffect(lifecycleOwner) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            exempt = context.getSystemService(PowerManager::class.java)
                ?.isIgnoringBatteryOptimizations(context.packageName) == true
        }
    }
    val members = remember(state, profile?.id) { profile?.let { state.members(it.id) }.orEmpty() }
    var choosing by remember { mutableStateOf(false) }
    var bypass by remember { mutableStateOf(false) }
    if (bypass && profile != null) ExitBypassSheet(vm, profile) { bypass = false }
    PageColumn {
        if (vm.dirty) {
            Section(color = MaterialTheme.colorScheme.secondaryContainer, ink = MaterialTheme.colorScheme.onSecondaryContainer) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("有未保存的修改", Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
                    TextButton(vm::settings, enabled = !vm.working) { Text("放弃") }
                    Button(vm::save, enabled = !vm.working && !state.changing) { Text("保存") }
                }
            }
        }
        if (profile != null) {
            Section("出口节点与传输") {
                val exit = profile.exitNodeId
                SettingRow("全局出口节点", members.find { it.id == exit }?.name ?: exit?.abbreviated() ?: "关闭") {
                    choosing = true
                }
                val sources = profile.bypassRuleSources.filter { it.enabled }
                val summary = listOfNotNull(
                    "私有段".takeIf { profile.bypassPrivateCidrs },
                    "${sources.size} 个规则集 (${sources.sumOf { it.entryCount }} 条)".takeIf { sources.isNotEmpty() },
                    "手动 ${profile.bypassManualCidrs.size} 条".takeIf { profile.bypassManualCidrs.isNotEmpty() }
                ).joinToString(" + ").ifBlank { "未配置" }
                SettingRow("出口直连规则（不走全局出口）", summary) { bypass = true }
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
        }
        TrustedWifiSettings(vm)
        Section("系统与维护") {
            SwitchRow("开机自动连接", vm.autoConnectOnBoot, "重启后自动连接当前网络，需已授权 VPN",
                enabled = !vm.working, change = vm::setAutoConnectOnBoot)
            val version = remember(context) { context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty() }
            ListItem(
                colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                headlineContent = { Text("Mesh $version") },
                supportingContent = {
                    when {
                        state.checkingUpdate -> Text("正在检查更新…")
                        state.updateCheckError != null -> Text(state.updateCheckError, color = MaterialTheme.colorScheme.error)
                        state.availableUpdate != null -> Text("新版本 ${state.availableUpdate.version}", color = MaterialTheme.colorScheme.primary)
                        state.updateChecked -> Text("已是最新版本")
                        state.status == TunnelStatus.RUNNING -> Text("点击检查更新")
                        else -> Text("连接后可检查更新")
                    }
                },
                trailingContent = {
                    TextButton(vm::checkForUpdate, enabled = !vm.working && !state.checkingUpdate && state.status == TunnelStatus.RUNNING) {
                        Text("检查更新")
                    }
                }
            )
            if (Build.VERSION.SDK_INT >= 33) {
                SettingRow("添加下拉快捷磁贴", "在系统快捷设置中一键开关 Mesh") {
                    val sbm = context.getSystemService(StatusBarManager::class.java)
                    if (sbm == null) {
                        vm.error = "当前系统不支持自动添加快捷磁贴，请在下拉菜单手动编辑添加"
                    } else {
                        runCatching {
                            sbm.requestAddTileService(
                                ComponentName(context, MeshTileService::class.java),
                                "Mesh",
                                Icon.createWithResource(context, R.drawable.ic_tile_mesh),
                                context.mainExecutor
                            ) { result ->
                                when (result) {
                                    StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED ->
                                        vm.message = "已添加到下拉快捷设置"
                                    StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED ->
                                        vm.message = "下拉快捷设置中已存在 Mesh 磁贴"
                                }
                            }
                        }.onFailure { vm.error = "无法请求添加快捷磁贴，请在下拉菜单手动添加" }
                    }
                }
            }
            SettingRow("系统电池优化", if (exempt) "已豁免" else "未豁免") {
                runCatching { context.startActivity(Intent(SystemSettings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
                    .onFailure { vm.error = "请在系统设置中手动打开电池优化" }
            }
        }
    }
    if (choosing && profile != null) ExitSheet(profile, members, { choosing = false }) { id ->
        if (id != null && profile.dnsEnabled) vm.message = "已关闭本地 DNS"
        vm.draft = profile.copy(exitNodeId = id, dnsEnabled = id == null && profile.dnsEnabled)
        choosing = false
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TrustedWifiSettings(vm: MeshViewModel) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var readiness by remember { mutableStateOf(checkWifiSsidReadiness(context)) }
    var pendingAddCurrent by remember { mutableStateOf(false) }

    var currentSsid by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(lifecycleOwner) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                val (nextReadiness, nextSsid) = withContext(Dispatchers.IO) {
                    val r = checkWifiSsidReadiness(context)
                    r to if (r.canReadInForeground) readCurrentWifiSsid(context) else null
                }
                readiness = nextReadiness
                currentSsid = nextSsid
                delay(2000)
            }
        }
    }

    val fineLauncher = rememberLauncherForActivityResult(RequestPermission()) { granted ->
        readiness = checkWifiSsidReadiness(context)
        if (granted && pendingAddCurrent) {
            pendingAddCurrent = false
            val current = readCurrentWifiSsid(context)
            if (current != null) vm.addTrustedSsid(current)
            else vm.message = if (!readiness.locationServiceEnabled) "请先开启系统位置信息开关" else "当前未连接到 Wi-Fi"
        } else {
            pendingAddCurrent = false
            if (!granted) vm.message = "未授予精确定位权限，无法读取 Wi-Fi 名称"
        }
    }

    val bgLauncher = rememberLauncherForActivityResult(RequestPermission()) {
        readiness = checkWifiSsidReadiness(context)
    }

    val ssids = vm.trustedSsids
    val input = vm.ssidInput.trim()
    val error = when {
        input.isEmpty() -> null
        input.equals("<unknown ssid>", ignoreCase = true) -> "无效的 Wi-Fi 名称"
        input in ssids -> "此 Wi-Fi 已添加"
        ssids.size >= MAX_TRUSTED_SSIDS -> "最多 $MAX_TRUSTED_SSIDS 个"
        else -> null
    }

    val canAdd = input.isNotEmpty() && error == null && !vm.working
    fun add() {
        if (!canAdd) return
        vm.addTrustedSsid(input)
        vm.ssidInput = ""
    }
    Section("受信任 Wi-Fi（全局 · 自动暂停 VPN）") {
        Text(when {
            !readiness.hasFineLocation -> "无法读取当前 Wi-Fi：缺少精确定位权限"
            !readiness.locationServiceEnabled -> "无法读取当前 Wi-Fi：位置信息已关闭"
            currentSsid == null -> "未连接 Wi-Fi 或系统未提供名称"
            currentSsid in ssids -> "当前 Wi-Fi：$currentSsid · 受信任"
            else -> "当前 Wi-Fi：$currentSsid · 未受信任"
        })
        Text(
            "连接到以下 Wi-Fi 时自动关闭 VPN 隧道并直连局域网，同时保留后台 Mesh 连接；离开后自动恢复。精确区分大小写，即时生效。",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (ssids.isNotEmpty() && !readiness.canReadInBackground) {
            Surface(
                color = MaterialTheme.colorScheme.secondaryContainer,
                contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                shape = MaterialTheme.shapes.small
            ) {
                Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        when {
                            !readiness.hasFineLocation -> "缺少「精确定位」权限，无法读取 Wi-Fi 名称（当前默认保持 VPN 开启）。"
                            !readiness.hasBackgroundLocation -> "缺少「始终允许」位置权限，后台或锁屏时可能无法检测 Wi-Fi 切换。"
                            else -> "系统「位置信息」总开关已关闭，Android 无法读取 Wi-Fi 名称。"
                        },
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        when {
                            !readiness.hasFineLocation -> FilledTonalButton(onClick = {
                                fineLauncher.launch(Manifest.permission.ACCESS_FINE_LOCATION)
                            }) { Text("授予精确定位") }
                            !readiness.hasBackgroundLocation -> FilledTonalButton(onClick = {
                                if (Build.VERSION.SDK_INT >= 30) {
                                    runCatching {
                                        context.startActivity(Intent(
                                            SystemSettings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                            Uri.fromParts("package", context.packageName, null)
                                        ))
                                    }.onFailure { vm.error = "请在系统设置 → 应用权限中将位置改为「始终允许」" }
                                } else if (Build.VERSION.SDK_INT == 29) {
                                    bgLauncher.launch(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
                                }
                            }) { Text("授予后台定位") }
                            else -> FilledTonalButton(onClick = {
                                runCatching { context.startActivity(Intent(SystemSettings.ACTION_LOCATION_SOURCE_SETTINGS)) }
                                    .onFailure { vm.error = "请在系统设置中手动开启位置信息" }
                            }) { Text("开启位置信息") }
                        }
                    }
                }
            }
        }
        if (ssids.isNotEmpty()) FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            ssids.forEach { ssid ->
                InputChip(
                    selected = false,
                    enabled = !vm.working,
                    onClick = { vm.removeTrustedSsid(ssid) },
                    label = { Text(ssid, style = Numeric) },
                    trailingIcon = { Icon(Icons.Default.Close, "移除 $ssid", Modifier.size(18.dp)) }
                )
            }
        }
        OutlinedTextField(
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { add() }),
            value = vm.ssidInput,
            onValueChange = { vm.ssidInput = it },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            shape = MaterialTheme.shapes.small,
            textStyle = Numeric,
            label = { Text("Wi-Fi 名称 (SSID)") },
            isError = error != null,
            supportingText = { Text(error ?: "精确区分大小写，最多 $MAX_TRUSTED_SSIDS 个") },
            trailingIcon = {
                IconButton(::add, enabled = canAdd) { Icon(Icons.Default.Add, "添加 Wi-Fi") }
            }
        )
        OutlinedButton(
            onClick = {
                readiness = checkWifiSsidReadiness(context)
                when {
                    !readiness.hasFineLocation -> {
                        pendingAddCurrent = true
                        fineLauncher.launch(Manifest.permission.ACCESS_FINE_LOCATION)
                    }
                    !readiness.locationServiceEnabled -> {
                        vm.message = "请先开启系统位置信息开关"
                        runCatching { context.startActivity(Intent(SystemSettings.ACTION_LOCATION_SOURCE_SETTINGS)) }
                    }
                    else -> {
                        val current = readCurrentWifiSsid(context)
                        if (current != null) vm.addTrustedSsid(current)
                        else vm.message = "当前未连接到 Wi-Fi 或无法读取 SSID"
                    }
                }
            },
            enabled = !vm.working && currentSsid !in ssids,
            modifier = Modifier.fillMaxWidth()
        ) {
            Icon(Icons.Default.Wifi, null)
            Spacer(Modifier.width(8.dp))
            Text(when {
                !readiness.canReadInForeground || currentSsid == null -> "添加当前 Wi-Fi"
                currentSsid in ssids -> "当前 Wi-Fi 已受信任（$currentSsid）"
                else -> "添加当前 Wi-Fi（$currentSsid）"
            })
        }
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
    val canAdd = ip.isNotEmpty() && error == null
    fun add() {
        if (!canAdd) return
        vm.draft = profile.copy(dnsUpstreams = servers + ip)
        vm.dnsInput = ""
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
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { add() }),
            label = { Text("上游 DNS") }, isError = error != null,
            supportingText = { Text(error ?: "IPv4 或 IPv6，最多 8 个") },
            trailingIcon = {
                IconButton(::add, enabled = canAdd) { Icon(Icons.Default.Add, "添加上游") }
            })
    }
}

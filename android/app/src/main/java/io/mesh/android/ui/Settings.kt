package io.mesh.android.ui

import android.app.StatusBarManager
import android.content.ComponentName
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.os.PowerManager
import android.provider.Settings as SystemSettings
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import io.mesh.android.R
import io.mesh.android.storage.*
import io.mesh.android.ui.theme.Numeric
import io.mesh.android.ui.theme.NumericSmall
import io.mesh.android.vpn.*

enum class SettingsTarget { TRANSPORT, DNS, AUTOMATION }

@Composable
private fun Modifier.section(vm: MeshViewModel, target: SettingsTarget): Modifier {
    val requester = remember { BringIntoViewRequester() }
    if (vm.settingsTarget == target) LaunchedEffect(target) {
        withFrameNanos { }
        requester.bringIntoView()
        vm.settingsTarget = null
    }
    return bringIntoViewRequester(requester)
}

@Composable
fun Settings(vm: MeshViewModel, state: TunnelState) {
    PageColumn {
        val profile = vm.active
        if (profile == null) {
            MeshCard {
                Text("加入网络后可配置出口节点、本地 DNS 与分应用分流", style = MaterialTheme.typography.bodyMedium)
                FilledTonalButton({ vm.page = Page.JOIN }) { Text("加入网络") }
            }
        } else {
            if (state.running(profile.id) && state.needsReconnect) {
                Notice("部分传输设置已保存，重连后生效", "立即重连", !vm.working, vm::connect)
            }
            key(profile.id) {
                NetworkSettings(vm, state, profile)
            }
        }
        MeshListCard("自动化", Modifier.section(vm, SettingsTarget.AUTOMATION)) {
            TrustedWifiSettings(vm)
            CardDivider()
            MeshSwitchRow("开机自动连接", vm.autoConnectOnBoot, "需先授权 VPN", syncing = vm.syncingSettings,
                change = vm::setAutoConnectOnBoot)
        }
        SystemSettingsCard(vm, state)
    }
}

@Composable
private fun NetworkSettings(vm: MeshViewModel, state: TunnelState, profile: Profile) {
    val members = state.members(profile.id)
    var choosing by remember { mutableStateOf(false) }
    var bypass by remember { mutableStateOf(false) }
    if (bypass) ExitBypassSheet(vm, profile) { bypass = false }
    if (choosing) ExitSheet(profile, members, { choosing = false }) { id ->
        choosing = false
        vm.setExitNode(profile.id, id)
    }
    val exit = profile.exitNodeId
    MeshListCard("路由与传输", Modifier.section(vm, SettingsTarget.TRANSPORT)) {
        val peer = members.find { it.id == exit }
        MeshSettingRow("全局出口节点", peer?.name ?: exit?.abbreviated() ?: "关闭",
            detailStyle = if (exit != null && peer == null) NumericSmall else MaterialTheme.typography.bodySmall) {
            choosing = true
        }
        CardDivider()
        val sources = profile.bypassRuleSources.filter { it.enabled }
        val summary = listOfNotNull(
            "私有网段".takeIf { profile.bypassPrivateCidrs },
            "${sources.size} 个规则集 · ${sources.sumOf { it.entryCount }} 条".takeIf { sources.isNotEmpty() },
            "手动 ${profile.bypassManualCidrs.size} 条".takeIf { profile.bypassManualCidrs.isNotEmpty() }
        ).joinToString(" + ").ifBlank { "未配置" }
        MeshSettingRow("出口直连规则", summary) { bypass = true }
        CardDivider()
        MeshSwitchRow("允许 Relay 中继", profile.allowRelay, "重连后生效", syncing = vm.syncingSettings, change = vm::setAllowRelay)
        Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
            EntryEditor("排除路径网段 (CIDR)", profile.excludedCidrs, "逗号或换行分隔，重连后生效",
                validate = { excludedCidrError(it, profile.excludedCidrs) },
                remove = vm::removeExcludedCidr, add = vm::addExcludedCidrs)
        }
    }
    MeshListCard("DNS 与应用分流", Modifier.section(vm, SettingsTarget.DNS)) {
        MeshSwitchRow("启用本地 .mesh DNS", profile.dnsEnabled,
            if (exit == null) null else "开启后将关闭全局出口节点", syncing = vm.syncingSettings, change = vm::setDnsEnabled)
        Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
            EntryEditor("上游 DNS", profile.dnsUpstreams, "IPv4 或 IPv6，最多 8 个",
                validate = { raw ->
                    val ips = splitEntries(raw)
                    when {
                        ips.isEmpty() || !ips.all(::validDns) -> "请输入有效的 DNS 服务器 IP"
                        ips.all { it in profile.dnsUpstreams } -> "此地址已添加"
                        (ips + profile.dnsUpstreams).distinct().size > 8 -> "最多添加 8 个上游 DNS"
                        else -> null
                    }
                }, remove = vm::removeDnsUpstream, add = vm::addDnsUpstream)
        }
        CardDivider()
        val mode = if (profile.splitTunnelMode == SplitTunnelMode.EXCLUDE) "黑名单" else "白名单"
        MeshSettingRow("分应用分流", "$mode · ${(profile.splitTunnelPackages - selfPackage).size} 个应用") {
            vm.page = Page.APP_PICKER
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun EntryEditor(
    label: String, entries: List<String>, hint: String, technical: Boolean = true, validate: (String) -> String?,
    remove: (String) -> Unit, add: (String, () -> Unit) -> Unit
) {
    var input by rememberSaveable { mutableStateOf("") }
    val value = input.trim()
    val error = remember(value, entries) { if (value.isEmpty()) null else validate(value) }
    val canAdd = value.isNotEmpty() && error == null
    fun submit() {
        if (canAdd) add(value) { if (input.trim() == value) input = "" }
    }
    if (entries.isNotEmpty()) FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        entries.forEach { entry ->
            key(entry) {
                InputChip(false, { remove(entry) },
                    label = { Text(entry, style = if (technical) NumericSmall else MaterialTheme.typography.labelLarge) },
                    trailingIcon = { Icon(Icons.Default.Close, "移除 $entry", Modifier.size(18.dp)) })
            }
        }
    }
    OutlinedTextField(input, { input = it }, Modifier.fillMaxWidth(), singleLine = true,
        shape = MaterialTheme.shapes.small, textStyle = if (technical) Numeric else MaterialTheme.typography.bodyLarge,
        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
        keyboardActions = KeyboardActions(onDone = { submit() }),
        label = { Text(label) }, isError = error != null,
        supportingText = { Text(error ?: hint, style = MaterialTheme.typography.bodySmall) },
        trailingIcon = {
            IconButton(::submit, enabled = canAdd) { Icon(Icons.Default.Add, "添加$label") }
        })
}

@Composable
private fun SystemSettingsCard(vm: MeshViewModel, state: TunnelState) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var exempt by remember { mutableStateOf(false) }
    LaunchedEffect(lifecycleOwner) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            exempt = context.getSystemService(PowerManager::class.java)
                ?.isIgnoringBatteryOptimizations(context.packageName) == true
        }
    }
    MeshListCard("外观与系统") {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("外观主题", style = MaterialTheme.typography.bodyLarge)
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                ThemeMode.entries.forEachIndexed { index, mode ->
                    SegmentedButton(selected = vm.themeMode == mode, onClick = { vm.setThemeMode(mode) },
                        shape = SegmentedButtonDefaults.itemShape(index, ThemeMode.entries.size), icon = {}) {
                        Text(when (mode) {
                            ThemeMode.SYSTEM -> "跟随系统"
                            ThemeMode.LIGHT -> "浅色"
                            ThemeMode.DARK -> "深色"
                        })
                    }
                }
            }
        }
        CardDivider()
        if (Build.VERSION.SDK_INT >= 33) {
            MeshSettingRow("添加下拉快捷磁贴") {
                runCatching {
                    val manager = checkNotNull(context.getSystemService(StatusBarManager::class.java))
                    manager.requestAddTileService(
                        ComponentName(context, MeshTileService::class.java), "Mesh",
                        Icon.createWithResource(context, R.drawable.ic_tile_mesh), context.mainExecutor
                    ) { result ->
                        vm.message = when (result) {
                            StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED -> "已添加到下拉快捷设置"
                            StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED -> "下拉快捷设置中已存在 Mesh 磁贴"
                            else -> "未添加快捷磁贴"
                        }
                    }
                }.onFailure { vm.error = "无法请求添加快捷磁贴，请在下拉菜单手动添加" }
            }
            CardDivider()
        }
        MeshSettingRow("系统电池优化", badge = {
            if (exempt) StatusBadge("已豁免", Tone.Connected) else StatusBadge("未豁免")
        }) {
            runCatching { context.startActivity(Intent(SystemSettings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
                .onFailure { vm.error = "请在系统设置中手动打开电池优化" }
        }
        CardDivider()
        val version = remember(context) { context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty() }
        ListItem(
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            headlineContent = { Text("Mesh $version", style = Numeric) },
            supportingContent = {
                when {
                    state.checkingUpdate -> Text("正在检查更新…")
                    state.updateCheckError != null -> Text(state.updateCheckError, color = MaterialTheme.colorScheme.error)
                    state.availableUpdate != null -> Text("新版本 ${state.availableUpdate.version}", style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary)
                    state.updateChecked -> Text("已是最新版本")
                    state.status != TunnelStatus.RUNNING -> Text("连接后可检查更新")
                    else -> Text("已连接，可检查更新")
                }
            },
            trailingContent = {
                TextButton(vm::checkForUpdate, enabled = !state.checkingUpdate && state.status == TunnelStatus.RUNNING) {
                    Text("检查更新")
                }
            }
        )
    }
}

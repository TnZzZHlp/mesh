package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.mesh.android.storage.BypassRuleSource
import io.mesh.android.storage.Profile
import io.mesh.android.ui.theme.Numeric
import io.mesh.android.ui.theme.NumericSmall
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.mesh_android_ffi.normalizeBypassCidrs
import java.net.URL
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

private val updatedAtFormat = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm", Locale.ROOT)

@Composable
fun ExitBypassSheet(vm: MeshViewModel, profile: Profile, close: () -> Unit) {
    val state by vm.tunnel.collectAsState()
    var adding by rememberSaveable(profile.id) { mutableStateOf(false) }
    var deleting by remember { mutableStateOf<BypassRuleSource?>(null) }
    val sources = profile.bypassRuleSources
    MeshBottomSheet("出口直连规则", close) {
        if (vm.working) LinearProgressIndicator(Modifier.fillMaxWidth().height(2.dp))
        LazyColumn(
            Modifier.fillMaxWidth(), contentPadding = PaddingValues(bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (state.running(profile.id) && state.droppedBypassCount > 0) {
                item {
                    StatusBadge("受 Android 路由数量限制，已裁剪 ${state.droppedBypassCount} 条规则", Tone.Warning)
                }
            }
            item {
                MeshListCard(null) {
                    MeshSwitchRow("局域网 / 私有网段直连", profile.bypassPrivateCidrs,
                        "Mesh 网段、已审批子网和出口 DNS 仍走隧道", syncing = vm.syncingSettings,
                        change = vm::setBypassPrivate)
                }
            }
            item {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically) {
                    OutlinedButton({ adding = true }) {
                        Icon(Icons.Default.Add, null, Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("添加规则集")
                    }
                    TextButton({ vm.refreshBypass(profile.id, null) }, enabled = !vm.working && sources.any { it.enabled }) {
                        Text("更新已启用规则")
                    }
                }
            }
            items(sources, key = { it.id }) { source ->
                BypassSourceCard(source, vm.syncingSettings, vm.working,
                    toggle = { vm.setBypassSourceEnabled(source.id, it) },
                    refresh = { vm.refreshBypass(profile.id, source.id) },
                    remove = { deleting = source })
            }
            item(key = "manual") {
                ManualBypassRules(vm, profile, close)
            }
        }
    }
    if (adding) AddBypassSource({ adding = false }) {
        vm.addBypassSource(it)
        adding = false
    }
    deleting?.let { source ->
        AlertDialog(onDismissRequest = { deleting = null },
            title = { Text("删除规则集？") },
            text = { Text("删除后将不再使用“${source.name}”中的直连规则。") },
            dismissButton = { TextButton({ deleting = null }) { Text("取消") } },
            confirmButton = {
                TextButton({
                    vm.removeBypassSource(source.id)
                    deleting = null
                }) { Text("删除", color = MaterialTheme.colorScheme.error) }
            })
    }
}

@Composable
private fun BypassSourceCard(
    source: BypassRuleSource, syncing: Boolean, busy: Boolean, toggle: (Boolean) -> Unit, refresh: () -> Unit, remove: () -> Unit
) {
    MeshListCard(null) {
        MeshSwitchRow(source.name, source.enabled, source.url, syncing = syncing, hintStyle = NumericSmall, change = toggle)
        CardDivider()
        Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("IPv4 ${source.entryCount} 条 · IPv6 ${source.ipv6Count} 条", style = MaterialTheme.typography.bodyMedium)
            val updated = if (source.lastUpdatedEpochSec > 0) {
                val time = Instant.ofEpochSecond(source.lastUpdatedEpochSec).atZone(ZoneId.systemDefault())
                "更新于 ${time.format(updatedAtFormat)}"
            } else "尚未更新"
            Text(updated, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            source.lastError?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(if (source.autoUpdateHours == 0) "手动更新" else "每 ${source.autoUpdateHours} 小时更新",
                    Modifier.weight(1f), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                TextButton(refresh, enabled = !busy) { Text("更新") }
                TextButton(remove, enabled = !busy,
                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) {
                    Text("删除")
                }
            }
        }
    }
}

@Composable
private fun ManualBypassRules(vm: MeshViewModel, profile: Profile, close: () -> Unit) {
    var manual by rememberSaveable(profile.id) { mutableStateOf(profile.bypassManualCidrs.joinToString("\n")) }
    val check by produceState<Result<Int>?>(null, manual) {
        value = null
        val input = manual
        value = withContext(Dispatchers.Default) {
            runCatching { normalizeBypassCidrs(listOf(input)).size }
        }
    }
    MeshCard(title = "手动直连规则") {
        OutlinedTextField(manual, { manual = it }, Modifier.fillMaxWidth(), label = { Text("IPv4 / IPv6 地址或 CIDR") },
            placeholder = { Text("114.114.114.114\n223.5.5.0/24\n2400:da00::/32", style = Numeric) },
            textStyle = Numeric, minLines = 3, maxLines = 8, isError = check?.isFailure == true,
            supportingText = {
                Text(when {
                    check?.isFailure == true -> "存在无效的 IPv4 / IPv6 地址或 CIDR，请检查每一行"
                    manual.isBlank() -> "多个地址或网段用逗号或换行分隔"
                    else -> check?.getOrNull()?.let { "已识别 $it 条直连规则" } ?: "正在校验…"
                }, style = MaterialTheme.typography.bodySmall)
            })
        Button({ vm.saveBypass(profile, manual, close) }, Modifier.fillMaxWidth(),
            enabled = !vm.working && check?.isSuccess == true) {
            Text("应用手动规则")
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AddBypassSource(close: () -> Unit, add: (BypassRuleSource) -> Unit) {
    var name by rememberSaveable { mutableStateOf("") }
    var url by rememberSaveable { mutableStateOf("") }
    var hours by rememberSaveable { mutableIntStateOf(24) }
    val valid = remember(url) {
        runCatching { URL(url.trim()).let { it.protocol in listOf("https", "http") && it.host.isNotBlank() } }
            .getOrDefault(false)
    }
    AlertDialog(onDismissRequest = close, title = { Text("添加规则集") }, text = {
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(name, { name = it }, label = { Text("名称") }, singleLine = true)
            OutlinedTextField(url, { url = it }, label = { Text("规则集地址") }, textStyle = Numeric,
                placeholder = { Text("https://example.org/rules.txt", style = NumericSmall) },
                isError = url.isNotBlank() && !valid, maxLines = 4,
                supportingText = { if (url.isNotBlank() && !valid) Text("请输入完整的 HTTP 或 HTTPS 地址") })
            Text("更新频率", style = MaterialTheme.typography.labelLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(0 to "手动", 24 to "24 小时", 168 to "7 天").forEach { (h, title) ->
                    FilterChip(hours == h, { hours = h }, { Text(title, style = MaterialTheme.typography.labelLarge) })
                }
            }
        }
    }, confirmButton = {
        TextButton({ add(BypassRuleSource(name = name.trim(), url = url.trim(), autoUpdateHours = hours)) },
            enabled = valid && name.isNotBlank()) { Text("添加并更新") }
    }, dismissButton = { TextButton(close) { Text("取消") } })
}

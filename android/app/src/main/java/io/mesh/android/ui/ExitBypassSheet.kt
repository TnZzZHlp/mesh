package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.mesh.android.storage.BypassRuleSource
import io.mesh.android.storage.Profile
import io.mesh.android.ui.theme.LocalMeshStatusColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.mesh_android_ffi.normalizeBypassCidrs
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

private val updatedAtFormat = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ExitBypassSheet(vm: MeshViewModel, profile: Profile, close: () -> Unit) {
    var manual by remember { mutableStateOf(profile.bypassManualCidrs.joinToString("\n")) }
    val manualValid by produceState<Boolean?>(null, manual) {
        value = null
        value = withContext(Dispatchers.Default) {
            runCatching { normalizeBypassCidrs(listOf(manual)) }.isSuccess
        }
    }
    val state by vm.tunnel.collectAsState()
    var adding by remember { mutableStateOf(false) }
    fun edit(sources: List<BypassRuleSource>) { vm.draft = profile.copy(bypassRuleSources = sources) }
    val sources = profile.bypassRuleSources
    ModalBottomSheet(onDismissRequest = close) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("出口直连规则", style = MaterialTheme.typography.titleLarge)
            if (state.running(profile.id) && state.droppedBypassCount > 0) {
                val colors = LocalMeshStatusColors.current
                Section(color = colors.warningContainer, ink = colors.onWarningContainer) {
                    Text("因 Android 路由数量上限，已自动裁剪 ${state.droppedBypassCount} 条直连规则。")
                }
            }
            SwitchRow("局域网 / 私有网段直连", profile.bypassPrivateCidrs, "Mesh 网段、已审批子网和出口 DNS 仍走隧道") {
                vm.draft = profile.copy(bypassPrivateCidrs = it)
            }
            sources.forEach { source ->
                HorizontalDivider()
                SwitchRow(source.name, source.enabled, source.url) { checked ->
                    edit(sources.map { if (it.id == source.id) it.copy(enabled = checked) else it })
                }
                Text("IPv4 ${source.entryCount} 条，跳过 IPv6 ${source.skippedV6Count} 条")
                if (source.lastUpdatedEpochSec > 0) {
                    val updated = Instant.ofEpochSecond(source.lastUpdatedEpochSec).atZone(ZoneId.systemDefault())
                    Text("上次更新：${updated.format(updatedAtFormat)}")
                }
                source.lastError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                Row {
                    TextButton({ vm.refreshBypass(profile, source.id) }, enabled = !vm.working) { Text("更新") }
                    TextButton({ edit(sources - source) }, enabled = !vm.working) { Text("删除") }
                }
            }
            Row {
                TextButton({ adding = true }, enabled = !vm.working) { Text("添加规则集") }
                TextButton({ vm.refreshBypass(profile, null) }, enabled = !vm.working && sources.any { it.enabled }) { Text("立即更新全部") }
            }
            OutlinedTextField(manual, { manual = it }, Modifier.fillMaxWidth(), label = { Text("手动直连 IP / CIDR") },
                placeholder = { Text("114.114.114.114, 223.5.5.0/24") }, minLines = 3,
                isError = manualValid == false,
                supportingText = {
                    Text(if (manualValid == false) "请输入有效的 IPv4 或 CIDR，例如 223.5.5.0/24"
                        else "多个 IPv4 地址或 CIDR 用逗号或换行分隔")
                })
            Button({ vm.saveBypass(profile, manual, close) }, enabled = !vm.working && manualValid == true) {
                Text("保存直连规则")
            }
        }
    }
    if (adding) {
        var name by remember { mutableStateOf("") }
        var url by remember { mutableStateOf("") }
        var hours by remember { mutableIntStateOf(24) }
        val valid = runCatching { java.net.URL(url.trim()).let { it.protocol in listOf("https", "http") && it.host.isNotBlank() } }.getOrDefault(false)
        AlertDialog(onDismissRequest = { adding = false }, title = { Text("添加规则集") }, text = {
            Column {
                OutlinedTextField(name, { name = it }, label = { Text("名称") }, singleLine = true)
                OutlinedTextField(url, { url = it }, label = { Text("URL") }, placeholder = { Text("https://example.org/Geo_AS_IP_CN_All.txt") })
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0 to "手动", 24 to "24 小时", 168 to "7 天").forEach { (h, title) ->
                        FilterChip(hours == h, { hours = h }, { Text(title) })
                    }
                }
            }
        }, confirmButton = {
            TextButton({
                val source = BypassRuleSource(name = name.trim(), url = url.trim(), autoUpdateHours = hours)
                val next = profile.copy(bypassRuleSources = sources + source)
                vm.draft = next
                vm.refreshBypass(next, source.id)
                adding = false
            }, enabled = valid && name.isNotBlank()) { Text("添加") }
        }, dismissButton = { TextButton({ adding = false }) { Text("取消") } })
    }
}

package io.mesh.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.mesh.android.storage.Profile
import io.mesh.android.ui.theme.NumericSmall
import io.mesh.android.vpn.TunnelStatus

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun MeshBottomSheet(title: String, close: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    ModalBottomSheet(
        onDismissRequest = close,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
        shape = RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp)
    ) {
        Column(Modifier.fillMaxWidth().navigationBarsPadding().imePadding().padding(horizontal = 16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(title, Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
                IconButton(close) { Icon(Icons.Default.Close, "关闭") }
            }
            Spacer(Modifier.height(8.dp))
            content()
        }
    }
}

@Composable
internal fun SheetChoice(
    selected: Boolean,
    choose: () -> Unit,
    enabled: Boolean = true,
    content: @Composable RowScope.() -> Unit
) {
    val colors = MaterialTheme.colorScheme
    Surface(
        shape = MaterialTheme.shapes.medium,
        color = if (selected) colors.primaryContainer else colors.surfaceContainerLow,
        contentColor = if (selected) colors.onPrimaryContainer else colors.onSurface,
        border = BorderStroke(1.dp, if (selected) colors.primary else colors.outlineVariant)
    ) {
        Row(
            Modifier.fillMaxWidth().selectable(selected, enabled, Role.RadioButton, choose)
                .heightIn(min = 56.dp).padding(start = 14.dp, end = 6.dp, top = 12.dp, bottom = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            RadioButton(selected, onClick = null, enabled = enabled)
            Spacer(Modifier.width(12.dp))
            content()
        }
    }
}

@Composable
fun ProfileSheet(vm: MeshViewModel, enabled: Boolean, close: () -> Unit) {
    val state by vm.tunnel.collectAsState()
    var deleting by remember { mutableStateOf<Profile?>(null) }
    var renaming by remember { mutableStateOf<Profile?>(null) }
    MeshBottomSheet("管理网络", close) {
        if (vm.profiles.isEmpty()) {
            Text("尚未保存任何网络配置", Modifier.padding(vertical = 8.dp),
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        LazyColumn(Modifier.weight(1f, false), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            items(vm.profiles, key = { it.id }) { profile ->
                val current = profile.id == vm.active?.id
                val connected = state.running(profile.id)
                SheetChoice(current, {
                    close()
                    if (!current) vm.select(profile.id)
                }, enabled) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(profile.name, style = MaterialTheme.typography.titleMedium,
                            maxLines = 2, overflow = TextOverflow.Ellipsis)
                        if (profile.nickname.isNotBlank()) Text(profile.nickname, style = MaterialTheme.typography.bodySmall,
                            maxLines = 1, overflow = TextOverflow.Ellipsis)
                        if (connected) {
                            state.primaryLocalIp?.let { Text(it, style = NumericSmall) }
                        }
                        if (current) when {
                            connected && state.vpnPaused -> StatusBadge("已暂停", Tone.Warning)
                            connected -> StatusBadge("已连接", Tone.Connected)
                            state.status == TunnelStatus.STARTING -> StatusBadge("连接中", Tone.Primary)
                            state.status == TunnelStatus.STOPPING -> StatusBadge("断开中", Tone.Warning)
                            state.status == TunnelStatus.ERROR -> StatusBadge("连接异常", Tone.Error)
                            else -> StatusBadge("当前网络 · 未连接", Tone.Primary)
                        }
                    }
                    IconButton({ renaming = profile }, enabled = enabled) {
                        Icon(Icons.Default.Edit, "重命名 ${profile.name}", Modifier.size(20.dp))
                    }
                    IconButton({ deleting = profile }, enabled = enabled) {
                        Icon(Icons.Default.DeleteOutline, "删除 ${profile.name}", tint = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }
        Button({ close(); vm.page = Page.JOIN }, Modifier.padding(vertical = 16.dp).fillMaxWidth(), enabled) {
            Icon(Icons.Default.Add, null)
            Spacer(Modifier.width(8.dp))
            Text("加入新网络")
        }
    }
    renaming?.let { profile ->
        var name by rememberSaveable(profile.id) { mutableStateOf(profile.name) }
        AlertDialog(onDismissRequest = { renaming = null },
            title = { Text("重命名网络") },
            text = {
                OutlinedTextField(name, { name = it }, singleLine = true, label = { Text("网络名称") })
            },
            dismissButton = { TextButton({ renaming = null }) { Text("取消") } },
            confirmButton = {
                TextButton({
                    renaming = null
                    vm.renameProfile(profile.id, name)
                }, enabled = enabled && name.isNotBlank() && name.trim() != profile.name) { Text("保存") }
            })
    }
    deleting?.let { profile ->
        AlertDialog(onDismissRequest = { deleting = null },
            title = { Text("删除 ${profile.name}？") },
            text = { Text("将永久删除此网络的本机身份。若已连接，将先断开 VPN。") },
            dismissButton = { TextButton({ deleting = null }) { Text("取消") } },
            confirmButton = {
                Button({ close(); vm.delete(profile.id) }, enabled = enabled,
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError)) { Text("确认删除") }
            })
    }
}

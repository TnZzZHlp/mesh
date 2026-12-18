package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.mesh.android.ui.theme.Numeric
import androidx.compose.foundation.clickable
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.ui.graphics.Color
import io.mesh.android.storage.Profile
import io.mesh.android.vpn.Member

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ExitSheet(profile: Profile, online: List<Member>, close: () -> Unit, choose: (String?) -> Unit) {
    var input by remember { mutableStateOf(profile.exitNodeId.orEmpty()) }
    val result = remember(input) { runCatching { normalizeExitNodeId(input, profile.nodeId) } }
    ModalBottomSheet(onDismissRequest = close, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        LazyColumn(Modifier.imePadding(), contentPadding = PaddingValues(16.dp)) {
            item {
                Text("全局出口节点", style = MaterialTheme.typography.titleLarge)
                Text("转发公网 IPv4，不可达时阻断。开启后使用公共 DNS（1.1.1.1 / 8.8.8.8），暂停 .mesh 本地域名解析。", Modifier.padding(vertical = 12.dp))
                ListItem(headlineContent = { Text("关闭") }, modifier = Modifier.clickable { choose(null) },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    leadingContent = { RadioButton(profile.exitNodeId == null, null) })
            }
            items(online, key = { it.id }) { peer ->
                ListItem(headlineContent = { Text(peer.name) }, modifier = Modifier.clickable { choose(peer.id) },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    supportingContent = { Text("${peer.ip} · ${peer.connection}", style = Numeric) },
                    leadingContent = { RadioButton(profile.exitNodeId == peer.id, null) })
            }
            item {
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(input, { input = it }, Modifier.fillMaxWidth(),
                    label = { Text("手动输入 Node ID") }, textStyle = Numeric,
                    shape = MaterialTheme.shapes.small, isError = result.isFailure,
                    supportingText = { Text(result.exceptionOrNull()?.message ?: "64 位十六进制字符") })
                Spacer(Modifier.height(8.dp))
                Button({ choose(result.getOrNull()) }, Modifier.fillMaxWidth(), enabled = result.getOrNull() != null) {
                    Text("使用此节点")
                }
            }
        }
    }
}

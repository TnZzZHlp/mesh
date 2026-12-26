package io.mesh.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.mesh.android.ui.theme.LocalMeshStatusColors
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
    var query by rememberSaveable { mutableStateOf("") }
    val peers = remember(online, query) {
        val term = query.trim()
        online.filter { it.matches(term) }
    }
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
                OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), singleLine = true,
                    placeholder = { Text("搜索昵称、IP 或 Node ID") },
                    leadingIcon = { Icon(Icons.Default.Search, null) },
                    trailingIcon = {
                        if (query.isNotEmpty()) IconButton({ query = "" }) { Icon(Icons.Default.Clear, "清除") }
                    })
                if (peers.isEmpty()) Text(if (query.isBlank()) "暂无节点，可手动输入 Node ID" else "没有匹配的节点",
                    Modifier.padding(vertical = 12.dp), color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            items(peers, key = { it.id }) { peer ->
                val textColor = if (peer.online) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant
                ListItem(headlineContent = {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        val color = if (peer.online) LocalMeshStatusColors.current.connected else MaterialTheme.colorScheme.outline
                        Box(Modifier.size(9.dp).background(color, CircleShape))
                        Text(peer.name, color = textColor)
                    }
                }, modifier = Modifier.clickable { choose(peer.id) },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    supportingContent = {
                        val rtt = peer.bestRttMs?.let { " · %.1f ms".format(it) }.orEmpty()
                        Text("${peer.ip} · ${peer.connection}$rtt", style = Numeric, color = textColor)
                    },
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

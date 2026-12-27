package io.mesh.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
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
import io.mesh.android.ui.theme.Numeric
import io.mesh.android.ui.theme.NumericSmall
import io.mesh.android.vpn.Member
import java.util.Locale

@Composable
fun ExitSheet(profile: Profile, online: List<Member>, close: () -> Unit, choose: (String?) -> Unit) {
    var query by rememberSaveable(profile.id) { mutableStateOf("") }
    val peers = remember(online, query) {
        val term = query.trim()
        online.filter { it.matches(term) }.sortedWith(
            compareByDescending<Member> { it.online }.thenBy { it.bestRttMs ?: Double.MAX_VALUE }.thenBy { it.name }
        )
    }
    var advanced by rememberSaveable(profile.id) { mutableStateOf(false) }
    var input by rememberSaveable(profile.id) { mutableStateOf(profile.exitNodeId.orEmpty()) }
    val list = rememberLazyListState()
    LaunchedEffect(advanced) {
        if (advanced) list.animateScrollToItem(list.layoutInfo.totalItemsCount.coerceAtLeast(1) - 1)
    }
    MeshBottomSheet("全局出口节点", close) {
        LazyColumn(
            Modifier.fillMaxWidth(), state = list,
            contentPadding = PaddingValues(bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("公网 IPv4 将通过出口转发，出口不可达时阻断访问。启用后暂停本地 .mesh 解析，改用公共 DNS。",
                        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text("1.1.1.1 / 8.8.8.8", style = NumericSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            item {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    SheetChoice(profile.exitNodeId == null, { choose(null) }) {
                        Text("关闭全局出口", style = MaterialTheme.typography.titleSmall)
                    }
                    val selected = profile.exitNodeId
                    if (selected != null && online.none { it.id == selected }) {
                        Row {
                            Text("当前出口 · ", style = MaterialTheme.typography.bodySmall)
                            Text(selected.abbreviated(), style = NumericSmall)
                        }
                    }
                }
            }
            item {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), singleLine = true,
                        placeholder = { Text("搜索昵称、IP 或 Node ID") },
                        leadingIcon = { Icon(Icons.Default.Search, null) },
                        trailingIcon = {
                            if (query.isNotEmpty()) IconButton({ query = "" }) { Icon(Icons.Default.Clear, "清除") }
                        })
                    if (peers.isEmpty()) {
                        Text(if (query.isBlank()) "暂无节点，可手动输入 Node ID" else "没有匹配的节点",
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            items(peers, key = { it.id }) { peer ->
                SheetChoice(profile.exitNodeId == peer.id, { choose(peer.id) }) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(peer.name, style = MaterialTheme.typography.titleSmall,
                            maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(peer.ip.ifBlank { peer.id.abbreviated() }, style = NumericSmall)
                    }
                    Column(Modifier.padding(horizontal = 8.dp), horizontalAlignment = Alignment.End,
                        verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        StatusBadge(peer.connection, when {
                            peer.route?.available == false -> Tone.Warning
                            !peer.online -> Tone.Neutral
                            peer.isRelay -> Tone.Relay
                            else -> Tone.Connected
                        })
                        peer.bestRttMs?.let { Text("%.1f ms".format(Locale.ROOT, it), style = NumericSmall) }
                    }
                }
            }
            item(key = "manual") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(Modifier.fillMaxWidth().clickable(role = Role.Button) { advanced = !advanced }.heightIn(min = 48.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Text("手动输入 Node ID", Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
                        Icon(if (advanced) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                            if (advanced) "收起" else "展开")
                    }
                    if (advanced) ManualExit(profile.nodeId, input, { input = it }, choose)
                }
            }
        }
    }
}

@Composable
private fun ManualExit(localId: String, input: String, edit: (String) -> Unit, choose: (String?) -> Unit) {
    val result = remember(input, localId) { runCatching { normalizeExitNodeId(input, localId) } }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(input, edit, Modifier.fillMaxWidth(),
            label = { Text("Node ID") }, textStyle = Numeric, minLines = 2,
            shape = MaterialTheme.shapes.small, isError = result.isFailure,
            supportingText = { Text(result.exceptionOrNull()?.message ?: "64 位十六进制字符", style = MaterialTheme.typography.bodySmall) })
        Button({ choose(result.getOrThrow()) }, Modifier.fillMaxWidth(), enabled = result.getOrNull() != null) {
            Text("使用此节点")
        }
    }
}

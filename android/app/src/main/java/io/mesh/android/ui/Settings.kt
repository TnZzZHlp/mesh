package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.saveable.rememberSaveable
import io.mesh.android.storage.*

@Composable
private fun Toggle(label: String, selected: Boolean, change: (Boolean) -> Unit) {
    Action("$label  /  ${if (selected) "开启" else "关闭"}", selected,
        modifier = Modifier.fillMaxWidth()) { change(!selected) }
}

@Composable
fun Settings(vm: MeshViewModel) {
    val profile = checkNotNull(vm.draft)
    val tunnel by vm.tunnel.collectAsState()
    var ip by rememberSaveable { mutableStateOf("") }
    var excluded by rememberSaveable(profile.id) { mutableStateOf(profile.excludedCidrs.joinToString(", ")) }
    var exitNode by rememberSaveable(profile.id) { mutableStateOf(profile.exitNodeId.orEmpty()) }
    var query by rememberSaveable { mutableStateOf("") }
    val peers = remember(tunnel.snapshot, tunnel.profile?.id, profile.id) {
        if (tunnel.profile?.id != profile.id) emptyList()
        else buildList {
            val arr = tunnel.snapshot?.optJSONArray("peers") ?: return@buildList
            for (i in 0 until arr.length()) {
                val p = arr.optJSONObject(i) ?: continue
                add(Triple(p.optString("nickname"), p.optString("virtual_ip"), p.optString("node_id")))
            }
        }
    }
    val packages = profile.splitTunnelPackages
    val apps = remember(vm.apps, packages, query) {
        val missing = packages - vm.apps.map { it.pkg }.toSet()
        filterApps(missing.map { InstalledApp("不可用", it) } + vm.apps, query.trim())
    }
    Action("保存 · ${profile.name}", true, modifier = Modifier.fillMaxWidth()) {
        if (ip.isNotBlank()) vm.error = "请先添加或清空 DNS 输入"
        else vm.save(profile.copy(exitNodeId = exitNode.trim().ifEmpty { null }), excluded)
    }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), contentPadding = PaddingValues(bottom = 24.dp)) {
        item {
            Text("全局出口节点 · 转发 IPv4（不可达时阻断 · 与本地 DNS 互斥）", style = MaterialTheme.typography.titleMedium)
            Action("关闭全局转发", exitNode.isBlank(), modifier = Modifier.fillMaxWidth()) {
                exitNode = ""
                vm.draft = profile.copy(exitNodeId = null)
            }
        }
        items(peers, key = { it.third }) { (nickname, vip, nodeId) ->
            val selected = exitNode.trim().equals(nodeId, ignoreCase = true)
            Action("$nickname  /  $vip\n${nodeId.take(12)}", selected, modifier = Modifier.fillMaxWidth()) {
                exitNode = if (selected) "" else nodeId
                val nextExit = exitNode.ifEmpty { null }
                vm.draft = profile.copy(
                    exitNodeId = nextExit,
                    dnsEnabled = if (nextExit != null) false else profile.dnsEnabled
                )
            }
        }
        item {
            Field("出口节点 Node ID · 留空关闭（连接后也可从上方选择）", exitNode) {
                exitNode = it
                val nextExit = it.trim().ifEmpty { null }
                vm.draft = profile.copy(
                    exitNodeId = nextExit,
                    dnsEnabled = if (nextExit != null) false else profile.dnsEnabled
                )
            }
            Toggle("允许 Relay · 重连生效", profile.allowRelay) { vm.draft = profile.copy(allowRelay = it) }
            Field("排除路径网段 · CIDR 逗号分隔 · 重连生效", excluded) { excluded = it }
            Toggle("本地 DNS · .mesh（开启时关闭全局出口）", profile.dnsEnabled) {
                if (it) exitNode = ""
                vm.draft = profile.copy(dnsEnabled = it, exitNodeId = if (it) null else profile.exitNodeId)
            }
        }
        items(profile.dnsUpstreams) { server ->
            Action("移除  /  $server") { vm.draft = profile.copy(dnsUpstreams = profile.dnsUpstreams - server) }
        }
        item {
            Field("上游 DNS · IPv4 / IPv6", ip) { ip = it }
            Action("添加上游") {
                val value = ip.trim()
                when {
                    !validDns(value) -> vm.error = "请输入有效的 DNS 服务器 IP"
                    value in profile.dnsUpstreams -> vm.error = "此地址已添加"
                    profile.dnsUpstreams.size >= 8 -> vm.error = "最多 8 个上游"
                    else -> {
                        vm.draft = profile.copy(dnsUpstreams = profile.dnsUpstreams + value)
                        ip = ""
                    }
                }
            }
        }
        item {
            Text("分应用分流  /  已选 ${packages.size}", style = MaterialTheme.typography.titleMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SplitTunnelMode.entries.forEach { mode ->
                    Action(if (mode == SplitTunnelMode.EXCLUDE) "排除 · 黑名单" else "仅允许 · 白名单",
                        profile.splitTunnelMode == mode, modifier = Modifier.weight(1f)) {
                        vm.draft = profile.copy(splitTunnelMode = mode)
                    }
                }
            }
            Field("搜索应用名或包名", query) { query = it }
        }
        items(apps, key = { it.pkg }) { app ->
            val selected = app.pkg in packages
            Action("${app.label}\n${app.pkg}", selected, modifier = Modifier.fillMaxWidth()) {
                vm.draft = profile.copy(splitTunnelPackages = if (selected) packages - app.pkg else packages + app.pkg)
            }
        }
    }
}

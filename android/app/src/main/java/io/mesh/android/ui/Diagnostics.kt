package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.ui.graphics.Color
import io.mesh.android.vpn.TunnelState
import io.mesh.android.vpn.TunnelStatus
import io.mesh.android.vpn.optStringOrNull
import org.json.JSONObject

@Composable
fun Diagnostics(vm: MeshViewModel, state: TunnelState) {
    val active = vm.active
    val runningThis = state.status == TunnelStatus.RUNNING && active != null && state.profile?.id == active.id
    val data = if (runningThis) state.snapshot else null
    if (data == null || active == null) {
        Panel {
            Text("连接当前网络后查看实时诊断")
            if (active?.exitNodeId != null) {
                Text("当前已配置全局出口节点", style = MaterialTheme.typography.titleMedium)
                Data(active.exitNodeId.take(12))
                Action("关闭全局出口", enabled = !vm.busy, modifier = Modifier.fillMaxWidth()) {
                    vm.setExitNode(active.id, null)
                }
            }
        }
        return
    }
    val peers = data.optJSONArray("peers")
    val configuredExit = data.optStringOrNull("configured_exit_node")
    val exitStatus = data.optStringOrNull("exit_status")
    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp), contentPadding = PaddingValues(bottom = 24.dp)) {
        item {
            Panel {
                Data("本机  /  ${data.optString("local_ip")}")
                Identifier("Node ID", data.optString("local_node_id"))
                if (configuredExit != null) {
                    val statusText = when (exitStatus) {
                        "active" -> "已生效"
                        "unreachable" -> "对端不可达（公网 IPv4 已阻断）"
                        "not_member" -> "节点已移出网络（公网 IPv4 已阻断）"
                        "policy_expired" -> "策略已过期"
                        else -> exitStatus ?: "未知"
                    }
                    Text("全局出口节点 · $statusText", style = MaterialTheme.typography.titleMedium)
                    Data(configuredExit.take(12))
                    Action("关闭全局出口", enabled = !vm.busy, modifier = Modifier.fillMaxWidth()) {
                        vm.setExitNode(active.id, null)
                    }
                }
                Routes(state)
            }
        }
        if (peers != null) {
            item { Text("其他成员  /  ${peers.length()}", style = MaterialTheme.typography.titleLarge) }
            items(peers.length()) { i ->
                peers.optJSONObject(i)?.let { peer ->
                    val peerId = peer.optStringOrNull("node_id").orEmpty()
                    val isExit = peerId.isNotEmpty() && peerId == configuredExit
                    Peer(peer, isExit, !vm.busy) {
                        vm.setExitNode(active.id, if (isExit) null else peerId)
                    }
                }
            }
        }
    }
}

@Composable
private fun Peer(peer: JSONObject, isExit: Boolean, enabled: Boolean, toggleExit: () -> Unit) {
    Panel {
        Text(peer.optString("nickname"), style = MaterialTheme.typography.titleMedium)
        Data(peer.optString("virtual_ip"))
        Data(peer.optString("node_id"))
        Action(
            if (isExit) "当前出口节点 · 点击关闭" else "设为出口节点（转发 IPv4 · 不可达时阻断）",
            primary = isExit,
            enabled = enabled,
            modifier = Modifier.fillMaxWidth(),
            click = toggleExit
        )
        val paths = peer.optJSONArray("paths")
        var active = false
        if (paths != null) for (j in 0 until paths.length()) {
            val path = paths.optJSONObject(j) ?: continue
            if (path.optString("state") == "Down") continue
            active = true
            val kind = path.optJSONObject("identity")?.optString("transport")
            val protocol = if (kind == "RelayTcp") "Relay / TCP" else kind?.uppercase()
            HorizontalDivider(color = Color.Black)
            Data("$protocol  ·  ${path.optString("state")}")
            Data("RTT %.1f ms  /  丢包 %.2f%%".format(path.optDouble("rtt_ms"), path.optDouble("loss_rate") * 100))
        }
        if (!active) Text("无活跃路径")
    }
}

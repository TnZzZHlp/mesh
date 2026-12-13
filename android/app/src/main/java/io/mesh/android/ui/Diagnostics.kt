package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.ui.graphics.Color
import io.mesh.android.vpn.TunnelState
import org.json.JSONObject

@Composable
fun Diagnostics(state: TunnelState) {
    val data = state.snapshot
    if (data == null) {
        Text("连接后查看实时诊断")
        return
    }
    val peers = data.optJSONArray("peers")
    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp), contentPadding = PaddingValues(bottom = 24.dp)) {
        item {
            Panel {
                Data("本机  /  ${data.optString("local_ip")}")
                Identifier("Node ID", data.optString("local_node_id"))
                Routes(state)
            }
        }
        if (peers != null) {
            item { Text("其他成员  /  ${peers.length()}", style = MaterialTheme.typography.titleLarge) }
            items(peers.length()) { i -> peers.optJSONObject(i)?.let { Peer(it) } }
        }
    }
}

@Composable
private fun Peer(peer: JSONObject) {
    Panel {
        Text(peer.optString("nickname"), style = MaterialTheme.typography.titleMedium)
        Data(peer.optString("virtual_ip"))
        Data(peer.optString("node_id"))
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

package io.mesh.android.vpn

import org.junit.Assert.*
import org.junit.Test

class TopologyTest {
    @Test
    fun routedPeerIsReachableWithoutDirectPaths() {
        val state = TunnelState(diagnostics = """{
            "peers": [
                {"node_id":"offline","paths":[{"state":"Probing"}]},
                {"node_id":"abcd","nickname":"Node-B","virtual_ip":"10.0.0.3"}
            ],
            "topology": [{"target":"abcd","next_hop":"a","hops":["10.0.0.2","10.0.0.3"],
                "cost_ms":38.2,"is_direct":false}]
        }""")
        val peer = state.members.first()
        assertEquals("中转 2 跳", peer.connection)
        assertEquals(TopologyRoute("abcd", "a", listOf("10.0.0.2", "10.0.0.3"), 38.2, false), peer.route)
        assertEquals("1/2 节点可达", state.reachability)
        assertTrue(peer.matches("node-b") && peer.matches("10.0") && peer.matches("ABC"))
        assertFalse(peer.matches("offline"))
    }

    @Test
    fun olderSnapshotsUsePathHealth() {
        val state = TunnelState(diagnostics = """{"peers":[
            {"node_id":"a","paths":[{"state":"Down"}]},
            {"node_id":"b","paths":[{"state":"Degraded"}]},
            {"node_id":"c","paths":[{"state":"Healthy"}]}
        ]}""")
        assertEquals(listOf("直连", "直连", "离线"), state.members.map { it.connection })
    }
}

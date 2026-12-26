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
        assertTrue(peer.isRelay)
        assertEquals("中转 2 跳", peer.connection)
        assertEquals(TopologyRoute("abcd", "a", listOf("10.0.0.2", "10.0.0.3"), 38.2, false), peer.route)
        assertEquals("1/2 节点可达", state.reachability)
        assertTrue(peer.matches("node-b") && peer.matches("10.0") && peer.matches("ABC"))
        assertFalse(peer.matches("offline"))
    }

    @Test
    fun sortsByRouteThenPathLatencyAndAggregatesActiveTraffic() {
        val peers = TunnelState(diagnostics = """{
            "peers":[
                {"node_id":"offline"},
                {"node_id":"slow","paths":[{"state":"Healthy","rtt_ms":1}]},
                {"node_id":"unknown","paths":[{"state":"Healthy"}]},
                {"node_id":"b","paths":[{"state":"Healthy","rtt_ms":5}]},
                {"node_id":"a","paths":[
                    {"state":"Healthy","rtt_ms":5,"tx_bytes":2,"rx_bytes":3,"identity":{"transport":"RelayTcp"}},
                    {"state":"Degraded","rtt_ms":10,"tx_bytes":7,"rx_bytes":8},
                    {"state":"Down","rtt_ms":1,"tx_bytes":100}
                ]}
            ],
            "topology":[{"target":"slow","cost_ms":20,"is_direct":true}]
        }""").members
        assertEquals(listOf("a", "b", "slow", "unknown", "offline"), peers.map { it.id })
        assertTrue(peers.first().isRelay)
        assertEquals(5.0, peers.first().bestRttMs)
        assertEquals(9L, peers.first().txBytes)
        assertEquals(11L, peers.first().rxBytes)
    }

    @Test
    fun reportKeepsPathMetricsWithoutIdentifiersOrAddresses() {
        val state = TunnelState(diagnostics = """{
            "local_ip":"10.0.0.1","peers":[{"node_id":"secret-id","nickname":"private-name",
            "paths":[{"state":"Healthy","rtt_ms":12,"identity":{"remote_addr":"10.0.0.2","transport":"Tcp"}}]}]
        }""")
        val report = state.diagnosticReport("1.0", 35, "arm64-v8a")
        assertTrue(report.contains("rtt_ms") && report.contains("Tcp"))
        assertFalse(report.contains("secret-id") || report.contains("private-name") || report.contains("10.0.0."))
    }

    @Test
    fun formatsTrafficAndElapsedTime() {
        assertEquals("0 B", formatBytes(-1))
        assertEquals("1.5 KB/s", formatRate(1536))
        assertEquals("1.0 MB", formatBytes(1048576))
        assertEquals("25:01:02", formatDuration(90062999))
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

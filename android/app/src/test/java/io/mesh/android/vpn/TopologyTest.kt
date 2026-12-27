package io.mesh.android.vpn

import org.junit.Assert.*
import org.junit.Test

class TopologyTest {
    @Test
    fun singleNodeNetworkHasNoOtherMembers() {
        val state = TunnelState(diagnostics = """{"peers":[]}""")
        assertEquals("暂无其他成员节点", state.reachability)
    }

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
    fun ipv6OnlyNetworkIgnoresUnassignedIpv4() {
        val state = TunnelState(diagnostics = """{"local_ip":"0.0.0.0","local_ips":["fd00::2/64"]}""")
        assertEquals("fd00::2", state.primaryLocalIp)
        assertEquals(listOf("fd00::2/64"), state.localIps)
    }

    @Test
    fun unassignedAddressesAreNotUsedAsFallbacks() {
        val state = TunnelState(diagnostics = """{"local_ip":"::","local_ips":["0.0.0.0/24"," ::/64 "]}""")
        assertNull(state.primaryLocalIp)
        assertTrue(state.localIps.isEmpty())
        val legacy = TunnelState(diagnostics = """{"local_ip":"10.0.0.1"}""")
        assertEquals(listOf("10.0.0.1"), legacy.localIps)
    }

    @Test
    fun missingHopListDoesNotImplyZeroHops() {
        val state = TunnelState(diagnostics = """{
            "peers":[{"node_id":"a"},{"node_id":"b"}],
            "topology":[{"target":"a","is_direct":false},{"target":"b","is_direct":false,"mode":"manual","hops":[]}]
        }""")
        assertEquals(listOf("中转", "手动多跳"), state.members.map { it.connection })
    }

    @Test
    fun dualStackPathsUseCombinedTrafficAndBestUsableRtt() {
        val state = TunnelState(diagnostics = """{
            "local_ips":["10.0.0.1/24","fd00::1/64"],
            "peers":[{"node_id":"peer","virtual_ip":"10.0.0.2","managed_ips":["10.0.0.2/24","fd00::2/64"],
                "paths":[
                    {"path_id":1,"identity":{"transport":"Tcp","family":"V4","remote_addr":"192.0.2.2:80"},
                     "state":"Degraded","rtt_ms":23,"tx_bytes":10,"rx_bytes":15},
                    {"path_id":2,"identity":{"transport":"Quic","family":"V6","remote_addr":"[2001:db8::2]:443"},
                     "state":"Healthy","rtt_ms":8,"jitter_ms":0.4,"loss_rate":0.01,"effective_mbps":120.5,
                     "queue_delay_ms":1.5,"tx_bytes":45,"rx_bytes":30},
                    {"path_id":3,"state":"Probing","rtt_ms":1}
                ]}]
        }""")
        assertEquals(listOf("10.0.0.1/24", "fd00::1/64"), state.localIps)
        val member = state.members.single()
        assertEquals(listOf("10.0.0.2/24", "fd00::2/64"), member.managedIps)
        assertTrue(member.matches("FD00::2"))
        assertEquals(listOf("TCP", "QUIC", ""), member.paths.map { it.transport })
        assertEquals(listOf("V4", "V6", ""), member.paths.map { it.family })
        assertEquals(listOf(25.0, 75.0, 0.0), member.paths.map { it.sharePercent })
        assertEquals(PeerPath("2", "QUIC", "V6", "[2001:db8::2]:443", "Healthy", 8.0, 0.4, 0.01,
            120.5, 1.5, 45L, 30L, 75.0, true), member.paths.single { it.isPrimary })
    }

    @Test
    fun unavailableManualRouteOverridesHealthyDirectPath() {
        val state = TunnelState(diagnostics = """{
            "peers":[{"node_id":"a","paths":[{"state":"Healthy","rtt_ms":1}]},{"node_id":"b"},{"node_id":"c"}],
            "topology":[
                {"target":"a","mode":"manual","available":false,"is_direct":false},
                {"target":"b","mode":"manual","available":true,"is_direct":true},
                {"target":"c","mode":"manual","available":true,"is_direct":false,"hops":["10.0.0.2","10.0.0.3"]}
            ]
        }""")
        val blocked = state.members.single { it.id == "a" }
        assertFalse(blocked.online)
        assertNull(blocked.bestRttMs)
        assertEquals("2/3 节点可达", state.reachability)
        assertEquals(listOf("手动直连", "手动 2 跳", "手动不可达"), state.members.map { it.connection })
    }

    @Test
    fun reportKeepsPathMetricsWithoutIdentifiersOrAddresses() {
        val state = TunnelState(diagnostics = """{
            "local_ip":"10.0.0.1","local_ips":["fd00::1/64"],"local_node_id":"local-secret",
            "peers":[{"node_id":"secret-id","nickname":"private-name","virtual_ip":"10.0.0.2",
            "managed_ips":["fd00::2/64"],
            "paths":[{"state":"Healthy","rtt_ms":12,"identity":{"remote_addr":"192.0.2.1:80","transport":"Tcp"}}]}]
        }""")
        val report = state.diagnosticReport("1.0", 35, "arm64-v8a")
        assertTrue(report.contains("rtt_ms") && report.contains("Tcp"))
        for (privateValue in listOf("node_id", "nickname", "virtual_ip", "local_ip", "managed_ips", "remote_addr",
            "secret-id", "local-secret", "private-name", "10.0.0.", "fd00:", "192.0.2.")) {
            assertFalse(privateValue, report.contains(privateValue))
        }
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

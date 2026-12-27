package io.mesh.android.vpn

import io.mesh.android.storage.SplitTunnelMode
import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress

class TunnelRulesTest {
    @Test fun updateStatusDistinguishesUncheckedFromSuccessfulCheckWithoutUpdate() {
        val initial = TunnelState(status = TunnelStatus.RUNNING)
        assertFalse(initial.updateChecked)
        assertFalse(initial.checkingUpdate)
        assertNull(initial.updateCheckError)
        assertNull(initial.availableUpdate)

        val checked = initial.copy(updateChecked = true)
        val refreshed = checked.copy(sampledAtElapsedMs = 1000L)
        assertTrue(refreshed.updateChecked)
        assertNull(refreshed.availableUpdate)
    }

    @Test fun exclusionAlwaysBypassesMesh() {
        assertEquals(AppRules.Disallowed(setOf("mesh", "app")),
            appRules(SplitTunnelMode.EXCLUDE, setOf("app"), "mesh"))
    }

    @Test fun inclusionNeverCapturesMesh() {
        assertEquals(AppRules.Allowed(setOf("app")),
            appRules(SplitTunnelMode.INCLUDE, setOf("mesh", "app"), "mesh"))
    }

    @Test fun emptyInclusionCannotFallBackToAllApps() {
        assertThrows(IllegalArgumentException::class.java) {
            appRules(SplitTunnelMode.INCLUDE, setOf("mesh"), "mesh")
        }
    }

    @Test fun routeRefreshKeepsOverlayAndOptionalDns() {
        val overlay = "10.0.0.0/16"
        val dns = "169.254.203.53"
        assertEquals(setOf(Route("10.0.0.0", 16), Route("192.168.1.0", 24), Route(dns, 32)),
            routes(listOf(overlay), listOf(overlay, "192.168.1.0/24"), dns))
        assertEquals(setOf(Route("10.0.0.0", 16), Route("fd01::", 64)),
            routes(listOf(overlay, "fd01::/64"), emptyList(), null))
    }

    @Test fun exitNodeRoutesAllTrafficAndProvidesFallbackDns() {
        val overlay = "10.0.0.0/16"
        val dns = "169.254.203.53"
        assertEquals(setOf(Route("0.0.0.0", 0)), routes(listOf(overlay), listOf("192.168.1.0/24"), dns, exitNode = true))
        assertEquals(setOf(Route("0.0.0.0", 0)), routes(listOf(overlay), emptyList(), null, exitNode = true))
        assertEquals(
            setOf(Route("0.0.0.0", 0), Route("::", 0)),
            routes(listOf(overlay), emptyList(), null, exitNode = true, hasIpv6 = true)
        )
        assertEquals(listOf("1.1.1.1", "8.8.8.8"), dnsServers(dns, dnsEnabled = false, exitNode = true))
        assertEquals(
            listOf("1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888"),
            dnsServers(dns, dnsEnabled = false, exitNode = true, hasIpv6 = true)
        )
        assertEquals(listOf(dns), dnsServers(dns, dnsEnabled = true, exitNode = true, hasIpv6 = true))
        assertEquals(emptyList<String>(), dnsServers(dns, dnsEnabled = false, exitNode = false))
    }

    @Test fun idleWhileScreenOffOrDozing() {
        assertFalse(idleMode(true, false))
        assertTrue(idleMode(false, false))
        assertTrue(idleMode(true, true))
        assertTrue(idleMode(false, true))
    }

    @Test fun powerIdleAndAdaptiveRefreshRespectDeviceAndForegroundState() {
        assertFalse(effectivePowerIdle(deviceIdle = false, vpnPaused = false))
        assertTrue(effectivePowerIdle(deviceIdle = true, vpnPaused = false))
        assertTrue(effectivePowerIdle(deviceIdle = false, vpnPaused = true))
        assertTrue(effectivePowerIdle(deviceIdle = true, vpnPaused = true))

        assertNull(refreshIntervalMs(deviceIdle = true, uiForeground = true))
        assertNull(refreshIntervalMs(deviceIdle = true, uiForeground = false))
        assertEquals(FOREGROUND_REFRESH_INTERVAL_MS, refreshIntervalMs(deviceIdle = false, uiForeground = true))
        assertEquals(BACKGROUND_REFRESH_INTERVAL_MS, refreshIntervalMs(deviceIdle = false, uiForeground = false))
    }

    @Test fun pausedVpnStopsBackgroundPollingButForegroundStillRefreshes() {
        assertNull(refreshIntervalMs(deviceIdle = false, uiForeground = false, vpnPaused = true))
        assertEquals(FOREGROUND_REFRESH_INTERVAL_MS,
            refreshIntervalMs(deviceIdle = false, uiForeground = true, vpnPaused = true))
        assertEquals(BACKGROUND_REFRESH_INTERVAL_MS,
            refreshIntervalMs(deviceIdle = false, uiForeground = false, vpnPaused = false))
    }

    @Test fun reconcileRetryBacksOffAndCaps() {
        assertEquals(listOf(5_000L, 5_000L, 15_000L, 30_000L, 60_000L, 60_000L),
            listOf(0, 1, 2, 3, 4, 9).map(::reconcileRetryDelayMs))
        assertEquals(listOf(1_000L, 1_000L, 3_000L, 5_000L, 15_000L, 30_000L, 30_000L),
            listOf(0, 1, 2, 3, 4, 5, 9).map(::resumeRetryDelayMs))
    }

    @Test fun wifiDedupNeverDropsAReturnToPreviousSsid() {
        val dedup = WifiCallbackDedup<String>()
        assertTrue(dedup.shouldDispatch("net", "A"))
        assertFalse(dedup.shouldDispatch("net", "A"))
        // A -> B -> A: the dedup state tracks the latest *callback* value, so the final A is delivered.
        assertTrue(dedup.shouldDispatch("net", "B"))
        assertTrue(dedup.shouldDispatch("net", "A"))
        assertTrue(dedup.shouldDispatch("net", null))
        assertTrue(dedup.shouldDispatch("net", null))
        dedup.clear("net")
        assertTrue(dedup.shouldDispatch("net", "A"))
    }

    @Test fun tileSyncKeyIgnoresDiagnosticsChanges() {
        val base = TunnelState(status = TunnelStatus.RUNNING, diagnostics = """{"local_ip":"10.0.0.1"}""")
        val updatedDiag = base.copy(diagnostics = """{"local_ip":"10.0.0.1","rtt":12}""")
        assertEquals(base.tileSyncKey(), updatedDiag.tileSyncKey())
        assertNotEquals(base.tileSyncKey(), base.copy(vpnPaused = true, pausedSsid = "Home").tileSyncKey())
    }

    @Test fun tileSyncKeyTracksConfiguredAndUnreachableExits() {
        val base = TunnelState(status = TunnelStatus.RUNNING)
        val configured = base.copy(diagnostics = """{"configured_exit_node":"peer"}""")
        val active = configured.copy(diagnostics = """{"configured_exit_node":"peer","exit_status":"active"}""")
        val failed = active.copy(diagnostics = """{"configured_exit_node":"peer","exit_status":"unreachable"}""")
        assertNotEquals(base.tileSyncKey(), configured.tileSyncKey())
        assertNotEquals(active.tileSyncKey(), failed.tileSyncKey())
        assertFalse(active.exitFailed)
        assertTrue(failed.exitFailed)
    }

    @Test fun trafficRatesUseElapsedTimeAndClampCounterResets() {
        val state = TunnelState(
            diagnostics = """{"peers":[
                {"node_id":"a","paths":[{"state":"Healthy","tx_bytes":200,"rx_bytes":40}]},
                {"node_id":"b","paths":[{"state":"Healthy","tx_bytes":100,"rx_bytes":50}]}
            ]}""",
            sampledAtElapsedMs = 1500L, previousSample = TrafficSample(1000L, 100L, 110L)
        )
        assertEquals(300L, state.txBytes)
        assertEquals(90L, state.rxBytes)
        assertEquals(400L, state.txBytesPerSec)
        assertEquals(0L, state.rxBytesPerSec)
        assertEquals(0L, state.copy(sampledAtElapsedMs = 1000L).txBytesPerSec)
        assertEquals(0L, state.copy(previousSample = null).txBytesPerSec)
    }

    @Test fun linkAddressesKeepRoutableV4AndV6() {
        val local = listOf("127.0.0.1", "::1", "169.254.1.1", "fe80::1")
        val valid = listOf("192.168.1.5", "2001:db8::5").map(InetAddress::getByName)
        assertEquals(valid.map { it.hostAddress }, linkIps(local.map(InetAddress::getByName) + valid))
    }

    @Test fun trustedSsidMatchingIsExactAndFailSafe() {
        assertEquals("HomeWiFi", normalizeWifiSsid("\"HomeWiFi\""))
        assertEquals("HomeWiFi", normalizeWifiSsid("HomeWiFi"))
        assertNull(normalizeWifiSsid(null))
        assertNull(normalizeWifiSsid(""))
        assertNull(normalizeWifiSsid("\"\""))
        assertNull(normalizeWifiSsid("<unknown ssid>"))
        assertNull(normalizeWifiSsid("\"<UNKNOWN SSID>\""))

        val trusted = listOf("HomeWiFi", "Office-5G")
        assertTrue(isTrustedSsid("\"HomeWiFi\"", trusted))
        assertTrue(isTrustedSsid("Office-5G", trusted))
        assertFalse(isTrustedSsid("homewifi", trusted))
        assertFalse(isTrustedSsid("HomeWiFi-Guest", trusted))
        assertFalse(isTrustedSsid("<unknown ssid>", trusted))
        assertFalse(isTrustedSsid(null, trusted))
        assertFalse(isTrustedSsid("\"HomeWiFi\"", trusted, overrideSsid = "HomeWiFi"))
        assertTrue(isTrustedSsid("Office-5G", trusted, overrideSsid = "HomeWiFi"))
    }
}

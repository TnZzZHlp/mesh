package io.mesh.android.vpn

import io.mesh.android.storage.SplitTunnelMode
import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress

class TunnelRulesTest {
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
            routes(overlay, listOf(overlay, "192.168.1.0/24"), dns))
        assertEquals(setOf(Route("10.0.0.0", 16)), routes(overlay, emptyList(), null))
    }

    @Test fun idleWhileScreenOffOrDozing() {
        assertFalse(idleMode(true, false))
        assertTrue(idleMode(false, false))
        assertTrue(idleMode(true, true))
        assertTrue(idleMode(false, true))
    }

    @Test fun linkAddressesKeepRoutableV4AndV6() {
        val local = listOf("127.0.0.1", "::1", "169.254.1.1", "fe80::1")
        val valid = listOf("192.168.1.5", "2001:db8::5").map(InetAddress::getByName)
        assertEquals(valid.map { it.hostAddress }, linkIps(local.map(InetAddress::getByName) + valid))
    }
}

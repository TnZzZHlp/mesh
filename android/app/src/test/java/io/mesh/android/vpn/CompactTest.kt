package io.mesh.android.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CompactTest {
    @Test
    fun validateForAndroidAcceptsDefaultAndIpv6WithinBudget() {
        val plan = VpnRoutePlan(
            addRoutes = setOf(
                Route("0.0.0.0", 0),
                Route("::", 0),
                Route("fd85:22b4:953b:d1ec:c599:9300::", 88)
            ),
            excludeRoutes = setOf(
                Route("120.0.0.0", 6),
                Route("124.0.0.0", 7),
                Route("126.0.0.0", 8),
                Route("2400:da00::", 32)
            )
        )
        plan.validateForAndroid()
        assertFalse(intersectsLoopback(Route("0.0.0.0", 0)))
        assertFalse(intersectsLoopback(Route("::", 0)))
        assertFalse(intersectsLoopback(Route("126.0.0.0", 8)))
        assertFalse(intersectsLoopback(Route("2400:da00::", 32)))
        assertFalse(intersectsLoopback(Route("::2", 127)))
    }

    @Test
    fun validateForAndroidRejectsOversizedAndLoopbackCoveringPlans() {
        val oversized = VpnRoutePlan(
            (0..MAX_ANDROID_VPN_ROUTES).map { Route("10.${it / 256}.${it % 256}.0", 24) }.toSet(),
            emptySet()
        )
        assertThrows(IllegalArgumentException::class.java) { oversized.validateForAndroid() }

        for (bad in listOf(
            Route("127.0.0.0", 8),
            Route("127.0.0.1", 32),
            Route("126.0.0.0", 7),
            Route("124.0.0.0", 6),
            Route("120.0.0.0", 5),
            Route("::1", 128),
            Route("::", 127),
            Route("::", 64),
            Route("::", 1)
        )) {
            assertTrue("expected $bad to intersect loopback", intersectsLoopback(bad))
            assertThrows(IllegalArgumentException::class.java) {
                VpnRoutePlan(setOf(Route("0.0.0.0", 0)), setOf(bad)).validateForAndroid()
            }
            assertThrows(IllegalArgumentException::class.java) {
                VpnRoutePlan(setOf(bad), emptySet()).validateForAndroid()
            }
        }
    }
}

package io.mesh.android.vpn

import io.mesh.android.storage.*
import kotlinx.serialization.json.Json
import org.junit.Assert.*
import org.junit.Test
import java.nio.file.Files

class BypassTest {
    @Test fun oldProfile() {
        val profile = Json.decodeFromString<Profile>("""{"name":"test","nickname":"node","networkId":"n"}""")
        assertFalse(profile.bypassPrivateCidrs)
        assertTrue(profile.bypassManualCidrs.isEmpty() && profile.bypassRuleSources.isEmpty())
    }

    @Test fun offlineCache() {
        val dir = Files.createTempDirectory("bypass").toFile()
        try {
            val store = BypassRuleStore(dir)
            val source = BypassRuleSource(name = "test", url = "https://example.org/list")
            val rules = listOf("10.0.0.0/8", "9.9.9.9/32")
            store.writeCache(source.id, rules)
            assertEquals(rules, store.loadCachedCidrs(listOf(source)))
            assertTrue(store.loadCachedCidrs(listOf(source.copy(enabled = false))).isEmpty())
            store.pruneUnused(emptySet())
            assertTrue(store.loadCachedCidrs(listOf(source)).isEmpty())
        } finally { dir.deleteRecursively() }
    }

    @Test fun exclusionChangeRebuildsTunnel() {
        val old = VpnRoutePlan(setOf(Route("0.0.0.0", 0)), emptySet())
        assertTrue(needsTunRebuild(old, old.copy(excludeRoutes = setOf(Route("10.0.0.0", 8)))))
        assertFalse(needsTunRebuild(old, old.copy()))
    }
}

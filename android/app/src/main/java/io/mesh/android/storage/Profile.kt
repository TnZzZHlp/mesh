package io.mesh.android.storage

import kotlinx.serialization.Serializable
import java.util.UUID

enum class SplitTunnelMode { EXCLUDE, INCLUDE }

@Serializable
data class Profile(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val nickname: String,
    val networkId: String,
    val allowRelay: Boolean = true,
    val dnsEnabled: Boolean = false,
    val dnsUpstreams: List<String> = emptyList(),
    val splitTunnelMode: SplitTunnelMode = SplitTunnelMode.EXCLUDE,
    val splitTunnelPackages: Set<String> = emptySet(),
    val nodeId: String = "",
    val requestId: String = "",
    val excludedCidrs: List<String> = emptyList(),
    val exitNodeId: String? = null,
    val bypassPrivateCidrs: Boolean = false,
    val bypassManualCidrs: List<String> = emptyList(),
    val bypassRuleSources: List<BypassRuleSource> = emptyList()
)

@Serializable
data class BypassRuleSource(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val url: String,
    val enabled: Boolean = true,
    val autoUpdateHours: Int = 24,
    val lastUpdatedEpochSec: Long = 0,
    val entryCount: Int = 0,
    val ipv6Count: Int = 0,
    val skippedV6Count: Int = 0,
    val lastError: String? = null
)

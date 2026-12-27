package io.mesh.android.vpn

import io.mesh.android.storage.Profile
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicLong

enum class TunnelStatus { STOPPED, STARTING, RUNNING, STOPPING, ERROR }

data class AvailableUpdateInfo(val version: String, val notes: String?)

data class TrafficSample(val elapsedMs: Long, val txBytes: Long, val rxBytes: Long)

data class TunnelState(
    val status: TunnelStatus = TunnelStatus.STOPPED,
    val profile: Profile? = null,
    val diagnostics: String? = null,
    val subnets: List<String> = emptyList(),
    val idle: Boolean = false,
    val vpnPaused: Boolean = false,
    val pausedSsid: String? = null,
    val overrideSsid: String? = null,
    val needsReconnect: Boolean = false,
    val lastError: String? = null,
    val connectedSinceElapsedMs: Long? = null,
    val sampledAtElapsedMs: Long = 0L,
    private val previousSample: TrafficSample? = null,
    val droppedBypassCount: Int = 0,
    val availableUpdate: AvailableUpdateInfo? = null,
    val checkingUpdate: Boolean = false,
    val updateChecked: Boolean = false,
    val updateCheckError: String? = null
) {
    val snapshot = diagnostics?.let { runCatching { Json.parseToJsonElement(it) as? JsonObject }.getOrNull() }
    private val reportedIp = snapshot?.optStringOrNull("local_ip").usableIp()
    val localIps = snapshot?.strings("local_ips").orEmpty().mapNotNull { it.usableIp() }
        .ifEmpty { listOfNotNull(reportedIp) }
    val primaryLocalIp = (reportedIp ?: localIps.firstOrNull())?.substringBefore('/')
    val members = snapshot?.members().orEmpty()
    val reachability = if (members.isEmpty()) "暂无其他成员节点" else "${members.count { it.online }}/${members.size} 节点可达"
    val exitNodeId = snapshot?.optStringOrNull("configured_exit_node") ?: profile?.exitNodeId
    val exitStatus = snapshot?.optStringOrNull("exit_status")
    val exitNodeActive = !exitNodeId.isNullOrBlank()
    val exitFailed = exitNodeActive && when (exitStatus) {
        "policy_expired", "not_member", "unreachable" -> true
        else -> false
    }
    val txBytes = members.sumOf { it.txBytes }
    val rxBytes = members.sumOf { it.rxBytes }
    val trafficSample = TrafficSample(sampledAtElapsedMs, txBytes, rxBytes)
    val txBytesPerSec = rate(txBytes, previousSample?.txBytes)
    val rxBytesPerSec = rate(rxBytes, previousSample?.rxBytes)

    private fun rate(bytes: Long, previous: Long?): Long {
        val elapsed = sampledAtElapsedMs - (previousSample?.elapsedMs ?: return 0L)
        if (previous == null || elapsed <= 0L) return 0L
        return ((bytes - previous).coerceAtLeast(0L) * 1000.0 / elapsed).toLong()
    }
}

data class TileSyncKey(
    val status: TunnelStatus,
    val profileId: String?,
    val profileName: String?,
    val vpnPaused: Boolean,
    val pausedSsid: String?,
    val exitNodeActive: Boolean,
    val exitStatus: String?
)

fun TunnelState.tileSyncKey() = TileSyncKey(
    status = status,
    profileId = profile?.id,
    profileName = profile?.name,
    vpnPaused = vpnPaused,
    pausedSsid = pausedSsid,
    exitNodeActive = exitNodeActive,
    exitStatus = exitStatus
)

data class ApplyResult(val id: Long, val profileId: String, val error: String? = null)

object TunnelStateHolder {
    private val mutable = MutableStateFlow(TunnelState())
    val state = mutable.asStateFlow()
    private val applySeq = AtomicLong(0L)
    private val applyMutable = MutableStateFlow<ApplyResult?>(null)
    val applyResult = applyMutable.asStateFlow()
    @Volatile
    var isUiForeground: Boolean = false
        private set
    @Volatile
    internal var onUiForegroundChanged: ((Boolean) -> Unit)? = null

    fun setUiForeground(foreground: Boolean) {
        if (isUiForeground == foreground) return
        isUiForeground = foreground
        onUiForegroundChanged?.invoke(foreground)
    }

    fun nextApplyId(): Long = applySeq.incrementAndGet()

    internal fun publish(value: TunnelState) {
        mutable.value = value
    }

    internal fun publishApply(result: ApplyResult) {
        applyMutable.value = result
    }
}

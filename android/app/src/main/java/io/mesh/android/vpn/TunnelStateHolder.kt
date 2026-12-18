package io.mesh.android.vpn

import io.mesh.android.storage.Profile
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicLong

enum class TunnelStatus { STOPPED, STARTING, RUNNING, STOPPING, ERROR }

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
    val lastError: String? = null
) {
    val snapshot = diagnostics?.let { runCatching { Json.parseToJsonElement(it) as? JsonObject }.getOrNull() }
    val members = snapshot?.members().orEmpty()
    val reachability = "${members.count { it.online }}/${members.size} 节点可达"
}

data class ApplyResult(val id: Long, val profileId: String, val error: String? = null)

object TunnelStateHolder {
    private val mutable = MutableStateFlow(TunnelState())
    val state = mutable.asStateFlow()
    private val applySeq = AtomicLong(0L)
    private val applyMutable = MutableStateFlow<ApplyResult?>(null)
    val applyResult = applyMutable.asStateFlow()

    fun nextApplyId(): Long = applySeq.incrementAndGet()

    internal fun publish(value: TunnelState) {
        mutable.value = value
    }

    internal fun publishApply(result: ApplyResult) {
        applyMutable.value = result
    }
}

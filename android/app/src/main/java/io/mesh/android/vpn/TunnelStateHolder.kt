package io.mesh.android.vpn

import io.mesh.android.storage.Profile
import org.json.JSONObject
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class TunnelStatus { STOPPED, STARTING, RUNNING, STOPPING, ERROR }

data class TunnelState(
    val status: TunnelStatus = TunnelStatus.STOPPED,
    val profile: Profile? = null,
    val diagnostics: String? = null,
    val subnets: List<String> = emptyList(),
    val idle: Boolean = false,
    val lastError: String? = null
) {
    val snapshot = diagnostics?.let { runCatching { JSONObject(it) }.getOrNull() }
}

object TunnelStateHolder {
    private val mutable = MutableStateFlow(TunnelState())
    val state = mutable.asStateFlow()

    internal fun publish(value: TunnelState) {
        mutable.value = value
    }
}

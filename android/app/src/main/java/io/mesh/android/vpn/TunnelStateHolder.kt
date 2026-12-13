package io.mesh.android.vpn

import io.mesh.android.storage.Profile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class TunnelStatus { STOPPED, STARTING, RUNNING, STOPPING, ERROR }

data class TunnelState(
    val status: TunnelStatus = TunnelStatus.STOPPED,
    val profile: Profile? = null,
    val diagnostics: String? = null,
    val lastError: String? = null
)

object TunnelStateHolder {
    private val mutable = MutableStateFlow(TunnelState())
    val state = mutable.asStateFlow()

    internal fun publish(value: TunnelState) {
        mutable.value = value
    }
}

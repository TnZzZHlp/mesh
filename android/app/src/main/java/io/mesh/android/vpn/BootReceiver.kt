package io.mesh.android.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import io.mesh.android.storage.AndroidProfiles
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val repo = AndroidProfiles.get(context)
                if (repo.autoConnectOnBoot && repo.activeProfileId != null && VpnService.prepare(context) == null) {
                    val status = TunnelStateHolder.state.value.status
                    if (status == TunnelStatus.STARTING || status == TunnelStatus.RUNNING) return@launch
                    context.startForegroundService(
                        Intent(context, MeshVpnService::class.java).setAction(VpnService.SERVICE_INTERFACE)
                    )
                }
            } catch (error: Exception) {
                Log.w("BootReceiver", "Unable to start Mesh VPN", error)
            } finally {
                pending.finish()
            }
        }
    }
}

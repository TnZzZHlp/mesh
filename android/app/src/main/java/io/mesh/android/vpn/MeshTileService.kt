package io.mesh.android.vpn

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import io.mesh.android.MainActivity
import io.mesh.android.storage.AndroidProfiles

class MeshTileService : TileService() {
    companion object {
        fun requestSync(context: Context) {
            runCatching {
                requestListeningState(context, ComponentName(context, MeshTileService::class.java))
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        renderTile()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) {
            unlockAndRun(::handleToggle)
        } else {
            handleToggle()
        }
    }

    private fun handleToggle() {
        val state = TunnelStateHolder.state.value
        when (state.status) {
            TunnelStatus.RUNNING, TunnelStatus.STARTING -> {
                startService(Intent(this, MeshVpnService::class.java).setAction(MeshVpnService.ACTION_STOP))
                renderTile()
            }
            TunnelStatus.STOPPING -> Unit
            TunnelStatus.STOPPED, TunnelStatus.ERROR -> {
                val activeId = runCatching { AndroidProfiles.get(applicationContext).activeProfileId }.getOrNull()
                if (activeId == null) {
                    launchApp(autoConnect = false)
                    return
                }
                val prepareIntent = runCatching { VpnService.prepare(this) }.getOrNull()
                if (prepareIntent != null) {
                    launchApp(autoConnect = true)
                    return
                }
                startForegroundService(
                    Intent(this, MeshVpnService::class.java)
                        .putExtra(MeshVpnService.EXTRA_PROFILE_ID, activeId)
                )
                renderTile()
            }
        }
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun launchApp(autoConnect: Boolean) {
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            if (autoConnect) putExtra(MainActivity.EXTRA_AUTO_CONNECT, true)
        }
        if (Build.VERSION.SDK_INT >= 34) {
            val pending = PendingIntent.getActivity(
                this,
                if (autoConnect) 2 else 1,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    private fun renderTile() {
        val tile = qsTile ?: return
        val state = TunnelStateHolder.state.value
        val repo = runCatching { AndroidProfiles.get(applicationContext) }.getOrNull()
        val activeProfile = state.profile ?: runCatching {
            repo?.activeProfileId?.let { repo.profile(it) }
        }.getOrNull()

        var label = "Mesh"
        var subtitle: String? = null
        val tileState = when {
            state.status == TunnelStatus.ERROR -> {
                subtitle = "连接异常"
                Tile.STATE_INACTIVE
            }
            activeProfile == null && state.status == TunnelStatus.STOPPED -> {
                subtitle = "未配置网络"
                Tile.STATE_UNAVAILABLE
            }
            state.status == TunnelStatus.STARTING -> {
                subtitle = "正在连接…"
                Tile.STATE_INACTIVE
            }
            state.status == TunnelStatus.STOPPING -> {
                subtitle = "正在断开…"
                Tile.STATE_INACTIVE
            }
            state.status == TunnelStatus.RUNNING && state.vpnPaused -> {
                subtitle = state.pausedSsid?.let { "已暂停 · $it" } ?: "VPN 已暂停"
                if (Build.VERSION.SDK_INT < 29) label = "Mesh · 暂停"
                Tile.STATE_ACTIVE
            }
            state.status == TunnelStatus.RUNNING -> {
                val name = activeProfile?.name ?: "已连接"
                subtitle = when {
                    state.exitFailed -> "出口异常"
                    state.exitNodeActive -> "$name · 出口"
                    else -> name
                }
                Tile.STATE_ACTIVE
            }
            else -> {
                subtitle = activeProfile?.name ?: "未连接"
                Tile.STATE_INACTIVE
            }
        }

        tile.state = tileState
        tile.label = label
        if (Build.VERSION.SDK_INT >= 29) {
            tile.subtitle = subtitle
        }
        tile.updateTile()
    }
}

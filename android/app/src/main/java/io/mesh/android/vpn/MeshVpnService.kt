package io.mesh.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.HandlerThread
import io.mesh.android.MainActivity
import io.mesh.android.storage.AndroidProfiles
import io.mesh.android.storage.ProfileRepository
import uniffi.mesh_android_ffi.AndroidConfig
import uniffi.mesh_android_ffi.AndroidPlatformCallback
import uniffi.mesh_android_ffi.MeshAndroidHandle
import uniffi.mesh_android_ffi.TunnelConfig
import uniffi.mesh_android_ffi.prepareTunnel
import uniffi.mesh_android_ffi.startTunnel

class MeshVpnService : VpnService() {
    companion object {
        const val ACTION_APPLY = "io.mesh.android.APPLY"
        const val ACTION_STOP = "io.mesh.android.STOP"
        const val ACTION_SYNC_TRUSTED_SSIDS = "io.mesh.android.SYNC_TRUSTED_SSIDS"
        const val ACTION_RESUME_ONCE = "io.mesh.android.RESUME_ONCE"
        const val EXTRA_PROFILE_ID = "profileId"
        const val EXTRA_APPLY_ID = "applyId"
        private const val CHANNEL = "mesh.vpn"
        private const val ENTER_TRUSTED_DEBOUNCE_MS = 500L
        private const val LEAVE_TRUSTED_DEBOUNCE_MS = 1500L
        private val worker by lazy {
            Handler(HandlerThread("MeshVpn").apply { start() }.looper)
        }
    }

    private var current: Connection? = null

    private fun publishState(state: TunnelState) {
        TunnelStateHolder.publish(state)
        MeshTileService.requestSync(applicationContext)
    }

    private fun buildNotification(vpnPaused: Boolean = false, pausedSsid: String? = null): Notification {
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentIntent(openApp)
            .setOngoing(true)
        if (vpnPaused) {
            builder.setContentTitle("Mesh · 后台已连接")
            builder.setContentText(
                pausedSsid?.let { "受信任 Wi-Fi：$it（VPN 已暂停）" } ?: "受信任 Wi-Fi（VPN 已暂停）"
            )
        } else {
            builder.setContentTitle("Mesh VPN")
        }
        return builder.build()
    }

    private fun updateNotification(vpnPaused: Boolean, pausedSsid: String?) {
        getSystemService(NotificationManager::class.java)?.notify(1, buildNotification(vpnPaused, pausedSsid))
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_APPLY) {
            val targetProfileId = intent.getStringExtra(EXTRA_PROFILE_ID)
            val applyId = intent.getLongExtra(EXTRA_APPLY_ID, 0L)
            worker.post {
                val connection = current
                if (connection == null) {
                    if (applyId != 0L) {
                        TunnelStateHolder.publishApply(ApplyResult(applyId, targetProfileId.orEmpty(), "VPN 未在运行"))
                    }
                    stopSelfResult(startId)
                } else {
                    connection.applySettings(startId, targetProfileId, applyId)
                }
            }
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_SYNC_TRUSTED_SSIDS) {
            worker.post {
                val connection = current
                if (connection == null) {
                    stopSelfResult(startId)
                } else {
                    connection.syncTrustedSsids(startId)
                }
            }
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_RESUME_ONCE) {
            worker.post {
                val connection = current
                if (connection == null) {
                    stopSelfResult(startId)
                } else {
                    connection.resumeOnce(startId)
                }
            }
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_STOP) {
            worker.post {
                disconnect()
                stopSelfResult(startId)
            }
            return START_NOT_STICKY
        }
        val channel = NotificationChannel(CHANNEL, "Mesh VPN", NotificationManager.IMPORTANCE_LOW)
        getSystemService(NotificationManager::class.java)!!.createNotificationChannel(channel)
        startForeground(1, buildNotification())
        val id = intent?.getStringExtra(EXTRA_PROFILE_ID)
        worker.post {
            disconnect()
            publishState(TunnelState(TunnelStatus.STARTING))
            try {
                val repository = AndroidProfiles.get(applicationContext)
                val selected = checkNotNull(id ?: repository.activeProfileId) { "No active profile" }
                val connection = Connection(repository.open(selected), startId)
                current = connection
                connection.start()
                repository.activeProfileId = selected
            } catch (error: Throwable) {
                fail(startId, error)
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        worker.post { disconnect() }
        stopSelf()
    }

    override fun onDestroy() {
        worker.post { disconnect() }
        super.onDestroy()
    }

    private fun fail(startId: Int, error: Throwable) {
        disconnect(error)
        stopSelfResult(startId)
    }

    private fun disconnect(error: Throwable? = null) {
        val connection = current
        current = null
        if (connection == null && error == null) return
        val profile = connection?.session?.profile
        publishState(TunnelState(TunnelStatus.STOPPING, profile))
        val cleanup = runCatching { connection?.close() }.exceptionOrNull()
        val failure = error ?: cleanup
        publishState(if (failure == null) TunnelState() else
            TunnelState(TunnelStatus.ERROR, profile, lastError = failure.message ?: failure.javaClass.simpleName))
    }

    private inner class Connection(
        val session: ProfileRepository.Session,
        private var startId: Int
    ) : AndroidPlatformCallback, AutoCloseable {
        private var profile = session.profile
        private lateinit var config: TunnelConfig
        private lateinit var handle: MeshAndroidHandle
        private var monitor: SystemMonitor? = null
        private var subnets = emptyList<String>()
        private var trustedSsids: List<String> = emptyList()
        private var currentSsid: String? = null
        private var overrideSsid: String? = null
        private var vpnPaused = false
        private var pausedSsid: String? = null
        private var pendingSsidPolicy: Runnable? = null

        fun start() {
            publishState(TunnelState(TunnelStatus.STARTING, profile))
            val repository = AndroidProfiles.get(applicationContext)
            trustedSsids = repository.trustedSsids
            currentSsid = readCurrentWifiSsid(applicationContext)
            config = prepareTunnel(AndroidConfig(
                session.identity.absolutePath, session.network.absolutePath,
                profile.allowRelay, profile.dnsEnabled, profile.dnsUpstreams, profile.excludedCidrs,
                profile.exitNodeId
            ))
            subnets = config.approvedSubnets
            val shouldPause = isTrustedSsid(currentSsid, trustedSsids)
            val initialFd = if (shouldPause) null else establishFd(profile, config, subnets)
            handle = startTunnel(initialFd, config, this)
            vpnPaused = shouldPause
            pausedSsid = if (shouldPause) currentSsid else null
            updateNotification(vpnPaused, pausedSsid)
            session.identityLoaded()
            val system = SystemMonitor(applicationContext, handle, ::enqueue, ::onSsidChanged)
            monitor = system
            system.start()
            refresh()
        }

        private fun enqueue(block: () -> Unit) {
            worker.post {
                if (current !== this) return@post
                try {
                    block()
                } catch (error: Throwable) {
                    fail(startId, error)
                }
            }
        }

        private val tick = Runnable { enqueue(::refresh) }

        private fun cancelPendingSsidPolicy() {
            pendingSsidPolicy?.let(worker::removeCallbacks)
            pendingSsidPolicy = null
        }

        private fun onSsidChanged(ssid: String?) {
            currentSsid = ssid
            if (overrideSsid != null && ssid != overrideSsid) {
                overrideSsid = null
            }
            val shouldPause = isTrustedSsid(currentSsid, trustedSsids, overrideSsid)
            cancelPendingSsidPolicy()
            if (shouldPause == vpnPaused) {
                if (vpnPaused && pausedSsid != currentSsid) {
                    pausedSsid = currentSsid
                    updateNotification(true, pausedSsid)
                    refresh()
                }
                return
            }
            val delay = if (shouldPause) ENTER_TRUSTED_DEBOUNCE_MS else LEAVE_TRUSTED_DEBOUNCE_MS
            val task = Runnable {
                pendingSsidPolicy = null
                if (current !== this) return@Runnable
                try {
                    applySsidPolicy()
                } catch (error: Throwable) {
                    fail(startId, error)
                }
            }
            pendingSsidPolicy = task
            worker.postDelayed(task, delay)
        }

        private fun applySsidPolicy() {
            val shouldPause = isTrustedSsid(currentSsid, trustedSsids, overrideSsid)
            if (shouldPause && !vpnPaused) {
                handle.detachTun()
                vpnPaused = true
                pausedSsid = currentSsid
                updateNotification(true, pausedSsid)
                refresh()
            } else if (!shouldPause && vpnPaused) {
                check(prepare(this@MeshVpnService) == null) {
                    "VPN 权限已被其他应用接管，请重新连接并授权"
                }
                val newFd = establishFd(profile, config, subnets)
                handle.replaceTunFd(newFd)
                vpnPaused = false
                pausedSsid = null
                updateNotification(false, null)
                refresh()
            } else if (vpnPaused && pausedSsid != currentSsid) {
                pausedSsid = currentSsid
                updateNotification(true, pausedSsid)
                refresh()
            }
        }

        fun syncTrustedSsids(id: Int) {
            startId = id
            try {
                trustedSsids = AndroidProfiles.get(applicationContext).trustedSsids
                overrideSsid = null
                currentSsid = currentSsid ?: readCurrentWifiSsid(applicationContext)
                cancelPendingSsidPolicy()
                applySsidPolicy()
            } catch (error: Throwable) {
                fail(startId, error)
            }
        }

        fun resumeOnce(id: Int) {
            startId = id
            try {
                if (!vpnPaused) return
                overrideSsid = currentSsid
                cancelPendingSsidPolicy()
                applySsidPolicy()
            } catch (error: Throwable) {
                fail(startId, error)
            }
        }

        fun applySettings(id: Int, targetProfileId: String?, applyId: Long) {
            startId = id
            if (targetProfileId != null && targetProfileId != profile.id) {
                if (applyId != 0L) {
                    TunnelStateHolder.publishApply(ApplyResult(applyId, targetProfileId, "当前连接的网络已变更"))
                }
                return
            }
            val prev = profile
            var dnsUpdated = false
            var exitUpdated = false
            var tunEstablished = false
            try {
                val next = AndroidProfiles.get(applicationContext).profile(profile.id)
                val prevExit = !prev.exitNodeId.isNullOrBlank()
                val nextExit = !next.exitNodeId.isNullOrBlank()
                val prevDns = config.dnsIp.takeIf { prev.dnsEnabled }
                val nextDns = config.dnsIp.takeIf { next.dnsEnabled }
                val needsTunRebuild =
                    routes(config.overlayCidr, subnets, prevDns, prevExit) !=
                        routes(config.overlayCidr, subnets, nextDns, nextExit) ||
                    dnsServers(config.dnsIp, prev.dnsEnabled, prevExit) !=
                        dnsServers(config.dnsIp, next.dnsEnabled, nextExit) ||
                    prev.splitTunnelMode != next.splitTunnelMode ||
                    prev.splitTunnelPackages != next.splitTunnelPackages

                // Disable conflicting feature before enabling the new one (DNS vs exit node)
                if (!prevExit && nextExit) {
                    handle.setDnsConfig(next.dnsEnabled, next.dnsUpstreams)
                    dnsUpdated = true
                    if (prev.exitNodeId != next.exitNodeId) {
                        handle.setExitNode(next.exitNodeId)
                        exitUpdated = true
                    }
                } else {
                    if (prev.exitNodeId != next.exitNodeId) {
                        handle.setExitNode(next.exitNodeId)
                        exitUpdated = true
                    }
                    handle.setDnsConfig(next.dnsEnabled, next.dnsUpstreams)
                    dnsUpdated = true
                }

                if (needsTunRebuild && !vpnPaused) {
                    val newFd = establishFd(next, config, subnets)
                    tunEstablished = true
                    handle.replaceTunFd(newFd)
                }

                // Commit in-memory profile & acknowledge BEFORE non-transactional refresh()
                profile = next.copy(allowRelay = profile.allowRelay, excludedCidrs = profile.excludedCidrs)
                if (applyId != 0L) TunnelStateHolder.publishApply(ApplyResult(applyId, profile.id, null))
                runCatching { refresh() }
            } catch (error: Throwable) {
                val rollbackErrors = mutableListOf<String>()
                if (tunEstablished) {
                    runCatching { handle.replaceTunFd(establishFd(prev, config, subnets)) }
                        .onFailure { rollbackErrors += "TUN 恢复失败: ${it.message}" }
                }
                if (!prev.exitNodeId.isNullOrBlank()) {
                    if (dnsUpdated) runCatching { handle.setDnsConfig(prev.dnsEnabled, prev.dnsUpstreams) }
                        .onFailure { rollbackErrors += "DNS 回滚失败: ${it.message}" }
                    if (exitUpdated) runCatching { handle.setExitNode(prev.exitNodeId) }
                        .onFailure { rollbackErrors += "出口回滚失败: ${it.message}" }
                } else {
                    if (exitUpdated) runCatching { handle.setExitNode(prev.exitNodeId) }
                        .onFailure { rollbackErrors += "出口回滚失败: ${it.message}" }
                    if (dnsUpdated) runCatching { handle.setDnsConfig(prev.dnsEnabled, prev.dnsUpstreams) }
                        .onFailure { rollbackErrors += "DNS 回滚失败: ${it.message}" }
                }
                profile = prev
                val base = error.message ?: error.javaClass.simpleName
                val detail = if (rollbackErrors.isEmpty()) base else "$base（${rollbackErrors.joinToString("；")}）"
                if (applyId != 0L) {
                    TunnelStateHolder.publishApply(ApplyResult(applyId, profile.id, detail))
                }
            }
        }

        private fun refresh() {
            worker.removeCallbacks(tick)
            try {
                session.checkpoint()
                publishState(TunnelState(
                    TunnelStatus.RUNNING, profile, handle.getDiagnostics(), subnets,
                    monitor?.idle == true, vpnPaused, pausedSsid
                ))
            } finally {
                if (current === this) worker.postDelayed(tick, 5000)
            }
        }

        override fun onRoutesChanged(subnets: List<String>) = enqueue {
            if (subnets.toSet() != this.subnets.toSet()) {
                val exitActive = !profile.exitNodeId.isNullOrBlank()
                val dns = config.dnsIp.takeIf { profile.dnsEnabled }
                val oldRoutes = routes(config.overlayCidr, this.subnets, dns, exitActive)
                val newRoutes = routes(config.overlayCidr, subnets, dns, exitActive)
                if (oldRoutes != newRoutes && !vpnPaused) {
                    handle.replaceTunFd(establishFd(profile, config, subnets))
                }
                this.subnets = subnets
                refresh()
            }
        }

        override fun onStateChanged(state: String, message: String) = enqueue {
            when (state) {
                "error" -> error(message)
                "stopped" -> {
                    disconnect()
                    stopSelfResult(startId)
                }
                else -> session.checkpoint()
            }
        }

        override fun close() {
            worker.removeCallbacks(tick)
            cancelPendingSsidPolicy()
            session.use {
                try {
                    monitor?.close()
                } finally {
                    if (::handle.isInitialized) handle.use { it.shutdown() }
                }
            }
        }
    }
}

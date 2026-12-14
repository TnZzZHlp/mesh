package io.mesh.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.HandlerThread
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
        const val EXTRA_PROFILE_ID = "profileId"
        const val EXTRA_APPLY_ID = "applyId"
        private const val CHANNEL = "mesh.vpn"
        private val worker by lazy {
            Handler(HandlerThread("MeshVpn").apply { start() }.looper)
        }
    }

    private var current: Connection? = null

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
        if (intent?.action == ACTION_STOP) {
            worker.post {
                disconnect()
                stopSelfResult(startId)
            }
            return START_NOT_STICKY
        }
        val channel = NotificationChannel(CHANNEL, "Mesh VPN", NotificationManager.IMPORTANCE_LOW)
        getSystemService(NotificationManager::class.java)!!.createNotificationChannel(channel)
        startForeground(1, Notification.Builder(this, CHANNEL)
            .setContentTitle("Mesh VPN")
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setOngoing(true)
            .build())
        val id = intent?.getStringExtra(EXTRA_PROFILE_ID)
        worker.post {
            disconnect()
            TunnelStateHolder.publish(TunnelState(TunnelStatus.STARTING))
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
        TunnelStateHolder.publish(TunnelState(TunnelStatus.STOPPING, profile))
        val cleanup = runCatching { connection?.close() }.exceptionOrNull()
        val failure = error ?: cleanup
        TunnelStateHolder.publish(if (failure == null) TunnelState() else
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

        fun start() {
            TunnelStateHolder.publish(TunnelState(TunnelStatus.STARTING, profile))
            config = prepareTunnel(AndroidConfig(
                session.identity.absolutePath, session.network.absolutePath,
                profile.allowRelay, profile.dnsEnabled, profile.dnsUpstreams, profile.excludedCidrs,
                profile.exitNodeId
            ))
            subnets = config.approvedSubnets
            handle = startTunnel(establishFd(profile, config, subnets), config, this)
            session.identityLoaded()
            val system = SystemMonitor(applicationContext, handle, ::enqueue)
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

                if (needsTunRebuild) {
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
                TunnelStateHolder.publish(TunnelState(
                    TunnelStatus.RUNNING, profile, handle.getDiagnostics(), subnets, monitor?.idle == true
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
                if (oldRoutes != newRoutes) {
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

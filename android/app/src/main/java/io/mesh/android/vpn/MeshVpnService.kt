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
        private const val CHANNEL = "mesh.vpn"
        private val worker by lazy {
            Handler(HandlerThread("MeshVpn").apply { start() }.looper)
        }
    }

    private var current: Connection? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_APPLY) {
            worker.post {
                val connection = current
                if (connection == null) {
                    stopSelfResult(startId)
                } else {
                    connection.applySettings(startId)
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
                profile.allowRelay, profile.dnsEnabled, profile.dnsUpstreams, profile.excludedCidrs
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

        fun applySettings(id: Int) {
            startId = id
            try {
                val next = AndroidProfiles.get(applicationContext).profile(profile.id)
                handle.setDnsConfig(next.dnsEnabled, next.dnsUpstreams)
                if (profile.dnsEnabled != next.dnsEnabled ||
                    profile.splitTunnelMode != next.splitTunnelMode ||
                    profile.splitTunnelPackages != next.splitTunnelPackages) {
                    handle.replaceTunFd(establishFd(next, config, subnets))
                }
                profile = next.copy(allowRelay = profile.allowRelay, excludedCidrs = profile.excludedCidrs)
                refresh()
            } catch (error: Throwable) {
                fail(id, error)
            }
        }

        private fun refresh() {
            worker.removeCallbacks(tick)
            session.checkpoint()
            TunnelStateHolder.publish(TunnelState(
                TunnelStatus.RUNNING, profile, handle.getDiagnostics(), subnets, monitor?.idle == true
            ))
            worker.postDelayed(tick, 5000)
        }

        override fun onRoutesChanged(subnets: List<String>) = enqueue {
            if (subnets.toSet() != this.subnets.toSet()) {
                handle.replaceTunFd(establishFd(profile, config, subnets))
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

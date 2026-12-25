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
import io.mesh.android.R
import io.mesh.android.storage.AndroidProfiles
import io.mesh.android.storage.BypassRuleStore
import io.mesh.android.storage.Profile
import kotlinx.coroutines.*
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
    private var lastTileKey: TileSyncKey? = null

    private fun publishState(state: TunnelState) {
        TunnelStateHolder.publish(state)
        val key = state.tileSyncKey()
        if (key != lastTileKey) {
            lastTileKey = key
            MeshTileService.requestSync(applicationContext)
        }
    }

    private fun buildNotification(state: TunnelState? = null): Notification {
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_tile_mesh)
            .setContentIntent(openApp)
            .setOngoing(true)
        fun action(requestCode: Int, label: String, action: String) {
            val intent = Intent(this, MeshVpnService::class.java).setAction(action)
            val pending = PendingIntent.getService(
                this, requestCode, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            builder.addAction(Notification.Action.Builder(null, label, pending).build())
        }
        if (state != null) action(1, "断开", ACTION_STOP)
        if (state?.vpnPaused == true) {
            action(2, "临时开启 VPN", ACTION_RESUME_ONCE)
            builder.setContentTitle("Mesh · 后台已连接")
            builder.setContentText(
                state.pausedSsid?.let { "受信任 Wi-Fi：$it（VPN 已暂停）" } ?: "受信任 Wi-Fi（VPN 已暂停）"
            )
        } else {
            builder.setContentTitle("Mesh VPN")
            if (state != null) builder.setContentText(notificationSummary(state))
        }
        return builder.build()
    }

    private fun notificationSummary(state: TunnelState) = listOfNotNull(
        state.profile?.name, state.snapshot?.optStringOrNull("local_ip"), state.reachability
    ).joinToString(" · ")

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
        private val store = BypassRuleStore(filesDir)
        private val downloads = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        private var retryAfter = 0L
        private var updating = false
        private var bypass = emptyList<String>()

        private fun loadRules(p: Profile): List<String> {
            val privateNets = if (p.bypassPrivateCidrs) uniffi.mesh_android_ffi.privateBypassCidrs() else emptyList()
            return uniffi.mesh_android_ffi.normalizeBypassCidrs(
                p.bypassManualCidrs + privateNets + store.loadCachedCidrs(p.bypassRuleSources))
        }

        private fun refreshRules() {
            val now = System.currentTimeMillis() / 1000
            if (updating || now < retryAfter) return
            val due = profile.bypassRuleSources.filter {
                it.enabled && it.autoUpdateHours > 0 && now - it.lastUpdatedEpochSec >= it.autoUpdateHours * 3600L
            }
            if (due.isEmpty()) return
            updating = true
            retryAfter = now + 300
            downloads.launch {
                val updates = due.associate { it.id to store.fetchAndCache(it) }
                enqueue {
                    updating = false
                    val repo = AndroidProfiles.get(applicationContext)
                    synchronized(repo) {
                        val saved = repo.profile(profile.id)
                        val sources = saved.bypassRuleSources.map {
                            updates[it.id]?.copy(enabled = it.enabled) ?: it
                        }
                        if (sources != saved.bypassRuleSources) {
                            repo.update(saved.copy(bypassRuleSources = sources))
                            applySettings(startId, profile.id, 0L)
                        }
                    }
                }
            }
        }
        private var needsReconnect = false
        private var pendingVpnReconcile = false
        private var lastNotification: String? = null
        private lateinit var config: TunnelConfig
        private lateinit var handle: MeshAndroidHandle
        private var monitor: SystemMonitor? = null
        private var subnets = emptyList<String>()
        private var desiredSubnets = emptyList<String>()
        private var appliedSubnets = emptyList<String>()
        private var trustedSsids: List<String> = emptyList()
        private var currentSsid: String? = null
        private var overrideSsid: String? = null
        private var vpnPaused = false
        private var pausedSsid: String? = null
        private var pendingSsidPolicy: Runnable? = null
        private var reconcileRetry: Runnable? = null
        private var reconcileAttempts = 0
        private var lastPowerIdle: Boolean? = null
        private var started = false
        private val foregroundListener: (Boolean) -> Unit = { foreground ->
            enqueue {
                if (!started) return@enqueue
                if (foreground) {
                    refresh()
                } else {
                    scheduleNextRefresh()
                }
            }
        }

        private fun syncPowerMode() {
            val effective = effectivePowerIdle(monitor?.idle == true, vpnPaused)
            if (effective != lastPowerIdle) {
                lastPowerIdle = effective
                handle.setPowerMode(effective)
            }
        }

        private fun scheduleNextRefresh() {
            worker.removeCallbacks(tick)
            if (current !== this) return
            val delay = refreshIntervalMs(
                deviceIdle = monitor?.idle == true,
                uiForeground = TunnelStateHolder.isUiForeground,
                vpnPaused = vpnPaused
            )
            if (delay != null) {
                worker.postDelayed(tick, delay)
            }
        }

        private fun cancelReconcileRetry() {
            reconcileRetry?.let(worker::removeCallbacks)
            reconcileRetry = null
            reconcileAttempts = 0
        }

        private fun scheduleReconcileRetry() {
            if (current !== this || reconcileRetry != null) return
            reconcileAttempts = (reconcileAttempts + 1).coerceAtMost(4)
            val delay = reconcileRetryDelayMs(reconcileAttempts)
            val task = Runnable {
                reconcileRetry = null
                if (current !== this) return@Runnable
                if (pendingVpnReconcile || desiredSubnets.toSet() != appliedSubnets.toSet()) {
                    reconcileVpn(refreshAfter = monitor?.idle != true)
                }
            }
            reconcileRetry = task
            worker.postDelayed(task, delay)
        }

        private fun onPowerModeChanged(deviceIdle: Boolean) {
            syncPowerMode()
            if (!started) return
            if (deviceIdle) {
                worker.removeCallbacks(tick)
                val prev = TunnelStateHolder.state.value
                if (prev.status == TunnelStatus.RUNNING && !prev.idle) {
                    publishState(prev.copy(idle = true))
                }
            } else {
                refresh()
            }
        }

        fun start() {
            publishState(TunnelState(TunnelStatus.STARTING, profile))
            val repository = AndroidProfiles.get(applicationContext)
            trustedSsids = repository.trustedSsids
            currentSsid = readCurrentWifiSsid(applicationContext)
            bypass = loadRules(profile)
            val shouldPause = isTrustedSsid(currentSsid, trustedSsids)
            // Bootstrap the overlay before installing the default route, as for a live exit switch.
            val stageExit = !shouldPause && !profile.exitNodeId.isNullOrBlank()
            val initial = if (stageExit) profile.copy(exitNodeId = null) else profile
            config = prepareTunnel(AndroidConfig(
                session.identity.absolutePath, session.network.absolutePath,
                profile.allowRelay, profile.dnsEnabled, profile.dnsUpstreams, profile.excludedCidrs,
                initial.exitNodeId, bypass
            ))
            subnets = config.approvedSubnets
            desiredSubnets = subnets
            appliedSubnets = subnets
            val initialFd = if (shouldPause) null else establishFd(initial, config, subnets, bypass)
            handle = startTunnel(initialFd, config, this)
            vpnPaused = shouldPause
            pausedSsid = if (shouldPause) currentSsid else null
            session.identityLoaded()
            downloads.launch {
                val update = runCatching {
                    val current = packageManager.getPackageInfo(packageName, 0).versionName.orEmpty()
                    uniffi.mesh_android_ffi.checkUpdateAvailable(profile.nodeId, session.network.absolutePath, current)
                }.getOrNull() ?: return@launch
                val notification = Notification.Builder(this@MeshVpnService, CHANNEL)
                    .setSmallIcon(applicationInfo.icon)
                    .setContentTitle("发现新版本 Mesh " + update.version)
                    .setContentText(update.notes)
                    .setAutoCancel(true)
                    .build()
                getSystemService(NotificationManager::class.java)?.notify(2, notification)
            }
            val system = SystemMonitor(
                applicationContext,
                handle,
                ::enqueue,
                ::onSsidChanged,
                ::onPowerModeChanged
            )
            monitor = system
            TunnelStateHolder.onUiForegroundChanged = foregroundListener
            system.start()
            syncPowerMode()
            if (stageExit) {
                val live = handle.currentTunnelConfig()
                config = live
                subnets = live.approvedSubnets
                desiredSubnets = subnets
                appliedSubnets = subnets
                handle.setDnsConfig(profile.dnsEnabled, profile.dnsUpstreams)
                handle.setExitNode(profile.exitNodeId)
                handle.replaceTunFd(establishFd(profile, config, subnets, bypass))
            }
            started = true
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
                refresh()
            }
            val shouldPause = isTrustedSsid(currentSsid, trustedSsids, overrideSsid)
            cancelPendingSsidPolicy()
            if (shouldPause == vpnPaused) {
                if (vpnPaused && pausedSsid != currentSsid) {
                    pausedSsid = currentSsid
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
                syncPowerMode()
                refresh()
            } else if (!shouldPause && vpnPaused) {
                check(prepare(this@MeshVpnService) == null) {
                    "VPN 权限已被其他应用接管，请重新连接并授权"
                }
                val live = handle.currentTunnelConfig()
                val newFd = establishFd(profile, live, desiredSubnets, bypass)
                handle.replaceTunFd(newFd)
                config = live
                subnets = desiredSubnets
                appliedSubnets = desiredSubnets
                pendingVpnReconcile = false
                vpnPaused = false
                pausedSsid = null
                syncPowerMode()
                refresh()
            } else if (vpnPaused && pausedSsid != currentSsid) {
                pausedSsid = currentSsid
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
            var bypassUpdated = false
            try {
                val next = AndroidProfiles.get(applicationContext).profile(profile.id)
                val prevExit = !prev.exitNodeId.isNullOrBlank()
                val nextExit = !next.exitNodeId.isNullOrBlank()
                val prevDns = config.dnsIp.takeIf { prev.dnsEnabled }
                val nextDns = config.dnsIp.takeIf { next.dnsEnabled }
                val nextBypass = loadRules(next)
                val needsTunRebuild =
                    needsTunRebuild(buildRoutePlan(config.overlayCidrs, subnets, prevDns, prevExit, bypass),
                        buildRoutePlan(config.overlayCidrs, subnets, nextDns, nextExit, nextBypass)) ||
                    dnsServers(config.dnsIp, prev.dnsEnabled, prevExit) !=
                        dnsServers(config.dnsIp, next.dnsEnabled, nextExit) ||
                    prev.splitTunnelMode != next.splitTunnelMode ||
                    prev.splitTunnelPackages != next.splitTunnelPackages

                // Disable conflicting feature before enabling the new one (DNS vs exit node)
                if (nextBypass != bypass) {
                    handle.setExitBypassCidrs(nextBypass)
                    bypassUpdated = true
                }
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
                    val newFd = establishFd(next, config, subnets, nextBypass)
                    tunEstablished = true
                    handle.replaceTunFd(newFd)
                }

                // Commit in-memory profile & acknowledge BEFORE non-transactional refresh()
                bypass = nextBypass
                profile = next.copy(allowRelay = profile.allowRelay, excludedCidrs = profile.excludedCidrs)
                needsReconnect = next.allowRelay != profile.allowRelay || next.excludedCidrs != profile.excludedCidrs
                if (applyId != 0L) TunnelStateHolder.publishApply(ApplyResult(applyId, profile.id, null))
                runCatching { refresh() }
            } catch (error: Throwable) {
                val rollbackErrors = mutableListOf<String>()
                if (bypassUpdated) runCatching { handle.setExitBypassCidrs(bypass) }
                    .onFailure { rollbackErrors += "直连规则回滚失败: ${it.message}" }
                if (tunEstablished) {
                    runCatching { handle.replaceTunFd(establishFd(prev, config, subnets, bypass)) }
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
                if (pendingVpnReconcile || desiredSubnets.toSet() != appliedSubnets.toSet()) {
                    reconcileVpn(refreshAfter = false)
                }
                session.checkpoint()
                refreshRules()
                val state = TunnelState(
                    TunnelStatus.RUNNING, profile, handle.getDiagnostics(), subnets,
                    idle = monitor?.idle == true, vpnPaused = vpnPaused, pausedSsid = pausedSsid,
                    overrideSsid = overrideSsid, needsReconnect = needsReconnect
                )
                publishState(state)
                val summary = if (vpnPaused) "paused:$pausedSsid" else notificationSummary(state)
                if (summary != lastNotification) {
                    getSystemService(NotificationManager::class.java)?.notify(1, buildNotification(state))
                    lastNotification = summary
                }
            } finally {
                scheduleNextRefresh()
            }
        }

        override fun onRoutesChanged(subnets: List<String>) = enqueue {
            if (subnets.toSet() != desiredSubnets.toSet()) {
                desiredSubnets = subnets
                reconcileVpn(refreshAfter = true)
            }
        }

        override fun onStateChanged(state: String, message: String) = enqueue {
            when (state) {
                "revoked" -> {
                    runCatching { session.invalidateCachedSnapshot() }
                    error(message)
                }
                "error" -> error(message)
                "stopped" -> {
                    disconnect()
                    stopSelfResult(startId)
                }
                "reconfigure" -> {
                    pendingVpnReconcile = true
                    reconcileVpn(refreshAfter = true)
                    session.checkpoint()
                }
                else -> session.checkpoint()
            }
        }

        private fun reconcileVpn(refreshAfter: Boolean) {
            runCatching {
                val nextConfig = handle.currentTunnelConfig()
                val targetSubnets = desiredSubnets
                val exitActive = !profile.exitNodeId.isNullOrBlank()
                val oldDns = config.dnsIp.takeIf { profile.dnsEnabled }
                val newDns = nextConfig.dnsIp.takeIf { profile.dnsEnabled }
                val oldRoutes = buildRoutePlan(config.overlayCidrs, appliedSubnets, oldDns, exitActive, bypass)
                val newRoutes = buildRoutePlan(nextConfig.overlayCidrs, targetSubnets, newDns, exitActive, bypass)
                val configChanged =
                    nextConfig.managedIps != config.managedIps ||
                    nextConfig.mtu != config.mtu ||
                    nextConfig.overlayCidrs != config.overlayCidrs
                if ((pendingVpnReconcile || configChanged || oldRoutes != newRoutes) && !vpnPaused) {
                    handle.replaceTunFd(establishFd(profile, nextConfig, targetSubnets, bypass))
                }
                config = nextConfig
                subnets = targetSubnets
                appliedSubnets = targetSubnets
                pendingVpnReconcile = false
                cancelReconcileRetry()
                if (refreshAfter) refresh()
            }.onFailure { err ->
                pendingVpnReconcile = true
                scheduleReconcileRetry()
                android.util.Log.w("MeshVpnService", "VPN reconcile failed (will retry): ${err.message}")
            }
        }

        override fun close() {
            if (TunnelStateHolder.onUiForegroundChanged === foregroundListener) {
                TunnelStateHolder.onUiForegroundChanged = null
            }
            downloads.cancel()
            worker.removeCallbacks(tick)
            cancelReconcileRetry()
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

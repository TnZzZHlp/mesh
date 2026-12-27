package io.mesh.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.SystemClock
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import io.mesh.android.MainActivity
import io.mesh.android.R
import io.mesh.android.storage.AndroidProfiles
import io.mesh.android.storage.BypassRuleStore
import io.mesh.android.storage.Profile
import kotlinx.coroutines.*
import io.mesh.android.storage.ProfileRepository
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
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
        const val ACTION_REFRESH = "io.mesh.android.REFRESH"
        const val ACTION_CHECK_UPDATE = "io.mesh.android.CHECK_UPDATE"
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

    private fun openAppIntent() = PendingIntent.getActivity(
        this,
        0,
        Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )

    private fun buildNotification(state: TunnelState): Notification {
        val builder = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_tile_mesh)
            .setContentIntent(openAppIntent())
            .setOngoing(true)
        fun action(requestCode: Int, label: String, action: String) {
            val intent = Intent(this, MeshVpnService::class.java).setAction(action)
            val pending = PendingIntent.getService(
                this, requestCode, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            builder.addAction(Notification.Action.Builder(null, label, pending).build())
        }
        action(1, "断开", ACTION_STOP)
        if (state.status == TunnelStatus.STARTING) {
            builder.setContentTitle("Mesh VPN")
            builder.setContentText("正在连接${state.profile?.name?.let { " $it" }.orEmpty()}…")
        } else if (state.vpnPaused) {
            action(2, "临时开启 VPN", ACTION_RESUME_ONCE)
            builder.setContentTitle("Mesh · 后台已连接")
            builder.setContentText(
                state.pausedSsid?.let { "受信任 Wi-Fi：$it（VPN 已暂停）" } ?: "受信任 Wi-Fi（VPN 已暂停）"
            )
        } else {
            builder.setContentTitle("Mesh VPN")
            builder.setContentText(notificationSummary(state))
        }
        return builder.build()
    }

    private fun notificationSummary(state: TunnelState) = listOfNotNull(
        state.profile?.name, state.primaryLocalIp, state.reachability,
        when {
            state.exitFailed -> "出口异常"
            state.exitNodeActive -> {
                val name = state.members.find { it.id == state.exitNodeId }?.name ?: state.exitNodeId?.take(10)
                "出口：$name"
            }
            else -> null
        }
    ).joinToString(" · ")

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == ACTION_REFRESH || action == ACTION_CHECK_UPDATE) {
            worker.post {
                val connection = current
                if (connection == null) {
                    stopSelfResult(startId)
                } else {
                    connection.startId = startId
                    try {
                        if (action == ACTION_REFRESH) connection.refresh() else connection.checkUpdate()
                    } catch (error: Throwable) {
                        fail(startId, error)
                    }
                }
            }
            return START_NOT_STICKY
        }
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
        val systemStart = intent == null || intent.action == SERVICE_INTERFACE
        val existing = TunnelStateHolder.state.value.takeIf {
            systemStart && (it.status == TunnelStatus.STARTING || it.status == TunnelStatus.RUNNING)
        }
        startForeground(1, buildNotification(existing ?: TunnelState(TunnelStatus.STARTING)))
        val id = if (systemStart) null else intent?.getStringExtra(EXTRA_PROFILE_ID)
        worker.post {
            if (systemStart && current != null) {
                current?.startId = startId
                return@post
            }
            disconnect()
            publishState(TunnelState(TunnelStatus.STARTING))
            try {
                val repository = AndroidProfiles.get(applicationContext)
                val selected = checkNotNull(id ?: repository.activeProfileId) { "未选择网络，请打开 Mesh 选择要连接的网络" }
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
        val latch = CountDownLatch(1)
        val posted = worker.post {
            try {
                disconnect()
            } finally {
                latch.countDown()
            }
        }
        if (posted) {
            runCatching { latch.await(2, TimeUnit.SECONDS) }
        } else {
            runCatching { disconnect() }
        }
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
        var startId: Int
    ) : AndroidPlatformCallback, AutoCloseable {
        private var profile = session.profile
        private val store = BypassRuleStore(filesDir)
        private val downloads = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        private var retryAfter = 0L
        private var updating = false
        private var bypassInputs = BypassInputs()
        // Nullable: null means native Rust exit_bypass state is unknown and must be re-synced.
        private var effectiveBypass: List<String>? = emptyList()
        private var appliedPlan: VpnRoutePlan? = null

        private fun loadBypassInputs(p: Profile): BypassInputs = BypassInputs(
            bypassPrivate = p.bypassPrivateCidrs,
            pinnedManualCidrs = p.bypassManualCidrs,
            optionalSourceCidrs = store.loadCachedCidrs(p.bypassRuleSources)
        )

        private fun planRoutes(
            p: Profile,
            cfg: TunnelConfig,
            targetSubnets: List<String>,
            inputs: BypassInputs
        ): VpnRoutePlan {
            val exitActive = !p.exitNodeId.isNullOrBlank()
            val dns = cfg.dnsIp.takeIf { p.dnsEnabled }
            val hasIpv6 = cfg.managedIps.any { ':' in it } && cfg.mtu.toInt() >= 1280
            return buildRoutePlan(cfg.overlayCidrs, targetSubnets, dns, exitActive, inputs, hasIpv6 = hasIpv6)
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
        private var pendingSettingsApply = false
        private var lastNotification: String? = null
        private var connectedSinceElapsedMs: Long? = null
        private var previousSample: TrafficSample? = null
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
        private var resumeRetry: Runnable? = null
        private var resumeAttempts = 0
        private var reconcileRetry: Runnable? = null
        private var reconcileAttempts = 0
        private var lastPowerIdle: Boolean? = null
        private var started = false
        private val foregroundListener: (Boolean) -> Unit = { foreground ->
            enqueue {
                if (!started) return@enqueue
                if (foreground) {
                    monitor?.recheckNetwork()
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
                if (pendingSettingsApply) {
                    applySettings(startId, profile.id, 0L)
                }
                if (current !== this) return@Runnable
                if (pendingVpnReconcile || desiredSubnets.toSet() != appliedSubnets.toSet()) {
                    reconcileVpn(refreshAfter = monitor?.idle != true)
                }
            }
            reconcileRetry = task
            worker.postDelayed(task, delay)
        }

        private fun cancelResumeRetry() {
            resumeRetry?.let(worker::removeCallbacks)
            resumeRetry = null
            resumeAttempts = 0
        }

        private fun scheduleResumeRetry() {
            if (current !== this || resumeRetry != null) return
            resumeAttempts = (resumeAttempts + 1).coerceAtMost(5)
            val delay = resumeRetryDelayMs(resumeAttempts)
            val task = Runnable {
                resumeRetry = null
                if (current !== this) return@Runnable
                try {
                    monitor?.recheckNetwork()
                    applySsidPolicy()
                } catch (error: Throwable) {
                    fail(startId, error)
                }
            }
            resumeRetry = task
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
                monitor?.recheckNetwork()
                refresh()
            }
        }

        fun start() {
            val starting = TunnelState(TunnelStatus.STARTING, profile)
            publishState(starting)
            getSystemService(NotificationManager::class.java)?.notify(1, buildNotification(starting))
            val repository = AndroidProfiles.get(applicationContext)
            trustedSsids = repository.trustedSsids
            currentSsid = readCurrentWifiSsid(applicationContext)
            bypassInputs = loadBypassInputs(profile)
            val shouldPause = isTrustedSsid(currentSsid, trustedSsids)
            // Bootstrap the overlay before installing the default route, as for a live exit switch.
            val stageExit = !shouldPause && !profile.exitNodeId.isNullOrBlank()
            val initial = if (stageExit) profile.copy(exitNodeId = null) else profile
            config = prepareTunnel(AndroidConfig(
                session.identity.absolutePath, session.network.absolutePath,
                profile.allowRelay, profile.dnsEnabled, profile.dnsUpstreams, profile.excludedCidrs,
                initial.exitNodeId, emptyList()
            ))
            subnets = config.approvedSubnets
            desiredSubnets = subnets
            appliedSubnets = subnets
            val initialPlan = planRoutes(initial, config, subnets, bypassInputs)
            val initialFd = if (shouldPause) null else establishFd(initial, config, initialPlan)
            handle = startTunnel(initialFd, config, this)
            if (!shouldPause) {
                appliedPlan = initialPlan
            } else if (!profile.exitNodeId.isNullOrBlank()) {
                val pausedPlan = planRoutes(profile, config, subnets, bypassInputs)
                val targetBypass = pausedPlan.effectiveBypassCidrs
                if (targetBypass.isNotEmpty()) {
                    handle.setExitBypassCidrs(targetBypass)
                }
                effectiveBypass = targetBypass
            }
            vpnPaused = shouldPause
            pausedSsid = if (shouldPause) currentSsid else null
            session.identityLoaded()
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
                val exitPlan = planRoutes(profile, config, subnets, bypassInputs)
                handle.setExitBypassCidrs(exitPlan.effectiveBypassCidrs)
                effectiveBypass = exitPlan.effectiveBypassCidrs
                handle.setDnsConfig(profile.dnsEnabled, profile.dnsUpstreams)
                handle.setExitNode(profile.exitNodeId)
                handle.replaceTunFd(establishFd(profile, config, exitPlan))
                appliedPlan = exitPlan
            }
            started = true
            refresh()
            checkUpdate()
        }

        fun checkUpdate() {
            val state = TunnelStateHolder.state.value
            if (state.checkingUpdate) return
            publishState(state.copy(checkingUpdate = true, updateCheckError = null))
            downloads.launch {
                val result = runCatching {
                    val targets = setOf("arm64-v8a", "armeabi-v7a", "x86_64")
                    val abi = Build.SUPPORTED_ABIS.firstOrNull { it in targets } ?: error("不支持当前设备架构")
                    val version = packageManager.getPackageInfo(packageName, 0).versionName.orEmpty()
                    handle.checkUpdateAvailable(version, "android-$abi")?.let { AvailableUpdateInfo(it.version, it.notes) }
                }
                enqueue {
                    val latest = TunnelStateHolder.state.value
                    val update = result.getOrElse { latest.availableUpdate }
                    publishState(latest.copy(
                        availableUpdate = update,
                        checkingUpdate = false,
                        updateChecked = result.isSuccess || latest.updateChecked,
                        updateCheckError = if (result.isFailure) "检查更新失败，请稍后重试" else null
                    ))
                    if (result.isSuccess && update != null && update.version != latest.availableUpdate?.version) {
                        runCatching {
                            val notification = Notification.Builder(this@MeshVpnService, CHANNEL)
                                .setSmallIcon(R.drawable.ic_tile_mesh)
                                .setContentTitle("发现新版本 Mesh ${update.version}")
                                .setContentText(update.notes)
                                .setContentIntent(openAppIntent())
                                .setAutoCancel(true)
                                .build()
                            getSystemService(NotificationManager::class.java)?.notify(2, notification)
                        }
                    }
                }
            }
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
            if (shouldPause) {
                cancelResumeRetry()
            }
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
                cancelResumeRetry()
                handle.detachTun()
                appliedPlan = null
                vpnPaused = true
                pausedSsid = currentSsid
                syncPowerMode()
                refresh()
            } else if (!shouldPause && vpnPaused) {
                if (prepare(this@MeshVpnService) != null) {
                    throw VpnPermissionRevokedException("VPN 权限已被其他应用接管，请重新连接并授权")
                }
                val live = handle.currentTunnelConfig()
                val liveSubnets = live.approvedSubnets
                val plan = planRoutes(profile, live, liveSubnets, bypassInputs)
                val prevEffectiveBypass = effectiveBypass
                val newFd = try {
                    establishFd(profile, live, plan)
                } catch (err: VpnEstablishUnavailableException) {
                    android.util.Log.w("MeshVpnService", "VPN resume establish failed (will retry): ${err.message}")
                    scheduleResumeRetry()
                    return
                }
                var bypassUpdated = false
                if (plan.effectiveBypassCidrs != prevEffectiveBypass) {
                    try {
                        handle.setExitBypassCidrs(plan.effectiveBypassCidrs)
                        bypassUpdated = true
                    } catch (err: Throwable) {
                        runCatching { ParcelFileDescriptor.adoptFd(newFd).close() }
                        if (err.message?.contains("node stopped", ignoreCase = true) == true) throw err
                        android.util.Log.w("MeshVpnService", "VPN resume setExitBypassCidrs failed (will retry): ${err.message}")
                        scheduleResumeRetry()
                        return
                    }
                }
                try {
                    handle.replaceTunFd(newFd)
                } catch (err: Throwable) {
                    if (bypassUpdated) {
                        if (prevEffectiveBypass == null ||
                            runCatching { handle.setExitBypassCidrs(prevEffectiveBypass) }.isFailure
                        ) {
                            effectiveBypass = null
                        }
                    }
                    if (err.message?.contains("node stopped", ignoreCase = true) == true) throw err
                    android.util.Log.w("MeshVpnService", "VPN resume replaceTunFd failed (will retry): ${err.message}")
                    scheduleResumeRetry()
                    return
                }
                cancelResumeRetry()
                effectiveBypass = plan.effectiveBypassCidrs
                config = live
                subnets = liveSubnets
                desiredSubnets = liveSubnets
                appliedSubnets = liveSubnets
                appliedPlan = plan
                pendingVpnReconcile = false
                vpnPaused = false
                pausedSsid = null
                syncPowerMode()
                refresh()
            } else if (vpnPaused && pausedSsid != currentSsid) {
                if (shouldPause) cancelResumeRetry()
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
            val prevInputs = bypassInputs
            val prevEffectiveBypass = effectiveBypass
            val prevPlan = appliedPlan ?: planRoutes(prev, config, subnets, prevInputs)
            var dnsUpdated = false
            var exitUpdated = false
            var tunEstablished = false
            var bypassUpdated = false
            try {
                val next = AndroidProfiles.get(applicationContext).profile(profile.id)
                val prevExit = !prev.exitNodeId.isNullOrBlank()
                val nextExit = !next.exitNodeId.isNullOrBlank()
                val nextInputs = loadBypassInputs(next)
                val nextPlan = planRoutes(next, config, subnets, nextInputs)
                val nextEffectiveBypass = nextPlan.effectiveBypassCidrs
                val needsTunRebuild =
                    needsTunRebuild(prevPlan, nextPlan) ||
                    dnsServers(config.dnsIp, prev.dnsEnabled, prevExit) !=
                        dnsServers(config.dnsIp, next.dnsEnabled, nextExit) ||
                    prev.splitTunnelMode != next.splitTunnelMode ||
                    prev.splitTunnelPackages != next.splitTunnelPackages

                // Disable conflicting feature before enabling the new one (DNS vs exit node)
                if (nextEffectiveBypass != prevEffectiveBypass) {
                    handle.setExitBypassCidrs(nextEffectiveBypass)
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
                    val newFd = establishFd(next, config, nextPlan)
                    var fdHandedToRust = false
                    try {
                        tunEstablished = true
                        fdHandedToRust = true
                        handle.replaceTunFd(newFd)
                    } catch (err: Throwable) {
                        if (!fdHandedToRust) {
                            runCatching { ParcelFileDescriptor.adoptFd(newFd).close() }
                        }
                        throw err
                    }
                }
                if (!vpnPaused) appliedPlan = nextPlan

                // Commit in-memory profile & acknowledge BEFORE non-transactional refresh()
                bypassInputs = nextInputs
                effectiveBypass = nextEffectiveBypass
                pendingSettingsApply = false
                profile = next.copy(allowRelay = profile.allowRelay, excludedCidrs = profile.excludedCidrs)
                needsReconnect = next.allowRelay != profile.allowRelay || next.excludedCidrs != profile.excludedCidrs
                if (applyId != 0L) TunnelStateHolder.publishApply(ApplyResult(applyId, profile.id, null))
                runCatching { refresh() }
            } catch (error: Throwable) {
                val rollbackErrors = mutableListOf<String>()
                var bypassRolledBack = !bypassUpdated
                var fatalRollback = error is VpnPermissionRevokedException
                if (bypassUpdated) {
                    if (prevEffectiveBypass == null) {
                        effectiveBypass = null
                    } else {
                        runCatching { handle.setExitBypassCidrs(prevEffectiveBypass) }
                            .onSuccess { bypassRolledBack = true }
                            .onFailure {
                                effectiveBypass = null
                                rollbackErrors += "直连规则回滚失败: ${it.message}"
                            }
                    }
                }
                if (tunEstablished) {
                    runCatching {
                        handle.replaceTunFd(establishFd(prev, config, prevPlan))
                        appliedPlan = prevPlan
                    }.onFailure {
                        appliedPlan = null
                        fatalRollback = true
                        rollbackErrors += "TUN 恢复失败: ${it.message}"
                    }
                }
                if (!prev.exitNodeId.isNullOrBlank()) {
                    if (dnsUpdated) runCatching { handle.setDnsConfig(prev.dnsEnabled, prev.dnsUpstreams) }
                        .onFailure {
                            fatalRollback = true
                            rollbackErrors += "DNS 回滚失败: ${it.message}"
                        }
                    if (exitUpdated) runCatching { handle.setExitNode(prev.exitNodeId) }
                        .onFailure {
                            fatalRollback = true
                            rollbackErrors += "出口回滚失败: ${it.message}"
                        }
                } else {
                    if (exitUpdated) runCatching { handle.setExitNode(prev.exitNodeId) }
                        .onFailure {
                            fatalRollback = true
                            rollbackErrors += "出口回滚失败: ${it.message}"
                        }
                    if (dnsUpdated) runCatching { handle.setDnsConfig(prev.dnsEnabled, prev.dnsUpstreams) }
                        .onFailure {
                            fatalRollback = true
                            rollbackErrors += "DNS 回滚失败: ${it.message}"
                        }
                }
                profile = prev
                bypassInputs = prevInputs
                if (bypassRolledBack) {
                    effectiveBypass = prevEffectiveBypass
                }
                val base = error.message ?: error.javaClass.simpleName
                val detail = if (rollbackErrors.isEmpty()) base else "$base（${rollbackErrors.joinToString("；")}）"
                if (applyId != 0L) {
                    TunnelStateHolder.publishApply(ApplyResult(applyId, profile.id, detail))
                } else {
                    android.util.Log.w("MeshVpnService", "Background applySettings failed: $detail")
                    if (!fatalRollback) pendingSettingsApply = true
                }
                if (fatalRollback) {
                    fail(startId, IllegalStateException(detail, error))
                } else if (!bypassRolledBack || rollbackErrors.isNotEmpty() || pendingSettingsApply) {
                    pendingVpnReconcile = pendingVpnReconcile || !bypassRolledBack
                    scheduleReconcileRetry()
                }
            }
        }

        fun refresh() {
            worker.removeCallbacks(tick)
            try {
                if (pendingVpnReconcile || desiredSubnets.toSet() != appliedSubnets.toSet()) {
                    reconcileVpn(refreshAfter = false)
                }
                session.checkpoint()
                refreshRules()
                val diagnostics = handle.getDiagnostics()
                val now = SystemClock.elapsedRealtime()
                if (connectedSinceElapsedMs == null) connectedSinceElapsedMs = now
                val latest = TunnelStateHolder.state.value
                val state = TunnelState(
                    TunnelStatus.RUNNING, profile, diagnostics, subnets,
                    idle = monitor?.idle == true, vpnPaused = vpnPaused, pausedSsid = pausedSsid,
                    overrideSsid = overrideSsid, needsReconnect = needsReconnect,
                    connectedSinceElapsedMs = connectedSinceElapsedMs,
                    sampledAtElapsedMs = now, previousSample = previousSample,
                    droppedBypassCount = appliedPlan?.droppedBypassCount ?: 0,
                    availableUpdate = latest.availableUpdate, checkingUpdate = latest.checkingUpdate,
                    updateChecked = latest.updateChecked, updateCheckError = latest.updateCheckError
                )
                previousSample = state.trafficSample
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
            if (subnets.toSet() != appliedSubnets.toSet()) {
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
            var fatalError: Throwable? = null
            runCatching {
                val nextConfig = handle.currentTunnelConfig()
                val targetSubnets = nextConfig.approvedSubnets
                val prevEffectiveBypass = effectiveBypass
                val oldPlan = appliedPlan ?: planRoutes(profile, config, appliedSubnets, bypassInputs)
                val newPlan = planRoutes(profile, nextConfig, targetSubnets, bypassInputs)
                val bypassChanged = newPlan.effectiveBypassCidrs != prevEffectiveBypass
                val configChanged =
                    nextConfig.managedIps != config.managedIps ||
                    nextConfig.mtu != config.mtu ||
                    nextConfig.overlayCidrs != config.overlayCidrs
                val shouldRebuildTun =
                    !vpnPaused && (pendingVpnReconcile || configChanged || needsTunRebuild(oldPlan, newPlan))

                if (shouldRebuildTun) {
                    // Android Builder.establish() immediately switches the system VPN interface.
                    // Any failure after establishFd() succeeds must re-establish and restore oldPlan.
                    val newFd = establishFd(profile, nextConfig, newPlan)
                    var fdHandedToRust = false
                    var bypassUpdated = false
                    try {
                        if (bypassChanged) {
                            handle.setExitBypassCidrs(newPlan.effectiveBypassCidrs)
                            bypassUpdated = true
                        }
                        fdHandedToRust = true
                        handle.replaceTunFd(newFd)
                    } catch (err: Throwable) {
                        if (!fdHandedToRust) {
                            runCatching { ParcelFileDescriptor.adoptFd(newFd).close() }
                        }
                        if (bypassUpdated) {
                            if (prevEffectiveBypass == null ||
                                runCatching { handle.setExitBypassCidrs(prevEffectiveBypass) }.isFailure
                            ) {
                                effectiveBypass = null
                            }
                        }
                        val restoreErr = runCatching {
                            handle.replaceTunFd(establishFd(profile, config, oldPlan))
                            appliedPlan = oldPlan
                        }.exceptionOrNull()
                        if (restoreErr != null) {
                            appliedPlan = null
                            fatalError = IllegalStateException(
                                "VPN 重建失败且无法恢复旧 TUN: ${err.message}（恢复失败: ${restoreErr.message}）",
                                err
                            )
                        }
                        throw err
                    }
                } else if (bypassChanged) {
                    handle.setExitBypassCidrs(newPlan.effectiveBypassCidrs)
                }
                if (!vpnPaused) appliedPlan = newPlan

                effectiveBypass = newPlan.effectiveBypassCidrs
                config = nextConfig
                subnets = targetSubnets
                desiredSubnets = targetSubnets
                appliedSubnets = targetSubnets
                pendingVpnReconcile = false
                if (!pendingSettingsApply) cancelReconcileRetry()
                if (refreshAfter) refresh()
            }.onFailure { err ->
                val fatal = fatalError ?: (err as? VpnPermissionRevokedException)
                if (fatal != null) {
                    fail(startId, fatal)
                } else {
                    pendingVpnReconcile = true
                    scheduleReconcileRetry()
                    android.util.Log.w("MeshVpnService", "VPN reconcile failed (will retry): ${err.message}")
                }
            }
        }

        override fun close() {
            if (TunnelStateHolder.onUiForegroundChanged === foregroundListener) {
                TunnelStateHolder.onUiForegroundChanged = null
            }
            downloads.cancel()
            worker.removeCallbacks(tick)
            cancelResumeRetry()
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

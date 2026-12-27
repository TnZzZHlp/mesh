package io.mesh.android.ui

import android.app.Application
import android.content.pm.ApplicationInfo
import android.content.Intent
import android.net.Uri
import androidx.compose.runtime.*
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.mesh.android.storage.*
import io.mesh.android.vpn.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import uniffi.mesh_android_ffi.normalizeExcludedCidrs

enum class Page { HOME, JOIN, RECEIPT, DIAGNOSTICS, SETTINGS, APP_PICKER }

class MeshViewModel(private val app: Application) : AndroidViewModel(app) {
    private val repo get() = AndroidProfiles.get(app)
    val tunnel = TunnelStateHolder.state
    var page by mutableStateOf(Page.HOME)
    var settingsTarget by mutableStateOf<SettingsTarget?>(null)

    fun openSettings(target: SettingsTarget) {
        settingsTarget = target
        page = Page.SETTINGS
    }

    var profiles by mutableStateOf(emptyList<Profile>())
        private set
    var active by mutableStateOf<Profile?>(null)
        private set
    var trustedSsids by mutableStateOf(emptyList<String>())
        private set
    var receipt by mutableStateOf<Profile?>(null)
        private set
    var error by mutableStateOf<String?>(null)
    private val settingsMutex = Mutex()
    private var pending by mutableIntStateOf(0)
    private var bypassDownloads by mutableIntStateOf(0)
    val syncingSettings get() = pending > 0
    val working get() = syncingSettings || bypassDownloads > 0
    var applyingSplitTunnel by mutableStateOf(false)
        private set
    var blockingBusy by mutableStateOf(false)
        private set
    private var bootEnabled by mutableStateOf(false)
    val autoConnectOnBoot get() = bootEnabled
    private var dismissedVersion by mutableStateOf<String?>(null)
    val updateBannerDismissed get() = dismissedVersion != null && dismissedVersion == tunnel.value.availableUpdate?.version
    var joinUri by mutableStateOf<String?>(null)
    var manifest by mutableStateOf<String?>(null)
    private var theme by mutableStateOf(ThemeMode.SYSTEM)
    val themeMode get() = theme
    var apps by mutableStateOf(emptyList<InstalledApp>())
        private set

    init { mutateGlobal { } }

    private data class SavedState(
        val profiles: List<Profile>, val activeId: String?, val trusted: List<String>,
        val autoConnect: Boolean, val themeMode: ThemeMode
    )

    private fun mutateGlobal(
        blocking: Boolean = false,
        done: () -> Unit = {},
        finished: () -> Unit = {},
        job: suspend () -> Unit
    ) {
        if (blocking && blockingBusy) return
        if (blocking) blockingBusy = true
        pending++
        viewModelScope.launch {
            try {
                settingsMutex.withLock {
                    val saved = withContext(Dispatchers.IO) {
                        job()
                        SavedState(repo.list(), repo.activeProfileId, repo.trustedSsids, repo.autoConnectOnBoot, repo.themeMode)
                    }
                    profiles = saved.profiles
                    active = profiles.find { it.id == saved.activeId }
                    trustedSsids = saved.trusted
                    bootEnabled = saved.autoConnect
                    theme = saved.themeMode
                    MeshTileService.requestSync(app)
                    done()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = e.message ?: "无法完成操作"
            } finally {
                pending--
                if (blocking) blockingBusy = false
                finished()
            }
        }
    }

    private fun mutateProfile(
        id: String? = active?.id,
        done: () -> Unit = {},
        finished: () -> Unit = {},
        change: (Profile) -> Profile
    ) = mutateGlobal(done = done, finished = finished) {
        require(id != null && repo.activeProfileId == id) { "当前网络已切换，请重试" }
        persistAndApply(id) { change(it).checked() }
    }

    private fun command(action: String? = null) = Intent(app, MeshVpnService::class.java).setAction(action)

    private suspend fun stop() {
        if (tunnel.value.status in listOf(TunnelStatus.STOPPED, TunnelStatus.ERROR)) return
        app.startService(command(MeshVpnService.ACTION_STOP))
        val end = withTimeoutOrNull(30000) {
            tunnel.first { it.status == TunnelStatus.STOPPED || it.status == TunnelStatus.ERROR }
        }
        check(end != null && end.status == TunnelStatus.STOPPED) { end?.lastError ?: "断开超时，请重试" }
    }

    fun disconnect() = mutateGlobal { stop() }
    fun select(id: String) = mutateGlobal(blocking = true) { Profiles(repo, ::stop).select(id) }
    fun delete(id: String) = mutateGlobal(blocking = true) { Profiles(repo, ::stop).delete(id) }

    fun renameProfile(id: String, newName: String) = mutateGlobal(done = { message = "网络已重命名" }) {
        require(newName.isNotBlank()) { "请输入 Profile 名称" }
        persistAndApply(id) { it.copy(name = newName.trim()) }
    }

    fun setAutoConnectOnBoot(enabled: Boolean) = mutateGlobal { repo.autoConnectOnBoot = enabled }

    fun setThemeMode(mode: ThemeMode) = mutateGlobal { repo.themeMode = mode }

    private fun sendToTunnel(action: String) {
        if (tunnel.value.status != TunnelStatus.RUNNING) {
            message = "请先连接 Mesh 网络"
            return
        }
        runCatching { app.startService(command(action)) }
            .onFailure { error = it.message ?: it.javaClass.simpleName }
    }

    fun refreshNow() = sendToTunnel(MeshVpnService.ACTION_REFRESH)

    fun checkForUpdate() {
        dismissedVersion = null
        sendToTunnel(MeshVpnService.ACTION_CHECK_UPDATE)
    }

    fun dismissUpdateBanner() {
        dismissedVersion = tunnel.value.availableUpdate?.version
    }

    fun repauseTrusted() {
        if (tunnel.value.overrideSsid == null) return
        runCatching { app.startService(command(MeshVpnService.ACTION_SYNC_TRUSTED_SSIDS)) }
            .onFailure { error = it.message ?: it.javaClass.simpleName }
    }

    fun resumeVpnOnce() {
        if (tunnel.value.status != TunnelStatus.RUNNING || !tunnel.value.vpnPaused) return
        runCatching { app.startService(command(MeshVpnService.ACTION_RESUME_ONCE)) }
            .onFailure { error = it.message ?: it.javaClass.simpleName }
    }

    fun addTrustedSsid(raw: String, onAdded: () -> Unit = {}) = updateTrustedSsids(onAdded) { current ->
        val ssid = raw.trim()
        require(ssid.isNotEmpty() && !ssid.equals("<unknown ssid>", true)) { "请输入有效的 Wi-Fi 名称" }
        require(ssid !in current) { "此 Wi-Fi 已在受信任列表中" }
        require(current.size < MAX_TRUSTED_SSIDS) { "最多添加 $MAX_TRUSTED_SSIDS 个受信任 Wi-Fi" }
        current + ssid
    }

    fun removeTrustedSsid(ssid: String) = updateTrustedSsids { it - ssid }

    private fun updateTrustedSsids(done: () -> Unit = {}, change: (List<String>) -> List<String>) =
        mutateGlobal(done = done) {
            repo.trustedSsids = change(repo.trustedSsids)
            if (tunnel.value.status == TunnelStatus.RUNNING) {
                app.startService(command(MeshVpnService.ACTION_SYNC_TRUSTED_SSIDS))
            }
        }

    fun connect() = mutateGlobal {
        val id = checkNotNull(repo.activeProfileId)
        val before = tunnel.value
        app.startForegroundService(command().putExtra(MeshVpnService.EXTRA_PROFILE_ID, id))
        check(withTimeoutOrNull(15000) { tunnel.first { it !== before } } != null) { "VPN 启动超时" }
    }

    fun join(name: String, nickname: String, input: String, address: String) {
        val file = manifest
        var result: Profile? = null
        mutateGlobal(blocking = true, done = {
            receipt = result
            manifest = null
            page = Page.RECEIPT
        }) {
            result = Profiles(repo, ::stop).join(name, nickname, parseInvite(input, address), file)
        }
    }

    fun import(uri: Uri) {
        manifest = null
        var data: String? = null
        mutateGlobal(blocking = true, done = { manifest = data }) {
            val bytes = ByteArray(1024 * 1024 + 1)
            val count = checkNotNull(app.contentResolver.openInputStream(uri)).use { stream ->
                var n = 0
                while (n < bytes.size) {
                    val read = stream.read(bytes, n, bytes.size - n)
                    if (read <= 0) break
                    n += read
                }
                n
            }
            require(count < bytes.size) { "清单不能超过 1 MiB" }
            data = validateManifest(bytes.decodeToString(0, count, throwOnInvalidSequence = true))
        }
    }

    var message by mutableStateOf<String?>(null)
    var loadingApps by mutableStateOf(false)
        private set
    private var appsLoaded = false

    fun loadAppsIfNeeded() {
        if (appsLoaded || loadingApps) return
        loadingApps = true
        viewModelScope.launch {
            try {
                apps = withContext(Dispatchers.IO) {
                    val pm = app.packageManager
                    pm.getInstalledApplications(0).filter { it.enabled && it.packageName != selfPackage }
                        .map {
                            InstalledApp(it.loadLabel(pm).toString(), it.packageName,
                                it.flags and ApplicationInfo.FLAG_SYSTEM != 0)
                        }.sortedBy { it.label }
                }
                appsLoaded = true
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                message = "无法读取应用列表，请重新进入设置"
            } finally {
                loadingApps = false
            }
        }
    }

    private suspend fun persistAndApply(id: String, change: (Profile) -> Profile) {
        if (tunnel.value.status == TunnelStatus.STARTING) {
            check(withTimeoutOrNull(15000) { tunnel.first { it.status != TunnelStatus.STARTING } } != null) {
                "VPN 仍在启动，请稍后重试"
            }
        }
        withContext(NonCancellable) {
            val previous = synchronized(repo) {
                val current = repo.profile(id)
                val next = change(current)
                if (next == current) return@withContext
                repo.update(next)
                current
            }
            val state = tunnel.value
            if (state.profile?.id != id || state.status != TunnelStatus.RUNNING) return@withContext
            val result = try {
                applySettings(id, 10000)
            } catch (e: Exception) {
                repo.update(previous)
                throw e
            }
            if (result == null) {
                repo.update(previous)
                val rollback = runCatching { applySettings(id, 5000) }.getOrNull()
                if (rollback != null && rollback.error == null) error("应用配置超时，已回滚至原配置")
                val detail = rollback?.error?.let { "：$it" }.orEmpty()
                error("应用配置超时，且无法确认运行中 VPN 已恢复原配置$detail，请检查连接状态或重新连接")
            }
            if (result.error != null) {
                repo.update(previous)
                error(result.error)
            }
        }
    }

    private suspend fun applySettings(id: String, timeoutMs: Long): ApplyResult? {
        val applyId = TunnelStateHolder.nextApplyId()
        app.startService(command(MeshVpnService.ACTION_APPLY)
            .putExtra(MeshVpnService.EXTRA_PROFILE_ID, id)
            .putExtra(MeshVpnService.EXTRA_APPLY_ID, applyId))
        return withTimeoutOrNull(timeoutMs) {
            TunnelStateHolder.applyResult.first { it?.id == applyId && it.profileId == id }
        }
    }

    fun setAllowRelay(enabled: Boolean) = mutateProfile { it.copy(allowRelay = enabled) }

    fun addExcludedCidrs(rawInput: String, onAdded: () -> Unit = {}) = mutateProfile(done = onAdded) {
        val cidrs = splitEntries(rawInput)
        require(cidrs.isNotEmpty()) { "请输入排除路径网段" }
        it.copy(excludedCidrs = normalizeExcludedCidrs(it.excludedCidrs + cidrs))
    }

    fun removeExcludedCidr(cidr: String) = mutateProfile {
        it.copy(excludedCidrs = normalizeExcludedCidrs(it.excludedCidrs - cidr))
    }

    fun setDnsEnabled(enabled: Boolean) {
        var closedExit = false
        mutateProfile(done = { if (closedExit) message = "已关闭全局出口节点" }) {
            closedExit = enabled && it.exitNodeId != null
            it.copy(dnsEnabled = enabled, exitNodeId = if (enabled) null else it.exitNodeId)
        }
    }

    fun addDnsUpstream(ip: String, onAdded: () -> Unit = {}) = mutateProfile(done = onAdded) {
        val entries = splitEntries(ip)
        require(entries.isNotEmpty() && entries.all(::validDns)) { "请输入有效的 DNS 服务器 IP" }
        it.copy(dnsUpstreams = (it.dnsUpstreams + entries).distinct())
    }

    fun removeDnsUpstream(ip: String) = mutateProfile { it.copy(dnsUpstreams = it.dnsUpstreams - ip) }

    fun applySplitTunnel(mode: SplitTunnelMode, packages: Set<String>, onDone: () -> Unit) {
        if (applyingSplitTunnel) return
        applyingSplitTunnel = true
        mutateProfile(done = onDone, finished = { applyingSplitTunnel = false }) {
            it.copy(splitTunnelMode = mode, splitTunnelPackages = packages)
        }
    }

    fun setBypassPrivate(enabled: Boolean) = mutateProfile { it.copy(bypassPrivateCidrs = enabled) }

    fun setBypassSourceEnabled(id: String, enabled: Boolean) = mutateProfile { profile ->
        profile.copy(bypassRuleSources = profile.bypassRuleSources.map {
            if (it.id == id) it.copy(enabled = enabled) else it
        })
    }

    fun addBypassSource(source: BypassRuleSource) = mutateProfile(
        done = { active?.let { refreshBypass(it.id, source.id) } }
    ) { it.copy(bypassRuleSources = it.bypassRuleSources + source) }

    fun removeBypassSource(id: String) {
        val profileId = active?.id ?: return
        mutateGlobal {
            persistAndApply(profileId) { profile ->
                profile.copy(bypassRuleSources = profile.bypassRuleSources.filterNot { it.id == id })
            }
            BypassRuleStore(app.filesDir).pruneUnused(repo.list().flatMap { it.bypassRuleSources }.map { it.id }.toSet())
        }
    }

    fun refreshBypass(profileId: String, sourceId: String?) {
        bypassDownloads++
        viewModelScope.launch {
            try {
                val sources = settingsMutex.withLock {
                    withContext(Dispatchers.IO) {
                        repo.profile(profileId).bypassRuleSources.filter {
                            if (sourceId == null) it.enabled else it.id == sourceId
                        }
                    }
                }
                if (sources.isEmpty()) return@launch
                val updates = withContext(Dispatchers.IO) {
                    val store = BypassRuleStore(app.filesDir)
                    sources.associate { it.id to store.fetchAndCache(it) }
                }
                mutateGlobal {
                    persistAndApply(profileId) { current ->
                        current.copy(bypassRuleSources = current.bypassRuleSources.map {
                            updates[it.id]?.copy(enabled = it.enabled) ?: it
                        })
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = e.message ?: "更新规则集失败"
            } finally {
                bypassDownloads--
            }
        }
    }

    fun saveBypass(profile: Profile, manual: String, close: () -> Unit) =
        mutateProfile(profile.id, done = {
            message = "直连规则已保存"
            close()
        }) {
            it.copy(bypassManualCidrs = uniffi.mesh_android_ffi.normalizeBypassCidrs(listOf(manual)))
        }

    fun setExitNode(profileId: String, nodeId: String?) {
        var closedDns = false
        mutateProfile(profileId, done = { if (closedDns) message = "已关闭本地 DNS" }) {
            closedDns = nodeId != null && it.dnsEnabled
            it.copy(exitNodeId = nodeId, dnsEnabled = nodeId == null && it.dnsEnabled)
        }
    }
}

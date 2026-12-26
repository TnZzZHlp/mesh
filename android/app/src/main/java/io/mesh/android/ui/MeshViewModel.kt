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
import uniffi.mesh_android_ffi.normalizeExcludedCidrs

enum class Page { HOME, JOIN, RECEIPT, DIAGNOSTICS, SETTINGS, APP_PICKER }

class MeshViewModel(private val app: Application) : AndroidViewModel(app) {
    private val repo get() = AndroidProfiles.get(app)
    val tunnel = TunnelStateHolder.state
    var page by mutableStateOf(Page.HOME)
    var profiles by mutableStateOf(emptyList<Profile>())
        private set
    var active by mutableStateOf<Profile?>(null)
        private set
    var trustedSsids by mutableStateOf(emptyList<String>())
        private set
    var receipt by mutableStateOf<Profile?>(null)
        private set
    var error by mutableStateOf<String?>(null)
    var working by mutableStateOf(false)
        private set
    var blockingBusy by mutableStateOf(false)
        private set
    private var bootEnabled by mutableStateOf(false)
    val autoConnectOnBoot get() = bootEnabled
    private var dismissedVersion by mutableStateOf<String?>(null)
    val updateBannerDismissed get() = dismissedVersion != null && dismissedVersion == tunnel.value.availableUpdate?.version
    var joinUri by mutableStateOf<String?>(null)
    var manifest by mutableStateOf<String?>(null)
    var draft by mutableStateOf<Profile?>(null)
    var apps by mutableStateOf(emptyList<InstalledApp>())
        private set

    init { work { } }

    private data class SavedState(
        val profiles: List<Profile>, val activeId: String?, val trusted: List<String>, val autoConnect: Boolean
    )

    private fun work(blocking: Boolean = false, done: () -> Unit = {}, job: suspend () -> Unit) {
        if (working) return
        working = true
        blockingBusy = blocking
        viewModelScope.launch {
            try {
                val saved = withContext(Dispatchers.IO) {
                    job()
                    SavedState(repo.list(), repo.activeProfileId, repo.trustedSsids, repo.autoConnectOnBoot)
                }
                val refreshDraft = page == Page.SETTINGS && !dirty
                profiles = saved.profiles
                active = profiles.find { it.id == saved.activeId }
                if (refreshDraft) settings()
                trustedSsids = saved.trusted
                bootEnabled = saved.autoConnect
                MeshTileService.requestSync(app)
                done()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                error = e.message ?: e.javaClass.simpleName
            } finally {
                blockingBusy = false
                working = false
            }
        }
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

    fun disconnect() = work { stop() }
    fun select(id: String) = work(blocking = true) { Profiles(repo, ::stop).select(id) }
    fun delete(id: String) = work(blocking = true) { Profiles(repo, ::stop).delete(id) }

    fun renameProfile(id: String, newName: String) = work(done = { message = "网络已重命名" }) {
        require(newName.isNotBlank()) { "请输入 Profile 名称" }
        persistAndApply(repo.profile(id).copy(name = newName.trim()))
    }

    fun setAutoConnectOnBoot(enabled: Boolean) = work { repo.autoConnectOnBoot = enabled }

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

    fun addTrustedSsid(raw: String) {
        val ssid = raw.trim()
        if (ssid.isEmpty() || ssid.equals("<unknown ssid>", ignoreCase = true)) {
            message = "请输入有效的 Wi-Fi 名称"
            return
        }
        if (ssid in trustedSsids) {
            message = "此 Wi-Fi 已在受信任列表中"
            return
        }
        if (trustedSsids.size >= MAX_TRUSTED_SSIDS) {
            message = "最多添加 $MAX_TRUSTED_SSIDS 个受信任 Wi-Fi"
            return
        }
        updateTrustedSsids(trustedSsids + ssid, "已添加受信任 Wi-Fi：$ssid")
    }

    fun removeTrustedSsid(ssid: String) {
        if (ssid !in trustedSsids) return
        updateTrustedSsids(trustedSsids - ssid, "已移除受信任 Wi-Fi：$ssid")
    }

    private fun updateTrustedSsids(next: List<String>, toast: String) = work(done = { message = toast }) {
        repo.trustedSsids = next
        if (tunnel.value.status == TunnelStatus.RUNNING) {
            app.startService(command(MeshVpnService.ACTION_SYNC_TRUSTED_SSIDS))
        }
    }

    fun connect() = work {
        val id = checkNotNull(repo.activeProfileId)
        val before = tunnel.value
        app.startForegroundService(command().putExtra(MeshVpnService.EXTRA_PROFILE_ID, id))
        check(withTimeoutOrNull(15000) { tunnel.first { it !== before } } != null) { "VPN 启动超时" }
    }

    fun join(name: String, nickname: String, input: String, address: String) {
        val file = manifest
        var result: Profile? = null
        work(blocking = true, done = {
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
        work(blocking = true, done = { manifest = data }) {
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

    var excluded by mutableStateOf("")
    var dnsInput by mutableStateOf("")
    var ssidInput by mutableStateOf("")
    var message by mutableStateOf<String?>(null)
    var loadingApps by mutableStateOf(false)
        private set
    private var appsLoaded = false

    val dirty get() = draft?.let {
        val base = active?.let { p -> p.copy(splitTunnelPackages = p.splitTunnelPackages - selfPackage) }
        it != base || excluded != it.excludedCidrs.joinToString(", ") || dnsInput.isNotBlank()
    } ?: false

    fun settings() {
        draft = active?.let { it.copy(splitTunnelPackages = it.splitTunnelPackages - selfPackage) }
        excluded = draft?.excludedCidrs?.joinToString(", ").orEmpty()
        dnsInput = ""
        page = Page.SETTINGS
        if (draft == null || appsLoaded || loadingApps) return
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

    private suspend fun persistAndApply(next: Profile) {
        val previous = repo.profile(next.id)
        repo.update(next)
        if (tunnel.value.profile?.id == next.id && tunnel.value.status == TunnelStatus.RUNNING) {
            val applyId = TunnelStateHolder.nextApplyId()
            val result = try {
                app.startService(
                    command(MeshVpnService.ACTION_APPLY)
                        .putExtra(MeshVpnService.EXTRA_PROFILE_ID, next.id)
                        .putExtra(MeshVpnService.EXTRA_APPLY_ID, applyId)
                )
                withTimeoutOrNull(10000) {
                    TunnelStateHolder.applyResult.first { it?.id == applyId && it.profileId == next.id }
                }
            } catch (e: Throwable) {
                repo.update(previous)
                throw e
            }
            if (result == null) {
                repo.update(previous)
                val rollbackId = TunnelStateHolder.nextApplyId()
                val rollbackResult = runCatching {
                    app.startService(
                        command(MeshVpnService.ACTION_APPLY)
                            .putExtra(MeshVpnService.EXTRA_PROFILE_ID, previous.id)
                            .putExtra(MeshVpnService.EXTRA_APPLY_ID, rollbackId)
                    )
                    withTimeoutOrNull(5000) {
                        TunnelStateHolder.applyResult.first { it?.id == rollbackId && it.profileId == previous.id }
                    }
                }.getOrNull()
                if (rollbackResult != null && rollbackResult.error == null) {
                    error("应用配置超时，已回滚至原配置")
                } else {
                    val detail = rollbackResult?.error?.let { "：$it" }.orEmpty()
                    error("应用配置超时，且无法确认运行中 VPN 已恢复原配置$detail，请检查连接状态或重新连接")
                }
            }
            if (result.error != null) {
                repo.update(previous)
                error(result.error)
            }
        }
    }

    fun save() {
        val profile = draft ?: return
        if (dnsInput.isNotBlank()) {
            message = "请先添加或清空 DNS 输入"
            return
        }
        val input = excluded
        work(done = {
            val saved = checkNotNull(active)
            if (draft == profile) draft = saved
            if (excluded == input) excluded = saved.excludedCidrs.joinToString(", ")
            val state = tunnel.value
            val running = state.profile
            val reconnect = state.status == TunnelStatus.RUNNING && running?.id == saved.id &&
                (saved.allowRelay != running.allowRelay || saved.excludedCidrs != running.excludedCidrs)
            message = if (reconnect) "已保存，重连后生效" else "网络设置已保存"
        }) {
            val cidrs = input.split(',', '，').map { it.trim() }.filter { it.isNotEmpty() }
            persistAndApply(profile.checked().copy(excludedCidrs = normalizeExcludedCidrs(cidrs)))
        }
    }

    fun refreshBypass(profile: Profile, id: String?) {
        var updates = emptyMap<String, BypassRuleSource>()
        work(done = {
            draft?.takeIf { it.id == profile.id }?.let { current ->
                draft = current.copy(bypassRuleSources = current.bypassRuleSources.map {
                    updates[it.id]?.copy(enabled = it.enabled) ?: it
                })
            }
        }) {
            val store = BypassRuleStore(app.filesDir)
            updates = profile.bypassRuleSources.filter { if (id == null) it.enabled else it.id == id }
                .associate { it.id to store.fetchAndCache(it) }
            val saved = repo.profile(profile.id)
            val sources = saved.bypassRuleSources.map { updates[it.id]?.copy(enabled = it.enabled) ?: it }
            if (sources != saved.bypassRuleSources) persistAndApply(saved.copy(bypassRuleSources = sources))
        }
    }

    fun saveBypass(profile: Profile, manual: String, close: () -> Unit) {
        work(done = {
            val saved = checkNotNull(active)
            draft = draft?.copy(bypassManualCidrs = saved.bypassManualCidrs,
                bypassPrivateCidrs = saved.bypassPrivateCidrs, bypassRuleSources = saved.bypassRuleSources)
            message = "直连规则已保存"
            close()
        }) {
            val cidrs = uniffi.mesh_android_ffi.normalizeBypassCidrs(listOf(manual))
            persistAndApply(repo.profile(profile.id).copy(bypassManualCidrs = cidrs,
                bypassPrivateCidrs = profile.bypassPrivateCidrs, bypassRuleSources = profile.bypassRuleSources))
            BypassRuleStore(app.filesDir).pruneUnused(repo.list().flatMap { it.bypassRuleSources }.map { it.id }.toSet())
        }
    }

    fun setExitNode(profileId: String, nodeId: String?) {
        val disableDns = nodeId != null && active?.dnsEnabled == true
        work(done = { if (disableDns) message = "已关闭本地 DNS" }) {
            val current = checkNotNull(active)
            require(current.id == profileId) { "当前网络已切换，请重试" }
            val next = current.copy(exitNodeId = nodeId, dnsEnabled = nodeId == null && current.dnsEnabled)
            persistAndApply(next.checked())
        }
    }
}

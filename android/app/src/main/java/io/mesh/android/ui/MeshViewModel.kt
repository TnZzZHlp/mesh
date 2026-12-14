package io.mesh.android.ui

import android.app.Application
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

enum class Page { HOME, JOIN, RECEIPT, DIAGNOSTICS, SETTINGS }

class MeshViewModel(private val app: Application) : AndroidViewModel(app) {
    private val repo get() = AndroidProfiles.get(app)
    val tunnel = TunnelStateHolder.state
    var page by mutableStateOf(Page.HOME)
    var profiles by mutableStateOf(emptyList<Profile>())
        private set
    var active by mutableStateOf<Profile?>(null)
        private set
    var receipt by mutableStateOf<Profile?>(null)
        private set
    var error by mutableStateOf<String?>(null)
    var busy by mutableStateOf(false)
        private set
    var manifest by mutableStateOf<String?>(null)
    var draft by mutableStateOf<Profile?>(null)
    var apps by mutableStateOf(emptyList<InstalledApp>())
        private set

    init { work { } }

    private fun work(done: () -> Unit = {}, job: suspend () -> Unit) {
        if (busy) return
        busy = true
        viewModelScope.launch {
            try {
                val (list, id) = withContext(Dispatchers.IO) {
                    job()
                    repo.list() to repo.activeProfileId
                }
                profiles = list
                active = list.find { it.id == id }
                done()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                error = e.message ?: e.javaClass.simpleName
            } finally {
                busy = false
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
    fun select(id: String) = work { Profiles(repo, ::stop).select(id) }
    fun delete(id: String) = work { Profiles(repo, ::stop).delete(id) }

    fun connect() = work {
        val id = checkNotNull(repo.activeProfileId)
        val before = tunnel.value
        app.startForegroundService(command().putExtra(MeshVpnService.EXTRA_PROFILE_ID, id))
        check(withTimeoutOrNull(15000) { tunnel.first { it !== before } } != null) { "VPN 启动超时" }
    }

    fun join(name: String, nickname: String, input: String, address: String) {
        val file = manifest
        var result: Profile? = null
        work(done = {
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
        work(done = { manifest = data }) {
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

    fun settings() {
        var installed = emptyList<InstalledApp>()
        work(done = {
            val profile = checkNotNull(active)
            draft = profile.copy(splitTunnelPackages = profile.splitTunnelPackages - selfPackage)
            apps = installed
            page = Page.SETTINGS
        }) {
            val pm = app.packageManager
            installed = pm.getInstalledApplications(0).filter { it.enabled && it.packageName != selfPackage }
                .map { InstalledApp(it.loadLabel(pm).toString(), it.packageName) }.sortedBy { it.label }
        }
    }

    fun save(profile: Profile, excluded: String) = work(done = { page = Page.HOME }) {
        val cidrs = excluded.split(',', '，').map { it.trim() }.filter { it.isNotEmpty() }
        val next = profile.checked().copy(excludedCidrs = normalizeExcludedCidrs(cidrs))
        repo.update(next)
        if (tunnel.value.profile?.id == profile.id && tunnel.value.status == TunnelStatus.RUNNING) {
            app.startService(command(MeshVpnService.ACTION_APPLY))
        }
    }
}

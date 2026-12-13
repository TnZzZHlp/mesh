package io.mesh.android.ui

import io.mesh.android.storage.Profile
import io.mesh.android.storage.ProfileRepository
import uniffi.mesh_android_ffi.generateIdentityPem
import uniffi.mesh_android_ffi.joinNetwork

class Profiles(private val repo: ProfileRepository, private val stop: suspend () -> Unit) {
    suspend fun select(id: String) {
        repo.profile(id)
        if (repo.activeProfileId != id) {
            stop()
            repo.activeProfileId = id
        }
    }

    suspend fun delete(id: String) {
        if (repo.activeProfileId == id) stop()
        repo.remove(id)
        if (repo.activeProfileId == null) repo.activeProfileId = repo.list().firstOrNull()?.id
    }

    fun join(name: String, nickname: String, invite: Invite, manifest: String?): Profile {
        require(name.isNotBlank()) { "请输入 Profile 名称" }
        require(manifest == null || invite.bootstrap == null) { "离线清单与 Bootstrap 只能选择一种" }
        return repo.joining { dir ->
            val pem = generateIdentityPem()
            val identity = dir.resolve("identity.pem").apply { writeText(pem) }
            val state = dir.resolve("network.json")
            val path = manifest?.let { dir.resolve("manifest.json").apply { writeText(it) }.path }
            val result = joinNetwork(identity.path, state.path, invite.uri, path, nickname.trim().ifEmpty { null })
            val profile = Profile(name = name.trim(), nickname = nickname.trim(), networkId = invite.id,
                requestId = result.requestId, nodeId = result.nodeId)
            repo.add(profile, pem, state.readText())
            if (repo.activeProfileId == null) repo.activeProfileId = profile.id
            profile
        }
    }
}

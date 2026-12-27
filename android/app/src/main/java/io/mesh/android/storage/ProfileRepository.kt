package io.mesh.android.storage

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest

enum class ThemeMode { SYSTEM, LIGHT, DARK }

@Serializable
private data class Record(val profile: Profile, val identity: String, val network: String)

class ProfileRepository(private val root: File, private val cipher: CipherProvider) {
    private val active = root.resolve("active")
    private val trusted = root.resolve("trusted_ssids")
    private val boot = root.resolve("auto_connect_on_boot")
    private val theme = root.resolve("theme_mode")
    private val runtime = root.resolve("runtime")
    private var session: Session? = null

    init {
        check(root.mkdirs() || root.isDirectory)
        wipe()
        wipe(root.resolve("joining"))
    }

    fun <T> joining(block: (File) -> T): T {
        val dir = root.resolve("joining")
        Files.createDirectory(dir.toPath(), permissions("rwx------"))
        return try {
            block(dir)
        } finally {
            wipe(dir)
        }
    }

    private fun file(id: String): File {
        require(id.matches(Regex("[A-Za-z0-9_-]{1,128}")))
        return root.resolve("$id.enc")
    }

    private fun read(id: String): Record {
        val bytes = cipher.decrypt(id, file(id).readBytes())
        return Json.decodeFromString<Record>(bytes.decodeToString()).also { check(it.profile.id == id) }
    }

    private fun write(record: Record) {
        val id = record.profile.id
        atomicWrite(file(id), cipher.encrypt(id, Json.encodeToString(record).toByteArray()))
    }

    private fun atomicWrite(target: File, bytes: ByteArray) {
        val tmp = root.resolve(target.name + ".tmp")
        try {
            tmp.outputStream().use { it.write(bytes); it.fd.sync() }
            Files.move(tmp.toPath(), target.toPath(), ATOMIC_MOVE)
        } finally {
            tmp.delete()
        }
    }

    var activeProfileId: String?
        @Synchronized get() = if (active.exists()) cipher.decrypt("active:", active.readBytes()).decodeToString() else null
        @Synchronized set(value) {
            if (value == null) {
                Files.deleteIfExists(active.toPath())
            } else {
                check(file(value).isFile)
                atomicWrite(active, cipher.encrypt("active:", value.toByteArray()))
            }
        }

    var themeMode: ThemeMode
        @Synchronized get() {
            if (!theme.exists()) return ThemeMode.SYSTEM
            val name = cipher.decrypt("theme_mode:", theme.readBytes()).decodeToString()
            return ThemeMode.entries.find { it.name == name } ?: ThemeMode.SYSTEM
        }
        @Synchronized set(value) {
            atomicWrite(theme, cipher.encrypt("theme_mode:", value.name.toByteArray()))
        }

    var autoConnectOnBoot: Boolean
        @Synchronized get() = boot.exists() &&
            cipher.decrypt("auto_connect_on_boot:", boot.readBytes()).decodeToString() == "true"
        @Synchronized set(value) {
            if (value) {
                atomicWrite(boot, cipher.encrypt("auto_connect_on_boot:", "true".toByteArray()))
            } else {
                Files.deleteIfExists(boot.toPath())
            }
        }

    var trustedSsids: List<String>
        @Synchronized get() = if (trusted.exists()) {
            Json.decodeFromString<List<String>>(cipher.decrypt("trusted_ssids:", trusted.readBytes()).decodeToString())
        } else emptyList()
        @Synchronized set(value) {
            val normalized = value.map { it.trim() }
                .filter { it.isNotEmpty() && !it.equals("<unknown ssid>", ignoreCase = true) }
                .distinct().take(32)
            if (normalized.isEmpty()) {
                Files.deleteIfExists(trusted.toPath())
            } else {
                atomicWrite(trusted, cipher.encrypt("trusted_ssids:", Json.encodeToString(normalized).toByteArray()))
            }
        }

    @Synchronized
    fun list(): List<Profile> = checkNotNull(root.listFiles())
        .filter { it.extension == "enc" }.map { read(it.nameWithoutExtension).profile }.sortedBy { it.name }

    @Synchronized
    fun profile(id: String): Profile = read(id).profile

    @Synchronized
    fun add(profile: Profile, identityPem: String, networkJson: String) {
        check(!file(profile.id).exists())
        require(identityPem.isNotBlank() && networkJson.isNotBlank())
        write(Record(profile, identityPem, networkJson))
    }

    @Synchronized
    fun update(profile: Profile) {
        val previous = read(profile.id)
        require(previous.profile.networkId == profile.networkId)
        write(previous.copy(profile = profile))
    }

    @Synchronized
    fun remove(id: String) {
        check(session?.profile?.id != id)
        if (activeProfileId == id) activeProfileId = null
        Files.delete(file(id).toPath())
    }

    @Synchronized
    fun open(id: String): Session {
        check(session == null)
        val record = read(id)
        wipe()
        Files.createDirectory(runtime.toPath(), permissions("rwx------"))
        try {
            val current = Session(record.profile, record.network)
            privateFile(current.identity, record.identity)
            privateFile(current.network, record.network)
            session = current
            return current
        } catch (e: Throwable) {
            wipe()
            throw e
        }
    }

    private fun permissions(mode: String) =
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(mode))

    private fun privateFile(file: File, contents: String) {
        Files.createFile(file.toPath(), permissions("rw-------"))
        file.writeText(contents)
    }

    private fun wipe(runtime: File = this.runtime) {
        if (!runtime.exists()) return
        val failures = checkNotNull(runtime.listFiles()).mapNotNull { file ->
            runCatching { erase(file) }.exceptionOrNull()
        }
        Files.delete(runtime.toPath())
        failures.firstOrNull()?.let { throw it }
    }

    private fun erase(file: File) {
        try {
            RandomAccessFile(file, "rw").use {
                val zeros = ByteArray(8192)
                var left = it.length()
                while (left > 0) {
                    val size = minOf(left, zeros.size.toLong()).toInt()
                    it.write(zeros, 0, size)
                    left -= size
                }
                it.fd.sync()
            }
        } finally {
            Files.delete(file.toPath())
        }
    }

    inner class Session internal constructor(val profile: Profile, initial: String) : AutoCloseable {
        private val sha256 = MessageDigest.getInstance("SHA-256")
        private var saved = sha256.digest(initial.toByteArray())
        private var revoked = false
        val identity = runtime.resolve("identity.pem")
        val network = runtime.resolve("network.json")

        fun identityLoaded() = synchronized(this@ProfileRepository) {
            check(session === this)
            erase(identity)
        }

        fun invalidateCachedSnapshot() = synchronized(this@ProfileRepository) {
            check(session === this)
            revoked = true
            stripCachedSnapshotFromProfile()
        }

        private fun stripCachedSnapshotFromProfile() {
            val record = read(profile.id)
            val json = org.json.JSONObject(record.network)
            var changed = false
            if (network.exists()) {
                runCatching {
                    val runtimeRev = org.json.JSONObject(network.readText()).optLong("max_revision", 0L)
                    if (runtimeRev > json.optLong("max_revision", 0L)) {
                        json.put("max_revision", runtimeRev)
                        changed = true
                    }
                }
            }
            if (json.has("cached_snapshot") && !json.isNull("cached_snapshot")) {
                json.remove("cached_snapshot")
                changed = true
            }
            if (changed) {
                val cleaned = json.toString()
                write(record.copy(network = cleaned))
                saved = sha256.digest(cleaned.toByteArray())
            }
        }

        fun checkpoint() = synchronized(this@ProfileRepository) {
            check(session === this)
            if (revoked || !network.exists()) {
                // Revocation is latched (or runtime deleted network.json to fail-closed):
                // never restore a cached snapshot from disk into encrypted profile storage.
                stripCachedSnapshotFromProfile()
                return
            }
            val bytes = network.readBytes()
            val digest = sha256.digest(bytes)
            if (!saved.contentEquals(digest)) {
                val latest = bytes.decodeToString()
                require(latest.isNotBlank())
                write(read(profile.id).copy(network = latest))
                saved = digest
            }
        }

        override fun close() = synchronized(this@ProfileRepository) {
            if (session === this) {
                try {
                    checkpoint()
                } finally {
                    session = null
                    wipe()
                }
            }
        }
    }
}

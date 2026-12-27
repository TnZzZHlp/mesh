package io.mesh.android.storage

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import javax.crypto.AEADBadTagException
import javax.crypto.KeyGenerator

class ProfileRepositoryTest {
    @get:Rule val folder = TemporaryFolder()
    private val cipher = GcmCipher(KeyGenerator.getInstance("AES").generateKey())
    private val a = Profile("a", "Alpha", "phone", "network-a", false, true,
        listOf("1.1.1.1"), SplitTunnelMode.INCLUDE, setOf("some.app"))
    private val b = Profile("b", "Beta", "mobile", "network-b")

    @Test fun profilesAndSelectionSurviveRestartWithoutPlaintext() {
        val repo = ProfileRepository(folder.root, cipher)
        repo.add(a, "private-key-a", "secret-state-a")
        repo.add(b, "private-key-b", "secret-state-b")
        repo.activeProfileId = b.id
        folder.root.walk().filter { it.isFile }.forEach {
            assertFalse(it.readText().contains("private-key"))
            assertFalse(it.readText().contains("secret-state"))
        }
        val restored = ProfileRepository(folder.root, cipher)
        assertEquals(listOf(a, b), restored.list())
        assertEquals(b.id, restored.activeProfileId)
        restored.remove(b.id)
        assertNull(restored.activeProfileId)
        assertEquals(listOf(a), restored.list())
    }

    @Test fun runtimeCheckpointsAndClosePersistChangesAndWipeFiles() {
        val repo = ProfileRepository(folder.root, cipher)
        repo.add(a, "identity", "old")
        val session = repo.open(a.id)
        val updated = a.copy(name = "Updated")
        session.use {
            for (file in listOf(it.identity, it.network)) {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file.toPath())))
            }
            assertEquals("identity", it.identity.readText())
            it.identityLoaded()
            assertFalse(it.identity.exists())
            assertThrows(IllegalStateException::class.java) { repo.open(a.id) }
            it.network.writeText("checkpoint")
            it.checkpoint()
            val encrypted = folder.root.resolve("a.enc").readBytes()
            assertTrue(cipher.decrypt(a.id, encrypted).decodeToString().contains("checkpoint"))
            repo.update(updated)
            it.network.writeText("final")
            it.network.resolveSibling("network.json.tmp").writeText("partial")
        }
        assertFalse(session.network.parentFile!!.exists())
        repo.open(a.id).use {
            assertEquals(updated, it.profile)
            assertEquals("final", it.network.readText())
        }
    }

    @Test fun swappingCiphertextsFailsAuthentication() {
        val repo = ProfileRepository(folder.root, cipher)
        repo.add(a, "identity", "state")
        folder.root.resolve("a.enc").copyTo(folder.root.resolve("b.enc"))
        assertThrows(AEADBadTagException::class.java) { repo.open(b.id) }
    }

    @Test fun invalidStateStillCleansRuntime() {
        val repo = ProfileRepository(folder.root, cipher)
        repo.add(a, "identity", "state")
        val session = repo.open(a.id)
        session.network.writeText("")
        assertThrows(IllegalArgumentException::class.java) { session.close() }
        assertFalse(session.identity.exists())
        repo.open(a.id).use { assertEquals("state", it.network.readText()) }
    }

    @Test fun themeDefaultsToSystemAndSurvivesRestartEncrypted() {
        val repo = ProfileRepository(folder.root, cipher)
        assertEquals(ThemeMode.SYSTEM, repo.themeMode)
        for (mode in listOf(ThemeMode.LIGHT, ThemeMode.DARK, ThemeMode.SYSTEM)) {
            repo.themeMode = mode
            val bytes = folder.root.resolve("theme_mode").readBytes()
            assertEquals(mode.name, cipher.decrypt("theme_mode:", bytes).decodeToString())
            assertEquals(mode, ProfileRepository(folder.root, cipher).themeMode)
        }
    }

    @Test fun autoConnectOnBootRequiresOptInAndPersistsEncrypted() {
        val repo = ProfileRepository(folder.root, cipher)
        assertFalse(repo.autoConnectOnBoot)
        repo.autoConnectOnBoot = true
        val bytes = folder.root.resolve("auto_connect_on_boot").readBytes()
        assertEquals("true", cipher.decrypt("auto_connect_on_boot:", bytes).decodeToString())
        val restored = ProfileRepository(folder.root, cipher)
        assertTrue(restored.autoConnectOnBoot)
        restored.autoConnectOnBoot = false
        assertFalse(ProfileRepository(folder.root, cipher).autoConnectOnBoot)
    }

    @Test fun trustedSsidsPersistEncryptedGlobally() {
        val repo = ProfileRepository(folder.root, cipher)
        assertEquals(emptyList<String>(), repo.trustedSsids)
        repo.trustedSsids = listOf(" HomeWiFi ", "Office-5G", "HomeWiFi", "<unknown ssid>", "")
        folder.root.walk().filter { it.isFile }.forEach {
            assertFalse(it.readText().contains("HomeWiFi"))
            assertFalse(it.readText().contains("Office-5G"))
        }
        val restored = ProfileRepository(folder.root, cipher)
        assertEquals(listOf("HomeWiFi", "Office-5G"), restored.trustedSsids)
        restored.trustedSsids = emptyList()
        assertEquals(emptyList<String>(), ProfileRepository(folder.root, cipher).trustedSsids)
    }
}

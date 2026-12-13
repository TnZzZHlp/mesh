package io.mesh.android.ui

import io.mesh.android.storage.*
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import javax.crypto.KeyGenerator

class ProfilesTest {
    @get:Rule val folder = TemporaryFolder()
    private val repo by lazy {
        ProfileRepository(folder.root, GcmCipher(KeyGenerator.getInstance("AES").generateKey())).apply {
            for (id in listOf("a", "b")) add(Profile(id, id, "phone", id), "key", "state")
            activeProfileId = "a"
        }
    }

    @Test fun switchingStopsOnlyTheOldSelection() = runBlocking {
        val stopped = mutableListOf<String?>()
        val profiles = Profiles(repo) { stopped.add(repo.activeProfileId) }
        profiles.select("b")
        profiles.select("b")
        assertEquals(listOf("a"), stopped)
        assertEquals("b", repo.activeProfileId)
    }

    @Test fun deletingActiveWaitsForSessionCloseBeforeSelectingFallback() = runBlocking {
        val session = repo.open("a")
        val profiles = Profiles(repo) { session.close() }
        profiles.delete("a")
        assertEquals("b", repo.activeProfileId)
        assertEquals(listOf("b"), repo.list().map { it.id })
        profiles.delete("b")
        assertNull(repo.activeProfileId)
    }

    @Test fun deletingInactiveDoesNotStopVpn() = runBlocking {
        Profiles(repo) { fail("unexpected disconnect") }.delete("b")
        assertEquals("a", repo.activeProfileId)
    }
}

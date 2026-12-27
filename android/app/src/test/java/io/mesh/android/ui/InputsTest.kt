package io.mesh.android.ui

import io.mesh.android.storage.Profile
import io.mesh.android.storage.SplitTunnelMode
import org.junit.Assert.*
import org.junit.Test

class InputsTest {
    private val id = "mesh1-040020G3-0G2GC1R8-1450P30D-1R7H048J-2CA1A5GQ-30CHM6RW-3MF1Y811-48HJ8996-4WM2JAHB-5GPJWBSG-64S36D1N-6RVKGE9T-7CY3TFHZ-810M4GT4-8N34EJ29-995MRKAE-9W8QGQ87"

    @Test fun networkIdRequiresChecksum() {
        assertEquals(Invite(id, null), parseInvite(" ${id.lowercase()} "))
        assertThrows(IllegalArgumentException::class.java) { parseInvite(id.dropLast(1) + "8") }
        assertThrows(IllegalArgumentException::class.java) { parseInvite("mesh1-123") }
    }

    @Test fun uriAndManualAddressAreEquivalent() {
        val uri = "mesh://join?network_id=$id&bootstrap=%5B%3A%3A1%5D%3A8444"
        assertEquals(parseInvite(id, "[::1]:8444"), parseInvite(uri))
        assertEquals(parseInvite(uri), parseInvite(parseInvite(uri).uri))
        assertThrows(IllegalArgumentException::class.java) { parseInvite("$uri&id=$id") }
        assertThrows(IllegalArgumentException::class.java) { parseInvite(uri, "1.1.1.1:443") }
        assertThrows(IllegalArgumentException::class.java) { parseInvite(id, "1.1.1.1:65536") }
        assertThrows(IllegalArgumentException::class.java) { parseInvite("mesh://join?bootstrap=10.0.0.1:80") }
    }

    @Test fun pastedInvitesAcceptSurroundingWhitespaceButRejectUnrelatedText() {
        assertEquals(Invite(id, null), parseInvite("\n$id\t"))
        assertEquals(Invite(id, "10.0.0.1:443"), parseInvite("  mesh://join?id=$id&bootstrap=10.0.0.1%3A443\r\n"))
        for (invalid in listOf("", "https://example.com/?id=$id", "mesh://join?id=%zz", "$id\n$id")) {
            assertThrows(IllegalArgumentException::class.java) { parseInvite(invalid) }
        }
    }

    @Test fun manifestRequiresSignedEnvelopeWithByteArrays() {
        val manifest = """{"payload_cbor":[42],"root_pubkey":${List(32) { 1 }},"signature":${List(64) { 2 }}}"""
        assertEquals(manifest, validateManifest(manifest))
        for (invalid in listOf("{}", manifest.replace("42", "256"), manifest.replace("42", ""),
            manifest.replace("signature", "sig"), manifest.replaceFirst("1, ", ""))) {
            assertThrows(IllegalArgumentException::class.java) { validateManifest(invalid) }
        }
    }

    @Test fun pastedEntriesAcceptMixedSeparatorsAndRemoveDuplicates() {
        assertEquals(listOf("10.0.0.0/8", "fd00::/8", "192.168.0.0/16"),
            splitEntries("10.0.0.0/8， fd00::/8\r\n192.168.0.0/16, 10.0.0.0/8, "))
    }

    @Test fun excludedCidrsRejectInvalidAddressesAndPrefixesInAnyEntry() {
        for (invalid in listOf("10.0.0.1", "256.0.0.1/24", "host/8", "10.0.0.1/33", "::/129", "::/-1", "fd00::/1/2")) {
            assertNotNull(invalid, excludedCidrError("10.0.0.0/8，$invalid", emptyList()))
        }
        assertNull(excludedCidrError("0.0.0.0/0,10.0.0.1/32\n::/0，fd00::1/128", emptyList()))
    }

    @Test fun excludedCidrsCompareNormalizedNetworksAndAllowPartialDuplicates() {
        val saved = listOf("192.168.1.0/24", "fd00::/64")
        assertNotNull(excludedCidrError("192.168.1.42/24,FD00:0::2/64", saved))
        assertNull(excludedCidrError("fd00::/64,192.168.2.0/24", saved))
    }

    @Test fun upstreamMustBeUnicastLiteralOutsideLocalResolver() {
        for (ip in listOf("1.1.1.1", "2001:4860:4860::8888")) assertTrue(ip, validDns(ip))
        for (ip in listOf("::", "0.0.0.0", "169.254.203.53", "ff02::1", "224.0.0.1", "1.1.1",
            "1.2.3.256", "example.com", "10.0.0.1:53", "01.2.3.4", "")) assertFalse(ip, validDns(ip))
    }

    @Test fun pickerAndSaveBothExcludeSelf() {
        val other = InstalledApp("Browser", "app.web")
        val apps = listOf(InstalledApp("Browser", selfPackage), other)
        assertEquals(listOf(other), filterApps(apps, "BROW"))
        assertEquals(listOf(other), filterApps(apps, ".web"))
        val system = InstalledApp("System browser", "system.web", system = true)
        assertEquals(listOf(other), filterApps(apps + system, "browser", hideSystem = true))
        val p = Profile("a", "name", "phone", id, splitTunnelMode = SplitTunnelMode.INCLUDE,
            splitTunnelPackages = setOf(selfPackage, other.pkg))
        assertEquals(setOf(other.pkg), p.checked().splitTunnelPackages)
        assertThrows(IllegalArgumentException::class.java) {
            p.copy(splitTunnelPackages = setOf(selfPackage)).checked()
        }
    }

    @Test fun exitNodeIdValidationAndNormalization() {
        val selfId = "a".repeat(64)
        val peerId = "B".repeat(64)
        assertNull(normalizeExitNodeId(null, selfId))
        assertNull(normalizeExitNodeId("   ", selfId))
        assertEquals(peerId.lowercase(), normalizeExitNodeId(" $peerId ", selfId))
        assertThrows(IllegalArgumentException::class.java) { normalizeExitNodeId("short", selfId) }
        assertThrows(IllegalArgumentException::class.java) { normalizeExitNodeId("g".repeat(64), selfId) }
        assertThrows(IllegalArgumentException::class.java) { normalizeExitNodeId(selfId, selfId) }
        val p = Profile("a", "name", "phone", id, nodeId = selfId, exitNodeId = " $peerId ")
        assertEquals(peerId.lowercase(), p.checked().exitNodeId)
        assertThrows(IllegalArgumentException::class.java) {
            p.copy(dnsEnabled = true).checked()
        }
    }
}

package io.mesh.android.vpn

import io.mesh.android.storage.SplitTunnelMode
import java.net.InetAddress

sealed interface AppRules {
    data class Allowed(val packages: Set<String>) : AppRules
    data class Disallowed(val packages: Set<String>) : AppRules
}

fun appRules(mode: SplitTunnelMode, packages: Set<String>, self: String): AppRules =
    when (mode) {
        SplitTunnelMode.EXCLUDE -> AppRules.Disallowed(packages + self)
        SplitTunnelMode.INCLUDE -> {
            val allowed = packages - self
            require(allowed.isNotEmpty()) { "Select at least one other application" }
            AppRules.Allowed(allowed)
        }
    }

data class Route(val address: String, val prefix: Int)

fun routes(overlays: List<String>, subnets: List<String>, dns: String?, exitNode: Boolean = false): Set<Route> = buildSet {
    if (exitNode) {
        add(Route("0.0.0.0", 0))
    } else {
        for (cidr in subnets + overlays) {
            val trimmed = cidr.trim()
            if (trimmed.isEmpty() || !trimmed.contains('/')) continue
            val (address, prefix) = trimmed.split('/', limit = 2)
            add(Route(address, prefix.toInt()))
        }
        if (dns != null) add(Route(dns, 32))
    }
}

data class VpnRoutePlan(val addRoutes: Set<Route>, val excludeRoutes: Set<Route>)

fun buildRoutePlan(
    overlays: List<String>, subnets: List<String>, dns: String?, exitActive: Boolean,
    bypass: List<String>, supportsExcludeRoute: Boolean = android.os.Build.VERSION.SDK_INT >= 33
): VpnRoutePlan {
    if (!exitActive) return VpnRoutePlan(routes(overlays, subnets, dns), emptySet())
    val plan = uniffi.mesh_android_ffi.computeAndroidExitRoutes(
        overlays, subnets, dnsServers("", false, true), false, bypass, supportsExcludeRoute
    )
    fun parse(values: List<String>) = values.mapTo(linkedSetOf()) {
        Route(it.substringBefore('/'), it.substringAfter('/').toInt())
    }
    return VpnRoutePlan(parse(plan.addRoutes), parse(plan.excludeRoutes))
}

fun needsTunRebuild(old: VpnRoutePlan, next: VpnRoutePlan) = old != next

fun dnsServers(dnsIp: String, dnsEnabled: Boolean, exitNode: Boolean): List<String> = when {
    dnsEnabled -> listOf(dnsIp)
    exitNode -> listOf("1.1.1.1", "8.8.8.8")
    else -> emptyList()
}

fun idleMode(interactive: Boolean, dozing: Boolean) = !interactive || dozing

fun linkIps(addresses: List<InetAddress>): List<String> = addresses
    .filterNot { it.isLoopbackAddress || it.isLinkLocalAddress || it.isAnyLocalAddress || it.isMulticastAddress }
    .mapNotNull { it.hostAddress?.substringBefore('%') }
    .distinct()

const val MAX_TRUSTED_SSIDS = 32

fun normalizeWifiSsid(raw: String?): String? {
    if (raw == null) return null
    val unquoted = if (raw.length >= 2 && raw.startsWith("\"") && raw.endsWith("\"")) {
        raw.substring(1, raw.length - 1)
    } else {
        raw
    }
    if (unquoted.isEmpty() || unquoted.equals("<unknown ssid>", ignoreCase = true)) return null
    return unquoted
}

fun normalizeTrustedSsids(ssids: Iterable<String>): List<String> = ssids
    .map { it.trim() }
    .filter { it.isNotEmpty() && !it.equals("<unknown ssid>", ignoreCase = true) }
    .distinct()
    .take(MAX_TRUSTED_SSIDS)

fun isTrustedSsid(ssid: String?, trustedSsids: Collection<String>, overrideSsid: String? = null): Boolean {
    val current = normalizeWifiSsid(ssid) ?: return false
    if (overrideSsid != null && current == overrideSsid) return false
    return current in trustedSsids
}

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

fun routes(
    overlays: List<String>,
    subnets: List<String>,
    dns: String?,
    exitNode: Boolean = false,
    hasIpv6: Boolean = false
): Set<Route> = buildSet {
    if (exitNode) {
        add(Route("0.0.0.0", 0))
        if (hasIpv6) add(Route("::", 0))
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

data class BypassInputs(
    val bypassPrivate: Boolean = false,
    val pinnedManualCidrs: List<String> = emptyList(),
    val optionalSourceCidrs: List<String> = emptyList()
)

data class VpnRoutePlan(
    val addRoutes: Set<Route>,
    val excludeRoutes: Set<Route>,
    val effectiveBypassCidrs: List<String> = emptyList(),
    val droppedBypassCount: Int = 0
)

fun buildRoutePlan(
    overlays: List<String>,
    subnets: List<String>,
    dns: String?,
    exitActive: Boolean,
    bypass: BypassInputs = BypassInputs(),
    supportsExcludeRoute: Boolean = android.os.Build.VERSION.SDK_INT >= 33,
    hasIpv6: Boolean = false
): VpnRoutePlan {
    if (!exitActive) {
        val plan = VpnRoutePlan(routes(overlays, subnets, dns), emptySet())
        plan.validateForAndroid()
        return plan
    }
    val plan = uniffi.mesh_android_ffi.computeAndroidExitRoutes(
        overlays,
        subnets,
        dnsServers("", false, true, hasIpv6),
        bypass.bypassPrivate,
        bypass.pinnedManualCidrs,
        bypass.optionalSourceCidrs,
        supportsExcludeRoute,
        hasIpv6
    )
    fun parse(values: List<String>) = values.mapTo(linkedSetOf()) {
        Route(it.substringBefore('/'), it.substringAfter('/').toInt())
    }
    val built = VpnRoutePlan(
        addRoutes = parse(plan.addRoutes),
        excludeRoutes = parse(plan.excludeRoutes),
        effectiveBypassCidrs = plan.effectiveBypassCidrs,
        droppedBypassCount = plan.droppedBypassCount.toInt()
    )
    built.validateForAndroid()
    return built
}

fun needsTunRebuild(old: VpnRoutePlan, next: VpnRoutePlan) =
    old.addRoutes != next.addRoutes || old.excludeRoutes != next.excludeRoutes

fun dnsServers(
    dnsIp: String,
    dnsEnabled: Boolean,
    exitNode: Boolean,
    hasIpv6: Boolean = false
): List<String> = when {
    dnsEnabled -> listOf(dnsIp)
    exitNode && hasIpv6 -> listOf("1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888")
    exitNode -> listOf("1.1.1.1", "8.8.8.8")
    else -> emptyList()
}

fun idleMode(interactive: Boolean, dozing: Boolean) = !interactive || dozing

fun effectivePowerIdle(deviceIdle: Boolean, vpnPaused: Boolean): Boolean = deviceIdle || vpnPaused

const val FOREGROUND_REFRESH_INTERVAL_MS = 5_000L
const val BACKGROUND_REFRESH_INTERVAL_MS = 30_000L

fun refreshIntervalMs(
    deviceIdle: Boolean,
    uiForeground: Boolean,
    vpnPaused: Boolean = false
): Long? = when {
    deviceIdle -> null
    vpnPaused && !uiForeground -> null
    uiForeground -> FOREGROUND_REFRESH_INTERVAL_MS
    else -> BACKGROUND_REFRESH_INTERVAL_MS
}

fun reconcileRetryDelayMs(attempt: Int): Long = when {
    attempt <= 1 -> 5_000L
    attempt == 2 -> 15_000L
    attempt == 3 -> 30_000L
    else -> 60_000L
}

fun resumeRetryDelayMs(attempt: Int): Long = when {
    attempt <= 1 -> 1_000L
    attempt == 2 -> 3_000L
    attempt == 3 -> 5_000L
    attempt == 4 -> 15_000L
    else -> 30_000L
}

internal class WifiCallbackDedup<K> {
    private val last = HashMap<K, String?>()

    @Synchronized
    fun shouldDispatch(key: K, ssid: String?): Boolean {
        if (ssid != null && last.containsKey(key) && last[key] == ssid) return false
        last[key] = ssid
        return true
    }

    @Synchronized
    fun clear(key: K) {
        last.remove(key)
    }
}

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

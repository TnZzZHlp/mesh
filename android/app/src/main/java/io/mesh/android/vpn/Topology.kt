package io.mesh.android.vpn

import kotlinx.serialization.json.*
import java.util.Locale

fun JsonObject.optStringOrNull(key: String) =
    (get(key) as? JsonPrimitive)?.contentOrNull?.ifBlank { null }

internal fun String?.usableIp(): String? = this?.trim()?.takeIf {
    val address = it.substringBefore('/')
    address.isNotBlank() && address != "0.0.0.0" && !(':' in address && address.all { c -> c == ':' || c == '0' })
}

private fun JsonObject.objects(key: String) = (get(key) as? JsonArray).orEmpty().filterIsInstance<JsonObject>()

internal fun JsonObject.strings(key: String) = (get(key) as? JsonArray).orEmpty().mapNotNull {
    (it as? JsonPrimitive)?.contentOrNull?.takeIf(String::isNotBlank)
}

data class TopologyRoute(
    val target: String,
    val nextHop: String?,
    val hops: List<String>,
    val costMs: Double?,
    val isDirect: Boolean,
    val mode: String = "auto",
    val available: Boolean = true
)

private fun JsonObject.measurement(key: String) =
    optStringOrNull(key)?.toDoubleOrNull()?.takeIf { it.isFinite() && it >= 0 }

private fun JsonObject.bytes(key: String) = optStringOrNull(key)?.toLongOrNull()?.coerceAtLeast(0) ?: 0L

data class PeerPath(
    val pathId: String,
    val transport: String,
    val family: String,
    val remoteAddr: String,
    val state: String,
    val rttMs: Double?,
    val jitterMs: Double?,
    val lossRate: Double?,
    val effectiveMbps: Double?,
    val queueDelayMs: Double?,
    val txBytes: Long,
    val rxBytes: Long,
    val sharePercent: Double,
    val isPrimary: Boolean
)

private fun JsonObject.peerPaths(): List<PeerPath> {
    val paths = objects("paths").filterNot { it.optStringOrNull("state") == "Down" }
    val best = paths.asSequence().filter {
        val state = it.optStringOrNull("state")
        state == "Healthy" || state == "Degraded"
    }.minByOrNull { it.measurement("rtt_ms") ?: Double.MAX_VALUE }
    val total = paths.sumOf { it.bytes("tx_bytes").toDouble() + it.bytes("rx_bytes") }
    return paths.map { path ->
        val identity = path["identity"] as? JsonObject
        val tx = path.bytes("tx_bytes")
        val rx = path.bytes("rx_bytes")
        PeerPath(
            pathId = path.optStringOrNull("path_id").orEmpty(),
            transport = when (identity?.optStringOrNull("transport")?.uppercase()) {
                "QUIC" -> "QUIC"
                "TCP" -> "TCP"
                "RELAYTCP" -> "RelayTcp"
                else -> ""
            },
            family = identity?.optStringOrNull("family")?.uppercase().orEmpty(),
            remoteAddr = identity?.optStringOrNull("remote_addr").orEmpty(),
            state = path.optStringOrNull("state").orEmpty(),
            rttMs = path.measurement("rtt_ms"),
            jitterMs = path.measurement("jitter_ms"),
            lossRate = path.measurement("loss_rate"),
            effectiveMbps = path.measurement("effective_mbps"),
            queueDelayMs = path.measurement("queue_delay_ms"),
            txBytes = tx,
            rxBytes = rx,
            sharePercent = if (total == 0.0) 0.0 else (tx.toDouble() + rx) * 100 / total,
            isPrimary = path === best
        )
    }
}

class Member(peer: JsonObject, val route: TopologyRoute?) {
    val id = peer.optStringOrNull("node_id").orEmpty()
    val name = peer.optStringOrNull("nickname") ?: id.take(10)
    val managedIps = peer.strings("managed_ips").mapNotNull { it.usableIp() }
    val ip = (peer.optStringOrNull("virtual_ip").usableIp() ?: managedIps.firstOrNull())?.substringBefore('/').orEmpty()
    val paths = peer.peerPaths()
    val primaryPath = paths.firstOrNull { it.isPrimary }
    val online = route?.available ?: (primaryPath != null)
    val bestRttMs = if (online) route?.costMs ?: primaryPath?.rttMs else null
    val txBytes = paths.sumOf { it.txBytes }
    val rxBytes = paths.sumOf { it.rxBytes }
    val isRelay = online && (route?.isDirect == false || primaryPath?.transport == "RelayTcp")
    val connection = when {
        route?.mode == "manual" && !route.available -> "手动不可达"
        !online -> "离线"
        route?.mode == "manual" -> when {
            route.isDirect -> "手动直连"
            route.hops.isEmpty() -> "手动多跳"
            else -> "手动 ${route.hops.size} 跳"
        }
        route?.isDirect == false -> if (route.hops.isEmpty()) "中转" else "中转 ${route.hops.size} 跳"
        isRelay -> "中继"
        else -> "直连"
    }

    fun matches(query: String) = name.contains(query, true) || id.contains(query, true) ||
        ip.contains(query, true) || managedIps.any { it.contains(query, true) }
}

fun JsonObject.members(): List<Member> {
    val routes = objects("topology").mapNotNull { route ->
        TopologyRoute(
            route.optStringOrNull("target") ?: return@mapNotNull null,
            route.optStringOrNull("next_hop"),
            route.strings("hops"),
            route.measurement("cost_ms"),
            route.optStringOrNull("is_direct").toBoolean(),
            route.optStringOrNull("mode") ?: "auto",
            route.optStringOrNull("available")?.toBooleanStrictOrNull() ?: true
        )
    }.associateBy { it.target }
    return objects("peers").map { Member(it, routes[it.optStringOrNull("node_id")]) }
        .sortedWith(compareByDescending<Member> { it.online }
            .thenBy { it.bestRttMs ?: Double.MAX_VALUE }
            .thenBy { it.name })
}

private val units = listOf("B", "KB", "MB", "GB", "TB", "PB", "EB")

fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "${bytes.coerceAtLeast(0)} B"
    var value = bytes.toDouble()
    var unit = 0
    while (value >= 1024 && unit < units.lastIndex) {
        value /= 1024
        unit++
    }
    return "%.1f %s".format(Locale.ROOT, value, units[unit])
}

fun formatRate(bytesPerSec: Long) = "${formatBytes(bytesPerSec)}/s"

fun formatDuration(ms: Long): String {
    val seconds = ms.coerceAtLeast(0) / 1000
    return "%02d:%02d:%02d".format(Locale.ROOT, seconds / 3600, seconds / 60 % 60, seconds % 60)
}

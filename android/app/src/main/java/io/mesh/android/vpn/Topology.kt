package io.mesh.android.vpn

import kotlinx.serialization.json.*
import java.util.Locale

fun JsonObject.optStringOrNull(key: String) =
    (get(key) as? JsonPrimitive)?.contentOrNull?.ifBlank { null }

private fun JsonObject.objects(key: String) = (get(key) as? JsonArray).orEmpty().filterIsInstance<JsonObject>()

data class TopologyRoute(
    val target: String,
    val nextHop: String?,
    val hops: List<String>,
    val costMs: Double?,
    val isDirect: Boolean
)

private fun JsonObject.millis(key: String) =
    optStringOrNull(key)?.toDoubleOrNull()?.takeIf { it.isFinite() && it >= 0 }

private fun JsonObject.bytes(key: String) = optStringOrNull(key)?.toLongOrNull()?.coerceAtLeast(0) ?: 0L

class Member(peer: JsonObject, val route: TopologyRoute?) {
    val id = peer.optStringOrNull("node_id").orEmpty()
    val name = peer.optStringOrNull("nickname") ?: id.take(10)
    val ip = peer.optStringOrNull("virtual_ip").orEmpty()
    val paths = peer.objects("paths").filter { it.optStringOrNull("state") != "Down" }
    private val usable = paths.filter { it.optStringOrNull("state") in listOf("Healthy", "Degraded") }
    val online = route != null || usable.isNotEmpty()
    val bestRttMs = route?.costMs ?: usable.mapNotNull { it.millis("rtt_ms") }.minOrNull()
    val txBytes = paths.sumOf { it.bytes("tx_bytes") }
    val rxBytes = paths.sumOf { it.bytes("rx_bytes") }
    val isRelay = route?.isDirect == false || usable.minByOrNull {
        it.millis("rtt_ms") ?: Double.MAX_VALUE
    }?.let { (it["identity"] as? JsonObject)?.optStringOrNull("transport") == "RelayTcp" } == true
    val connection = when {
        !online -> "离线"
        route?.isDirect == false -> "中转 ${route.hops.size} 跳"
        isRelay -> "中继"
        else -> "直连"
    }

    fun matches(query: String) = name.contains(query, true) || id.contains(query, true) || ip.contains(query)
}

fun JsonObject.members(): List<Member> {
    val routes = objects("topology").mapNotNull { route ->
        TopologyRoute(
            route.optStringOrNull("target") ?: return@mapNotNull null,
            route.optStringOrNull("next_hop"),
            (route["hops"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull },
            route.millis("cost_ms"),
            route.optStringOrNull("is_direct").toBoolean()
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

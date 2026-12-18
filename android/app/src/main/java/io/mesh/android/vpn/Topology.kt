package io.mesh.android.vpn

import kotlinx.serialization.json.*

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

class Member(peer: JsonObject, val route: TopologyRoute?) {
    val id = peer.optStringOrNull("node_id").orEmpty()
    val name = peer.optStringOrNull("nickname") ?: id.take(10)
    val ip = peer.optStringOrNull("virtual_ip").orEmpty()
    val paths = peer.objects("paths").filter { it.optStringOrNull("state") != "Down" }
    val online = route != null || paths.any { it.optStringOrNull("state") in listOf("Healthy", "Degraded") }
    val connection = when {
        !online -> "离线"
        route == null || route.isDirect -> "直连"
        else -> "中转 ${route.hops.size} 跳"
    }

    fun matches(query: String) = name.contains(query, true) || id.contains(query, true) || ip.contains(query)
}

fun JsonObject.members(): List<Member> {
    val routes = objects("topology").mapNotNull { route ->
        TopologyRoute(
            route.optStringOrNull("target") ?: return@mapNotNull null,
            route.optStringOrNull("next_hop"),
            (route["hops"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull },
            route.optStringOrNull("cost_ms")?.toDoubleOrNull(),
            route.optStringOrNull("is_direct").toBoolean()
        )
    }.associateBy { it.target }
    return objects("peers").map { Member(it, routes[it.optStringOrNull("node_id")]) }
        .sortedByDescending { it.online }
}

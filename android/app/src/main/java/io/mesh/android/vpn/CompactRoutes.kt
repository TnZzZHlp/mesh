package io.mesh.android.vpn

// Android ConnectivityService dispatches LinkProperties via oneway Binder (508 KB cap).
// Each RouteInfo takes ~142 bytes in a Parcel, so keeping total VPN routes <= 2400
// keeps LinkProperties around ~340 KB with comfortable headroom against TransactionTooLargeException.
internal const val MAX_ANDROID_VPN_ROUTES = 2400

private fun parseIpv4OrNull(address: String): Int? {
    if (':' in address) return null
    val parts = address.split('.')
    if (parts.size != 4) return null
    var acc = 0
    for (p in parts) {
        val v = p.toIntOrNull() ?: return null
        if (v !in 0..255) return null
        acc = (acc shl 8) or v
    }
    return acc
}

internal fun intersectsLoopback(route: Route): Boolean {
    if (':' in route.address) {
        if (route.prefix == 0) return false // ::/0 is the legal VPN default route
        if (route.prefix !in 1..128) return true
        val bytes = runCatching { java.net.InetAddress.getByName(route.address).address }.getOrNull() ?: return false
        if (bytes.size != 16) return false
        val fullBytes = route.prefix / 8
        val remBits = route.prefix % 8
        for (i in 0 until fullBytes) {
            val expected: Byte = if (i == 15) 1 else 0
            if (bytes[i] != expected) return false
        }
        if (remBits > 0) {
            val mask = (0xff shl (8 - remBits)) and 0xff
            val expected = if (fullBytes == 15) 1 else 0
            if ((bytes[fullBytes].toInt() and mask) != (expected and mask)) return false
        }
        return true
    }
    val ip = parseIpv4OrNull(route.address) ?: return false
    if (route.prefix == 0) return false // 0.0.0.0/0 is the legal VPN default route
    if (route.prefix !in 1..32) return true
    return if (route.prefix <= 8) {
        val shift = 32 - route.prefix
        (ip ushr shift) == ((127 shl 24) ushr shift)
    } else {
        (ip ushr 24) == 127
    }
}

internal fun VpnRoutePlan.validateForAndroid(maxRoutes: Int = MAX_ANDROID_VPN_ROUTES) {
    val total = addRoutes.size + excludeRoutes.size
    require(total <= maxRoutes) {
        "VPN 路由数量（$total）超出 Android 安全上限（$maxRoutes），请精简直连或子网规则"
    }
    require(addRoutes.none(::intersectsLoopback) && excludeRoutes.none(::intersectsLoopback)) {
        "VPN 路由不能包含或覆盖回环网段 127.0.0.0/8 或 ::1/128"
    }
}

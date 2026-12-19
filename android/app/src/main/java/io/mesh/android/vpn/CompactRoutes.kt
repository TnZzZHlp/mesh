package io.mesh.android.vpn

// Minimum longest-prefix table for disjoint exclusions under a fixed VPN /0.
// State 0 inherits VPN, state 1 inherits bypass. A broader exclusion is legal
// only if every hole is restored with a more specific VPN route.
private class Branch {
    val child = arrayOfNulls<Branch>(2)
    var excluded = false
    val cost = IntArray(2)
    val flip = BooleanArray(2)
    fun solve() {
        child.forEach { it?.solve() }
        for (i in 0..1) cost[i] = if (excluded) 1-i else child.sumOf { it?.cost?.get(i) ?: i }
        for (i in 0..1) if (cost[i] > 1 + cost[1-i]) {
            cost[i] = 1 + cost[1-i]
            flip[i] = true
        }
    }
}
internal fun VpnRoutePlan.compact(): VpnRoutePlan {
    if (excludeRoutes.isEmpty() || addRoutes != setOf(Route("0.0.0.0",0))) return this
    val root = Branch()
    for (r in excludeRoutes) {
        if (r.prefix !in 1..32 || ':' in r.address) return this
        val ip = r.address.split('.').fold(0) { a,b -> (a shl 8) or b.toInt() }
        var n = root
        for (bit in 31 downTo 32-r.prefix) {
            val k = (ip ushr bit) and 1
            n = n.child[k] ?: Branch().also { n.child[k] = it }
        }
        n.excluded = true
    }
    root.solve()
    val out = arrayOf(addRoutes.toMutableSet(), linkedSetOf<Route>())
    fun emit(n: Branch?, ip: Int, depth: Int, inherited: Int) {
        val state = when {
            n == null -> 0
            n.excluded -> 1
            depth > 0 && n.flip[inherited] -> 1-inherited
            else -> inherited
        }
        if (state != inherited) out[state].add(Route(listOf(24,16,8,0).joinToString(".") { ((ip ushr it) and 255).toString() },depth))
        if (n == null || n.excluded) return
        emit(n.child[0],ip,depth+1,state)
        emit(n.child[1],ip or (1 shl (31-depth)),depth+1,state)
    }
    emit(root,0,0,0)
    // Android rejects loopback prefixes, including newly generated exceptions.
    if (out.any { routes -> routes.any { it.address.startsWith("127.") } }) return this
    return VpnRoutePlan(out[0],out[1])
}

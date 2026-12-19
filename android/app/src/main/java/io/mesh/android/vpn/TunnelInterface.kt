package io.mesh.android.vpn

import android.net.VpnService
import io.mesh.android.storage.Profile
import uniffi.mesh_android_ffi.TunnelConfig

internal fun VpnService.establishFd(profile: Profile, config: TunnelConfig, subnets: List<String>, bypass: List<String>): Int {
    val builder = Builder()
        .setSession(profile.name)
        .setMtu(config.mtu.toInt())
    val configuredIps = config.managedIps.filter { it.contains('/') }
    if (configuredIps.isNotEmpty()) {
        for (entry in configuredIps) {
            val (address, prefix) = entry.split('/', limit = 2)
            builder.addAddress(address, prefix.toInt())
        }
    } else if (config.virtualIp.isNotBlank() && config.virtualIp != "0.0.0.0") {
        builder.addAddress(config.virtualIp, config.prefixLen.toInt())
    }
    val exitActive = !profile.exitNodeId.isNullOrBlank()
    val dns = config.dnsIp.takeIf { profile.dnsEnabled }
    dnsServers(config.dnsIp, profile.dnsEnabled, exitActive).forEach { builder.addDnsServer(it) }
    val allSubnets = (subnets + config.overlayCidrs).distinct()
    val plan = buildRoutePlan(config.overlayCidr, allSubnets, dns, exitActive, bypass).compact()
    plan.addRoutes.forEach { builder.addRoute(it.address, it.prefix) }
    if (android.os.Build.VERSION.SDK_INT >= 33) {
        plan.excludeRoutes.forEach {
            builder.excludeRoute(android.net.IpPrefix(java.net.InetAddress.getByName(it.address), it.prefix))
        }
    }
    when (val rules = appRules(profile.splitTunnelMode, profile.splitTunnelPackages, packageName)) {
        is AppRules.Allowed -> rules.packages.forEach { builder.addAllowedApplication(it) }
        is AppRules.Disallowed -> rules.packages.forEach { builder.addDisallowedApplication(it) }
    }
    return checkNotNull(builder.establish()) { "VPN permission unavailable" }.detachFd()
}

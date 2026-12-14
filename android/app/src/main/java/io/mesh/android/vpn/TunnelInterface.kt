package io.mesh.android.vpn

import android.net.VpnService
import io.mesh.android.storage.Profile
import uniffi.mesh_android_ffi.TunnelConfig

internal fun VpnService.establishFd(profile: Profile, config: TunnelConfig, subnets: List<String>): Int {
    val builder = Builder()
        .setSession(profile.name)
        .addAddress(config.virtualIp, config.prefixLen.toInt())
        .setMtu(config.mtu.toInt())
    val exitActive = !profile.exitNodeId.isNullOrBlank()
    val dns = config.dnsIp.takeIf { profile.dnsEnabled }
    dnsServers(config.dnsIp, profile.dnsEnabled, exitActive).forEach { builder.addDnsServer(it) }
    routes(config.overlayCidr, subnets, dns, exitActive).forEach { builder.addRoute(it.address, it.prefix) }
    when (val rules = appRules(profile.splitTunnelMode, profile.splitTunnelPackages, packageName)) {
        is AppRules.Allowed -> rules.packages.forEach { builder.addAllowedApplication(it) }
        is AppRules.Disallowed -> rules.packages.forEach { builder.addDisallowedApplication(it) }
    }
    return checkNotNull(builder.establish()) { "VPN permission unavailable" }.detachFd()
}

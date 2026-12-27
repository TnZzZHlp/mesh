package io.mesh.android.vpn

import android.net.VpnService
import io.mesh.android.storage.Profile
import uniffi.mesh_android_ffi.TunnelConfig

internal class VpnEstablishUnavailableException(message: String, cause: Throwable? = null) :
    IllegalStateException(message, cause)

internal class VpnPermissionRevokedException(message: String, cause: Throwable? = null) :
    IllegalStateException(message, cause)

internal fun VpnService.establishFd(
    profile: Profile,
    config: TunnelConfig,
    plan: VpnRoutePlan
): Int {
    plan.validateForAndroid()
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
    val hasIpv6 = configuredIps.any { ':' in it } && config.mtu.toInt() >= 1280
    dnsServers(config.dnsIp, profile.dnsEnabled, exitActive, hasIpv6).forEach { builder.addDnsServer(it) }
    android.util.Log.i(
        "MeshVpnService",
        "VPN routes: add=${plan.addRoutes.size}, exclude=${plan.excludeRoutes.size}, " +
            "effectiveBypass=${plan.effectiveBypassCidrs.size}, droppedBypass=${plan.droppedBypassCount}"
    )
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
    val iface = try {
        builder.establish()
    } catch (err: IllegalStateException) {
        if (VpnService.prepare(this) != null) {
            throw VpnPermissionRevokedException("VPN 权限已被其他应用接管，请重新连接并授权", err)
        }
        throw VpnEstablishUnavailableException("VPN establish failed transiently: ${err.message}", err)
    } catch (err: SecurityException) {
        if (VpnService.prepare(this) != null) {
            throw VpnPermissionRevokedException("VPN 权限已被其他应用接管，请重新连接并授权", err)
        }
        throw VpnEstablishUnavailableException("VPN establish security error: ${err.message}", err)
    }
    if (iface == null) {
        if (VpnService.prepare(this) != null) {
            throw VpnPermissionRevokedException("VPN 权限已被其他应用接管，请重新连接并授权")
        }
        throw VpnEstablishUnavailableException("VPN permission temporarily unavailable")
    }
    return iface.detachFd()
}

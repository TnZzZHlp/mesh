package io.mesh.android.vpn

import kotlinx.serialization.json.*

internal fun TunnelState.diagnosticReport(version: String, api: Int, abi: String) = buildJsonObject {
    put("version", version)
    put("android_api", api)
    put("abi", abi)
    put("status", status.name)
    put("vpn_paused", vpnPaused)
    put("route_count", subnets.size)
    put("dropped_bypass_count", droppedBypassCount)
    putJsonObject("snapshot") {
        for (key in listOf("revision", "mtu", "exit_bypass_count")) {
            snapshot?.optStringOrNull(key)?.toLongOrNull()?.let { put(key, it) }
        }
        for (key in listOf("policy_expired", "tun_attached")) {
            snapshot?.optStringOrNull(key)?.toBooleanStrictOrNull()?.let { put(key, it) }
        }
        when (exitStatus) {
            "disabled", "policy_expired", "not_member", "active", "unreachable" -> put("exit_status", exitStatus)
        }
        putJsonArray("peers") {
            members.forEach { peer ->
                addJsonObject {
                    put("online", peer.online)
                    put("relay", peer.isRelay)
                    put("best_rtt_ms", peer.bestRttMs?.takeIf { it.isFinite() })
                    putJsonArray("paths") {
                        peer.paths.forEach { path ->
                            addJsonObject {
                                put("transport", when (path.transport) {
                                    "QUIC" -> "Quic"
                                    "TCP" -> "Tcp"
                                    "RelayTcp" -> "RelayTcp"
                                    else -> null
                                })
                                when (path.state) {
                                    "Probing", "Healthy", "Degraded", "Down" -> put("state", path.state)
                                }
                                if (path.family == "V4" || path.family == "V6") put("family", path.family)
                                put("rtt_ms", path.rttMs)
                                put("jitter_ms", path.jitterMs)
                                put("loss_rate", path.lossRate)
                                put("effective_mbps", path.effectiveMbps)
                                put("queue_delay_ms", path.queueDelayMs)
                                put("tx_bytes", path.txBytes)
                                put("rx_bytes", path.rxBytes)
                            }
                        }
                    }
                }
            }
        }
    }
}.toString()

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
        for (key in listOf("revision", "mtu", "policy_expired", "tun_attached", "exit_status", "exit_bypass_count")) {
            snapshot?.get(key)?.let { put(key, it) }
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
                                put("transport", (path["identity"] as? JsonObject)?.optStringOrNull("transport"))
                                for (key in listOf("state", "rtt_ms", "jitter_ms", "loss_rate", "tx_bytes", "rx_bytes")) {
                                    path[key]?.let { put(key, it) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}.toString()

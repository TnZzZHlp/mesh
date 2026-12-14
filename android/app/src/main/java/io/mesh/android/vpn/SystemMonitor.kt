package io.mesh.android.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import uniffi.mesh_android_ffi.MeshAndroidHandle

internal class SystemMonitor(
    private val context: Context,
    private val handle: MeshAndroidHandle,
    private val enqueue: (() -> Unit) -> Unit
) : AutoCloseable {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)!!
    private val power = context.getSystemService(PowerManager::class.java)!!
    private var listening = false
    private var registered = false

    private val handler = Handler(Looper.getMainLooper())
    private var lastNetwork: Pair<Network?, List<String>>? = null
    private val refresh = Runnable { enqueue { if (listening) updateNetwork() } }

    private fun scheduleRefresh() {
        if (!listening) return
        handler.removeCallbacks(refresh)
        handler.postDelayed(refresh, 350L)
    }

    private fun updateNetwork() {
        val network = connectivity.activeNetwork
        val properties = network?.let(connectivity::getLinkProperties)
        val ips = linkIps(properties?.linkAddresses.orEmpty().map { it.address }).distinct().sorted()
        val current = network to ips
        if (current == lastNetwork) return
        handle.updateLinkAddresses(ips)
        if (lastNetwork != null) handle.notifyNetworkChange()
        lastNetwork = current
    }

    var idle = false
        private set

    private fun updatePower() {
        idle = idleMode(power.isInteractive, power.isDeviceIdleMode)
        handle.setPowerMode(idle)
    }

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = enqueue(::scheduleRefresh)
        override fun onLost(network: Network) = enqueue(::scheduleRefresh)
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = enqueue(::scheduleRefresh)
    }

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = enqueue(::updatePower)
    }

    fun start() {
        connectivity.registerDefaultNetworkCallback(callback)
        listening = true
        context.registerReceiver(receiver, IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        })
        registered = true
        updateNetwork()
        updatePower()
    }

    override fun close() {
        handler.removeCallbacks(refresh)
        try {
            if (listening) connectivity.unregisterNetworkCallback(callback)
        } finally {
            listening = false
            if (registered) context.unregisterReceiver(receiver)
        }
    }
}

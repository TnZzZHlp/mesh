package io.mesh.android.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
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

    private fun updateNetwork() {
        val properties = connectivity.activeNetwork?.let(connectivity::getLinkProperties)
        handle.updateLinkAddresses(linkIps(properties?.linkAddresses.orEmpty().map { it.address }))
        handle.notifyNetworkChange()
    }

    var idle = false
        private set

    private fun updatePower() {
        idle = idleMode(power.isInteractive, power.isDeviceIdleMode)
        handle.setPowerMode(idle)
    }

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = enqueue(::updateNetwork)
        override fun onLost(network: Network) = enqueue(::updateNetwork)
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = enqueue(::updateNetwork)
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
        try {
            if (listening) connectivity.unregisterNetworkCallback(callback)
        } finally {
            if (registered) context.unregisterReceiver(receiver)
        }
    }
}

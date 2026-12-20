package io.mesh.android.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import uniffi.mesh_android_ffi.MeshAndroidHandle

internal class SystemMonitor(
    private val context: Context,
    private val handle: MeshAndroidHandle,
    private val enqueue: (() -> Unit) -> Unit,
    private val onSsidChanged: (String?) -> Unit = {},
    private val onPowerModeChanged: (Boolean) -> Unit = {}
) : AutoCloseable {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)!!
    private val power = context.getSystemService(PowerManager::class.java)!!
    private var listening = false
    private var wifiListening = false
    private var registered = false

    private val handler = Handler(Looper.getMainLooper())
    private var lastNetwork: Pair<Network?, List<String>>? = null
    private var defaultNetwork: Network? = null
    private var defaultIsWifi = false
    private val wifiSsids = LinkedHashMap<Network, String?>()
    private val wifiDedup = WifiCallbackDedup<Network>()
    private val defaultCallbackLock = Any()
    private var lastDefaultTransport: Pair<Network, Int>? = null
    private var lastReportedSsid: String? = null
    private var ssidInitialized = false
    private var powerInitialized = false
    private val refresh = Runnable { enqueue { if (listening) updateNetwork() } }

    private fun transportMask(caps: NetworkCapabilities): Int {
        var mask = 0
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) mask = mask or 1
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) mask = mask or 2
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) mask = mask or 4
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) mask = mask or 8
        return mask
    }

    private fun scheduleRefresh() {
        if (!listening) return
        handler.removeCallbacks(refresh)
        handler.postDelayed(refresh, 350L)
    }

    private fun updateNetwork() {
        val network = connectivity.activeNetwork
        defaultNetwork = network
        val caps = network?.let(connectivity::getNetworkCapabilities)
        defaultIsWifi = when {
            caps == null -> false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> true
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ->
                wifiSsids.isNotEmpty() || readCurrentWifiSsid(context) != null
            else -> false
        }
        val properties = network?.let(connectivity::getLinkProperties)
        val ips = linkIps(properties?.linkAddresses.orEmpty().map { it.address }).distinct().sorted()
        val current = network to ips
        if (current != lastNetwork) {
            handle.updateLinkAddresses(ips)
            if (lastNetwork != null) handle.notifyNetworkChange()
            lastNetwork = current
        }
        evaluateSsid()
    }

    private fun evaluateSsid() {
        val effective = if (!defaultIsWifi) {
            null
        } else {
            wifiSsids[defaultNetwork]
                ?: wifiSsids.values.firstOrNull { it != null }
                ?: readCurrentWifiSsid(context)
        }
        if (!ssidInitialized || effective != lastReportedSsid) {
            ssidInitialized = true
            lastReportedSsid = effective
            onSsidChanged(effective)
        }
    }

    var idle = false
        private set

    private fun updatePower() {
        val next = idleMode(power.isInteractive, power.isDeviceIdleMode)
        if (!powerInitialized || next != idle) {
            powerInitialized = true
            idle = next
            onPowerModeChanged(next)
        }
    }

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            synchronized(defaultCallbackLock) { lastDefaultTransport = null }
            enqueue(::scheduleRefresh)
        }

        override fun onLost(network: Network) {
            synchronized(defaultCallbackLock) { lastDefaultTransport = null }
            enqueue(::scheduleRefresh)
        }

        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) =
            enqueue(::scheduleRefresh)

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            val current = network to transportMask(networkCapabilities)
            synchronized(defaultCallbackLock) {
                if (lastDefaultTransport == current) return
                lastDefaultTransport = current
            }
            enqueue(::scheduleRefresh)
        }
    }

    private fun handleWifiSsid(network: Network, callbackSsid: String?) {
        if (!wifiListening) return
        val resolved = callbackSsid ?: readCurrentWifiSsid(context)
        if (wifiSsids.containsKey(network) && wifiSsids[network] == resolved) return
        wifiSsids[network] = resolved
        evaluateSsid()
    }

    private fun handleWifiLost(network: Network) {
        if (!wifiListening) return
        wifiSsids.remove(network)
        evaluateSsid()
    }

    private fun onWifiCapsCallback(network: Network, caps: NetworkCapabilities) {
        val ssid = if (Build.VERSION.SDK_INT >= 29) {
            normalizeWifiSsid((caps.transportInfo as? WifiInfo)?.ssid)
        } else {
            null
        }
        if (!wifiDedup.shouldDispatch(network, ssid)) return
        enqueue { handleWifiSsid(network, ssid) }
    }

    private val wifiCallback: ConnectivityManager.NetworkCallback =
        if (Build.VERSION.SDK_INT >= 31) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                    onWifiCapsCallback(network, caps)

                override fun onLost(network: Network) {
                    wifiDedup.clear(network)
                    enqueue { handleWifiLost(network) }
                }
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                    onWifiCapsCallback(network, caps)

                override fun onLost(network: Network) {
                    wifiDedup.clear(network)
                    enqueue { handleWifiLost(network) }
                }
            }
        }

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = enqueue(::updatePower)
    }

    fun start() {
        connectivity.registerDefaultNetworkCallback(callback)
        listening = true
        val wifiRequest = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .build()
        runCatching {
            connectivity.registerNetworkCallback(wifiRequest, wifiCallback)
            wifiListening = true
        }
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
            try {
                if (wifiListening) connectivity.unregisterNetworkCallback(wifiCallback)
            } finally {
                wifiListening = false
                if (registered) context.unregisterReceiver(receiver)
            }
        }
    }
}

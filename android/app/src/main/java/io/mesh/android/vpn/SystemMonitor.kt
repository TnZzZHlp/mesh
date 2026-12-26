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
    private val forcedSsidRecheck = Runnable { enqueue { if (listening) updateNetwork(forceFreshSsid = true) } }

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

    private fun updateNetwork(forceFreshSsid: Boolean = false) {
        val network = connectivity.activeNetwork
        defaultNetwork = network
        val caps = network?.let(connectivity::getNetworkCapabilities)
        // Only treat default network as Wi-Fi when the active network itself carries TRANSPORT_WIFI
        // (including WIFI|VPN). Never fall back to unrelated cached Wi-Fi networks.
        defaultIsWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val properties = network?.let(connectivity::getLinkProperties)
        val ips = linkIps(properties?.linkAddresses.orEmpty().map { it.address }).distinct().sorted()
        val current = network to ips
        if (current != lastNetwork) {
            handle.updateLinkAddresses(ips)
            if (lastNetwork != null) handle.notifyNetworkChange()
            lastNetwork = current
        }
        evaluateSsid(forceFreshSsid)
    }

    fun recheckNetwork() {
        if (!listening) return
        handler.removeCallbacks(refresh)
        updateNetwork(forceFreshSsid = true)
    }

    private fun evaluateSsid(forceFreshSsid: Boolean = false) {
        val effective = if (!defaultIsWifi) {
            null
        } else if (forceFreshSsid) {
            val fresh = readCurrentWifiSsid(context)
            defaultNetwork?.let { wifiSsids[it] = fresh }
            fresh
        } else {
            wifiSsids[defaultNetwork] ?: readCurrentWifiSsid(context)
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

    private fun scheduleForcedSsidRecheck() {
        if (!listening) return
        handler.removeCallbacks(forcedSsidRecheck)
        handler.postDelayed(forcedSsidRecheck, 350L)
    }

    private fun handleWifiSsid(network: Network, callbackSsid: String?) {
        if (!wifiListening) return
        // Never pollute a non-default Network entry with the global default network's SSID.
        val resolved = callbackSsid ?: if (network == defaultNetwork) readCurrentWifiSsid(context) else null
        if (wifiSsids.containsKey(network) && wifiSsids[network] == resolved) {
            // On WIFI|VPN, repeated null callbacks on the underlying Wi-Fi Network must still
            // trigger a debounced fresh SSID recheck rather than being dropped by cache equality.
            if (network != defaultNetwork && defaultIsWifi && callbackSsid == null) {
                scheduleForcedSsidRecheck()
            }
            return
        }
        wifiSsids[network] = resolved
        if (network == defaultNetwork) {
            evaluateSsid()
        } else if (defaultIsWifi) {
            // When the active network is WIFI|VPN, the underlying Wi-Fi Network differs from
            // defaultNetwork; trigger a debounced fresh SSID recheck without polluting caches.
            scheduleForcedSsidRecheck()
        }
    }

    private fun handleWifiLost(network: Network) {
        if (!wifiListening) return
        wifiSsids.remove(network)
        if (listening) {
            handler.removeCallbacks(refresh)
            updateNetwork()
        } else {
            evaluateSsid()
        }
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
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            context.registerReceiver(receiver, filter)
        }
        registered = true
        updateNetwork()
        updatePower()
    }

    override fun close() {
        handler.removeCallbacks(refresh)
        handler.removeCallbacks(forcedSsidRecheck)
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

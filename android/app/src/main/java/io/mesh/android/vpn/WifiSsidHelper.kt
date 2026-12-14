package io.mesh.android.vpn

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings

data class WifiSsidReadiness(
    val hasFineLocation: Boolean,
    val hasBackgroundLocation: Boolean,
    val locationServiceEnabled: Boolean
) {
    val canReadInForeground: Boolean get() = hasFineLocation && locationServiceEnabled
    val canReadInBackground: Boolean get() = hasFineLocation && hasBackgroundLocation && locationServiceEnabled
}

fun checkWifiSsidReadiness(context: Context): WifiSsidReadiness {
    val fine = context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) ==
        PackageManager.PERMISSION_GRANTED
    val background = if (Build.VERSION.SDK_INT >= 29) {
        context.checkSelfPermission(Manifest.permission.ACCESS_BACKGROUND_LOCATION) ==
            PackageManager.PERMISSION_GRANTED
    } else {
        true
    }
    val locationEnabled = isLocationServiceEnabled(context)
    return WifiSsidReadiness(fine, background, locationEnabled)
}

fun isLocationServiceEnabled(context: Context): Boolean {
    val lm = context.getSystemService(LocationManager::class.java)
    if (Build.VERSION.SDK_INT >= 28 && lm != null) {
        return lm.isLocationEnabled
    }
    @Suppress("DEPRECATION")
    val mode = Settings.Secure.getInt(
        context.contentResolver,
        Settings.Secure.LOCATION_MODE,
        Settings.Secure.LOCATION_MODE_OFF
    )
    return mode != Settings.Secure.LOCATION_MODE_OFF
}

fun readCurrentWifiSsid(context: Context): String? {
    val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
    val active = cm.activeNetwork
    val activeCaps = active?.let(cm::getNetworkCapabilities)
    val onWifi = activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
    val onVpn = activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    if (!onWifi && !onVpn) return null

    if (Build.VERSION.SDK_INT >= 29 && onWifi) {
        val info = activeCaps?.transportInfo as? WifiInfo
        normalizeWifiSsid(info?.ssid)?.let { return it }
    }
    if (onVpn) {
        // When VPN is active, verify there is a connected Wi-Fi network
        @Suppress("DEPRECATION")
        val hasWifi = cm.allNetworks.any { net ->
            val caps = cm.getNetworkCapabilities(net)
            caps != null &&
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        }
        if (!hasWifi) return null
    }
    @Suppress("DEPRECATION")
    val wifiManager = context.applicationContext.getSystemService(WifiManager::class.java) ?: return null
    @Suppress("DEPRECATION")
    return normalizeWifiSsid(wifiManager.connectionInfo?.ssid)
}

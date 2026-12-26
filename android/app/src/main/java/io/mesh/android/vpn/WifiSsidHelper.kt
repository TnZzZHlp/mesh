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
    val activeCaps = active?.let(cm::getNetworkCapabilities) ?: return null
    // Android merges the underlying transport into VPN NetworkCapabilities (e.g. WIFI|VPN vs CELLULAR|VPN).
    // Only treat the active network as Wi-Fi when TRANSPORT_WIFI is actually present on it.
    if (!activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return null

    if (Build.VERSION.SDK_INT >= 29) {
        val info = activeCaps.transportInfo as? WifiInfo
        normalizeWifiSsid(info?.ssid)?.let { return it }
    }
    @Suppress("DEPRECATION")
    val wifiManager = context.applicationContext.getSystemService(WifiManager::class.java) ?: return null
    @Suppress("DEPRECATION")
    return normalizeWifiSsid(wifiManager.connectionInfo?.ssid)
}

package io.mesh.android.ui

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings as SystemSettings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.RequestMultiplePermissions
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import io.mesh.android.ui.theme.MeshStatus
import io.mesh.android.vpn.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

@Composable
internal fun TrustedWifiSettings(vm: MeshViewModel) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var readiness by remember { mutableStateOf(checkWifiSsidReadiness(context)) }
    var pendingAddCurrent by remember { mutableStateOf(false) }

    var currentSsid by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(lifecycleOwner) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                val (nextReadiness, nextSsid) = withContext(Dispatchers.IO) {
                    val r = checkWifiSsidReadiness(context)
                    r to if (r.canReadInForeground) readCurrentWifiSsid(context) else null
                }
                readiness = nextReadiness
                currentSsid = nextSsid
                delay(2000)
            }
        }
    }

    val fineLauncher = rememberLauncherForActivityResult(RequestMultiplePermissions()) { permissions ->
        val granted = permissions[Manifest.permission.ACCESS_FINE_LOCATION] == true
        readiness = checkWifiSsidReadiness(context)
        if (granted && pendingAddCurrent) {
            pendingAddCurrent = false
            val current = readCurrentWifiSsid(context)
            if (current != null) vm.addTrustedSsid(current)
            else vm.message = if (!readiness.locationServiceEnabled) "请先开启系统位置信息开关" else "当前未连接到 Wi-Fi"
        } else {
            pendingAddCurrent = false
            if (!granted) vm.message = "未授予精确定位权限，无法读取 Wi-Fi 名称"
        }
    }

    val bgLauncher = rememberLauncherForActivityResult(RequestPermission()) {
        readiness = checkWifiSsidReadiness(context)
    }

    val ssids = vm.trustedSsids

    fun requestLocation() {
        fineLauncher.launch(arrayOf(Manifest.permission.ACCESS_COARSE_LOCATION, Manifest.permission.ACCESS_FINE_LOCATION))
    }
    Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("受信任 Wi-Fi 自动暂停", style = MaterialTheme.typography.bodyLarge)
        StatusBadge(when {
            !readiness.hasFineLocation -> "未授权精确定位"
            !readiness.locationServiceEnabled -> "位置信息已关闭"
            currentSsid == null -> "未获取到 Wi-Fi 名称"
            currentSsid in ssids -> "$currentSsid · 已信任"
            else -> "$currentSsid · 未信任"
        }, when {
            !readiness.canReadInForeground -> Tone.Warning
            currentSsid in ssids -> Tone.Connected
            else -> Tone.Neutral
        })
        Text("连接受信任 Wi-Fi 时暂停 VPN 并保留后台 Mesh 连接，离开后自动恢复。",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (ssids.isNotEmpty() && !readiness.canReadInBackground) {
            Surface(
                color = MeshStatus.warningContainer,
                contentColor = MeshStatus.onWarningContainer,
                shape = MaterialTheme.shapes.small
            ) {
                Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        when {
                            !readiness.hasFineLocation -> "缺少「精确定位」权限，无法读取 Wi-Fi 名称（当前默认保持 VPN 开启）。"
                            !readiness.hasBackgroundLocation -> "缺少「始终允许」位置权限，后台或锁屏时可能无法检测 Wi-Fi 切换。"
                            else -> "系统「位置信息」总开关已关闭，Android 无法读取 Wi-Fi 名称。"
                        },
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        when {
                            !readiness.hasFineLocation -> FilledTonalButton(onClick = {
                                requestLocation()
                            }) { Text("授予精确定位") }
                            !readiness.hasBackgroundLocation -> FilledTonalButton(onClick = {
                                if (Build.VERSION.SDK_INT >= 30) {
                                    runCatching {
                                        context.startActivity(Intent(
                                            SystemSettings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                            Uri.fromParts("package", context.packageName, null)
                                        ))
                                    }.onFailure { vm.error = "请在系统设置 → 应用权限中将位置改为「始终允许」" }
                                } else if (Build.VERSION.SDK_INT == 29) {
                                    bgLauncher.launch(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
                                }
                            }) { Text("授予后台定位") }
                            else -> FilledTonalButton(onClick = {
                                runCatching { context.startActivity(Intent(SystemSettings.ACTION_LOCATION_SOURCE_SETTINGS)) }
                                    .onFailure { vm.error = "请在系统设置中手动开启位置信息" }
                            }) { Text("开启位置信息") }
                        }
                    }
                }
            }
        }
        EntryEditor("Wi-Fi 名称 (SSID)", ssids, "区分大小写，最多 $MAX_TRUSTED_SSIDS 个", technical = false,
            validate = {
                when {
                    it.equals("<unknown ssid>", true) -> "无效的 Wi-Fi 名称"
                    it in ssids -> "此 Wi-Fi 已添加"
                    ssids.size >= MAX_TRUSTED_SSIDS -> "最多 $MAX_TRUSTED_SSIDS 个"
                    else -> null
                }
            }, remove = vm::removeTrustedSsid) { ssid, added -> vm.addTrustedSsid(ssid, added) }
        OutlinedButton(
            onClick = {
                readiness = checkWifiSsidReadiness(context)
                when {
                    !readiness.hasFineLocation -> {
                        pendingAddCurrent = true
                        requestLocation()
                    }
                    !readiness.locationServiceEnabled -> {
                        vm.message = "请先开启系统位置信息开关"
                        runCatching { context.startActivity(Intent(SystemSettings.ACTION_LOCATION_SOURCE_SETTINGS)) }
                    }
                    else -> {
                        val current = readCurrentWifiSsid(context)
                        if (current != null) vm.addTrustedSsid(current)
                        else vm.message = "当前未连接到 Wi-Fi 或无法读取 SSID"
                    }
                }
            },
            enabled = currentSsid !in ssids && ssids.size < MAX_TRUSTED_SSIDS,
            modifier = Modifier.fillMaxWidth()
        ) {
            Icon(Icons.Default.Wifi, null)
            Spacer(Modifier.width(8.dp))
            Text(if (currentSsid in ssids) "当前 Wi-Fi 已受信任" else "添加当前 Wi-Fi")
        }
    }
}

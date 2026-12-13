package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import android.Manifest
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.platform.LocalContext

@Composable
fun Onboarding(vm: MeshViewModel) {
    var name by rememberSaveable { mutableStateOf("") }
    var nickname by rememberSaveable { mutableStateOf("") }
    var input by rememberSaveable { mutableStateOf("") }
    var address by rememberSaveable { mutableStateOf("") }
    var scanning by rememberSaveable { mutableStateOf(false) }
    var denied by rememberSaveable { mutableStateOf(false) }
    val context = LocalContext.current
    val permission = rememberLauncherForActivityResult(RequestPermission()) {
        scanning = it
        denied = !it
    }
    val document = rememberLauncherForActivityResult(OpenDocument()) { it?.let(vm::import) }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Action("扫描二维码") { permission.launch(Manifest.permission.CAMERA) }
        Action("导入离线清单") {
            runCatching { document.launch(arrayOf("*/*")) }.onFailure { vm.error = "系统文件选择器不可用" }
        }
    }
    if (denied) {
        Text("未授权相机，可手动输入或导入清单。")
        Action("应用权限设置") {
            runCatching { context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:${context.packageName}"))) }.onFailure { vm.error = "请手动打开应用权限设置" }
        }
    }
    if (scanning) Scanner(
        close = { scanning = false },
        failure = { scanning = false; vm.error = "无法打开相机，请手动输入" },
        result = { raw ->
            scanning = false
            runCatching { parseInvite(raw) }
                .onSuccess {
                    input = it.id
                    address = it.bootstrap.orEmpty()
                    vm.manifest = null
                }.onFailure { vm.error = "无效的入网二维码：${it.message}" }
        }
    )
    Panel {
        Field("NetworkId 或 mesh://join URI", input) { input = it }
        if (vm.manifest == null) {
            Field("Bootstrap · 可选 IP:端口", address) { address = it }
        } else {
            Text("清单已载入。请输入可信来源的 NetworkId，提交时验证签名。")
            Action("移除清单") { vm.manifest = null }
        }
        Field("设备昵称", nickname) { nickname = it }
        Field("Profile 名称", name) { name = it }
    }
    Action("提交入网申请", true, modifier = Modifier.fillMaxWidth()) {
        vm.join(name, nickname, input, if (vm.manifest == null) address else "")
    }
}

package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.mesh.android.ui.theme.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.ImeAction
import android.Manifest
import android.os.Build
import android.content.ClipboardManager
import android.content.Intent
import androidx.core.net.toUri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.platform.LocalContext

@Composable
fun Onboarding(vm: MeshViewModel) {
    var name by rememberSaveable { mutableStateOf("") }
    var nickname by rememberSaveable { mutableStateOf(Build.MODEL.orEmpty()) }
    var input by rememberSaveable { mutableStateOf("") }
    var address by rememberSaveable { mutableStateOf("") }
    var scanning by rememberSaveable { mutableStateOf(false) }
    var denied by rememberSaveable { mutableStateOf(false) }
    fun fillInvite(value: String) {
        input = value
        if (name.isBlank() && value.trim().startsWith("mesh://join?")) name = "Mesh 网络"
    }
    fun applyInvite(invite: Invite) {
        if (name.isBlank()) name = "Mesh 网络"
        input = invite.id
        address = invite.bootstrap.orEmpty()
        if (invite.bootstrap != null) vm.manifest = null
    }
    LaunchedEffect(vm.joinUri, vm.working) {
        if (vm.working) return@LaunchedEffect
        vm.joinUri?.let {
            scanning = false
            address = ""
            fillInvite(it)
            vm.joinUri = null
        }
    }
    val bootstrap = if (vm.manifest == null) address else ""
    val validation = remember(input, bootstrap, vm.manifest) {
        runCatching {
            val invite = parseInvite(input, bootstrap)
            require(vm.manifest == null || invite.bootstrap == null) { "离线清单与 Bootstrap 只能选择一种" }
        }.exceptionOrNull()
    }
    val context = LocalContext.current
    val permission = rememberLauncherForActivityResult(RequestPermission()) {
        scanning = it
        denied = !it
    }
    val document = rememberLauncherForActivityResult(OpenDocument()) { it?.let(vm::import) }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        FilledTonalButton({ permission.launch(Manifest.permission.CAMERA) }, Modifier.weight(1f)) {
            Text("扫描二维码")
        }
        FilledTonalButton({
            runCatching { document.launch(arrayOf("*/*")) }.onFailure { vm.error = "系统文件选择器不可用" }
        }, Modifier.weight(1f)) { Text("导入离线清单") }
    }
    OutlinedButton({
        val invite = runCatching {
            val clip = context.getSystemService(ClipboardManager::class.java)?.primaryClip
            val item = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)
            parseInvite((item?.text ?: item?.uri)?.toString().orEmpty())
        }.getOrNull()
        if (invite == null) vm.message = "剪贴板中没有有效的入网链接或 NetworkId"
        else {
            applyInvite(invite)
            vm.message = "已粘贴入网信息"
        }
    }, Modifier.fillMaxWidth(), enabled = !vm.working) {
        Icon(Icons.Default.ContentPaste, null)
        Spacer(Modifier.width(8.dp))
        Text("从剪贴板粘贴")
    }
    if (denied) {
        val warning = LocalMeshStatusColors.current
        Section(color = warning.warningContainer, ink = warning.onWarningContainer) {
            Text("未授权相机，可手动输入或导入清单。")
            TextButton({
                runCatching { context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    "package:${context.packageName}".toUri())) }.onFailure { vm.error = "请手动打开应用权限设置" }
            }) { Text("应用权限设置", color = warning.warning) }
        }
    }
    if (scanning) Scanner(
        close = { scanning = false },
        failure = { scanning = false; vm.error = "无法打开相机，请手动输入" },
        result = { raw ->
            scanning = false
            runCatching { parseInvite(raw) }
                .onSuccess { vm.manifest = null; applyInvite(it) }
                .onFailure { vm.error = "无效的入网二维码：${it.message}" }
        }
    )
    if (vm.manifest != null) {
        val status = LocalMeshStatusColors.current
        Section(color = status.connectedContainer, ink = status.onConnectedContainer) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.TaskAlt, null)
                Text("清单已载入，提交时验证签名", Modifier.weight(1f).padding(horizontal = 8.dp))
                IconButton({ vm.manifest = null }) { Icon(Icons.Default.Close, "移除清单") }
            }
        }
    }
    Section("网络与设备") {
        JoinField("NetworkId 或 mesh://join URI", input, "仅使用可信来源的入网信息", change = ::fillInvite)
        if (vm.manifest == null) JoinField("Bootstrap（选填）", address, "可选，IP:端口 或 [IPv6]:端口") { address = it }
        JoinField("设备昵称（选填）", nickname) { nickname = it }
        JoinField("Profile 名称（必填）", name, done = true) { name = it }
        if (input.isNotBlank() && validation != null) Text(validation.message ?: "入网信息无效", color = MaterialTheme.colorScheme.error)
    }
    Button({ vm.join(name, nickname, input, bootstrap) },
        Modifier.fillMaxWidth(), enabled = !vm.working && name.isNotBlank() && validation == null) { Text("提交入网申请") }
}

@Composable
private fun JoinField(label: String, value: String, hint: String? = null, done: Boolean = false, change: (String) -> Unit) {
    OutlinedTextField(value, change, Modifier.fillMaxWidth(), label = { Text(label) },
        supportingText = hint?.let { { Text(it) } }, shape = MaterialTheme.shapes.small, singleLine = true,
        keyboardOptions = KeyboardOptions(imeAction = if (done) ImeAction.Done else ImeAction.Next))
}

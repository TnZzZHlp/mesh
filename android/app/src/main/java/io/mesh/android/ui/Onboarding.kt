package io.mesh.android.ui

import android.Manifest
import android.content.ClipboardManager
import android.content.Intent
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import io.mesh.android.ui.theme.MeshStatus
import io.mesh.android.ui.theme.Numeric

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
    LaunchedEffect(vm.joinUri, vm.blockingBusy) {
        if (vm.blockingBusy) return@LaunchedEffect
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
        }
    }
    val context = LocalContext.current
    val permission = rememberLauncherForActivityResult(RequestPermission()) {
        scanning = it
        denied = !it
    }
    val document = rememberLauncherForActivityResult(OpenDocument()) { it?.let(vm::import) }
    Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        ImportAction("扫码入网", Icons.Default.QrCodeScanner) { permission.launch(Manifest.permission.CAMERA) }
        ImportAction("粘贴邀请", Icons.Default.ContentPaste) {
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
        }
        ImportAction("离线清单", Icons.Default.Description) {
            runCatching { document.launch(arrayOf("*/*")) }.onFailure { vm.error = "系统文件选择器不可用" }
        }
    }
    if (denied) {
        Surface(shape = MaterialTheme.shapes.medium, color = MeshStatus.warningContainer,
            contentColor = MeshStatus.onWarningContainer) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Text("未授权相机，可手动输入或导入清单。", Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                TextButton({
                    runCatching { context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        "package:${context.packageName}".toUri())) }.onFailure { vm.error = "请手动打开应用权限设置" }
                }) { Text("权限设置", color = MeshStatus.onWarningContainer) }
            }
        }
    }
    if (scanning) Scanner(
        close = { scanning = false },
        failure = { scanning = false; vm.error = "无法打开相机，请手动输入" },
        result = { raw ->
            scanning = false
            runCatching { parseInvite(raw) }
                .onSuccess { vm.manifest = null; applyInvite(it) }
                .onFailure { vm.error = "无效的入网二维码，请确认来自受信任的网络管理员" }
        }
    )
    MeshCard(title = "网络与设备身份", action = {
        if (validation.isSuccess) StatusBadge("校验通过", Tone.Connected)
    }) {
        JoinField("NetworkId 或入网链接", input, "仅使用可信来源的入网信息", numeric = true, change = ::fillInvite)
        if (vm.manifest == null) {
            JoinField("Bootstrap（选填）", address, "IP:端口 或 [IPv6]:端口", numeric = true) { address = it }
        } else {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.TaskAlt, null, tint = MeshStatus.connected)
                Text("清单已载入，提交时验证签名", Modifier.weight(1f).padding(horizontal = 8.dp),
                    style = MaterialTheme.typography.bodyMedium)
                IconButton({ vm.manifest = null }) { Icon(Icons.Default.Close, "移除清单") }
            }
        }
        if (input.isNotBlank() && validation.isFailure) {
            val reason = validation.exceptionOrNull()?.message?.takeIf { it.any { c -> c in '一'..'龥' } }
            Text(reason ?: "入网信息格式无效", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }
        JoinField("设备昵称（选填）", nickname) { nickname = it }
        JoinField("Profile 名称（必填）", name, done = true) { name = it }
    }
    Button({ vm.join(name, nickname, input, bootstrap) }, Modifier.fillMaxWidth().heightIn(min = 52.dp),
        enabled = !vm.blockingBusy && name.isNotBlank() && validation.isSuccess) { Text("提交入网申请") }
}

@Composable
private fun RowScope.ImportAction(label: String, icon: ImageVector, click: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(onClick = click, modifier = Modifier.weight(1f).fillMaxHeight(), color = colors.surfaceContainerLow,
        shape = MaterialTheme.shapes.medium, border = BorderStroke(1.dp, colors.outlineVariant.copy(alpha = .6f))) {
        Column(Modifier.padding(horizontal = 4.dp, vertical = 16.dp), horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterVertically)) {
            Icon(icon, null, tint = colors.primary)
            Text(label, style = MaterialTheme.typography.labelLarge, textAlign = TextAlign.Center)
        }
    }
}

@Composable
private fun JoinField(
    label: String, value: String, hint: String? = null, numeric: Boolean = false,
    done: Boolean = false, change: (String) -> Unit
) {
    OutlinedTextField(value, change, Modifier.fillMaxWidth(), label = { Text(label) },
        textStyle = if (numeric) Numeric else MaterialTheme.typography.bodyLarge,
        supportingText = hint?.let { { Text(it) } }, shape = MaterialTheme.shapes.small, singleLine = true,
        keyboardOptions = KeyboardOptions(imeAction = if (done) ImeAction.Done else ImeAction.Next))
}

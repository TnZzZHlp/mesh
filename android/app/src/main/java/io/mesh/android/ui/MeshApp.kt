package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import android.content.ClipData
import android.content.ClipboardManager
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.lifecycle.viewmodel.compose.viewModel
import io.mesh.android.vpn.*

private val black = Color.Black
private val white = Color.White
private val ink = Color(0xff0a0a0a)
private val edge = BorderStroke(1.dp, black)
private val square = RoundedCornerShape(0.dp)
private val palette = lightColorScheme(
    primary = black, onPrimary = white, secondary = ink, onSecondary = white,
    background = white, onBackground = black, surface = white, onSurface = ink,
    surfaceVariant = white, onSurfaceVariant = black, outline = black,
    error = black, onError = white, surfaceTint = white
)

@Composable
fun Action(label: String, primary: Boolean = false, enabled: Boolean = true,
           modifier: Modifier = Modifier, click: () -> Unit) {
    Button(click, modifier, enabled, shape = RectangleShape, border = edge,
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = if (primary) black else white,
            contentColor = if (primary) white else black,
            disabledContainerColor = Color(0xffeeeeee), disabledContentColor = Color.DarkGray
        )) { Text(label) }
}

@Composable
fun Field(label: String, value: String, change: (String) -> Unit) {
    OutlinedTextField(value, change, Modifier.fillMaxWidth(), label = { Text(label) },
        singleLine = true, shape = RectangleShape)
}

@Composable
fun Panel(content: @Composable ColumnScope.() -> Unit) {
    Surface(Modifier.fillMaxWidth(), border = edge) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp), content = content)
    }
}

@Composable
fun Data(value: String) = Text(value, fontFamily = FontFamily.Monospace)

@Composable
fun Identifier(label: String, value: String) {
    if (value.isBlank()) return
    val context = LocalContext.current
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
        Text(label, style = MaterialTheme.typography.titleMedium)
        Action("复制 $label") {
            context.getSystemService(ClipboardManager::class.java)!!.setPrimaryClip(ClipData.newPlainText(label, value))
            if (android.os.Build.VERSION.SDK_INT < 33) Toast.makeText(context, "已复制", Toast.LENGTH_SHORT).show()
        }
    }
    Data(value)
}

@Composable
fun MeshApp(vm: MeshViewModel = viewModel()) {
    val state by vm.tunnel.collectAsState()
    val page = vm.page
    val back = {
        vm.manifest = null
        vm.draft = null
        vm.page = Page.HOME
    }
    BackHandler(page != Page.HOME || vm.busy) { if (!vm.busy) back() }
    MaterialTheme(colorScheme = palette, shapes = Shapes(square, square, square, square, square)) {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.safeDrawingPadding().imePadding().padding(horizontal = 18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(Modifier.fillMaxWidth().padding(top = 12.dp), horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                    Text(when (page) {
                        Page.HOME -> "MESH"
                        Page.JOIN -> "加入网络"
                        Page.RECEIPT -> "入网申请已提交"
                        Page.DIAGNOSTICS -> "节点与路径"
                        Page.SETTINGS -> "网络设置"
                    }, style = MaterialTheme.typography.headlineMedium)
                    if (page != Page.HOME) Action("返回", enabled = !vm.busy, click = back)
                }
                HorizontalDivider(color = black)
                key(page) {
                    if (page == Page.SETTINGS) Settings(vm)
                    else if (page == Page.DIAGNOSTICS) Diagnostics(vm, state)
                    else Column(Modifier.verticalScroll(rememberScrollState()).padding(bottom = 24.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        when (page) {
                            Page.HOME -> Home(vm, state)
                            Page.JOIN -> Onboarding(vm)
                            Page.RECEIPT -> vm.receipt?.let {
                                Text("${it.name} · 请将以下信息发给管理员审批")
                                Panel {
                                    Identifier("Request ID", it.requestId)
                                    Identifier("Node ID", it.nodeId)
                                }
                                Action("完成", true, click = back)
                            }
                            else -> Unit
                        }
                    }
                }
            }
        }
        if (vm.busy) AlertDialog(onDismissRequest = {}, confirmButton = {}, text = { Text("处理中…") },
            shape = RectangleShape, containerColor = white)
        vm.error?.let { message ->
            AlertDialog(onDismissRequest = { vm.error = null }, shape = RectangleShape, containerColor = white,
                text = { Text(message, Modifier.verticalScroll(rememberScrollState())) },
                confirmButton = { Action("关闭", true) { vm.error = null } })
        }
    }
}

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
import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow

@Composable
fun PageColumn(content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp), content = content)
}

@Composable
fun Section(
    title: String? = null,
    color: Color = MaterialTheme.colorScheme.surfaceContainerLow,
    ink: Color = MaterialTheme.colorScheme.onSurface,
    content: @Composable ColumnScope.() -> Unit
) {
    Surface(Modifier.fillMaxWidth(), shape = RoundedCornerShape(20.dp), color = color, contentColor = ink) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            title?.let { Text(it, style = MaterialTheme.typography.titleMedium) }
            content()
        }
    }
}

@Composable
fun Tag(text: String, background: Color, ink: Color) {
    Surface(shape = RoundedCornerShape(50), color = background, contentColor = ink) {
        Text(text, Modifier.padding(horizontal = 10.dp, vertical = 5.dp), style = MaterialTheme.typography.labelMedium)
    }
}

@Composable
fun EmptyNetwork(vm: MeshViewModel, hint: String = "加入网络后即可连接其他设备") {
    Box(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp), Alignment.Center) {
        Section {
            Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(16.dp)) {
                Icon(Icons.Default.Hub, null, Modifier.size(52.dp), tint = MaterialTheme.colorScheme.primary)
                Text("尚未加入网络", style = MaterialTheme.typography.titleLarge)
                Text(hint, textAlign = TextAlign.Center)
                Button({ vm.page = Page.JOIN }) { Text("加入网络") }
            }
        }
    }
}

fun String.abbreviated() = if (length <= 19) this else take(10) + "…" + takeLast(8)

@Composable
fun copyAction(vm: MeshViewModel, label: String, value: String) = copyAction(vm, label) { value }

@Composable
fun copyAction(vm: MeshViewModel, label: String, value: () -> String): () -> Unit {
    val context = LocalContext.current
    return {
        context.getSystemService(ClipboardManager::class.java)!!.setPrimaryClip(ClipData.newPlainText(label, value()))
        vm.message = "已复制 $label"
    }
}

@Composable
fun IdentifierRow(vm: MeshViewModel, label: String, value: String) {
    if (value.isBlank()) return
    var expanded by remember(value) { mutableStateOf(false) }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).clickable { expanded = !expanded }.padding(vertical = 6.dp)) {
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(if (expanded) value else value.abbreviated(), style = Numeric,
                maxLines = if (expanded) Int.MAX_VALUE else 1, overflow = TextOverflow.Ellipsis)
        }
        IconButton(copyAction(vm, label, value)) { Icon(Icons.Default.ContentCopy, "复制 $label", Modifier.size(20.dp)) }
    }
}

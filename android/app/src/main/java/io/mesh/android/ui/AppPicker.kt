package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.Image
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.core.graphics.drawable.toBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
fun AppPicker(vm: MeshViewModel) {
    val profile = vm.draft ?: return
    val selected = profile.splitTunnelPackages
    var query by rememberSaveable { mutableStateOf("") }
    var hideSystem by rememberSaveable { mutableStateOf(false) }
    val available = remember(vm.apps) { vm.apps.associateBy { it.pkg } }
    val groups = remember(available, selected, query, hideSystem) {
        val missing = (selected - available.keys).map { InstalledApp("不可用", it) }
        val filtered = filterApps(missing + vm.apps, query.trim(), false)
        val (picked, others) = filtered.partition { it.pkg in selected }
        picked to if (hideSystem) others.filterNot { it.system } else others
    }
    Column {
        OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth().padding(16.dp),
            shape = MaterialTheme.shapes.small, singleLine = true, placeholder = { Text("搜索应用名或包名") },
            leadingIcon = { Icon(Icons.Default.Search, null) },
            trailingIcon = {
                if (query.isNotEmpty()) IconButton({ query = "" }) { Icon(Icons.Default.Clear, "清除") }
            })
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.SpaceBetween) {
            FilterChip(hideSystem, { hideSystem = !hideSystem }, label = { Text("隐藏系统应用") })
            TextButton({ vm.draft = profile.copy(splitTunnelPackages = emptySet()) }, enabled = selected.isNotEmpty()) {
                Text("清空已选")
            }
        }
        if (vm.loadingApps) LinearProgressIndicator(Modifier.fillMaxWidth())
        else LazyColumn {
            if (groups.first.isEmpty() && groups.second.isEmpty()) item { Text("没有匹配的应用", Modifier.padding(16.dp)) }
            groups.toList().forEachIndexed { index, group ->
                if (group.isNotEmpty()) item {
                    Text(if (index == 0) "已选应用" else "其他应用", Modifier.padding(16.dp),
                        style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
                }
                items(group, key = { it.pkg }) { app ->
                    val checked = app.pkg in selected
                    ListItem(
                        headlineContent = { Text(app.label) }, supportingContent = { Text(app.pkg) },
                        leadingContent = { AppIcon(app.pkg) },
                        trailingContent = { Checkbox(checked, null) },
                        modifier = Modifier.toggleable(checked, role = Role.Checkbox) {
                            vm.draft = profile.copy(splitTunnelPackages = if (it) selected + app.pkg else selected - app.pkg)
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun AppIcon(pkg: String) {
    val pm = LocalContext.current.packageManager
    val image by produceState<ImageBitmap?>(null, pkg) {
        value = withContext(Dispatchers.IO) {
            runCatching { pm.getApplicationIcon(pkg).toBitmap(112, 112).asImageBitmap() }.getOrNull()
        }
    }
    val size = Modifier.size(40.dp)
    image?.let { Image(it, null, size) } ?: Icon(Icons.Default.Apps, null, size)
}

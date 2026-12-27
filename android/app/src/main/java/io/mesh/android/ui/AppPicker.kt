package io.mesh.android.ui

import android.util.LruCache
import androidx.activity.compose.BackHandler
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.ui.Alignment
import androidx.compose.ui.text.style.TextOverflow
import io.mesh.android.ui.theme.NumericSmall
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.selection.toggleable
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.core.graphics.drawable.toBitmap
import io.mesh.android.storage.SplitTunnelMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppPicker(vm: MeshViewModel) {
    val profile = vm.active ?: return
    LaunchedEffect(Unit) { vm.loadAppsIfNeeded() }
    val initialMode = profile.splitTunnelMode
    val initialSelected = remember(profile.id, profile.splitTunnelPackages) { profile.splitTunnelPackages - selfPackage }
    var mode by rememberSaveable(profile.id) { mutableStateOf(initialMode) }
    var selected by rememberSaveable(profile.id) { mutableStateOf(initialSelected) }
    var query by rememberSaveable { mutableStateOf("") }
    var hideSystem by rememberSaveable { mutableStateOf(true) }
    val include = mode == SplitTunnelMode.INCLUDE
    val invalid = include && selected.isEmpty()
    val enabled = !vm.applyingSplitTunnel

    fun navigateBack() {
        if (!enabled || vm.page != Page.APP_PICKER) return
        val changed = mode != initialMode || selected != initialSelected
        when {
            invalid || !changed -> {
                if (invalid && changed) vm.message = "未选择白名单应用，已保持原分流设置"
                vm.page = Page.SETTINGS
            }
            else -> vm.applySplitTunnel(mode, selected) {
                if (vm.page == Page.APP_PICKER) vm.page = Page.SETTINGS
            }
        }
    }

    fun confirm() {
        if (invalid) vm.message = "白名单至少选择 1 个应用，或切回黑名单"
        else navigateBack()
    }
    BackHandler(vm.page == Page.APP_PICKER, ::navigateBack)

    val apps = remember(vm.apps, initialSelected) {
        val missing = (initialSelected - vm.apps.map { it.pkg }.toSet()).map { InstalledApp("不可用", it) }
        missing + vm.apps.sortedByDescending { it.pkg in initialSelected }
    }
    val filtered = remember(apps, query) { filterApps(apps, query.trim()) }
    val matches = remember(filtered, hideSystem, selected) {
        if (hideSystem) filtered.filter { !it.system || it.pkg in selected } else filtered
    }
    Column(Modifier.fillMaxSize()) {
        TopAppBar(
            title = { Text("分应用分流") },
            navigationIcon = {
                IconButton(::navigateBack, enabled = enabled) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "返回") }
            },
            actions = { TextButton(::confirm, enabled = enabled) { Text("完成") } }
        )
        TopBarDivider(vm.applyingSplitTunnel)
        LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp)) {
            item {
                Column(Modifier.padding(bottom = 10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                        SplitTunnelMode.entries.forEachIndexed { index, option ->
                            SegmentedButton(
                                selected = mode == option, onClick = { mode = option }, enabled = enabled,
                                shape = SegmentedButtonDefaults.itemShape(index, SplitTunnelMode.entries.size),
                                icon = {}
                            ) {
                                Text(if (option == SplitTunnelMode.EXCLUDE) "排除 · 黑名单" else "仅允许 · 白名单")
                            }
                        }
                    }
                    Surface(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.small,
                        color = if (invalid) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.surfaceContainer) {
                        Column(Modifier.padding(12.dp)) {
                            Text(when {
                                invalid -> "白名单至少选择 1 个应用"
                                include -> "仅勾选的应用使用 Mesh，其余应用直连"
                                else -> "勾选的应用绕过 Mesh，其余应用使用 Mesh"
                            }, style = MaterialTheme.typography.bodyMedium)
                            if (invalid) TextButton({ mode = SplitTunnelMode.EXCLUDE }, enabled = enabled) { Text("切回黑名单") }
                        }
                    }
                    OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(),
                        shape = MaterialTheme.shapes.small, singleLine = true, placeholder = { Text("搜索应用名或包名") },
                        leadingIcon = { Icon(Icons.Default.Search, null) },
                        trailingIcon = {
                            if (query.isNotEmpty()) IconButton({ query = "" }) { Icon(Icons.Default.Clear, "清除") }
                        })
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically) {
                        FilterChip(hideSystem, { hideSystem = !hideSystem }, label = { Text("隐藏系统应用") },
                            leadingIcon = if (hideSystem) ({ Icon(Icons.Default.Check, null, Modifier.size(16.dp)) }) else null)
                        TextButton({ selected = emptySet() }, enabled = enabled && selected.isNotEmpty()) {
                            Text("清空已选 (${selected.size})", style = MaterialTheme.typography.labelMedium)
                        }
                    }
                }
            }
            if (vm.loadingApps) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
            else if (matches.isEmpty()) item {
                val hiddenCount = if (hideSystem) filtered.size else 0
                Column(Modifier.fillMaxWidth().padding(vertical = 24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(if (hiddenCount > 0) "暂无匹配的第三方应用（已隐藏 $hiddenCount 个系统应用）" else "没有匹配的应用",
                        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (hiddenCount > 0) FilledTonalButton({ hideSystem = false }) { Text("显示系统应用") }
                }
            }
            else itemsIndexed(matches, key = { _, app -> app.pkg }) { index, app ->
                val checked = app.pkg in selected
                val colors = MaterialTheme.colorScheme
                ListItem(
                    colors = ListItemDefaults.colors(containerColor = colors.surfaceContainerLow),
                    headlineContent = { Text(app.label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    supportingContent = { Text(app.pkg, style = NumericSmall, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    leadingContent = { AppIcon(app.pkg) },
                    trailingContent = { Checkbox(checked, null, enabled = enabled) },
                    modifier = Modifier
                        .appRowFrame(index == 0, index == matches.lastIndex, colors.outlineVariant.copy(alpha = .6f))
                        .toggleable(checked, enabled = enabled, role = Role.Checkbox) {
                            selected = if (it) selected + app.pkg else selected - app.pkg
                        }
                )
            }
        }
    }
}

private fun Modifier.appRowFrame(first: Boolean, last: Boolean, outline: Color): Modifier {
    fun shape(radius: Dp): RoundedCornerShape {
        val top = if (first) radius else 0.dp
        val bottom = if (last) radius else 0.dp
        return RoundedCornerShape(top, top, bottom, bottom)
    }
    val stroke = 1.dp
    return background(outline, shape(14.dp))
        .padding(start = stroke, top = stroke, end = stroke, bottom = if (last) stroke else 0.dp)
        .clip(shape(14.dp - stroke))
}

private val appIcons = LruCache<String, ImageBitmap>(120)

@Composable
private fun AppIcon(pkg: String) {
    val pm = LocalContext.current.packageManager
    val cached = remember(pkg) { appIcons.get(pkg) }
    val image by produceState(cached, pkg) {
        value = cached ?: withContext(Dispatchers.IO) {
            runCatching { pm.getApplicationIcon(pkg).toBitmap(112, 112).asImageBitmap() }
                .getOrNull()?.also { appIcons.put(pkg, it) }
        }
    }
    val size = Modifier.size(40.dp)
    image?.let { Image(it, null, size) } ?: Icon(Icons.Default.Apps, null, size)
}

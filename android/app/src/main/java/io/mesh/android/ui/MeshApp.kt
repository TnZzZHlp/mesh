package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.ui.text.style.TextOverflow
import androidx.lifecycle.viewmodel.compose.viewModel

private val tabs = listOf(
    Triple(Page.HOME, "连接", Icons.Default.PowerSettingsNew),
    Triple(Page.DIAGNOSTICS, "节点", Icons.Default.Hub),
    Triple(Page.SETTINGS, "设置", Icons.Default.Settings)
)

@Composable
fun MeshApp(vm: MeshViewModel = viewModel(), autoConnectTrigger: Int = 0) {
    val state by vm.tunnel.collectAsState()
    var pendingAutoConnect by remember { mutableIntStateOf(0) }
    LaunchedEffect(autoConnectTrigger) {
        if (autoConnectTrigger > 0) {
            vm.page = Page.HOME
            pendingAutoConnect = autoConnectTrigger
        }
    }
    val page = vm.page
    val primary = tabs.any { it.first == page }
    val snackbar = remember { SnackbarHostState() }
    var networks by remember { mutableStateOf(false) }
    var discardTo by remember { mutableStateOf<Page?>(null) }

    fun navigate(target: Page, discard: Boolean = false) {
        if (vm.blockingBusy || target == page) return
        val leavingSettings = (page == Page.SETTINGS || page == Page.APP_PICKER) &&
            target != Page.SETTINGS && target != Page.APP_PICKER
        if (!discard && leavingSettings && vm.dirty) {
            discardTo = target
            return
        }
        if (page == Page.JOIN) vm.manifest = null
        if (target == Page.SETTINGS && page != Page.APP_PICKER) vm.settings()
        else vm.page = target
    }

    LaunchedEffect(vm.joinUri, vm.working) {
        if (vm.joinUri != null && !vm.working) {
            pendingAutoConnect = 0
            networks = false
            vm.manifest = null
            navigate(Page.JOIN)
        }
    }

    val back = { navigate(if (page == Page.APP_PICKER) Page.SETTINGS else Page.HOME) }
    BackHandler(page != Page.HOME || vm.blockingBusy, back)
    LaunchedEffect(vm.message) {
        val message = vm.message ?: return@LaunchedEffect
        snackbar.currentSnackbarData?.dismiss()
        snackbar.showSnackbar(message)
        vm.message = null
    }
    Scaffold(
        modifier = Modifier.imePadding(),
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            Box(contentAlignment = Alignment.BottomCenter) {
                MeshTopBar(vm, page, primary, back, state.changing) { networks = true }
                if (vm.working && !vm.blockingBusy) LinearProgressIndicator(Modifier.fillMaxWidth().height(2.dp))
            }
        },
        bottomBar = {
            if (primary) NavigationBar {
                tabs.forEach { (target, label, icon) ->
                    NavigationBarItem(page == target, { navigate(target) },
                        icon = { Icon(icon, null) }, label = { Text(label) })
                }
            }
        }
    ) { padding ->
        AnimatedContent(page, Modifier.padding(padding).consumeWindowInsets(padding).fillMaxSize(), label = "页面") {
            when (it) {
                Page.HOME -> Home(vm, state, pendingAutoConnect) { pendingAutoConnect = 0 }
                Page.JOIN -> PageColumn { Onboarding(vm) }
                Page.RECEIPT -> vm.receipt?.let { profile -> Receipt(vm, profile) { navigate(Page.HOME) } }
                Page.DIAGNOSTICS -> Diagnostics(vm, state)
                Page.SETTINGS -> {
                    DisposableEffect(Unit) {
                        onDispose {
                            if (vm.page != Page.SETTINGS && vm.page != Page.APP_PICKER) vm.draft = null
                        }
                    }
                    Settings(vm, state)
                }
                Page.APP_PICKER -> AppPicker(vm)
            }
        }
    }
    if (networks) ProfileSheet(vm, !state.changing && !vm.working) { networks = false }
    discardTo?.let { target ->
        val cancel = {
            if (target == Page.JOIN) vm.joinUri = null
            discardTo = null
        }
        AlertDialog(onDismissRequest = cancel, title = { Text("放弃未保存的修改？") },
            dismissButton = { TextButton(cancel) { Text("继续编辑") } },
            confirmButton = { TextButton({ discardTo = null; navigate(target, true) }) { Text("放弃修改") } })
    }
    Feedback(vm)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MeshTopBar(
    vm: MeshViewModel, page: Page, primary: Boolean, back: () -> Unit, changing: Boolean, networks: () -> Unit
) {
    val enabled = !changing && !vm.working
    TopAppBar(
        navigationIcon = {
            if (!primary) IconButton(back) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "返回") }
        },
        title = {
            if (page == Page.HOME) {
                Row(Modifier.clickable(enabled = enabled, onClick = networks), verticalAlignment = Alignment.CenterVertically) {
                    Text(vm.active?.name ?: "Mesh", Modifier.weight(1f, false), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Icon(Icons.Default.ArrowDropDown, "切换网络")
                }
            } else Text(when (page) {
                Page.JOIN -> "加入网络"
                Page.RECEIPT -> "入网回执"
                Page.SETTINGS -> "网络设置"
                Page.APP_PICKER -> "选择应用"
                else -> "节点与路径"
            })
        },
        actions = {
            when (page) {
                Page.SETTINGS -> TextButton(vm::save, enabled = vm.dirty && enabled) { Text("保存") }
                Page.APP_PICKER -> Text("已选 ${vm.draft?.splitTunnelPackages?.size ?: 0}", Modifier.padding(end = 16.dp))
                else -> Unit
            }
        }
    )
}

@Composable
private fun Feedback(vm: MeshViewModel) {
    if (vm.blockingBusy) AlertDialog(onDismissRequest = {}, confirmButton = {},
        icon = { CircularProgressIndicator() }, title = { Text("处理中…") })
    vm.error?.let { message ->
        AlertDialog(onDismissRequest = { vm.error = null },
            icon = { Icon(Icons.Default.ErrorOutline, null, tint = MaterialTheme.colorScheme.error) },
            title = { Text("操作未完成") },
            text = { Text(message, Modifier.verticalScroll(rememberScrollState())) },
            confirmButton = { TextButton({ vm.error = null }) { Text("关闭") } })
    }
}

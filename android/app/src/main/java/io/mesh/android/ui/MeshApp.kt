package io.mesh.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.*
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.mesh.android.vpn.TunnelState
import io.mesh.android.vpn.TunnelStatus

private data class Tab(val page: Page, val label: String, val active: ImageVector, val idle: ImageVector)

private val tabs = listOf(
    Tab(Page.HOME, "连接", Icons.Filled.Shield, Icons.Outlined.Shield),
    Tab(Page.DIAGNOSTICS, "节点", Icons.Filled.Hub, Icons.Outlined.Hub),
    Tab(Page.SETTINGS, "设置", Icons.Filled.Settings, Icons.Outlined.Settings)
)

private val Page.primary get() = tabs.any { it.page == this }

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun MeshApp(vm: MeshViewModel, autoConnectTrigger: Int = 0) {
    val state by vm.tunnel.collectAsState()
    var pendingAutoConnect by remember { mutableIntStateOf(0) }
    val page = vm.page
    val snackbar = remember { SnackbarHostState() }
    val tabState = rememberSaveableStateHolder()
    var networks by remember { mutableStateOf(false) }

    fun navigate(target: Page) {
        if (vm.blockingBusy || target == vm.page) return
        if (vm.page == Page.JOIN) vm.manifest = null
        vm.page = target
    }

    LaunchedEffect(autoConnectTrigger) {
        if (autoConnectTrigger > 0) {
            networks = false
            vm.page = Page.HOME
            pendingAutoConnect = autoConnectTrigger
        }
    }
    LaunchedEffect(vm.joinUri, vm.blockingBusy, page) {
        if (vm.joinUri != null && !vm.blockingBusy && page != Page.APP_PICKER) {
            pendingAutoConnect = 0
            networks = false
            vm.manifest = null
            navigate(Page.JOIN)
        }
    }
    val back = { navigate(Page.HOME) }
    BackHandler((page != Page.HOME && page != Page.APP_PICKER) || vm.blockingBusy, back)
    LaunchedEffect(vm.message) {
        val message = vm.message ?: return@LaunchedEffect
        snackbar.currentSnackbarData?.dismiss()
        snackbar.showSnackbar(message)
        vm.message = null
    }

    Scaffold(
        modifier = Modifier.imePadding(),
        snackbarHost = { SnackbarHost(snackbar) },
        bottomBar = {
            if (page.primary && !WindowInsets.isImeVisible) BottomTabs(page, ::navigate)
        }
    ) { padding ->
        AnimatedContent(page, Modifier.padding(padding).consumeWindowInsets(padding).fillMaxSize(),
            label = "页面", transitionSpec = {
                (if (initialState.primary && targetState.primary) {
                    fadeIn(tween(160)) togetherWith fadeOut(tween(160))
                } else {
                    val direction = if (targetState.primary) AnimatedContentTransitionScope.SlideDirection.Right
                        else AnimatedContentTransitionScope.SlideDirection.Left
                    slideIntoContainer(direction, tween(250, easing = MeshEaseOut)) togetherWith
                        slideOutOfContainer(direction, tween(250, easing = MeshEaseOut))
                }).using(null)
            }) { target ->
            Column(Modifier.fillMaxSize()) {
                if (target != Page.APP_PICKER) {
                    Box(contentAlignment = Alignment.BottomCenter) {
                        MeshTopBar(vm, target, state, back) { networks = true }
                        TopBarDivider(vm.working && !vm.blockingBusy)
                    }
                }
                if (target.primary) tabState.SaveableStateProvider(target) {
                    when (target) {
                        Page.HOME -> Home(vm, state, pendingAutoConnect) { pendingAutoConnect = 0 }
                        Page.DIAGNOSTICS -> Diagnostics(vm, state)
                        else -> Settings(vm, state)
                    }
                } else when (target) {
                    Page.JOIN -> PageColumn { Onboarding(vm) }
                    Page.RECEIPT -> vm.receipt?.let { Receipt(vm, it, back) }
                    Page.APP_PICKER -> AppPicker(vm)
                    else -> Unit
                }
            }
        }
    }
    if (networks) ProfileSheet(vm, !state.changing && !vm.blockingBusy) { networks = false }
    Feedback(vm)
}

@Composable
internal fun TopBarDivider(syncing: Boolean) {
    if (syncing) LinearProgressIndicator(Modifier.fillMaxWidth().height(2.dp))
    else HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = .5f))
}

@Composable
private fun BottomTabs(page: Page, navigate: (Page) -> Unit) {
    Column {
        HorizontalDivider()
        NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainerLow, tonalElevation = 0.dp) {
            tabs.forEach { tab ->
                val selected = page == tab.page
                NavigationBarItem(selected, { navigate(tab.page) },
                    icon = { Icon(if (selected) tab.active else tab.idle, null) },
                    label = { Text(tab.label) },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = MaterialTheme.colorScheme.primary,
                        selectedTextColor = MaterialTheme.colorScheme.primary,
                        indicatorColor = MaterialTheme.colorScheme.primaryContainer
                    ))
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MeshTopBar(vm: MeshViewModel, page: Page, state: TunnelState, back: () -> Unit, networks: () -> Unit) {
    val enabled = !state.changing && !vm.blockingBusy
    TopAppBar(
        colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
        navigationIcon = {
            if (!page.primary) IconButton(back) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "返回") }
        },
        title = {
            if (page == Page.HOME) NetworkSwitcherPill(vm, state, enabled, networks)
            else Text(when (page) {
                Page.JOIN -> "加入网络"
                Page.RECEIPT -> "入网回执"
                Page.SETTINGS -> "网络设置"
                else -> "节点与路径"
            })
        },
        actions = {
            if (page == Page.HOME) IconButton({ vm.page = Page.JOIN }, enabled = enabled) {
                Icon(Icons.Default.Add, "加入新网络", tint = MaterialTheme.colorScheme.primary)
            }
        }
    )
}

@Composable
private fun NetworkSwitcherPill(vm: MeshViewModel, state: TunnelState, enabled: Boolean, show: () -> Unit) {
    val active = vm.active
    val tone = when {
        state.changing || state.vpnPaused -> Tone.Warning
        state.status == TunnelStatus.ERROR -> Tone.Error
        active != null && state.running(active.id) -> Tone.Connected
        else -> Tone.Neutral
    }
    Surface(onClick = show, enabled = enabled, shape = CircleShape, color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = .7f))) {
        Row(Modifier.heightIn(min = 48.dp).padding(horizontal = 14.dp), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatusDot(tone)
            Column(Modifier.weight(1f, fill = false)) {
                Text(active?.name ?: "Mesh", style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                active?.nickname?.takeIf { it.isNotBlank() }?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            Icon(Icons.Default.ExpandMore, "切换网络", Modifier.size(20.dp))
        }
    }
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

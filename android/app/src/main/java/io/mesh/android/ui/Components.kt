package io.mesh.android.ui

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.sp
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.text
import androidx.compose.ui.text.AnnotatedString
import io.mesh.android.R
import io.mesh.android.vpn.formatBytes
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.mesh.android.ui.theme.*

@Composable
fun PageColumn(content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp), content = content)
}

@Composable
private fun CardSurface(modifier: Modifier, content: @Composable () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(modifier.fillMaxWidth(), shape = MaterialTheme.shapes.medium,
        color = colors.surfaceContainerLow, contentColor = colors.onSurface,
        border = BorderStroke(1.dp, colors.outlineVariant.copy(alpha = .6f)), content = content)
}

@Composable
fun MeshCard(
    modifier: Modifier = Modifier,
    title: String? = null,
    action: @Composable (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    CardSurface(modifier) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            if (title != null || action != null) Row(verticalAlignment = Alignment.CenterVertically) {
                Text(title.orEmpty(), Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
                action?.invoke()
            }
            content()
        }
    }
}

@Composable
fun MeshListCard(title: String?, modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    CardSurface(modifier) {
        Column(Modifier.padding(vertical = 4.dp)) {
            if (title != null) Text(title, Modifier.padding(start = 16.dp, top = 12.dp, end = 16.dp, bottom = 4.dp),
                style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
            content()
        }
    }
}

@Composable
fun CardDivider() {
    HorizontalDivider(Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
}

@Composable
internal fun Notice(message: String, action: String, enabled: Boolean = true, click: () -> Unit) {
    Surface(Modifier.fillMaxWidth(), MaterialTheme.shapes.medium, MeshStatus.warningContainer,
        contentColor = MeshStatus.onWarningContainer) {
        Row(Modifier.padding(start = 16.dp, end = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(message, Modifier.weight(1f).padding(vertical = 10.dp), style = MaterialTheme.typography.bodyMedium)
            TextButton(click, enabled = enabled,
                colors = ButtonDefaults.textButtonColors(contentColor = MeshStatus.onWarningContainer)) { Text(action) }
        }
    }
}

@Composable
fun MeshSettingRow(
    title: String, detail: String? = null, detailStyle: TextStyle = MaterialTheme.typography.bodySmall,
    badge: @Composable (() -> Unit)? = null, click: () -> Unit
) {
    ListItem(
        modifier = Modifier.clickable(role = Role.Button, onClick = click),
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        headlineContent = { Text(title) },
        supportingContent = detail?.let { { Text(it, style = detailStyle) } },
        trailingContent = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                badge?.invoke()
                Icon(Icons.Default.ChevronRight, null)
            }
        }
    )
}

@Composable
fun MeshSwitchRow(
    title: String, checked: Boolean, hint: String? = null, enabled: Boolean = true,
    syncing: Boolean = false, hintStyle: TextStyle = MaterialTheme.typography.bodySmall, change: (Boolean) -> Unit
) {
    var pending by remember(checked) { mutableStateOf<Boolean?>(null) }
    val value = if (syncing) pending ?: checked else checked
    if (!syncing || pending == checked) SideEffect { pending = null }
    ListItem(
        modifier = Modifier.toggleable(value, enabled = enabled, role = Role.Switch) {
            pending = it
            change(it)
        },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        headlineContent = { Text(title) },
        supportingContent = hint?.let { { Text(it, style = hintStyle) } },
        trailingContent = { Switch(value, null, enabled = enabled) }
    )
}

enum class Tone { Neutral, Connected, Warning, Relay, Error, Primary }

private data class Palette(val dot: Color, val background: Color, val ink: Color)

@Composable
private fun Tone.palette(): Palette {
    val status = MeshStatus
    val colors = MaterialTheme.colorScheme
    return when (this) {
        Tone.Connected -> Palette(status.connected, status.connectedContainer, status.onConnectedContainer)
        Tone.Warning -> Palette(status.warning, status.warningContainer, status.onWarningContainer)
        Tone.Relay -> Palette(status.relay, status.relayContainer, status.onRelayContainer)
        Tone.Error -> Palette(colors.error, colors.errorContainer, colors.onErrorContainer)
        Tone.Primary -> Palette(colors.primary, colors.primaryContainer, colors.onPrimaryContainer)
        Tone.Neutral -> Palette(colors.outline, colors.surfaceContainer, colors.onSurfaceVariant)
    }
}

@Composable
fun StatusDot(tone: Tone) {
    Box(Modifier.size(8.dp).background(tone.palette().dot, CircleShape))
}

@Composable
fun StatusBadge(text: String, tone: Tone = Tone.Neutral) {
    val palette = tone.palette()
    Surface(shape = MaterialTheme.shapes.extraSmall, color = palette.background, contentColor = palette.ink) {
        Row(Modifier.padding(horizontal = 9.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            StatusDot(tone)
            Text(text, style = MaterialTheme.typography.labelMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
    }
}

@Composable
fun MetricTile(title: String, up: String, down: String, modifier: Modifier = Modifier) {
    CardSurface(modifier) {
        BoxWithConstraints(Modifier.padding(12.dp)) {
            val width = with(LocalDensity.current) { (maxWidth - 20.dp).toSp().value }
            val size = (width / (.62f * maxOf(up.length, down.length))).coerceIn(12f, NumericTitle.fontSize.value)
            val style = NumericTitle.copy(fontSize = size.sp)
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(title, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                MetricLine(up, true, style)
                MetricLine(down, false, style)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun TrafficSummaryRow(txBytes: Long, rxBytes: Long, small: Boolean = false) {
    val style = if (small) NumericSmall else Numeric
    FlowRow(horizontalArrangement = Arrangement.spacedBy(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        MetricLine(formatBytes(txBytes), true, style)
        MetricLine(formatBytes(rxBytes), false, style)
    }
}

@Composable
private fun MetricLine(value: String, up: Boolean, style: TextStyle) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        Icon(if (up) Icons.Default.ArrowUpward else Icons.Default.ArrowDownward, if (up) "上行" else "下行",
            Modifier.size(16.dp), tint = if (up) MaterialTheme.colorScheme.primary else MeshStatus.connected)
        Text(value, style = style)
    }
}

@Composable
fun EmptyNetwork(vm: MeshViewModel, hint: String = "扫码、粘贴邀请链接或导入离线清单") {
    Box(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp), Alignment.Center) {
        MeshCard {
            Column(Modifier.fillMaxWidth().padding(vertical = 12.dp), horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(14.dp)) {
                Surface(shape = MaterialTheme.shapes.large) {
                    Box(Modifier.size(68.dp)) {
                        Image(painterResource(R.drawable.ic_launcher_background), null, Modifier.fillMaxSize())
                        Image(painterResource(R.drawable.ic_launcher_foreground), null, Modifier.fillMaxSize())
                    }
                }
                Text("尚未加入网络", style = MaterialTheme.typography.titleLarge)
                Text(hint, textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium)
                Button({ vm.page = Page.JOIN }, Modifier.heightIn(min = 48.dp)) {
                    Icon(Icons.Default.Add, null)
                    Spacer(Modifier.width(6.dp))
                    Text("加入网络")
                }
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
        context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText(label, value()))
        vm.message = "已复制 $label"
    }
}

private val ipv6GroupBoundary = Regex("(?<=:)(?=[^:])")

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun VirtualIpLabel(cidr: String, modifier: Modifier = Modifier, style: TextStyle = Numeric) {
    val address = cidr.substringBefore('/')
    val groups = remember(address) { address.split(ipv6GroupBoundary) }
    val prefixStyle = SpanStyle(color = MaterialTheme.colorScheme.onSurfaceVariant)
    FlowRow(modifier.clearAndSetSemantics { text = AnnotatedString(cidr) },
        verticalArrangement = Arrangement.spacedBy(2.dp)) {
        for (index in 0 until groups.lastIndex) Text(groups[index], style = style)
        Text(buildAnnotatedString {
            append(groups.last())
            withStyle(prefixStyle) { append(cidr.drop(address.length)) }
        }, style = style)
    }
}

@Composable
fun IdentifierRow(
    vm: MeshViewModel, label: String, value: String, expandedByDefault: Boolean = false, valueStyle: TextStyle = Numeric
) {
    if (value.isBlank()) return
    var expanded by remember(value) { mutableStateOf(expandedByDefault) }
    val copy = copyAction(vm, label, value)
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).clickable {
            if (expandedByDefault || value.length <= 19) copy() else expanded = !expanded
        }.padding(vertical = 6.dp)) {
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(if (expanded) value else value.abbreviated(), style = valueStyle,
                maxLines = if (expanded) Int.MAX_VALUE else 1, overflow = TextOverflow.Ellipsis)
        }
        IconButton(copy, Modifier.size(48.dp)) { Icon(Icons.Default.ContentCopy, "复制 $label", Modifier.size(20.dp)) }
    }
}

internal val MeshEaseOut = CubicBezierEasing(.23f, 1f, .32f, 1f)

@Composable
fun CollapsibleRoutes(vm: MeshViewModel, routes: List<String>) {
    var expanded by rememberSaveable(vm.active?.id) { mutableStateOf(false) }
    HorizontalDivider()
    if (routes.isEmpty()) {
        Text("暂无已审批子网路由", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        return
    }
    Column {
        Row(Modifier.fillMaxWidth().clickable(enabled = routes.size > 2) { expanded = !expanded }.heightIn(min = 48.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
            StatusBadge("子网路由 · ${routes.size} 条")
            if (routes.size > 2) Icon(if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                if (expanded) "收起路由" else "展开路由")
        }
        routes.take(2).forEach { RouteRow(vm, it) }
        AnimatedVisibility(visible = expanded && routes.size > 2,
            enter = expandVertically(tween(200, easing = MeshEaseOut)) + fadeIn(tween(200)),
            exit = shrinkVertically(tween(200, easing = MeshEaseOut)) + fadeOut(tween(200))) {
            Column { routes.drop(2).forEach { RouteRow(vm, it) } }
        }
    }
}

@Composable
private fun RouteRow(vm: MeshViewModel, cidr: String) {
    Row(Modifier.fillMaxWidth().clickable(onClick = copyAction(vm, "网段", cidr)).heightIn(min = 48.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text(cidr, Modifier.weight(1f), style = Numeric)
        Icon(Icons.Default.ContentCopy, "复制网段", Modifier.padding(horizontal = 14.dp).size(20.dp))
    }
}

package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.clickable
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.ui.graphics.Color
import io.mesh.android.storage.Profile

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfileSheet(vm: MeshViewModel, enabled: Boolean, close: () -> Unit) {
    var deleting by remember { mutableStateOf<Profile?>(null) }
    var renaming by remember { mutableStateOf<Profile?>(null) }
    ModalBottomSheet(onDismissRequest = close) {
        Text("管理网络", Modifier.padding(16.dp), style = MaterialTheme.typography.titleLarge)
        LazyColumn(Modifier.weight(1f, false)) {
            items(vm.profiles, key = { it.id }) { profile ->
                val current = profile.id == vm.active?.id
                ListItem(
                    modifier = Modifier.clickable(enabled) {
                        close()
                        if (!current) vm.select(profile.id)
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    leadingContent = { RadioButton(current, null) },
                    headlineContent = { Text(profile.name) },
                    supportingContent = { Text(if (current) "当前网络" else profile.nickname) },
                    trailingContent = {
                        Row {
                            IconButton({ renaming = profile }, enabled = enabled) {
                                Icon(Icons.Default.Edit, "重命名 ${profile.name}")
                            }
                            IconButton({ deleting = profile }, enabled = enabled) {
                                Icon(Icons.Default.DeleteOutline, "删除 ${profile.name}")
                            }
                        }
                    }
                )
            }
        }
        Button({ close(); vm.page = Page.JOIN }, Modifier.padding(16.dp).fillMaxWidth(), enabled) {
            Icon(Icons.Default.Add, null)
            Spacer(Modifier.width(8.dp))
            Text("加入新网络")
        }
    }
    renaming?.let { profile ->
        var name by remember(profile.id) { mutableStateOf(profile.name) }
        AlertDialog(onDismissRequest = { renaming = null },
            title = { Text("重命名网络") },
            text = {
                OutlinedTextField(name, { name = it }, singleLine = true, label = { Text("Profile 名称") })
            },
            dismissButton = { TextButton({ renaming = null }) { Text("取消") } },
            confirmButton = {
                TextButton({
                    renaming = null
                    vm.renameProfile(profile.id, name)
                }, enabled = enabled && name.isNotBlank() && name.trim() != profile.name) { Text("保存") }
            })
    }
    deleting?.let { profile ->
        AlertDialog(onDismissRequest = { deleting = null },
            title = { Text("删除 ${profile.name}？") },
            text = { Text("将永久删除此网络的本机身份。若已连接，将先断开 VPN。") },
            dismissButton = { TextButton({ deleting = null }) { Text("取消") } },
            confirmButton = {
                Button({ close(); vm.delete(profile.id) }, enabled = enabled,
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError)) { Text("确认删除") }
            })
    }
}

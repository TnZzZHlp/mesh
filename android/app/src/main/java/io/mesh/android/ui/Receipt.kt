package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.mesh.android.ui.theme.LocalMeshStatusColors
import io.mesh.android.storage.Profile

fun Profile.approvalInfo() = "Profile: $name\nRequest ID: $requestId\nNode ID: $nodeId"

@Composable
fun Receipt(vm: MeshViewModel, profile: Profile, finish: () -> Unit) {
    PageColumn {
        Icon(Icons.Default.CheckCircle, null, Modifier.align(Alignment.CenterHorizontally).size(68.dp),
            tint = LocalMeshStatusColors.current.connected)
        Text("入网申请已提交", Modifier.align(Alignment.CenterHorizontally), style = MaterialTheme.typography.headlineSmall)
        Text("请将以下信息发送给网络管理员审批", Modifier.align(Alignment.CenterHorizontally))
        Section {
            IdentifierRow(vm, "Profile 名称", profile.name)
            IdentifierRow(vm, "Request ID", profile.requestId)
            IdentifierRow(vm, "Node ID", profile.nodeId)
        }
        FilledTonalButton(copyAction(vm, "审批信息", profile.approvalInfo()), Modifier.fillMaxWidth()) {
            Icon(Icons.Default.ContentCopy, null)
            Spacer(Modifier.width(8.dp))
            Text("一键复制审批信息")
        }
        Button(finish, Modifier.fillMaxWidth()) { Text("完成") }
    }
}

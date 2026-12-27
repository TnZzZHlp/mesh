package io.mesh.android.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.mesh.android.storage.Profile
import io.mesh.android.ui.theme.MeshStatus
import io.mesh.android.ui.theme.Numeric

fun Profile.approvalInfo() = "Profile: $name\nRequest ID: $requestId\nNode ID: $nodeId"

@Composable
fun Receipt(vm: MeshViewModel, profile: Profile, finish: () -> Unit) {
    PageColumn {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Icon(Icons.Default.CheckCircle, null, Modifier.size(36.dp), tint = MeshStatus.connected)
            Text("入网申请已提交", style = MaterialTheme.typography.headlineSmall)
        }
        MeshCard(title = "审批步骤") {
            ApprovalStep(1, "复制下方的审批信息。")
            ApprovalStep(2, "将信息发送给网络管理员，等待审批。")
            ApprovalStep(3, "审批通过后，在首页选择此网络并连接。")
        }
        MeshCard(title = "入网回执") {
            IdentifierRow(vm, "Profile 名称", profile.name, expandedByDefault = true, valueStyle = MaterialTheme.typography.bodyLarge)
            IdentifierRow(vm, "Request ID", profile.requestId)
            IdentifierRow(vm, "Node ID", profile.nodeId)
        }
        Button(copyAction(vm, "审批信息", profile.approvalInfo()), Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
            Icon(Icons.Default.ContentCopy, null, Modifier.size(20.dp))
            Spacer(Modifier.width(8.dp))
            Text("一键复制审批信息")
        }
        OutlinedButton(finish, Modifier.fillMaxWidth()) { Text("返回首页") }
    }
}

@Composable
private fun ApprovalStep(number: Int, instruction: String) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Surface(shape = CircleShape, color = MaterialTheme.colorScheme.primaryContainer) {
            Box(Modifier.sizeIn(minWidth = 28.dp, minHeight = 28.dp), contentAlignment = Alignment.Center) {
                Text(number.toString(), style = Numeric)
            }
        }
        Text(instruction, style = MaterialTheme.typography.bodyMedium)
    }
}

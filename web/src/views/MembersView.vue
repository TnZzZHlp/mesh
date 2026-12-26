<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { MeshStore } from '@/composables/useMesh'
import { useRouter } from '@/composables/useRouter'
import type { Member, MemberRole } from '@/types/mesh'
import StatusBadge from '@/components/StatusBadge.vue'
import ModalDialog from '@/components/ModalDialog.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'

import { useUpgrades } from '@/composables/useUpgrades'
const props = defineProps<{ mesh: MeshStore }>()
const { nodes, refresh: refreshUpgrades } = useUpgrades(props.mesh, { poll: true })
watch(() => props.mesh.overview.value?.revision, (rev, prev) => {
  if (rev !== undefined && prev !== undefined && rev !== prev) {
    void refreshUpgrades()
  }
})
const { navigate } = useRouter()

async function raiseMtuForIpv6() {
  const ov = props.mesh.overview.value
  if (!ov || ov.inner_mtu >= 1280) return
  await props.mesh.handleUpdateMtu(1280)
}

function goToMtuSettings() {
  approving.value = undefined
  editing.value = undefined
  restoring.value = undefined
  navigate('settings')
}

type FilterTab = 'all' | 'pending' | 'active' | 'revoked'
const tab = ref<FilterTab>('all')
const search = ref('')

const optionalRoles: MemberRole[] = ['Admin']

// Approve modal state
const approving = ref<Member>()
const approveIpsInput = ref('')

// Edit modal state (ZeroTier-style Managed IPs editor)
const editing = ref<Member>()
const editNick = ref('')
const editRoles = ref<MemberRole[]>([])
const editIps = ref<string[]>([])
const newIpInput = ref('')
const previewBusy = ref(false)
let editSessionToken = 0

// Revoke confirm state
const revoking = ref<Member>()

// Restore modal state
const restoring = ref<Member>()
const restoreIpsInput = ref('')
const restoreNetworkUuid = ref<string>()

watch(() => props.mesh.selected.value, () => {
  approving.value = undefined
  closeEdit()
  revoking.value = undefined
  closeRestore()
})

const counts = computed(() => {
  const all = props.mesh.members.value
  return {
    all: all.filter(m => m.status !== 'revoked').length,
    pending: all.filter(m => m.status === 'pending').length,
    active: all.filter(m => m.status === 'active').length,
    revoked: all.filter(m => m.status === 'revoked').length,
  }
})

const filtered = computed(() => {
  const q = search.value.trim().toLowerCase()
  return props.mesh.members.value.filter(m => {
    if (tab.value === 'all') {
      if (m.status === 'revoked') return false
    } else if (m.status !== tab.value) {
      return false
    }
    if (!q) return true
    return (
      (m.nickname ?? '').toLowerCase().includes(q)
      || m.node_id.toLowerCase().includes(q)
      || (m.virtual_ip ?? '').toLowerCase().includes(q)
      || (m.managed_ips ?? []).some(ip => ip.toLowerCase().includes(q))
    )
  })
})

function memberIps(m: Member): string[] {
  if (m.managed_ips?.length) return m.managed_ips
  return m.virtual_ip ? [m.virtual_ip] : []
}

function openApprove(m: Member) {
  approving.value = m
  approveIpsInput.value = ''
}

async function submitApprove() {
  const target = approving.value
  if (!target) return
  const fixedIps = approveIpsInput.value
    .split(/[\s,]+/)
    .map(s => s.trim())
    .filter(Boolean)
  const ok = await props.mesh.run(
    () => props.mesh.api.value.approve(target.node_id, fixedIps.length ? fixedIps : undefined),
    `已批准 ${target.nickname || target.short_id}`
  )
  if (ok) approving.value = undefined
}

function openEdit(m: Member) {
  editSessionToken += 1
  previewBusy.value = false
  editing.value = m
  editNick.value = m.nickname ?? ''
  editRoles.value = [...m.roles]
  editIps.value = [...memberIps(m)]
  newIpInput.value = ''
}

function closeEdit() {
  editSessionToken += 1
  previewBusy.value = false
  editing.value = undefined
}

function addManagedIp() {
  const raw = newIpInput.value.trim()
  if (!raw) return
  if (!editIps.value.includes(raw)) {
    editIps.value.push(raw)
  }
  newIpInput.value = ''
}

function removeManagedIp(index: number) {
  editIps.value.splice(index, 1)
}

async function autoAssignEditing() {
  const target = editing.value
  if (!target || previewBusy.value) return
  const targetId = target.node_id
  const token = editSessionToken
  previewBusy.value = true
  try {
    const res = await props.mesh.api.value.autoAssignMemberIps(targetId, editIps.value)
    if (editSessionToken !== token || editing.value?.node_id !== targetId) return
    const added = res.added_ips ?? []
    for (const ip of added) {
      if (!editIps.value.includes(ip)) editIps.value.push(ip)
    }
    if (!added.length) {
      await props.mesh.run(async () => {}, '当前已包含所有已启用地址池的协议族，无需补充')
    }
  } catch (e) {
    if (editSessionToken === token && editing.value?.node_id === targetId) {
      await props.mesh.run(async () => { throw e })
    }
  } finally {
    if (editSessionToken === token) {
      previewBusy.value = false
    }
  }
}

async function submitEdit() {
  const target = editing.value
  if (!target || previewBusy.value) return
  if (newIpInput.value.trim()) {
    addManagedIp()
  }
  const ok = await props.mesh.run(
    () => props.mesh.api.value.updateMember(target.node_id, editNick.value.trim(), editRoles.value, editIps.value),
    `已更新成员 ${editNick.value.trim() || target.short_id}`
  )
  if (ok) editing.value = undefined
}

async function confirmRevoke() {
  const target = revoking.value
  if (!target) return
  const ok = await props.mesh.run(
    () => props.mesh.api.value.revoke(target.node_id),
    `已撤销 ${target.nickname || target.short_id}`
  )
  if (ok) revoking.value = undefined
}

function openRestore(m: Member) {
  restoring.value = m
  restoreIpsInput.value = ''
  restoreNetworkUuid.value = props.mesh.selected.value
}

function closeRestore() {
  restoring.value = undefined
  restoreIpsInput.value = ''
  restoreNetworkUuid.value = undefined
}

async function submitRestore() {
  const target = restoring.value
  if (!target) return
  if (restoreNetworkUuid.value && restoreNetworkUuid.value !== props.mesh.selected.value) {
    closeRestore()
    return
  }
  const fixedIps = restoreIpsInput.value
    .split(/[\s,]+/)
    .map(s => s.trim())
    .filter(Boolean)
  const ok = await props.mesh.run(
    () => props.mesh.api.value.restore(target.node_id, fixedIps.length ? fixedIps : undefined),
    `已恢复 ${target.nickname || target.short_id}`
  )
  if (ok) closeRestore()
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1>成员管理</h1>
        <p class="sub">审批新节点入网、自定义 Managed IPv4/IPv6 地址、调整角色或撤销访问权限</p>
      </div>
    </div>

    <div class="toolbar">
      <div class="tabs" role="tablist">
        <button
          v-for="item in ([
            ['all', '当前成员'],
            ['pending', '待审批'],
            ['active', '活跃'],
            ['revoked', '已撤销'],
          ] as [FilterTab, string][])"
          :key="item[0]"
          type="button"
          class="tab-btn"
          :class="{ active: tab === item[0] }"
          @click="tab = item[0]"
        >
          {{ item[1] }} <span class="tab-count">{{ counts[item[0]] }}</span>
        </button>
      </div>
      <input v-model="search" class="search-input" placeholder="搜索昵称 / IPv4 / IPv6 / NodeId…" aria-label="搜索成员">
    </div>

    <section class="card table-card">
      <div v-if="!filtered.length" class="empty-state">暂无符合条件的成员</div>
      <div v-else class="scroll">
        <table>
          <thead>
            <tr>
              <th>节点</th>
              <th>状态</th>
              <th>Managed IPs (v4 / v6)</th>
              <th>角色</th>
              <th>申请时间</th>
              <th class="col-actions">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="m in filtered" :key="m.node_id">
              <td :title="m.node_id">
                <div class="cell-primary">{{ m.nickname || '未命名节点' }}</div>
                <div class="cell-sub mono">{{ m.short_id }}</div>
                <div v-if="nodes[m.node_id]" class="cell-sub mono">
                  {{ nodes[m.node_id].version }} · {{ nodes[m.node_id].target }}
                  <span class="tag" :title="nodes[m.node_id].detail">{{ nodes[m.node_id].phase }}</span>
                </div>
              </td>
              <td><StatusBadge :value="m.status" /></td>
              <td>
                <div v-if="memberIps(m).length" class="ip-stack mono">
                  <span v-for="ip in memberIps(m)" :key="ip" class="ip-item">{{ ip }}</span>
                </div>
                <span v-else class="muted">—</span>
              </td>
              <td>
                <div v-if="m.roles.length" class="role-pills">
                  <span v-for="r in m.roles" :key="r" class="tag">{{ r }}</span>
                </div>
                <span v-else class="muted">—</span>
              </td>
              <td class="mono muted">{{ new Date(m.created_at * 1000).toLocaleString() }}</td>
              <td class="col-actions">
                <template v-if="m.status === 'pending'">
                  <button type="button" class="primary btn-xs" :disabled="mesh.busy.value" @click="openApprove(m)">审批</button>
                </template>
                <template v-else-if="m.status === 'active'">
                  <button type="button" class="btn-xs" :disabled="mesh.busy.value" @click="openEdit(m)">编辑</button>
                  <button type="button" class="btn-xs btn-danger-ghost" :disabled="mesh.busy.value" @click="revoking = m">撤销</button>
                </template>
                <template v-else-if="m.status === 'revoked'">
                  <button type="button" class="primary btn-xs" :disabled="mesh.busy.value" @click="openRestore(m)">恢复</button>
                </template>
                <span v-else class="muted">—</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Approve Modal -->
    <ModalDialog :open="!!approving" title="审批节点入网" width="460px" @close="approving = undefined">
      <form v-if="approving" class="form-stack" @submit.prevent="submitApprove">
        <div class="info-box">
          <strong>{{ approving.nickname || '未命名节点' }}</strong>
          <code class="mono">{{ approving.node_id }}</code>
        </div>
        <div v-if="mesh.overview.value && mesh.overview.value.inner_mtu < 1280" class="callout callout-warn">
          <div>
            <strong>当前网络 Inner MTU 为 {{ mesh.overview.value.inner_mtu }} B</strong>
            <span>分配 IPv6 地址前需先将网络 MTU 提升至 ≥ 1280 B。</span>
          </div>
          <div class="head-actions">
            <button type="button" class="primary btn-xs" :disabled="mesh.busy.value" @click="raiseMtuForIpv6">
              一键设为 1280
            </button>
            <button type="button" class="btn-xs" :disabled="mesh.busy.value" @click="goToMtuSettings">
              前往设置
            </button>
          </div>
        </div>
        <label class="field">
          <span>固定 Managed IPs（可选，多个用逗号或空格分隔）</span>
          <input v-model="approveIpsInput" placeholder="留空按地址池随机分配 IPv4 + IPv6" :disabled="mesh.busy.value">
          <small>支持 IPv4 / IPv6 及可选掩码（如 10.203.0.10/24, fd00::10/64）</small>
        </label>
        <div class="modal-actions">
          <button type="button" :disabled="mesh.busy.value" @click="approving = undefined">取消</button>
          <button type="submit" class="primary" :disabled="mesh.busy.value">确认批准</button>
        </div>
      </form>
    </ModalDialog>

    <!-- Edit Member Modal -->
    <ModalDialog :open="!!editing" title="编辑成员与 Managed IPs" width="520px" @close="closeEdit">
      <form v-if="editing" class="form-stack" @submit.prevent="submitEdit">
        <div class="info-box">
          <strong>{{ editing.nickname || '未命名节点' }}</strong>
          <code class="mono">{{ editing.short_id }}</code>
        </div>
        <label class="field">
          <span>节点昵称</span>
          <input v-model="editNick" placeholder="留空则清除昵称" maxlength="80" :disabled="mesh.busy.value">
        </label>
        <div v-if="mesh.overview.value && mesh.overview.value.inner_mtu < 1280" class="callout callout-warn">
          <div>
            <strong>当前网络 Inner MTU 为 {{ mesh.overview.value.inner_mtu }} B</strong>
            <span>分配 IPv6 地址前需先将网络 MTU 提升至 ≥ 1280 B。</span>
          </div>
          <div class="head-actions">
            <button type="button" class="primary btn-xs" :disabled="mesh.busy.value" @click="raiseMtuForIpv6">
              一键设为 1280
            </button>
            <button type="button" class="btn-xs" :disabled="mesh.busy.value" @click="goToMtuSettings">
              前往设置
            </button>
          </div>
        </div>
        <div class="field">
          <div class="field-head-row">
            <span>Managed IPs（IPv4 / IPv6，修改后节点自动热更新）</span>
            <button type="button" class="btn-xs" :disabled="mesh.busy.value || previewBusy" @click="autoAssignEditing">
              + 自动分配
            </button>
          </div>
          <div v-if="editIps.length" class="managed-ip-list">
            <div v-for="(ip, idx) in editIps" :key="`${ip}-${idx}`" class="managed-ip-row">
              <code class="mono">{{ ip }}</code>
              <button
                type="button"
                class="btn-xs btn-danger-ghost"
                :disabled="mesh.busy.value || previewBusy"
                :aria-label="`移除 ${ip}`"
                @click="removeManagedIp(idx)"
              >
                移除
              </button>
            </div>
          </div>
          <div v-else class="empty-inline muted">暂无分配的虚拟 IP</div>
          <div class="ip-add-row">
            <input
              v-model.trim="newIpInput"
              placeholder="添加 IPv4 或 IPv6（如 10.203.0.88/24 或 fd00::88/64）"
              :disabled="mesh.busy.value || previewBusy"
              @keydown.enter.prevent="addManagedIp"
            >
            <button type="button" class="btn-sm" :disabled="mesh.busy.value || previewBusy || !newIpInput.trim()" @click="addManagedIp">
              添加
            </button>
          </div>
          <small>省略掩码时将自动匹配所属网段池掩码（不在任何池内时默认 /32 或 /128）</small>
        </div>
        <div class="field">
          <span>成员角色</span>
          <div class="check-grid">
            <label class="check-row"><input type="checkbox" checked disabled><span>Member（必选）</span></label>
            <label v-for="role in optionalRoles" :key="role" class="check-row">
              <input v-model="editRoles" type="checkbox" :value="role" :disabled="mesh.busy.value">
              <span>{{ role }}</span>
            </label>
          </div>
        </div>
        <div class="modal-actions">
          <button type="button" :disabled="mesh.busy.value" @click="closeEdit">取消</button>
          <button type="submit" class="primary" :disabled="mesh.busy.value || previewBusy">保存修改</button>
        </div>
      </form>
    </ModalDialog>

    <!-- Restore Modal -->
    <ModalDialog :open="!!restoring" title="恢复已撤销成员" width="460px" @close="closeRestore">
      <form v-if="restoring" class="form-stack" @submit.prevent="submitRestore">
        <div class="info-box">
          <strong>{{ restoring.nickname || '未命名节点' }}</strong>
          <code class="mono">{{ restoring.node_id }}</code>
        </div>
        <div v-if="mesh.overview.value && mesh.overview.value.inner_mtu < 1280" class="callout callout-warn">
          <div>
            <strong>当前网络 Inner MTU 为 {{ mesh.overview.value.inner_mtu }} B</strong>
            <span>分配 IPv6 地址前需先将网络 MTU 提升至 ≥ 1280 B。</span>
          </div>
          <div class="head-actions">
            <button type="button" class="primary btn-xs" :disabled="mesh.busy.value" @click="raiseMtuForIpv6">
              一键设为 1280
            </button>
            <button type="button" class="btn-xs" :disabled="mesh.busy.value" @click="goToMtuSettings">
              前往设置
            </button>
          </div>
        </div>
        <label class="field">
          <span>固定 Managed IPs（可选，多个用逗号或空格分隔）</span>
          <input v-model="restoreIpsInput" placeholder="留空自动恢复原 IP 或按地址池分配" :disabled="mesh.busy.value">
          <small>将保留原昵称与角色，节点恢复后可重新接入并续期凭据</small>
        </label>
        <div class="modal-actions">
          <button type="button" :disabled="mesh.busy.value" @click="closeRestore">取消</button>
          <button type="submit" class="primary" :disabled="mesh.busy.value">确认恢复</button>
        </div>
      </form>
    </ModalDialog>

    <!-- Revoke Confirm -->
    <ConfirmDialog
      :open="!!revoking"
      title="撤销成员"
      :message="`确定撤销「${revoking?.nickname || revoking?.short_id}」？撤销后将立即断开其连接并移除相关子网路由。`"
      confirm-text="确认撤销"
      danger
      :busy="mesh.busy.value"
      @cancel="revoking = undefined"
      @confirm="confirmRevoke"
    />
  </div>
</template>

<style scoped>
.ip-stack {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.ip-item {
  font-size: 12px;
  line-height: 1.35;
  overflow-wrap: anywhere;
}

.field-head-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.managed-ip-list {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--border);
  background: #000000;
}

.managed-ip-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 7px 10px;
  border-bottom: 1px solid var(--border);
}

.managed-ip-row:last-child {
  border-bottom: none;
}

.managed-ip-row code {
  font-size: 12px;
  overflow-wrap: anywhere;
}

.empty-inline {
  padding: 10px;
  border: 1px dashed var(--border);
  font-size: 12px;
}

.ip-add-row {
  display: flex;
  gap: 8px;
}

.ip-add-row input {
  flex: 1;
  min-width: 0;
}
</style>

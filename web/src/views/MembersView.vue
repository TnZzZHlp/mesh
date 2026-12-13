<script setup lang="ts">
import { computed, ref } from 'vue'
import type { MeshStore } from '@/composables/useMesh'
import type { Member, MemberRole } from '@/types/mesh'
import StatusBadge from '@/components/StatusBadge.vue'
import ModalDialog from '@/components/ModalDialog.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'

const props = defineProps<{ mesh: MeshStore }>()

type FilterTab = 'all' | 'pending' | 'active' | 'revoked'
const tab = ref<FilterTab>('all')
const search = ref('')

const optionalRoles: MemberRole[] = ['Admin', 'Relay', 'SubnetRouter']

// Approve modal state
const approving = ref<Member>()
const fixedIp = ref('')
const asRelay = ref(false)

// Edit modal state
const editing = ref<Member>()
const editNick = ref('')
const editRoles = ref<MemberRole[]>([])

// Revoke confirm state
const revoking = ref<Member>()

const counts = computed(() => {
  const all = props.mesh.members.value
  return {
    all: all.length,
    pending: all.filter(m => m.status === 'pending').length,
    active: all.filter(m => m.status === 'active').length,
    revoked: all.filter(m => m.status === 'revoked').length,
  }
})

const filtered = computed(() => {
  const q = search.value.trim().toLowerCase()
  return props.mesh.members.value.filter(m => {
    if (tab.value !== 'all' && m.status !== tab.value) return false
    if (!q) return true
    return (
      (m.nickname ?? '').toLowerCase().includes(q)
      || m.node_id.toLowerCase().includes(q)
      || (m.virtual_ip ?? '').includes(q)
    )
  })
})

function openApprove(m: Member) {
  approving.value = m
  fixedIp.value = ''
  asRelay.value = false
}

async function submitApprove() {
  const target = approving.value
  if (!target) return
  const ok = await props.mesh.run(
    () => props.mesh.api.value.approve(target.node_id, asRelay.value, fixedIp.value.trim() || undefined),
    `已批准 ${target.nickname || target.short_id}`
  )
  if (ok) approving.value = undefined
}

function openEdit(m: Member) {
  editing.value = m
  editNick.value = m.nickname ?? ''
  editRoles.value = [...m.roles]
}

async function submitEdit() {
  const target = editing.value
  if (!target) return
  const ok = await props.mesh.run(
    () => props.mesh.api.value.updateMember(target.node_id, editNick.value.trim(), editRoles.value),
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
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1>成员管理</h1>
        <p class="sub">审批新节点入网、分配虚拟 IP、调整角色或撤销访问权限</p>
      </div>
    </div>

    <div class="toolbar">
      <div class="tabs" role="tablist">
        <button
          v-for="item in ([
            ['all', '全部'],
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
      <input v-model="search" class="search-input" placeholder="搜索昵称 / IP / NodeId…" aria-label="搜索成员">
    </div>

    <section class="card table-card">
      <div v-if="!filtered.length" class="empty-state">暂无符合条件的成员</div>
      <div v-else class="scroll">
        <table>
          <thead>
            <tr>
              <th>节点</th>
              <th>状态</th>
              <th>虚拟 IP</th>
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
              </td>
              <td><StatusBadge :value="m.status" /></td>
              <td class="mono">{{ m.virtual_ip || '—' }}</td>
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
                <span v-else class="muted">—</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Approve Modal -->
    <ModalDialog :open="!!approving" title="审批节点入网" width="430px" @close="approving = undefined">
      <form v-if="approving" class="form-stack" @submit.prevent="submitApprove">
        <div class="info-box">
          <strong>{{ approving.nickname || '未命名节点' }}</strong>
          <code class="mono">{{ approving.node_id }}</code>
        </div>
        <label class="field">
          <span>固定虚拟 IP（可选）</span>
          <input v-model.trim="fixedIp" placeholder="留空自动分配" :disabled="mesh.busy.value">
        </label>
        <label class="check-row">
          <input v-model="asRelay" type="checkbox" :disabled="mesh.busy.value">
          <span>授予 Relay（单跳中继）角色</span>
        </label>
        <div class="modal-actions">
          <button type="button" :disabled="mesh.busy.value" @click="approving = undefined">取消</button>
          <button type="submit" class="primary" :disabled="mesh.busy.value">确认批准</button>
        </div>
      </form>
    </ModalDialog>

    <!-- Edit Member Modal -->
    <ModalDialog :open="!!editing" title="编辑成员信息" width="440px" @close="editing = undefined">
      <form v-if="editing" class="form-stack" @submit.prevent="submitEdit">
        <div class="info-box">
          <span class="mono">{{ editing.virtual_ip }}</span>
          <code class="mono">{{ editing.short_id }}</code>
        </div>
        <label class="field">
          <span>节点昵称</span>
          <input v-model="editNick" placeholder="留空则清除昵称" maxlength="80" :disabled="mesh.busy.value">
        </label>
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
          <button type="button" :disabled="mesh.busy.value" @click="editing = undefined">取消</button>
          <button type="submit" class="primary" :disabled="mesh.busy.value">保存修改</button>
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

<script setup lang="ts">
import { ref } from 'vue'
import type { MeshStore } from '@/composables/useMesh'
import type { PasskeySummary, Status } from '@/types/mesh'
import ModalDialog from '@/components/ModalDialog.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import CreateNetworkModal from '@/components/CreateNetworkModal.vue'

const props = defineProps<{ mesh: MeshStore; session: Status }>()

const addKeyOpen = ref(false)
const keyLabel = ref('')
const deletingKey = ref<PasskeySummary>()
const createNetOpen = ref(false)

async function submitAddKey() {
  const name = keyLabel.value.trim()
  if (!name) return
  if (await props.mesh.handleAddPasskey(name)) {
    keyLabel.value = ''
    addKeyOpen.value = false
  }
}

async function confirmDeleteKey() {
  const target = deletingKey.value
  if (!target) return
  if (await props.mesh.handleDeletePasskey(target.id, target.label)) {
    deletingKey.value = undefined
  }
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1>安全与设置</h1>
        <p class="sub">管理 WebAuthn 通行密钥、多网络列表与控制台安全参数</p>
      </div>
    </div>

    <!-- Passkeys Section -->
    <section class="card table-card">
      <div class="peer-head">
        <div>
          <h2>通行密钥 (Passkeys)</h2>
          <p class="sub">至少保留 1 把通行密钥以保护管理控制台 · {{ session.rp_origin }}</p>
        </div>
        <button type="button" class="primary btn-sm" :disabled="mesh.busy.value" @click="addKeyOpen = true">
          + 绑定新 Passkey
        </button>
      </div>
      <div v-if="!mesh.overview.value?.passkeys.length" class="empty-state">暂无通行密钥</div>
      <div v-else class="scroll">
        <table>
          <thead>
            <tr>
              <th>设备备注</th>
              <th>绑定时间</th>
              <th class="col-actions">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="key in mesh.overview.value.passkeys" :key="key.id">
              <td><strong>{{ key.label }}</strong></td>
              <td class="mono muted">{{ new Date(key.created_at * 1000).toLocaleString() }}</td>
              <td class="col-actions">
                <button
                  type="button"
                  class="btn-xs btn-danger-ghost"
                  :disabled="mesh.busy.value || mesh.overview.value.passkeys.length <= 1"
                  :title="mesh.overview.value.passkeys.length <= 1 ? '至少保留一把通行密钥' : '删除此密钥'"
                  @click="deletingKey = key"
                >
                  删除
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Networks Management Section -->
    <section class="card table-card">
      <div class="peer-head">
        <div>
          <h2>所有网络</h2>
          <p class="sub">当前控制面数据库共管理 {{ mesh.choices.value.length }} 个独立 Mesh 网络</p>
        </div>
        <button type="button" class="btn-sm" :disabled="mesh.busy.value" @click="createNetOpen = true">
          + 新建网络
        </button>
      </div>
      <div class="scroll">
        <table>
          <thead>
            <tr>
              <th>网段 (CIDR)</th>
              <th>UUID</th>
              <th>活跃 / 待审</th>
              <th>MTU</th>
              <th>Revision</th>
              <th class="col-actions">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="n in mesh.choices.value" :key="n.network_uuid">
              <td class="mono"><strong>{{ n.cidr }}</strong></td>
              <td class="mono muted" :title="n.network_uuid">{{ n.network_uuid.slice(0, 12) }}…</td>
              <td class="mono">{{ n.active_members }} / {{ n.pending_members }}</td>
              <td class="mono">{{ n.inner_mtu }}</td>
              <td class="mono">#{{ n.revision }}</td>
              <td class="col-actions">
                <span v-if="n.network_uuid === mesh.selected.value" class="tag tag-accent">当前选中</span>
                <button v-else type="button" class="btn-xs" :disabled="mesh.busy.value" @click="mesh.switchNetwork(n.network_uuid)">
                  切换
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Add Passkey Modal -->
    <ModalDialog :open="addKeyOpen" title="绑定备用 Passkey" width="420px" @close="addKeyOpen = false">
      <form class="form-stack" @submit.prevent="submitAddKey">
        <label class="field">
          <span>设备备注名</span>
          <input v-model="keyLabel" required maxlength="80" placeholder="例如 YubiKey 5 / MacBook Touch ID" :disabled="mesh.busy.value" autofocus>
        </label>
        <div class="modal-actions">
          <button type="button" :disabled="mesh.busy.value" @click="addKeyOpen = false">取消</button>
          <button type="submit" class="primary" :disabled="mesh.busy.value || !keyLabel.trim()">开始设备验证</button>
        </div>
      </form>
    </ModalDialog>

    <!-- Delete Passkey Confirm -->
    <ConfirmDialog
      :open="!!deletingKey"
      title="删除通行密钥"
      :message="`确定删除通行密钥「${deletingKey?.label}」？删除后该设备将无法用于解锁控制台。`"
      confirm-text="确认删除"
      danger
      :busy="mesh.busy.value"
      @cancel="deletingKey = undefined"
      @confirm="confirmDeleteKey"
    />

    <CreateNetworkModal
      :open="createNetOpen"
      :busy="mesh.busy.value"
      :on-create="mesh.handleCreateNetwork"
      @close="createNetOpen = false"
    />
  </div>
</template>

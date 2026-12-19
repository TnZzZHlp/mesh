<script setup lang="ts">
import { computed, ref } from 'vue'
import type { MeshStore } from '@/composables/useMesh'
import { useRouter } from '@/composables/useRouter'
import type { RouteEntry } from '@/types/mesh'
import PeerPolicies from '@/components/PeerPolicies.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import ModalDialog from '@/components/ModalDialog.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import SelectMenu from '@/components/SelectMenu.vue'

const props = defineProps<{ mesh: MeshStore }>()
const { navigate } = useRouter()

async function raiseMtuForIpv6() {
  const ov = props.mesh.overview.value
  if (!ov || ov.inner_mtu >= 1280) return
  await props.mesh.handleUpdateMtu(1280)
}

function goToMtuSettings() {
  modalOpen.value = false
  navigate('settings')
}

const gatewayOptions = computed(() =>
  props.mesh.activeMembers.value.map(m => ({
    value: m.node_id,
    label: m.nickname || m.short_id,
    sub: m.virtual_ip || '—',
  }))
)

const modalOpen = ref(false)
const oldCidr = ref<string>()
const cidr = ref('')
const gateway = ref('')
const snat = ref(false)
const deleting = ref<RouteEntry>()

function nodeIdHex(route: RouteEntry) {
  return route.gateway_node_id.map(b => b.toString(16).padStart(2, '0')).join('')
}

function gatewayDisplay(route: RouteEntry) {
  const id = nodeIdHex(route)
  const member = props.mesh.members.value.find(m => m.node_id === id)
  return member ? `${member.nickname || member.short_id} (${member.virtual_ip || '—'})` : id.slice(0, 12)
}

function openCreate() {
  oldCidr.value = undefined
  cidr.value = ''
  gateway.value = ''
  snat.value = false
  modalOpen.value = true
}

function openEdit(route: RouteEntry) {
  oldCidr.value = route.cidr
  cidr.value = route.cidr
  gateway.value = nodeIdHex(route)
  snat.value = route.snat_enabled
  modalOpen.value = true
}

async function submit() {
  const isEdit = !!oldCidr.value
  const ok = await props.mesh.run(
    () => props.mesh.api.value.saveRoute(cidr.value.trim(), gateway.value, snat.value, oldCidr.value),
    isEdit ? `路由 ${cidr.value.trim()} 已更新` : `路由 ${cidr.value.trim()} 已新增`
  )
  if (ok) modalOpen.value = false
}

async function confirmDelete() {
  const target = deleting.value
  if (!target) return
  const ok = await props.mesh.run(
    () => props.mesh.api.value.deleteRoute(target.cidr),
    `已删除路由 ${target.cidr}`
  )
  if (ok) deleting.value = undefined
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1>子网路由</h1>
        <p class="sub">配置单一网关转发的外部子网 CIDR 与 SNAT 策略</p>
      </div>
      <button type="button" class="primary btn-sm" :disabled="mesh.busy.value || !mesh.activeMembers.value.length" @click="openCreate">
        + 新增路由
      </button>
    </div>

    <section class="card table-card">
      <div v-if="!mesh.overview.value?.routes.length" class="empty-state">
        当前网络暂无已批准的子网路由
      </div>
      <div v-else class="scroll">
        <table>
          <thead>
            <tr>
              <th>目标网段 (CIDR)</th>
              <th>网关节点</th>
              <th>转发模式</th>
              <th class="col-actions">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="route in mesh.overview.value.routes" :key="route.cidr">
              <td class="mono">{{ route.cidr }}</td>
              <td>{{ gatewayDisplay(route) }}</td>
              <td><StatusBadge :value="route.snat_enabled ? 'SNAT' : 'Direct'" /></td>
              <td class="col-actions">
                <button type="button" class="btn-xs" :disabled="mesh.busy.value" @click="openEdit(route)">编辑</button>
                <button type="button" class="btn-xs btn-danger-ghost" :disabled="mesh.busy.value" @click="deleting = route">删除</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <PeerPolicies :key="mesh.selected.value" :mesh="mesh" :options="gatewayOptions" />

    <ModalDialog :open="modalOpen" :title="oldCidr ? '编辑子网路由' : '新增子网路由'" width="440px" @close="modalOpen = false">
      <form class="form-stack" @submit.prevent="submit">
        <div v-if="mesh.overview.value && mesh.overview.value.inner_mtu < 1280" class="callout callout-warn">
          <div>
            <strong>当前网络 Inner MTU 为 {{ mesh.overview.value.inner_mtu }} B</strong>
            <span>配置 IPv6 子网路由前需先将网络 MTU 提升至 ≥ 1280 B。</span>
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
          <span>目标网段 (IPv4 / IPv6 CIDR)</span>
          <input v-model.trim="cidr" required placeholder="例如 192.168.10.0/24 或 fd00:10::/48" :disabled="mesh.busy.value">
          <small>支持 IPv4 与 IPv6 子网路由；不可与虚拟网段池或已有路由重叠，禁止 0.0.0.0/0 与 ::/0</small>
        </label>
        <div class="field">
          <span>出口网关节点</span>
          <SelectMenu
            v-model="gateway"
            :options="gatewayOptions"
            placeholder="选择活跃成员作为单一网关"
            :disabled="mesh.busy.value"
            aria-label="出口网关节点"
          />
        </div>
        <label class="check-row">
          <input v-model="snat" type="checkbox" :disabled="mesh.busy.value">
          <span>启用 SNAT（源地址伪装）</span>
        </label>
        <div class="modal-actions">
          <button type="button" :disabled="mesh.busy.value" @click="modalOpen = false">取消</button>
          <button type="submit" class="primary" :disabled="mesh.busy.value || !cidr || !gateway">
            {{ oldCidr ? '保存修改' : '确认新增' }}
          </button>
        </div>
      </form>
    </ModalDialog>

    <ConfirmDialog
      :open="!!deleting"
      title="删除子网路由"
      :message="`确定删除子网路由 ${deleting?.cidr}？`"
      confirm-text="确认删除"
      danger
      :busy="mesh.busy.value"
      @cancel="deleting = undefined"
      @confirm="confirmDelete"
    />
  </div>
</template>

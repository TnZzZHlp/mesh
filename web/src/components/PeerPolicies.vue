<script setup lang="ts">
import { computed, ref } from 'vue'
import type { MeshStore } from '@/composables/useMesh'
import type { PeerPathOverride } from '@/types/mesh'
import ModalDialog from '@/components/ModalDialog.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import SelectMenu from '@/components/SelectMenu.vue'
import RelayEditor from '@/components/RelayEditor.vue'

const { mesh, options } = defineProps<{ mesh: MeshStore; options: { value: string; label: string; sub: string }[] }>()
const rules = computed(() => mesh.overview.value?.peer_path_overrides ?? [])
const draft = ref<PeerPathOverride>()
const editing = ref(false)
const both = ref(false)
const deleting = ref<PeerPathOverride>()
const name = (id: string) => options.find(o => o.value === id)?.label || id.slice(0, 12)
const candidates = computed(() => options.filter(o => o.value !== draft.value?.src_node_id && o.value !== draft.value?.dst_node_id))
const endpoints = (other: string) => options.filter(o => o.value !== other && !draft.value?.relays.includes(o.value))

function open(rule?: PeerPathOverride) {
  editing.value = !!rule
  both.value = false
  draft.value = rule ? { ...rule, relays: [...rule.relays] } : { src_node_id: '', dst_node_id: '', relays: [] }
}
async function save() {
  if (draft.value && await mesh.setPeerPath(draft.value, both.value)) draft.value = undefined
}
async function remove() {
  if (deleting.value && await mesh.deletePeerPath(deleting.value)) deleting.value = undefined
}
</script>

<template>
  <div class="page-head">
    <h2>节点路径策略（全网控制面）</h2>
    <button type="button" class="primary btn-sm" :disabled="mesh.busy.value || options.length < 2" @click="open()">+ 新增策略</button>
  </div>
  <section class="card table-card">
    <div v-if="!rules.length" class="empty-state">当前网络暂无节点路径策略</div>
    <div v-else class="scroll">
      <table>
        <thead><tr><th>源节点</th><th>路径链路</th><th>目标节点</th><th class="col-actions">操作</th></tr></thead>
        <tbody>
          <tr v-for="r in rules" :key="r.src_node_id + r.dst_node_id">
            <td>{{ name(r.src_node_id) }}</td>
            <td>{{ r.relays.map(name).join(' → ') || '直连' }}</td>
            <td>{{ name(r.dst_node_id) }}</td>
            <td class="col-actions">
              <button type="button" class="btn-xs" :disabled="mesh.busy.value" @click="open(r)">编辑</button>
              <button type="button" class="btn-xs btn-danger-ghost" :disabled="mesh.busy.value" @click="deleting = r">删除</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
  <ModalDialog :open="!!draft" :title="editing ? '编辑节点路径策略' : '新增节点路径策略'" width="460px" @close="draft = undefined">
    <form v-if="draft" class="form-stack" @submit.prevent="save">
      <div class="field">
        <span>源节点</span>
        <SelectMenu v-model="draft.src_node_id" :disabled="editing" :options="endpoints(draft.dst_node_id)" aria-label="源节点" />
      </div>
      <div class="field">
        <span>目标节点</span>
        <SelectMenu v-model="draft.dst_node_id" :disabled="editing" :options="endpoints(draft.src_node_id)" aria-label="目标节点" />
      </div>
      <RelayEditor v-if="draft.src_node_id && draft.dst_node_id" v-model="draft.relays" :options="candidates" />
      <label class="check-row"><input v-model="both" type="checkbox">同时配置反向对称路径</label>
      <div class="modal-actions">
        <button type="button" @click="draft = undefined">取消</button>
        <button type="submit" class="primary" :disabled="mesh.busy.value || !draft.src_node_id || !draft.dst_node_id || draft.relays.includes('')">保存策略</button>
      </div>
    </form>
  </ModalDialog>
  <ConfirmDialog :open="!!deleting" title="删除节点路径策略"
    :message="deleting ? name(deleting.src_node_id) + ' → ' + name(deleting.dst_node_id) : ''"
    confirm-text="确认删除" danger :busy="mesh.busy.value" @cancel="deleting = undefined" @confirm="remove" />
</template>

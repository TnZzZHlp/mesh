<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import type { MeshStore } from '@/composables/useMesh'
import type { PeerRow } from '@/services/topology'
import SelectMenu from '@/components/SelectMenu.vue'
import RelayEditor from '@/components/RelayEditor.vue'

const { mesh, peer } = defineProps<{ mesh: MeshStore; peer: PeerRow }>()
const mode = ref('auto')
const relays = ref<string[]>([])
const loading = ref(true)
const error = ref('')
const peers = computed(() => mesh.topology.value?.peers ?? [])
const options = computed(() => peers.value
  .filter(p => p.node_id !== peer.node_id && p.node_id !== mesh.topology.value?.local_node_id)
  .map(p => ({ value: p.node_id, label: p.nickname || p.node_id.slice(0, 12), sub: p.virtual_ip })))
const chain = computed(() => (peer.route?.hops ?? []).map(ip => peers.value.find(p => p.virtual_ip === ip)?.nickname || ip))
const modes = [{ value: 'auto', label: '自动（直连优先）' }, { value: 'manual', label: '手动指定路径' }]

async function load() {
  loading.value = true
  error.value = ''
  try {
    const paths = await mesh.localPathOverrides()
    const rule = paths.effective.find(p => p.dst_node_id === peer.node_id)
    mode.value = paths.local.some(p => p.dst_node_id === peer.node_id) ? 'manual' : 'auto'
    relays.value = rule?.relays ?? []
  } catch (e) {
    error.value = String(e)
  } finally {
    loading.value = false
  }
}
onMounted(load)

async function save(reset = false) {
  const ok = reset || mode.value === 'auto'
    ? await mesh.clearLocalPathOverride(peer.node_id)
    : await mesh.setLocalPathOverride(peer.node_id, relays.value)
  if (ok) await load()
}
</script>

<template>
  <section class="form-stack policy">
    <h3>路径策略（本机覆盖）</h3>
    <div>{{ peer.route?.manual_source === 'local' ? '本机手动覆盖' : peer.route?.manual_source === 'controller' ? '控制面手动策略' : '自动直连优先' }}</div>
    <strong v-if="peer.mode === '手动不可达'" role="alert">严格锁定：手动路径当前不可达</strong>
    <div v-if="chain.length" class="mono">本机 → {{ chain.join(' → ') }}</div>
    <div v-if="error" role="alert">{{ error }} <button type="button" @click="load">重试</button></div>
    <template v-else-if="!loading">
      <SelectMenu v-model="mode" :options="modes" aria-label="本机策略" />
      <RelayEditor v-if="mode === 'manual'" v-model="relays" :options="options" />
      <small v-else>无本机覆盖时仍遵循控制面策略。</small>
      <div class="buttons">
        <button type="button" class="primary btn-sm" :disabled="mesh.busy.value || (mode === 'manual' && relays.includes(''))" @click="save()">保存本机策略</button>
        <button type="button" class="btn-sm" :disabled="mesh.busy.value" @click="save(true)">恢复默认（清除覆盖）</button>
      </div>
    </template>
  </section>
</template>

<style scoped>
.policy { overflow-wrap: anywhere; }
.policy strong { color: #fff; background: #000; padding: 8px; }
.buttons { display: flex; flex-wrap: wrap; gap: 8px; }
</style>

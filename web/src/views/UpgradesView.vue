<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { MeshStore } from '@/composables/useMesh'
import { useUpgrades } from '@/composables/useUpgrades'
import type { Policy } from '@/types/upgrade'
import SelectMenu from '@/components/SelectMenu.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import ModalDialog from '@/components/ModalDialog.vue'

const props = defineProps<{ mesh: MeshStore }>()
const { data, error, upload, change } = useUpgrades(props.mesh)
const busy = props.mesh.busy
const version = ref('')
const node = ref('')
const policy = ref<Policy>()
const publishing = ref(false)
const file = ref<File>()
const fields = ref({ version: '', target: '', notes: '', git_commit: '' })
const releases = computed(() => data.value?.releases.map(r => ({ value: r.version, label: r.version })) ?? [])
const release = computed(() => data.value?.releases.find(r => r.version === version.value))
const name = (id: string) => props.mesh.members.value.find(m => m.node_id === id)?.nickname || id.slice(0, 12)
const targets = computed(() => [
  { value: '', label: '全网可升级节点' },
  ...(data.value?.nodes ?? []).filter(n => n.self_update_supported && n.version !== version.value && release.value?.artifacts.some(a => a.target === n.target))
    .map(n => ({ value: n.node_id, label: name(n.node_id), sub: n.target })),
])
const confirmation = ref<{ title: string; message: string; path: string; body?: unknown }>()
watch(props.mesh.selected, () => {
  policy.value = undefined
  version.value = ''
  node.value = ''
  confirmation.value = undefined
  publishing.value = false
  file.value = undefined
  fields.value = { version: '', target: '', notes: '', git_commit: '' }
})
watch(data, d => {
  if (d && !policy.value) policy.value = { ...d.policy }
  if (!version.value) version.value = releases.value[0]?.value ?? ''
})
watch(version, () => { node.value = '' })
async function publish() {
  const network = props.mesh.selected.value
  if (file.value && await upload(file.value, fields.value) && network === props.mesh.selected.value) {
    version.value = fields.value.version
    publishing.value = false
    file.value = undefined
  }
}
function rollout(controller: boolean) {
  const scope = controller ? '控制器' : node.value ? name(node.value) : '全网可升级节点'
  confirmation.value = {
    title: '确认升级', message: '将' + scope + '升级至 ' + version.value + '？',
    path: controller ? 'controller-self' : 'rollout',
    body: { version: version.value, nodes: node.value ? [node.value] : [] },
  }
}
function rollback(id: number) {
  confirmation.value = { title: '确认回滚', message: '回滚任务 #' + id + ' 中已升级的节点？', path: 'jobs/' + id + '/rollback' }
}
function confirmChange() {
  const action = confirmation.value
  confirmation.value = undefined
  if (action) void change(action.path, action.body)
}
</script>

<template>
  <div class="page upgrades">
    <div class="page-head">
      <h1>升级管理</h1>
      <button class="primary" :disabled="!data || busy" @click="publishing = true">发布版本</button>
    </div>
    <p v-if="error" class="callout callout-bad">{{ error }}</p>
    <p v-else-if="!mesh.selected.value" class="muted">请先创建网络</p>
    <template v-if="data && policy">
      <section class="card">
        <div class="card-head"><h2>滚动升级</h2><span class="tag">{{ releases.length }} 个版本</span></div>
        <div class="upgrade-grid">
          <label class="field"><span>版本</span><SelectMenu v-model="version" :options="releases" :disabled="!releases.length" placeholder="暂无发布" aria-label="版本" /></label>
          <label class="field"><span>范围</span><SelectMenu v-model="node" :options="targets" aria-label="范围" /></label>
        </div>
        <div v-if="release" class="upgrade-row">
          <span v-for="a in release.artifacts" :key="a.target" class="mono">{{ a.target }} · {{ (a.size / 1048576).toFixed(1) }} MB</span>
          <span>{{ release.notes }}</span>
        </div>
        <div class="upgrade-actions">
          <button class="primary" :disabled="busy || !release || targets.length < 2" @click="rollout(false)">开始滚动升级</button>
          <button :disabled="busy || !release || !data.nodes.some(n => n.controller)" @click="rollout(true)">升级控制器</button>
        </div>
      </section>
      <section class="card">
        <div class="card-head"><h2>批次进度</h2></div>
        <span v-if="!data.jobs.length" class="muted">暂无任务</span>
        <article v-for="j in data.jobs" :key="j.id">
          <div class="upgrade-row">
            <strong>#{{ j.id }} · {{ j.rollback ? '回滚' : '' }} {{ j.version }}</strong>
            <span class="tag">{{ j.status }}</span>
            <button v-if="j.status === 'Running'" :disabled="busy" @click="change('jobs/' + j.id + '/pause')">暂停</button>
            <button v-if="j.status === 'Paused' || j.status === 'PausedOnFailure'" :disabled="busy" @click="change('jobs/' + j.id + '/resume')">恢复</button>
            <button v-if="!j.rollback && j.status !== 'Reverted'" :disabled="busy || !j.targets.some(t => t.phase === 'Healthy')" @click="rollback(j.id)">回滚</button>
          </div>
          <div v-for="t in j.targets" :key="t.node" class="upgrade-row">
            <span>{{ ['','叶子节点','中继 / 出口','控制器'][t.batch] }}</span>
            <span>{{ name(t.node) }}</span><span class="tag">{{ t.phase }}</span>
          </div>
        </article>
      </section>
      <section class="card">
        <div class="card-head"><h2>节点版本</h2></div>
        <span v-if="!data.nodes.length" class="muted">等待节点上报</span>
        <div v-for="n in data.nodes" :key="n.node_id" class="upgrade-row">
          <strong>{{ name(n.node_id) }}</strong><span class="mono">{{ n.version }} · {{ n.git_commit }} · {{ n.target }}</span>
          <span class="tag">{{ n.self_update_supported ? n.phase : '不支持自更新' }}</span>{{ n.detail }}
        </div>
      </section>
      <form class="card" @submit.prevent="change('policy', policy)">
        <div class="card-head"><h2>自动检查与滚动策略</h2></div>
        <div class="upgrade-grid">
          <label class="field"><span>上游清单 URL</span><input v-model.trim="policy.source" type="url" placeholder="https://" :required="policy.enabled"></label>
          <label class="field"><span>检查间隔（秒）</span><input v-model.number="policy.interval_secs" type="number" min="60" required></label>
          <label class="field"><span>叶子节点并发数</span><input v-model.number="policy.batch_size" type="number" min="1" max="100" required></label>
          <label class="field"><span>排空时间（秒）</span><input v-model.number="policy.drain_wait_secs" type="number" min="0" max="600" required></label>
        </div>
        <div class="upgrade-actions">
          <label><input v-model="policy.enabled" type="checkbox"> 定时同步并签名</label>
          <button type="button" :disabled="busy || !policy.source" @click="change('sync', { from: policy.source })">立即同步</button>
          <button class="primary" :disabled="busy">保存策略</button>
        </div>
      </form>
    </template>
    <ConfirmDialog :open="!!confirmation" :title="confirmation?.title ?? ''" :message="confirmation?.message ?? ''"
      :busy="busy" @cancel="confirmation = undefined" @confirm="confirmChange" />
    <ModalDialog :open="publishing" title="发布版本" @close="publishing = false">
      <form class="upgrade-form" @submit.prevent="publish">
        <label class="field"><span>版本</span><input v-model.trim="fields.version" required placeholder="0.2.0"></label>
        <label class="field"><span>目标架构</span><input v-model.trim="fields.target" required placeholder="x86_64-unknown-linux-musl"></label>
        <label class="field"><span>Git 提交</span><input v-model.trim="fields.git_commit"></label>
        <label class="field"><span>更新说明</span><input v-model="fields.notes"></label>
        <label class="field"><span>升级包</span><input type="file" required @change="file = ($event.target as HTMLInputElement).files?.[0]"></label>
        <button class="primary" :disabled="busy">{{ releases.some(r => r.value === fields.version) ? '签名并追加架构' : '签名并发布' }}</button>
      </form>
    </ModalDialog>
  </div>
</template>

<style scoped>
.upgrades, .upgrades .card, .upgrade-form, .field { min-width: 0; overflow-wrap: anywhere; }
.upgrade-grid, .upgrade-form { display: grid; gap: 16px; grid-template-columns: minmax(0, 1fr); }
.upgrade-grid { grid-template-columns: repeat(auto-fit, minmax(min(100%, 260px), 1fr)); }
.upgrade-row, .upgrade-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }
.upgrade-row { padding: 12px 0; border-bottom: 1px solid var(--border); }
.upgrade-actions { margin-top: 18px; }
.upgrade-row > *, .field input { min-width: 0; max-width: 100%; }
</style>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { MeshStore } from '@/composables/useMesh'
import { ms, rate, type PeerRow } from '@/services/topology'
import TopologyGraph from '@/components/TopologyGraph.vue'
import CopyValue from '@/components/CopyValue.vue'
import PeerDetailDrawer from '@/components/PeerDetailDrawer.vue'

const { mesh } = defineProps<{ mesh: MeshStore }>()
const { topology, topologyError, topologyUpdated, topologyLoading, pollingPaused, rates, peerRows: rows, routes } = mesh

const selectedId = ref<string>()
const search = ref('')
const tab = ref('全部')

const modes = ['全部', '在线', '直连', '多跳', '手动', '手动不可达', '离线']
function matches(p: PeerRow, mode: string) {
  if (mode === '在线') return p.mode !== '离线' && p.mode !== '手动不可达'
  if (mode === '手动') return p.mode.startsWith(mode)
  return mode === '全部' || p.mode.endsWith(mode)
}
const counts = computed(() => Object.fromEntries(modes.map(m => [m, rows.value.filter(p => matches(p, m)).length])))
const paths = computed(() => rows.value.flatMap(p => p.paths))
const active = computed(() => rows.value.flatMap(p => p.active))
const distribution = computed(() => ['Quic', 'Tcp'].map(t => active.value.filter(p => p.identity.transport === t).length))

const visible = computed(() => {
  const q = search.value.trim().toLowerCase()
  return rows.value.filter(p =>
    matches(p, tab.value) &&
    (!q || [p.nickname, p.node_id, p.virtual_ip, ...p.paths.map(path => path.identity.remote_addr)]
      .some(s => s?.toLowerCase().includes(q)))
  )
})

const selectedPeer = computed(() => rows.value.find(p => p.node_id === selectedId.value))
const selectedViaName = computed(() => {
  const nextHop = selectedPeer.value?.route?.next_hop
  if (!nextHop) return undefined
  const via = rows.value.find(p => p.node_id === nextHop)
  return via?.nickname || nextHop.slice(0, 12)
})

function openPeer(id?: string) {
  selectedId.value = id && selectedId.value === id ? undefined : id
}

function closeDrawer() {
  selectedId.value = undefined
}

watch(rows, peers => {
  if (selectedId.value && !peers.some(p => p.node_id === selectedId.value)) {
    selectedId.value = undefined
  }
})

function pause() {
  pollingPaused.value = !pollingPaused.value
  if (!pollingPaused.value) mesh.refreshTopology()
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1>多路径拓扑</h1>
        <p class="sub mono">MTU {{ topology?.mtu ?? '—' }} B · Revision #{{ topology?.revision ?? '—' }}</p>
      </div>
      <div class="head-actions">
        <span v-if="topologyUpdated" class="mono muted">更新于 {{ topologyUpdated }}</span>
        <button
          type="button"
          class="tab-btn live-btn"
          :class="{ active: !pollingPaused }"
          :aria-pressed="!pollingPaused"
          :title="pollingPaused ? '继续轮询' : '暂停轮询'"
          @click="pause"
        >
          {{ pollingPaused ? 'PAUSED' : 'LIVE' }}
        </button>
        <button type="button" class="btn-sm primary" :disabled="topologyLoading" @click="mesh.refreshTopology()">
          {{ topologyLoading ? '刷新中…' : '立即刷新' }}
        </button>
      </div>
    </div>

    <div v-if="topologyError" class="callout callout-bad">
      <div>
        <strong>本机守护进程未连接</strong>
        <span>{{ topologyError }}（检查 mesh host / daemon 和 127.0.0.1:19400）</span>
      </div>
    </div>

    <div v-if="topology?.policy_expired" class="callout callout-bad">
      本机网络策略已过期，数据转发已暂停。
    </div>

    <div v-if="topology?.local_ip" class="kpi-grid kpi-4 mono">
      <div class="kpi-card">
        <span class="kpi-label">本机虚拟 IP</span>
        <CopyValue :value="topology.local_ip" />
        <CopyValue v-if="topology.local_node_id" :value="topology.local_node_id" :label="topology.local_node_id.slice(0, 10)" />
      </div>
      <div class="kpi-card">
        <span class="kpi-label">在线对端</span>
        <strong class="kpi-val">{{ counts.在线 }} / {{ rows.length }}</strong>
        <small>直连 {{ counts.直连 }} · 多跳 {{ counts.多跳 }}</small>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">活跃路径</span>
        <strong class="kpi-val">{{ active.length }} / {{ paths.length }}</strong>
        <small>QUIC {{ distribution[0] }} · TCP {{ distribution[1] }}</small>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">实时总吞吐</span>
        <strong>↑ {{ rate(rates.tx) }}</strong>
        <strong>↓ {{ rate(rates.rx) }}</strong>
      </div>
    </div>

    <TopologyGraph
      v-if="rows.length"
      :local-ip="topology?.local_ip"
      :peers="rows"
      :routes="routes"
      :selected-id="selectedId"
      @select="openPeer"
    />

    <div v-if="rows.length" class="toolbar">
      <div class="tabs">
        <button
          v-for="m in modes"
          :key="m"
          type="button"
          class="tab-btn"
          :class="{ active: tab === m }"
          :aria-pressed="tab === m"
          @click="tab = m"
        >
          {{ m }} <span class="tab-count">{{ counts[m] }}</span>
        </button>
      </div>
      <input
        v-model="search"
        class="search-input"
        type="search"
        placeholder="搜索节点名称、IP 或远端地址"
        aria-label="搜索对端"
      >
    </div>

    <div v-if="!visible.length && !topologyError" class="card empty-state">
      {{ topology ? '暂无匹配对端' : '正在读取本机守护进程状态…' }}
    </div>

    <div v-else-if="visible.length" class="peer-index">
      <button
        v-for="p in visible"
        :key="p.node_id"
        type="button"
        class="tab-btn peer-row"
        :class="{ active: selectedId === p.node_id }"
        :aria-pressed="selectedId === p.node_id"
        @click="openPeer(p.node_id)"
      >
        <span class="peer-row-left">
          <i class="row-dot" :class="p.mode === '离线' || p.mode === '手动不可达' ? 'is-off' : p.mode.endsWith('直连') ? 'is-direct' : 'is-alt'" />
          <strong class="peer-row-name" :title="p.node_id">{{ p.nickname || p.node_id.slice(0, 12) }}</strong>
          <span class="peer-row-mode mono">{{ p.mode }}</span>
        </span>
        <span class="peer-row-right mono">
          <span class="peer-row-stat">{{ ms(p.rtt) }}</span>
          <span class="peer-row-stat">{{ p.active.length }}/{{ p.paths.length }} 路</span>
          <span class="peer-row-action">详情 →</span>
        </span>
      </button>
    </div>

    <PeerDetailDrawer
      :mesh="mesh"
      :peer="selectedPeer"
      :via-name="selectedViaName"
      @close="closeDrawer"
    />
  </div>
</template>

<style scoped>
.tabs { flex-wrap: wrap; max-width: 100%; }
.live-btn { border: 1px solid var(--border-strong); }
.live-btn.active { border-color: #ffffff; }
.kpi-card { align-items: flex-start; overflow-wrap: anywhere; }
small { color: var(--text-dim); }

.peer-index {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--border);
  background: var(--surface);
}

.peer-row {
  width: 100%;
  justify-content: space-between;
  padding: 12px 16px;
  border: none;
  border-bottom: 1px solid var(--border);
  background: var(--surface);
  color: var(--text);
  text-align: left;
  transform: none !important;
}

.peer-row:last-child {
  border-bottom: none;
}

.peer-row.active {
  background: #ffffff;
  color: #000000;
}

@media (hover: hover) and (pointer: fine) {
  .peer-row:not(.active):hover {
    background: var(--surface-hover);
    color: #ffffff;
  }

  .peer-row.active:hover {
    background: #e8e8e8;
    color: #000000;
  }
}

.peer-row-left,
.peer-row-right {
  display: inline-flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.peer-row-name {
  font-size: 13.5px;
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.peer-row-mode {
  font-size: 11px;
  padding: 1px 6px;
  border: 1px solid currentColor;
  opacity: 0.85;
  flex-shrink: 0;
}

.peer-row-stat {
  font-size: 12px;
  opacity: 0.72;
}

.peer-row-action {
  font-size: 12px;
  font-weight: 600;
}

.row-dot {
  display: inline-block;
  width: 7px;
  height: 7px;
  flex-shrink: 0;
}

.row-dot.is-direct { background: currentColor; }
.row-dot.is-alt { background: transparent; border: 1.5px solid currentColor; }
.row-dot.is-off { background: transparent; border: 1px dashed currentColor; opacity: 0.55; }

@media (max-width: 640px) {
  .tabs, .search-input { width: 100% !important; }
  .tab-btn { flex: 1; padding: 8px 5px; }
  .tabs:first-child .tab-btn { flex-basis: 33%; }
  .peer-row { flex-direction: column; align-items: flex-start; gap: 6px; padding: 11px 12px; }
  .peer-row-left { width: 100%; }
  .peer-row-right { width: 100%; justify-content: space-between; }
}
</style>

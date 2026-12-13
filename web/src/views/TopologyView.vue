<script setup lang="ts">
import { computed, ref } from 'vue'
import type { MeshStore } from '@/composables/useMesh'
import TopologyGraph from '@/components/TopologyGraph.vue'
import StatusBadge from '@/components/StatusBadge.vue'

const props = defineProps<{ mesh: MeshStore }>()
const selectedPeerId = ref<string>()

const rows = computed(() => {
  const peers = props.mesh.topology.value?.peers ?? []
  return peers.map(peer => {
    const total = peer.paths.reduce((sum, p) => sum + p.tx_bytes + p.rx_bytes, 0)
    const healthyCount = peer.paths.filter(p => p.state === 'Healthy' || p.state === 'Degraded').length
    return {
      ...peer,
      healthyCount,
      paths: peer.paths.map(p => ({
        ...p,
        share: total ? ((p.tx_bytes + p.rx_bytes) * 100) / total : 0,
      })),
    }
  })
})

const visibleRows = computed(() => {
  if (!selectedPeerId.value) return rows.value
  return rows.value.filter(r => r.node_id === selectedPeerId.value)
})

function toggleSelect(id: string) {
  selectedPeerId.value = selectedPeerId.value === id ? undefined : id
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1>多路径拓扑</h1>
        <p class="sub">实时观测本机与各对端的 QUIC / TCP / Relay 多路径状态与流量分配</p>
      </div>
      <div class="head-actions">
        <span v-if="mesh.topologyUpdated.value" class="mono muted">更新于 {{ mesh.topologyUpdated.value }}</span>
        <button type="button" class="btn-sm" @click="mesh.pollingPaused.value = !mesh.pollingPaused.value">
          {{ mesh.pollingPaused.value ? '继续轮询' : '暂停轮询' }}
        </button>
        <button type="button" class="btn-sm" @click="mesh.refreshTopology()">立即刷新</button>
      </div>
    </div>

    <div v-if="mesh.topologyError.value" class="callout callout-bad">
      <div>
        <strong>本机守护进程未连接</strong>
        <span>{{ mesh.topologyError.value }}（确保本机已运行 mesh host / daemon 并监听 127.0.0.1:19400）</span>
      </div>
    </div>

    <div v-if="mesh.topology.value?.policy_expired" class="callout callout-bad">
      <div>
        <strong>策略已过期</strong>
        <span>本机缓存的网络策略已超过有效期，数据转发已暂停。</span>
      </div>
    </div>

    <div v-if="mesh.topology.value?.local_ip" class="kpi-grid kpi-4">
      <div class="kpi-card">
        <span class="kpi-label">本机虚拟 IP</span>
        <strong class="kpi-val mono">{{ mesh.topology.value.local_ip }}</strong>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">在线对端</span>
        <strong class="kpi-val mono">{{ mesh.onlinePeersCount.value ?? 0 }} / {{ rows.length }}</strong>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">MTU</span>
        <strong class="kpi-val mono">{{ mesh.topology.value.mtu }} B</strong>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">本机 Revision</span>
        <strong class="kpi-val mono">#{{ mesh.topology.value.revision }}</strong>
      </div>
    </div>

    <TopologyGraph
      v-if="rows.length"
      :local-ip="mesh.topology.value?.local_ip"
      :peers="mesh.topology.value?.peers ?? []"
      :selected-id="selectedPeerId"
      @select="toggleSelect"
    />

    <div v-if="selectedPeerId" class="filter-chip-row">
      <span class="muted">当前仅显示选中对端</span>
      <button type="button" class="btn-xs" @click="selectedPeerId = undefined">显示全部对端</button>
    </div>

    <div v-if="!visibleRows.length && !mesh.topologyError.value" class="card empty-state">
      {{ mesh.topology.value ? '当前暂无在线对端节点' : '正在读取本机守护进程状态…' }}
    </div>

    <section v-for="peer in visibleRows" :key="peer.node_id" class="card table-card">
      <div class="peer-head">
        <div>
          <strong :title="peer.node_id">{{ peer.nickname || peer.node_id.slice(0, 12) }}</strong>
          <code class="mono peer-ip">{{ peer.virtual_ip }}</code>
        </div>
        <span class="mono muted">{{ peer.healthyCount }} / {{ peer.paths.length }} 活跃路径</span>
      </div>
      <div v-if="!peer.paths.length" class="empty-state">暂无路径</div>
      <div v-else class="scroll">
        <table>
          <thead>
            <tr>
              <th>协议</th>
              <th>协议族</th>
              <th>状态</th>
              <th>远端地址</th>
              <th>RTT (ms)</th>
              <th>有效速率</th>
              <th>TX</th>
              <th>RX</th>
              <th>流量占比</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="path in peer.paths" :key="path.path_id">
              <td><StatusBadge :value="path.identity.transport" /></td>
              <td class="mono muted">{{ path.identity.family }}</td>
              <td><StatusBadge :value="path.state" /></td>
              <td class="mono">{{ path.identity.remote_addr }}</td>
              <td class="mono">{{ path.rtt_ms?.toFixed(1) ?? '—' }}</td>
              <td class="mono">{{ path.effective_mbps !== undefined ? `${path.effective_mbps.toFixed(2)} Mbps` : '—' }}</td>
              <td class="mono muted">{{ path.tx_bytes.toLocaleString() }} B</td>
              <td class="mono muted">{{ path.rx_bytes.toLocaleString() }} B</td>
              <td>
                <div class="share-cell">
                  <progress :value="path.share" max="100" />
                  <span class="mono">{{ path.share.toFixed(1) }}%</span>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

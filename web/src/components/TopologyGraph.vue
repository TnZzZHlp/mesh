<script setup lang="ts">
import { computed } from 'vue'
import type { PeerTopologyEntry } from '@/types/mesh'

const props = defineProps<{
  localIp?: string
  peers: PeerTopologyEntry[]
  selectedId?: string
}>()

const emit = defineEmits<{ select: [nodeId: string] }>()

const nodes = computed(() => {
  const count = props.peers.length
  const cx = 300
  const cy = 140
  const rx = 210
  const ry = 92
  return props.peers.map((peer, i) => {
    const angle = count === 1 ? 0 : (Math.PI * 2 * i) / count - Math.PI / 2
    const x = cx + Math.cos(angle) * rx
    const y = cy + Math.sin(angle) * ry
    const healthy = peer.paths.filter(p => p.state === 'Healthy' || p.state === 'Degraded')
    const best = healthy.reduce<typeof peer.paths[number] | undefined>((acc, p) => {
      if (!acc) return p
      return (p.rtt_ms ?? Infinity) < (acc.rtt_ms ?? Infinity) ? p : acc
    }, undefined)
    const hasRelay = peer.paths.some(p => p.identity.transport === 'RelayTcp' && p.state !== 'Down')
    const hasDirect = peer.paths.some(p => p.identity.transport !== 'RelayTcp' && (p.state === 'Healthy' || p.state === 'Degraded'))
    return {
      peer,
      x,
      y,
      online: healthy.length > 0,
      bestRtt: best?.rtt_ms,
      mode: hasDirect ? 'direct' : hasRelay ? 'relay' : 'down',
      pathCount: peer.paths.length,
    }
  })
})
</script>

<template>
  <div class="topo-graph-card">
    <svg viewBox="0 0 600 280" class="topo-svg" role="img" aria-label="节点多路径连接拓扑">
      <!-- Subtle sharp grid lines -->
      <line x1="0" y1="140" x2="600" y2="140" stroke="#171717" stroke-width="1" />
      <line x1="300" y1="0" x2="300" y2="280" stroke="#171717" stroke-width="1" />
      <rect x="90" y="48" width="420" height="184" fill="none" stroke="#1c1c1c" stroke-dasharray="3 5" />

      <!-- Edges -->
      <g v-for="item in nodes" :key="'edge-' + item.peer.node_id">
        <line
          x1="300"
          y1="140"
          :x2="item.x"
          :y2="item.y"
          :stroke="item.mode === 'direct' ? '#ffffff' : item.mode === 'relay' ? '#a3a3a3' : '#404040'"
          :stroke-dasharray="item.mode === 'relay' ? '5 4' : item.mode === 'down' ? '2 4' : undefined"
          :stroke-width="selectedId === item.peer.node_id ? 2 : 1.2"
          :opacity="item.online ? 0.9 : 0.45"
        />
        <text
          :x="(300 + item.x) / 2"
          :y="(140 + item.y) / 2 - 7"
          text-anchor="middle"
          class="topo-edge-label"
        >
          {{ item.bestRtt !== undefined ? `${item.bestRtt.toFixed(1)} ms · ${item.pathCount} 路` : `${item.pathCount} 路` }}
        </text>
      </g>

      <!-- Center Local Node (sharp white-bordered box) -->
      <g transform="translate(300, 140)">
        <rect x="-44" y="-20" width="88" height="40" fill="#ffffff" stroke="#ffffff" stroke-width="1.5" />
        <text y="-2" text-anchor="middle" fill="#000000" font-size="11" font-weight="700">本机</text>
        <text y="12" text-anchor="middle" fill="#262626" font-size="9.5" font-family="monospace">{{ localIp || '—' }}</text>
      </g>

      <!-- Peer Nodes (sharp rectangles) -->
      <g
        v-for="item in nodes"
        :key="item.peer.node_id"
        :transform="`translate(${item.x}, ${item.y})`"
        class="topo-peer-node"
        @click="emit('select', item.peer.node_id)"
      >
        <rect
          x="-46"
          y="-20"
          width="92"
          height="40"
          :fill="selectedId === item.peer.node_id ? '#1c1c1c' : '#000000'"
          :stroke="item.online ? '#ffffff' : '#525252'"
          :stroke-width="selectedId === item.peer.node_id ? 2 : 1.2"
        />
        <text y="-2" text-anchor="middle" class="topo-node-title">{{ (item.peer.nickname || item.peer.node_id.slice(0, 6)).slice(0, 12) }}</text>
        <text y="12" text-anchor="middle" class="topo-node-sub">{{ item.peer.virtual_ip }}</text>
      </g>
    </svg>
    <div class="topo-legend">
      <span><i class="leg-line direct" /> DIRECT</span>
      <span><i class="leg-line relay" /> RELAY</span>
      <span><i class="leg-line down" /> OFFLINE</span>
    </div>
  </div>
</template>

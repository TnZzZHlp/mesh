<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import type { PeerRow } from '@/services/topology'
import type { TopologyRoute } from '@/types/mesh'

const props = defineProps<{ peers: PeerRow[]; routes?: TopologyRoute[]; localIp?: string; selectedId?: string }>()
const emit = defineEmits<{ select: [id?: string] }>()

const LOCAL_ID = '__local__'
const VIEW_W = 920
const LOCAL_W = 128
const PEER_W = 184
const NODE_H = 42

interface Point { x: number; y: number }
interface EdgeDef {
  id: string
  from: string
  to: string
  kind: 'direct' | 'multi' | 'down'
  arrow: boolean
}

const hover = ref<string>()
const focus = ref<string>()
const svgEl = ref<SVGSVGElement | null>(null)
const positions = reactive<Record<string, Point>>({})
const viewHeight = ref(380)

const peerMap = computed(() => new Map(props.peers.map(p => [p.node_id, p])))

const hops = computed(() => new Map(
  props.routes
    ?.filter(r => r.available !== false && !r.is_direct && peerMap.value.has(r.next_hop) && r.next_hop !== r.target)
    .map(r => [r.target, r])
))

const styles = { 直连: 'direct', 多跳: 'multi', 离线: 'down', 手动不可达: 'down', 手动直连: 'direct', 手动多跳: 'multi' } as const

const edges = computed<EdgeDef[]>(() =>
  props.peers.map(peer => {
    const hop = hops.value.get(peer.node_id)
    if (hop && peerMap.value.has(hop.next_hop)) {
      return { id: `${hop.next_hop}->${peer.node_id}`, from: hop.next_hop, to: peer.node_id, kind: 'multi', arrow: true }
    }
    return { id: `${LOCAL_ID}->${peer.node_id}`, from: LOCAL_ID, to: peer.node_id, kind: styles[peer.mode], arrow: false }
  })
)

const topologyKey = computed(() =>
  [
    props.peers.map(p => p.node_id).sort().join(','),
    edges.value.map(e => e.id).sort().join(','),
  ].join('|')
)

function computeMeshLayout() {
  const peerIds = props.peers.map(p => p.node_id)
  const ids = [LOCAL_ID, ...peerIds]
  const n = ids.length
  const targetH = n <= 3 ? 280 : n <= 7 ? 380 : Math.min(620, 320 + n * 28)

  const cx = VIEW_W / 2
  const cy = targetH / 2
  const pos: Record<string, Point> = {}
  const vel: Record<string, Point> = {}
  const hw = (id: string) => (id === LOCAL_ID ? LOCAL_W : PEER_W) / 2
  const hh = NODE_H / 2

  // Deterministic BFS layering for clean initial placement (prevents tangled crossings)
  const children = new Map<string, string[]>()
  for (const id of ids) children.set(id, [])
  for (const e of edges.value) children.get(e.from)?.push(e.to)

  const angleOf: Record<string, number> = {}
  pos[LOCAL_ID] = { x: cx, y: cy }
  vel[LOCAL_ID] = { x: 0, y: 0 }

  const depth1 = children.get(LOCAL_ID) ?? []
  depth1.forEach((id, i) => {
    const a = depth1.length === 1 ? 0 : (2 * Math.PI * i) / depth1.length - Math.PI / 6
    angleOf[id] = a
    pos[id] = { x: cx + Math.cos(a) * 215, y: cy + Math.sin(a) * 125 }
    vel[id] = { x: 0, y: 0 }
  })

  // Place deeper multi-hop nodes in an outward fan around their next_hop parent
  const queue = [...depth1]
  const visited = new Set<string>([LOCAL_ID, ...depth1])
  while (queue.length) {
    const parent = queue.shift()!
    const kids = (children.get(parent) ?? []).filter(k => !visited.has(k))
    const baseA = angleOf[parent] ?? 0
    const spread = Math.min(Math.PI * 0.85, Math.max(0.55, (kids.length - 1) * 0.42))
    kids.forEach((kid, idx) => {
      visited.add(kid)
      const offset = kids.length === 1 ? 0 : -spread / 2 + (spread * idx) / (kids.length - 1)
      const a = baseA + offset
      angleOf[kid] = a
      pos[kid] = {
        x: pos[parent].x + Math.cos(a) * 210,
        y: pos[parent].y + Math.sin(a) * 130,
      }
      vel[kid] = { x: 0, y: 0 }
      queue.push(kid)
    })
  }

  // Fallback for any disconnected cycle
  for (let i = 0; i < peerIds.length; i++) {
    const id = peerIds[i]
    if (!pos[id]) {
      const a = (2 * Math.PI * i) / Math.max(1, peerIds.length)
      pos[id] = { x: cx + Math.cos(a) * 240, y: cy + Math.sin(a) * 130 }
      vel[id] = { x: 0, y: 0 }
    }
  }

  // Preserve existing node positions (including user-dragged positions) to avoid layout jumps on minor topology updates
  let hadExisting = ids.some(id => positions[id] !== undefined)
  for (const id of ids) {
    if (positions[id]) {
      pos[id] = { x: positions[id].x, y: positions[id].y }
      vel[id] = { x: 0, y: 0 }
    }
  }

  // Force-directed mesh relaxation + rectangular collision separation
  const idealLen = 225
  const padX = 28
  const padY = 26
  const baseIterations = n > 24 ? 100 : n > 12 ? 150 : 220
  const iterations = hadExisting ? Math.min(40, baseIterations) : baseIterations

  for (let iter = 0; iter < iterations; iter++) {
    const cool = 1 - iter / iterations
    const forces: Record<string, Point> = {}
    for (const id of ids) forces[id] = { x: 0, y: 0 }

    // 1. Repulsion between all node pairs
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        const a = ids[i]
        const b = ids[j]
        let dx = pos[b].x - pos[a].x
        let dy = pos[b].y - pos[a].y
        if (Math.abs(dx) < 0.01 && Math.abs(dy) < 0.01) {
          dx = 1
          dy = 0.5
        }
        const distSq = dx * dx + dy * dy
        const dist = Math.sqrt(distSq)
        const rep = 42000 / Math.max(distSq, 900)
        const fx = (dx / dist) * rep
        const fy = (dy / dist) * rep
        forces[a].x -= fx
        forces[a].y -= fy
        forces[b].x += fx
        forces[b].y += fy
      }
    }

    // 2. Spring attraction along edges
    for (const e of edges.value) {
      const p1 = pos[e.from]
      const p2 = pos[e.to]
      if (!p1 || !p2) continue
      const dx = p2.x - p1.x
      const dy = p2.y - p1.y
      const dist = Math.max(1, Math.hypot(dx, dy))
      const spring = (dist - idealLen) * 0.065
      const fx = (dx / dist) * spring
      const fy = (dy / dist) * spring
      forces[e.from].x += fx
      forces[e.from].y += fy
      forces[e.to].x -= fx
      forces[e.to].y -= fy
    }

    // 3. Gentle centering gravity (slightly stronger vertically to fit wide canvas)
    for (const id of ids) {
      forces[id].x += (cx - pos[id].x) * 0.012
      forces[id].y += (cy - pos[id].y) * 0.024
    }

    // 4. Integrate with damping
    for (const id of ids) {
      vel[id].x = (vel[id].x + forces[id].x * 0.35) * 0.72
      vel[id].y = (vel[id].y + forces[id].y * 0.35) * 0.72
      const stepCap = 18 * cool + 2
      const mag = Math.hypot(vel[id].x, vel[id].y)
      if (mag > stepCap) {
        vel[id].x = (vel[id].x / mag) * stepCap
        vel[id].y = (vel[id].y / mag) * stepCap
      }
      pos[id].x += vel[id].x
      pos[id].y += vel[id].y
    }

    // 5. Hard rectangular collision separation (zero overlap guarantee)
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        const a = ids[i]
        const b = ids[j]
        const minX = hw(a) + hw(b) + padX
        const minY = hh * 2 + padY
        const dx = pos[b].x - pos[a].x
        const dy = pos[b].y - pos[a].y
        const ox = minX - Math.abs(dx)
        const oy = minY - Math.abs(dy)
        if (ox > 0 && oy > 0) {
          if (ox < oy) {
            const push = (dx >= 0 ? 1 : -1) * ox * 0.52
            pos[a].x -= push
            pos[b].x += push
          } else {
            const push = (dy >= 0 ? 1 : -1) * oy * 0.52
            pos[a].y -= push
            pos[b].y += push
          }
        }
      }
    }

    // 6. Keep inside horizontal bounds
    for (const id of ids) {
      const marginX = hw(id) + 20
      pos[id].x = Math.max(marginX, Math.min(VIEW_W - marginX, pos[id].x))
    }
  }

  // Normalize bounding box to center nicely inside canvas
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity
  for (const id of ids) {
    minX = Math.min(minX, pos[id].x - hw(id))
    maxX = Math.max(maxX, pos[id].x + hw(id))
    minY = Math.min(minY, pos[id].y - hh)
    maxY = Math.max(maxY, pos[id].y + hh)
  }

  const contentW = maxX - minX
  const contentH = maxY - minY
  const finalH = Math.max(260, Math.min(640, Math.ceil(contentH + 68)))
  const shiftX = (VIEW_W - contentW) / 2 - minX
  const shiftY = (finalH - contentH) / 2 - minY

  viewHeight.value = finalH
  for (const k of Object.keys(positions)) {
    if (!ids.includes(k)) delete positions[k]
  }
  for (const id of ids) {
    const mx = hw(id) + 18
    const my = hh + 18
    positions[id] = {
      x: Math.max(mx, Math.min(VIEW_W - mx, pos[id].x + shiftX)),
      y: Math.max(my, Math.min(finalH - my, pos[id].y + shiftY)),
    }
  }
}

watch(topologyKey, computeMeshLayout, { immediate: true })

// Clip line segment to source and target node rectangle boundaries
function edgePath(e: EdgeDef) {
  const p1 = positions[e.from]
  const p2 = positions[e.to]
  if (!p1 || !p2) return ''
  const dx = p2.x - p1.x
  const dy = p2.y - p1.y
  if (Math.abs(dx) < 0.1 && Math.abs(dy) < 0.1) return ''

  const clip = (hw: number, hh: number, vx: number, vy: number, gap: number) => {
    const tx = Math.abs(vx) > 1e-4 ? (hw + gap) / Math.abs(vx) : Infinity
    const ty = Math.abs(vy) > 1e-4 ? (hh + gap) / Math.abs(vy) : Infinity
    const t = Math.min(tx, ty)
    return { x: vx * t, y: vy * t }
  }

  const s = clip((e.from === LOCAL_ID ? LOCAL_W : PEER_W) / 2, NODE_H / 2, dx, dy, 1)
  const t = clip((e.to === LOCAL_ID ? LOCAL_W : PEER_W) / 2, NODE_H / 2, -dx, -dy, e.arrow ? 3 : 1)
  return `M${(p1.x + s.x).toFixed(1)} ${(p1.y + s.y).toFixed(1)} L${(p2.x + t.x).toFixed(1)} ${(p2.y + t.y).toFixed(1)}`
}

const edgePaths = computed(() => {
  const map: Record<string, string> = {}
  for (const e of edges.value) {
    map[e.id] = edgePath(e)
  }
  return map
})

// Highlight full upstream & downstream chain on hover / focus / select
const current = computed(() => focus.value || hover.value || props.selectedId)
const highlighted = computed(() => peerMap.value.get(current.value ?? ''))
const related = computed(() => {
  const cur = current.value
  if (!cur) return new Set<string>()
  const set = new Set<string>([cur])
  // Walk upstream toward local
  let cursor = cur
  for (let i = 0; i < 8; i++) {
    const up = edges.value.find(e => e.to === cursor)
    if (!up || set.has(up.from)) break
    set.add(up.from)
    cursor = up.from
  }
  // Walk downstream to multi-hop dependents
  const q = [cur]
  while (q.length) {
    const u = q.shift()!
    for (const e of edges.value) {
      if (e.from === u && !set.has(e.to)) {
        set.add(e.to)
        q.push(e.to)
      }
    }
  }
  return set
})

const dimNode = (id: string) => !!current.value && !related.value.has(id)
const dimEdge = (e: EdgeDef) => !!current.value && !(related.value.has(e.from) && related.value.has(e.to))
const litEdge = (e: EdgeDef) => !!current.value && related.value.has(e.from) && related.value.has(e.to)

// Pointer drag to fine-tune node positions (click without drag opens detail drawer)
let dragId: string | null = null
let dragMoved = false
let dragStart = { x: 0, y: 0 }
let nodeStart = { x: 0, y: 0 }

function toSvgCoords(e: PointerEvent): Point {
  const svg = svgEl.value
  if (!svg) return { x: 0, y: 0 }
  const rect = svg.getBoundingClientRect()
  return {
    x: ((e.clientX - rect.left) / rect.width) * VIEW_W,
    y: ((e.clientY - rect.top) / rect.height) * viewHeight.value,
  }
}

function onNodePointerDown(id: string, e: PointerEvent) {
  if (e.button !== 0) return
  dragId = id
  dragMoved = false
  dragStart = toSvgCoords(e)
  nodeStart = { ...(positions[id] ?? { x: VIEW_W / 2, y: viewHeight.value / 2 }) }
  ;(e.currentTarget as Element).setPointerCapture?.(e.pointerId)
}

function onSvgPointerMove(e: PointerEvent) {
  if (!dragId) return
  const pt = toSvgCoords(e)
  const dx = pt.x - dragStart.x
  const dy = pt.y - dragStart.y
  if (!dragMoved && Math.hypot(dx, dy) > 4) dragMoved = true
  if (!dragMoved) return
  const hw = (dragId === LOCAL_ID ? LOCAL_W : PEER_W) / 2 + 10
  const hh = NODE_H / 2 + 10
  positions[dragId] = {
    x: Math.max(hw, Math.min(VIEW_W - hw, nodeStart.x + dx)),
    y: Math.max(hh, Math.min(viewHeight.value - hh, nodeStart.y + dy)),
  }
}

function onSvgPointerUp() {
  dragId = null
}

function onPeerClick(id: string) {
  if (dragMoved) {
    dragMoved = false
    return
  }
  emit('select', id)
}

const name = (p: PeerRow) => p.nickname || p.node_id.slice(0, 12)
const shortName = (p: PeerRow) => {
  const full = name(p)
  return full.length > 16 ? full.slice(0, 15) + '…' : full
}
</script>

<template>
  <section class="card graph mono">
    <div class="topo-legend">
      <span><i class="leg-line direct" />DIRECT (QUIC/TCP)</span>
      <span><i class="leg-line multi" />MULTI-HOP</span>
      <span><i class="leg-line down" />OFFLINE</span>
    </div>

    <svg
      ref="svgEl"
      class="diagram"
      :viewBox="`0 0 ${VIEW_W} ${viewHeight}`"
      aria-label="节点网状拓扑图"
      @pointermove="onSvgPointerMove"
      @pointerup="onSvgPointerUp"
      @pointercancel="onSvgPointerUp"
      @click="emit('select')"
    >
      <defs>
        <pattern id="mesh-dots" width="24" height="24" patternUnits="userSpaceOnUse">
          <rect x="11" y="11" width="1.5" height="1.5" fill="#1d1d1d" />
        </pattern>
        <marker id="hop-arrow" markerWidth="7" markerHeight="6" refX="6" refY="3" orient="auto">
          <path d="M0 0L6 3L0 6Z" fill="#ffffff" />
        </marker>
      </defs>

      <rect x="0" y="0" :width="VIEW_W" :height="viewHeight" fill="url(#mesh-dots)" />

      <path
        v-for="e in edges"
        :key="e.id"
        :d="edgePaths[e.id]"
        class="edge"
        :class="[e.kind, { dim: dimEdge(e), lit: litEdge(e) }]"
        :marker-end="e.arrow ? 'url(#hop-arrow)' : undefined"
      />

      <g
        v-if="positions[LOCAL_ID]"
        :transform="`translate(${positions[LOCAL_ID].x} ${positions[LOCAL_ID].y})`"
        class="local"
        :class="{ dim: dimNode(LOCAL_ID) }"
        @pointerdown.stop="onNodePointerDown(LOCAL_ID, $event)"
        @click.stop
      >
        <title>本机 {{ localIp || '' }}（可拖动调整位置）</title>
        <rect :x="-LOCAL_W / 2" :y="-NODE_H / 2" :width="LOCAL_W" :height="NODE_H" />
        <rect :x="-LOCAL_W / 2 + 16" y="-4" width="8" height="8" class="local-dot" />
        <text x="6" y="5" text-anchor="middle">本机</text>
      </g>

      <g
        v-for="p in peers"
        :key="`node-${p.node_id}`"
        :transform="`translate(${positions[p.node_id]?.x ?? VIEW_W / 2} ${positions[p.node_id]?.y ?? viewHeight / 2})`"
        class="node"
        :class="[styles[p.mode], { dim: dimNode(p.node_id), chosen: selectedId === p.node_id }]"
        tabindex="0"
        role="button"
        :aria-pressed="selectedId === p.node_id"
        :aria-label="`${name(p)}，${p.mode}，点击查看详情`"
        @pointerdown.stop="onNodePointerDown(p.node_id, $event)"
        @click.stop="onPeerClick(p.node_id)"
        @keydown.enter.prevent="emit('select', p.node_id)"
        @keydown.space.prevent="emit('select', p.node_id)"
        @mouseenter="hover = p.node_id; focus = undefined"
        @mouseleave="hover = undefined"
        @focus="focus = ($event.target as Element).matches(':focus-visible') ? p.node_id : undefined"
        @blur="focus = undefined"
      >
        <title>{{ name(p) }} · {{ p.mode }}（点击查看详情，拖动可调整位置）</title>
        <rect :x="-PEER_W / 2" :y="-NODE_H / 2" :width="PEER_W" :height="NODE_H" class="node-box" />
        <rect :x="-PEER_W / 2 + 14" y="-4" width="8" height="8" class="node-dot" />
        <text :x="-PEER_W / 2 + 30" y="5" text-anchor="start" class="node-label">{{ shortName(p) }}</text>
      </g>
    </svg>

    <div class="mobile">
      <div class="mobile-local">
        <i class="m-dot is-direct" />
        <strong>本机</strong>
      </div>
      <button
        v-for="p in peers"
        :key="p.node_id"
        type="button"
        class="tab-btn mobile-node-btn"
        :class="{ active: selectedId === p.node_id }"
        :aria-pressed="selectedId === p.node_id"
        @click="emit('select', p.node_id)"
      >
        <span class="mobile-node-main">
          <i class="m-dot" :class="styles[p.mode] === 'down' ? 'is-off' : styles[p.mode] === 'direct' ? 'is-direct' : 'is-alt'" />
          <span>{{ name(p) }}</span>
        </span>
        <span class="mobile-node-mode">{{ p.mode }} →</span>
      </button>
    </div>

    <div class="hint">
      {{ highlighted ? `${name(highlighted)} · ${highlighted.mode} · 点击查看详情` : '点击节点查看详细信息 · 拖动节点可调整布局' }}
    </div>
  </section>
</template>

<style scoped>
.graph { padding: 14px 16px; overflow-wrap: anywhere; }
.topo-legend { flex-wrap: wrap; gap: 10px 18px; margin-bottom: 8px; }
.leg-line.multi { background: linear-gradient(90deg, #fff 50%, transparent 50% 68%, #fff 68% 80%, transparent 80%); }
.diagram { width: 100%; max-width: 1100px; display: block; margin: auto; font-size: 13px; user-select: none; touch-action: none; border: 1px solid var(--border); background: #050505; }

.edge { fill: none; stroke: #9a9a9a; stroke-width: 1.5; transition: opacity 160ms var(--ease-out), stroke 140ms ease; }
.edge.multi { stroke-dasharray: 10 4 2 4; stroke: #ffffff; }
.edge.down { stroke: #525252; stroke-dasharray: 2 5; }
.edge.lit { stroke-width: 2.2; stroke: #ffffff; }

.local { cursor: grab; transition: opacity 160ms var(--ease-out); }
.local:active { cursor: grabbing; }
.local rect:first-of-type { fill: #ffffff; stroke: #ffffff; stroke-width: 1.5; }
.local-dot { fill: #000000; }
.local text { fill: #000000; font-weight: 700; }

.node { cursor: pointer; transition: opacity 160ms var(--ease-out); }
.node-box { fill: #0a0a0a; stroke: #737373; stroke-width: 1.3; transition: fill 140ms ease, stroke 140ms ease; }
.node.direct .node-box { stroke: #d4d4d4; }
.node.down .node-box { stroke: #404040; }
.node-label { fill: #ffffff; font-weight: 500; }
.node.down .node-label { fill: #8a8a8a; }

.node-dot { fill: #ffffff; stroke: #ffffff; stroke-width: 1.2; }
.node.multi .node-dot { fill: #0a0a0a; stroke: #ffffff; }
.node.down .node-dot { fill: #0a0a0a; stroke: #737373; stroke-dasharray: 2 2; }

.node.chosen .node-box { fill: #ffffff; stroke: #ffffff; stroke-width: 2; }
.node.chosen .node-label { fill: #000000; font-weight: 700; }
.node.chosen .node-dot { fill: #000000; stroke: #000000; }
.node.chosen.multi .node-dot { fill: #ffffff; stroke: #000000; }

.node:focus-visible { outline: 2px solid #ffffff; outline-offset: 4px; }
.dim { opacity: 0.22; }
.hint { text-align: center; font-size: 12px; color: var(--text-dim); margin-top: 8px; }

.mobile { display: none; }
.mobile-local {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 2px;
  font-size: 13px;
}
.mobile-node-btn {
  width: 100%;
  justify-content: space-between;
  border: 1px solid var(--border-strong);
  padding: 10px 12px;
  text-align: left;
  white-space: normal;
  overflow-wrap: anywhere;
}
.mobile-node-main {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.mobile-node-mode {
  flex-shrink: 0;
  font-size: 12px;
  opacity: 0.8;
}
.m-dot {
  display: inline-block;
  width: 7px;
  height: 7px;
  flex-shrink: 0;
}
.m-dot.is-direct { background: currentColor; }
.m-dot.is-alt { background: transparent; border: 1.5px solid currentColor; }
.m-dot.is-off { background: transparent; border: 1px dashed currentColor; opacity: 0.6; }

@media (hover: hover) and (pointer: fine) {
  .node:not(.chosen):hover .node-box { stroke: #ffffff; stroke-width: 2; fill: #161616; }
}

@media (max-width: 960px) {
  .diagram, .hint { display: none; }
  .mobile { display: grid; gap: 6px; margin-top: 10px; }
}
</style>

import type { PeerPath, PeerTopologyEntry, TopologyRoute } from '@/types/mesh'

const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
export function bytes(n: number) {
  let i = 0
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024
    i++
  }
  return `${n.toFixed(i || n % 1 ? 1 : 0)} ${units[i]}`
}
export const rate = (n: number) => `${bytes(n)}/s`
export const ms = (n?: number | null) => n == null ? '—' : `${n.toFixed(1)} ms`

interface Speed { tx: number; rx: number }
const key = (id: string, p: PeerPath) => `${id}:${p.path_id}`
export function createSampler() {
  let previous = new Map<string, PeerPath>()
  let time = 0
  return (peers: PeerTopologyEntry[]) => {
    const now = performance.now()
    const seconds = (now - time) / 1000
    const next = new Map<string, PeerPath>()
    const paths = new Map<string, Speed>()
    let tx = 0, rx = 0
    for (const peer of peers) {
      for (const p of peer.paths) {
        const id = key(peer.node_id, p)
        const old = previous.get(id)
        const speed = old && seconds > 0 ? {
          tx: Math.max(0, p.tx_bytes - old.tx_bytes) / seconds,
          rx: Math.max(0, p.rx_bytes - old.rx_bytes) / seconds,
        } : { tx: 0, rx: 0 }
        next.set(id, p)
        paths.set(id, speed)
        tx += speed.tx
        rx += speed.rx
      }
    }
    previous = next
    time = now
    return { paths, tx, rx }
  }
}

const priority = { Healthy: 0, Degraded: 1, Probing: 2, Down: 3 }
export function summarize(peers: PeerTopologyEntry[], routes: TopologyRoute[], rates: Map<string, Speed>) {
  const via = new Map(routes.map(r => [r.target, r]))
  return peers.map(peer => {
    const total = peer.paths.reduce((sum, p) => sum + p.tx_bytes + p.rx_bytes, 0)
    const paths = peer.paths.map(p => {
      const { tx, rx } = rates.get(key(peer.node_id, p)) ?? { tx: 0, rx: 0 }
      return { ...p, tx, rx, speed: tx + rx, share: total ? (p.tx_bytes + p.rx_bytes) * 100 / total : 0 }
    }).sort((a, b) => priority[a.state] - priority[b.state] || b.speed - a.speed || b.share - a.share || (a.rtt_ms ?? Infinity) - (b.rtt_ms ?? Infinity))
    const active = paths.filter(p => priority[p.state] < 2)
    const route = via.get(peer.node_id)
    const mode = route?.mode === 'manual'
      ? !route.available ? '手动不可达' : route.is_direct ? '手动直连' : '手动多跳'
      : route && !route.is_direct ? '多跳' : route || active.length ? '直连' : '离线'
    const rtts = active.map(p => p.rtt_ms).filter(Number.isFinite)
    const rtt = rtts.length ? Math.min(...rtts) : undefined
    return { ...peer, paths, active, mode, rtt, route, speed: paths.reduce((sum, p) => sum + p.speed, 0) } as const
  })
}
export type PeerRow = ReturnType<typeof summarize>[number]

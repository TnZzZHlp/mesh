<script setup lang="ts">
import { computed } from 'vue'
import { bytes, ms, rate, type PeerRow } from '@/services/topology'
import CopyValue from '@/components/CopyValue.vue'
import StatusBadge from '@/components/StatusBadge.vue'

const props = defineProps<{ peer: PeerRow; detailed: boolean; hideDown: boolean }>()
const paths = computed(() => props.peer.paths.filter(p => !props.hideDown || p.state !== 'Down'))
</script>

<template>
  <div v-if="!paths.length" class="empty-state">{{ peer.paths.length ? '已隐藏离线路径' : '暂无路径' }}</div>
  <div v-else class="scroll">
    <table class="mono">
      <thead><tr>
        <th>协议 / 族</th><th>状态</th><th>远端地址</th><th>RTT / 抖动</th><th>丢包率</th>
        <th>实时 TX / RX</th><th>有效速率</th><th>累计 TX / RX</th><th>流量占比</th>
        <template v-if="detailed"><th>Queue Delay</th><th>Payload</th><th>Packets TX / RX</th></template>
      </tr></thead>
      <tbody>
        <tr v-for="p in paths" :key="p.path_id">
          <td>{{ p.identity.transport }} {{ p.identity.family }}<br><b v-if="p === peer.active[0]">BEST</b></td>
          <td><StatusBadge :value="p.state" /></td>
          <td><CopyValue :value="p.identity.remote_addr" /></td>
          <td>{{ ms(p.rtt_ms) }}<br><span class="muted">{{ ms(p.jitter_ms) }}</span></td>
          <td><span :class="{ loss: (p.loss_rate ?? 0) > 0.01 }">{{ p.loss_rate == null ? '—' : `${(p.loss_rate * 100).toFixed(2)}%` }}</span></td>
          <td>↑ {{ rate(p.tx) }}<br>↓ {{ rate(p.rx) }}</td>
          <td>{{ p.effective_mbps == null ? '—' : `${p.effective_mbps.toFixed(2)} Mbps` }}</td>
          <td :title="`TX ${p.tx_bytes} B / RX ${p.rx_bytes} B`">↑ {{ bytes(p.tx_bytes) }}<br>↓ {{ bytes(p.rx_bytes) }}</td>
          <td>{{ p.share.toFixed(1) }}%<br><progress :value="p.share" max="100" /></td>
          <template v-if="detailed">
            <td>{{ ms(p.queue_delay_ms) }}</td><td>{{ p.max_inner_payload == null ? '—' : `${p.max_inner_payload} B` }}</td>
            <td>{{ p.tx_packets ?? '—' }} / {{ p.rx_packets ?? '—' }}</td>
          </template>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<style scoped>
b, .loss { background: #fff; color: #000; padding: 1px 4px; font-size: 11px; }
progress { width: 64px; }
th, td { padding: 10px 8px; }
</style>

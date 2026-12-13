<script setup lang="ts">
import { computed } from 'vue'

const props = defineProps<{ value: string }>()

const tone = computed(() => {
  switch (props.value) {
    case 'active':
    case 'Healthy':
    case 'Quic':
    case 'online':
      return 'ok'
    case 'pending':
    case 'Probing':
    case 'Degraded':
    case 'RelayTcp':
      return 'warn'
    case 'revoked':
    case 'Down':
    case 'offline':
      return 'bad'
    case 'Tcp':
    case 'SNAT':
      return 'info'
    default:
      return 'muted'
  }
})
</script>

<template>
  <span class="pill" :class="'pill-' + tone">
    <i v-if="['active','pending','revoked','Healthy','Degraded','Down','Probing','online','offline'].includes(value)" class="dot" />
    {{ value }}
  </span>
</template>

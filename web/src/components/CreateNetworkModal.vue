<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import ModalDialog from '@/components/ModalDialog.vue'
import type { CreateNetworkPayload } from '@/services/api'

const props = defineProps<{ open: boolean; busy: boolean; onCreate: (payload: CreateNetworkPayload) => Promise<boolean> }>()
const emit = defineEmits<{ close: [] }>()

const cidr = ref('')
const ipv6Rfc4193 = ref(true)
const ipv6Cidr = ref('')
const mtu = ref<number | ''>('')

const canSubmit = computed(() => Boolean(cidr.value.trim() || ipv6Cidr.value.trim() || ipv6Rfc4193.value))

watch(() => props.open, isOpen => {
  if (isOpen) {
    cidr.value = ''
    ipv6Rfc4193.value = true
    ipv6Cidr.value = ''
    mtu.value = ''
  }
})

async function submit() {
  const innerMtu = typeof mtu.value === 'number' && !Number.isNaN(mtu.value) ? mtu.value : undefined
  const ok = await props.onCreate({
    cidr: cidr.value.trim() || undefined,
    ipv6_rfc4193: ipv6Rfc4193.value,
    ipv6_cidr: ipv6Cidr.value.trim() || undefined,
    inner_mtu: innerMtu,
  })
  if (ok) emit('close')
}
</script>

<template>
  <ModalDialog :open="open" title="新建 Mesh 网络" width="460px" @close="emit('close')">
    <form class="form-stack" @submit.prevent="submit">
      <label class="field">
        <span>IPv4 自动分配网段 (CIDR，可选)</span>
        <input v-model.trim="cidr" placeholder="例如 10.204.0.0/24" :disabled="busy" autofocus>
        <small>新成员将从地址池内随机分配，后续可在设置中随时修改</small>
      </label>
      <label class="check-row">
        <input v-model="ipv6Rfc4193" type="checkbox" :disabled="busy">
        <span>启用 IPv6 RFC4193 ULA 自动派生（ZeroTier 风格 /88）</span>
      </label>
      <label class="field">
        <span>自定义 IPv6 地址池 (CIDR，可选)</span>
        <input v-model.trim="ipv6Cidr" placeholder="例如 fd00:204::/64" :disabled="busy">
        <small>留空则仅使用 RFC4193 或纯 IPv4；支持随时动态增删</small>
      </label>
      <label class="field">
        <span>Inner MTU（可选）</span>
        <input v-model.number="mtu" type="number" min="576" max="1500" placeholder="默认 1280（IPv6 要求 ≥ 1280）" :disabled="busy">
        <small>默认 1280 字节（参考 Tailscale，同时兼容 IPv4/IPv6 与 QUIC/TCP）</small>
      </label>
      <div class="modal-actions">
        <button type="button" :disabled="busy" @click="emit('close')">取消</button>
        <button type="submit" class="primary" :disabled="busy || !canSubmit">创建网络</button>
      </div>
    </form>
  </ModalDialog>
</template>

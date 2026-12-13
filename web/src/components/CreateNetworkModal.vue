<script setup lang="ts">
import { ref, watch } from 'vue'
import ModalDialog from '@/components/ModalDialog.vue'

const props = defineProps<{ open: boolean; busy: boolean; onCreate: (cidr: string, mtu?: number) => Promise<boolean> }>()
const emit = defineEmits<{ close: [] }>()

const cidr = ref('')
const mtu = ref<number | ''>('')

watch(() => props.open, isOpen => {
  if (isOpen) {
    cidr.value = ''
    mtu.value = ''
  }
})

async function submit() {
  const innerMtu = typeof mtu.value === 'number' && !Number.isNaN(mtu.value) ? mtu.value : undefined
  if (await props.onCreate(cidr.value.trim(), innerMtu)) {
    emit('close')
  }
}
</script>

<template>
  <ModalDialog :open="open" title="新建 Mesh 网络" width="440px" @close="emit('close')">
    <form class="form-stack" @submit.prevent="submit">
      <label class="field">
        <span>虚拟网段 (CIDR)</span>
        <input v-model.trim="cidr" required placeholder="例如 10.204.0.0/24" :disabled="busy" autofocus>
        <small>需为有效 IPv4 网段，掩码长度不超过 /29</small>
      </label>
      <label class="field">
        <span>Inner MTU（可选）</span>
        <input v-model.number="mtu" type="number" min="576" max="1500" placeholder="默认 1120" :disabled="busy">
        <small>留空使用默认 1120 字节（兼容 QUIC DATAGRAM / TCP / Relay）</small>
      </label>
      <div class="modal-actions">
        <button type="button" :disabled="busy" @click="emit('close')">取消</button>
        <button type="submit" class="primary" :disabled="busy || !cidr">创建网络</button>
      </div>
    </form>
  </ModalDialog>
</template>

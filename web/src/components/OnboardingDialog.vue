<script setup lang="ts">
import { computed, ref } from 'vue'
import ModalDialog from '@/components/ModalDialog.vue'
import { networkApi, type Invite } from '@/services/api'
import { useToast } from '@/composables/useToast'

defineOptions({ inheritAttrs: false })
const props = defineProps<{ uuid: string }>()
const api = networkApi(props.uuid)
const toast = useToast()
const invite = ref<Invite>()
const busy = ref(false)
const qrPath = computed(() => invite.value?.modules.map((row, y) =>
  Array.from(row, (bit, x) => bit === '1' ? `M${x} ${y}h1v1h-1z` : '').join('')
).join(''))

async function open() {
  busy.value = true
  try { invite.value = await api.onboarding() }
  catch (error) { toast.error(error instanceof Error ? error.message : '获取入网信息失败') }
  finally { busy.value = false }
}

async function copy(value: string) {
  try {
    await navigator.clipboard.writeText(value)
    toast.success('已复制')
  } catch { toast.error('剪贴板不可用，请手动复制') }
}

async function download() {
  busy.value = true
  try {
    const link = document.createElement('a')
    link.href = URL.createObjectURL(await api.manifest())
    link.download = `mesh-${props.uuid}.json`
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(link.href), 1000)
  } catch (error) { toast.error(error instanceof Error ? error.message : '下载失败') }
  finally { busy.value = false }
}
</script>

<template>
  <button v-bind="$attrs" class="btn-sm" type="button" :disabled="busy" @click="open">移动端扫码入网</button>
  <ModalDialog :open="!!invite" title="移动端扫码入网" @close="invite = undefined">
    <div v-if="invite" class="invite">
      <svg :viewBox="`-4 -4 ${invite.modules.length + 8} ${invite.modules.length + 8}`"
        role="img" aria-label="入网二维码" shape-rendering="crispEdges">
        <path :d="qrPath" fill="#000" />
      </svg>
      <code>{{ invite.join_uri }}</code>
      <div class="head-actions">
        <button type="button" @click="copy(invite.join_uri)">复制 URI</button>
        <button type="button" @click="copy(invite.network_id)">复制 Network ID</button>
      </div>
      <button type="button" class="primary" :disabled="busy" @click="download">下载离线引导清单</button>
    </div>
  </ModalDialog>
</template>

<style scoped>
.invite {
  display: grid;
  gap: 16px;
  max-height: 70dvh;
  overflow: auto;
}
.invite svg {
  width: min(100%, 312px);
  aspect-ratio: 1;
  justify-self: center;
  background: #fff;
  border-radius: 0;
}
.invite code { overflow-wrap: anywhere; user-select: all; }
.invite .head-actions { justify-content: center; }
</style>

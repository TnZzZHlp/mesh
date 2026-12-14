<script setup lang="ts">
import { ref, onUnmounted } from 'vue'
const props = defineProps<{ value: string; label?: string }>()
const feedback = ref('')
let timer: number
async function copy() {
  try {
    await navigator.clipboard.writeText(props.value)
    feedback.value = '已复制'
  } catch {
    feedback.value = '复制失败'
  }
  clearTimeout(timer)
  timer = window.setTimeout(() => feedback.value = '', 1500)
}
onUnmounted(() => clearTimeout(timer))
</script>

<template>
  <button type="button" class="mono btn-xs" :title="`复制 ${value}`" :aria-label="`复制 ${value}`" @click.stop="copy">
    {{ feedback || label || value }}
    <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" aria-hidden="true">
      <path d="M5 5h9v9H5zM2 11V2h9" />
    </svg>
  </button>
</template>

<style scoped>
button { max-width: 100%; white-space: nowrap; }
svg { flex-shrink: 0; }
</style>

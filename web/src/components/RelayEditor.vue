<script setup lang="ts">
import SelectMenu from '@/components/SelectMenu.vue'

const relays = defineModel<string[]>({ required: true })
const props = defineProps<{ options: { value: string; label: string; sub?: string }[] }>()
const choices = (current?: string) => props.options.filter(o => o.value === current || !relays.value.includes(o.value))

function move(index: number, delta: number) {
  const next = [...relays.value]
  next.splice(index + delta, 0, ...next.splice(index, 1))
  relays.value = next
}
</script>

<template>
  <div class="field">
    <span>{{ relays.length ? '中继顺序' : '强制直连（0 中继）' }}</span>
    <div v-for="(id, i) in relays" :key="i" class="relay-row">
      <SelectMenu v-model="relays[i]" :options="choices(id)" :aria-label="'中继 ' + (i + 1)" placeholder="选择中继" />
      <button type="button" class="btn-xs" :disabled="!i" aria-label="上移" @click="move(i, -1)">↑</button>
      <button type="button" class="btn-xs" :disabled="i === relays.length - 1" aria-label="下移" @click="move(i, 1)">↓</button>
      <button type="button" class="btn-xs" @click="relays.splice(i, 1)">移除</button>
    </div>
    <button type="button" class="btn-sm" :disabled="relays.length >= 3 || !choices().length || relays.includes('')" @click="relays.push('')">+ 添加中继</button>
  </div>
</template>

<style scoped>
.relay-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) repeat(3, auto);
  gap: 6px;
  align-items: center;
}
</style>

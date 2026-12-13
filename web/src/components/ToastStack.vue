<script setup lang="ts">
import { useToast } from '@/composables/useToast'

const { toasts, dismiss } = useToast()
</script>

<template>
  <Teleport to="body">
    <TransitionGroup name="toast" tag="div" class="toast-stack" aria-live="polite">
      <div v-for="t in toasts" :key="t.id" class="toast" :class="'toast-' + t.kind">
        <span>{{ t.message }}</span>
        <button type="button" class="icon-btn" aria-label="关闭" @click="dismiss(t.id)">✕</button>
      </div>
    </TransitionGroup>
  </Teleport>
</template>

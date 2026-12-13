<script setup lang="ts">
import ModalDialog from '@/components/ModalDialog.vue'

defineProps<{
  open: boolean
  title: string
  message: string
  confirmText?: string
  danger?: boolean
  busy?: boolean
}>()

const emit = defineEmits<{ confirm: []; cancel: [] }>()
</script>

<template>
  <ModalDialog :open="open" :title="title" width="420px" @close="emit('cancel')">
    <p class="confirm-msg">{{ message }}</p>
    <div class="modal-actions">
      <button type="button" :disabled="busy" @click="emit('cancel')">取消</button>
      <button type="button" :class="danger ? 'btn-danger' : 'primary'" :disabled="busy" @click="emit('confirm')">
        {{ confirmText || '确认' }}
      </button>
    </div>
  </ModalDialog>
</template>

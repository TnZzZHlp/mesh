<script setup lang="ts">
import { nextTick, onMounted, onUnmounted, ref, watch } from 'vue'

const props = defineProps<{ open: boolean; title: string; width?: string }>()
const emit = defineEmits<{ close: [] }>()

const panelRef = ref<HTMLElement>()
let previousFocus: HTMLElement | null = null
let needsFocusRestore = false

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not(:disabled)',
  'input:not(:disabled)',
  'select:not(:disabled)',
  'textarea:not(:disabled)',
  '[tabindex]:not([tabindex="-1"])',
].join(', ')

function focusableElements(): HTMLElement[] {
  const root = panelRef.value
  if (!root) return []
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    el => el.offsetParent !== null || el.getClientRects().length > 0
  )
}

function focusInitial() {
  const root = panelRef.value
  if (!root) return
  const list = focusableElements()
  const body = root.querySelector('.modal-body')
  const firstInBody = body ? list.find(el => body.contains(el)) : undefined
  ;(firstInBody ?? list[0] ?? root).focus()
}

function restoreFocus() {
  if (!needsFocusRestore) return
  needsFocusRestore = false
  const prev = previousFocus
  previousFocus = null
  if (prev && document.contains(prev) && !prev.hasAttribute('disabled')) {
    prev.focus()
    return
  }
  // Fallback when the trigger element was removed from DOM (e.g. row moved out of current tab)
  const fallback =
    document.querySelector<HTMLElement>('.tab-btn.active:not(:disabled)')
    ?? document.querySelector<HTMLElement>('main .search-input:not(:disabled)')
    ?? document.querySelector<HTMLElement>('main button:not(:disabled), main [tabindex="0"]')
  fallback?.focus()
}

watch(
  () => props.open,
  async (open, wasOpen) => {
    if (open) {
      previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
      needsFocusRestore = true
      await nextTick()
      if (props.open) focusInitial()
    } else if (wasOpen) {
      await nextTick()
      if (!props.open) restoreFocus()
    }
  },
  { immediate: true }
)

function onKey(e: KeyboardEvent) {
  if (!props.open) return
  if (e.key === 'Escape') {
    e.preventDefault()
    emit('close')
    return
  }
  if (e.key === 'Tab') {
    const root = panelRef.value
    if (!root) return
    const list = focusableElements()
    if (!list.length) {
      e.preventDefault()
      root.focus()
      return
    }
    const active = document.activeElement as HTMLElement | null
    const first = list[0]
    const last = list[list.length - 1]
    if (!active || active === root || !root.contains(active)) {
      e.preventDefault()
      ;(e.shiftKey ? last : first).focus()
    } else if (e.shiftKey && active === first) {
      e.preventDefault()
      last.focus()
    } else if (!e.shiftKey && active === last) {
      e.preventDefault()
      first.focus()
    }
  }
}

onMounted(() => window.addEventListener('keydown', onKey))
onUnmounted(() => {
  window.removeEventListener('keydown', onKey)
  restoreFocus()
})
</script>

<template>
  <Teleport to="body">
    <Transition name="modal">
      <div v-if="open" class="modal-backdrop" @click.self="emit('close')">
        <div
          ref="panelRef"
          class="modal-panel"
          :style="width ? { maxWidth: width } : undefined"
          role="dialog"
          aria-modal="true"
          tabindex="-1"
        >
          <div class="modal-head">
            <h3>{{ title }}</h3>
            <button type="button" class="icon-btn" aria-label="关闭" @click="emit('close')">✕</button>
          </div>
          <div class="modal-body">
            <slot />
          </div>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

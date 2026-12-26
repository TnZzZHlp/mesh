<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue'

export interface SelectOption {
  value: string
  label: string
  sub?: string
}

defineOptions({ inheritAttrs: false })

const props = defineProps<{
  modelValue: string
  options: SelectOption[]
  placeholder?: string
  disabled?: boolean
  ariaLabel?: string
  mono?: boolean
}>()

const emit = defineEmits<{
  'update:modelValue': [value: string]
  change: [value: string]
}>()

const open = ref(false)
const activeIndex = ref(-1)
const triggerRef = ref<HTMLButtonElement>()
const menuRef = ref<HTMLDivElement>()
const menuStyle = ref<Record<string, string>>({})
const flipped = ref(false)

const selected = computed(() => props.options.find(o => o.value === props.modelValue))

function positionMenu() {
  const el = triggerRef.value
  if (!el) return
  const rect = el.getBoundingClientRect()
  const spaceBelow = window.innerHeight - rect.bottom
  const estimatedHeight = Math.min(props.options.length * 40 + 8, 260)
  const openUp = spaceBelow < estimatedHeight && rect.top > spaceBelow
  flipped.value = openUp
  menuStyle.value = {
    position: 'fixed',
    left: `${Math.round(rect.left)}px`,
    width: `${Math.round(rect.width)}px`,
    ...(openUp
      ? { bottom: `${Math.round(window.innerHeight - rect.top + 4)}px`, transformOrigin: 'bottom left' }
      : { top: `${Math.round(rect.bottom + 4)}px`, transformOrigin: 'top left' }),
  }
}

async function openMenu() {
  if (props.disabled || !props.options.length) return
  positionMenu()
  const idx = props.options.findIndex(o => o.value === props.modelValue)
  activeIndex.value = idx >= 0 ? idx : 0
  open.value = true
  await nextTick()
  positionMenu()
}

function closeMenu(restoreFocus = false) {
  if (!open.value) return
  open.value = false
  if (restoreFocus) triggerRef.value?.focus()
}

function toggle() {
  if (open.value) closeMenu()
  else openMenu()
}

function choose(opt: SelectOption) {
  emit('update:modelValue', opt.value)
  emit('change', opt.value)
  closeMenu(true)
}

function onTriggerKeydown(e: KeyboardEvent) {
  if (props.disabled) return
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    e.preventDefault()
    if (!open.value) {
      openMenu()
    } else if (props.options.length) {
      const delta = e.key === 'ArrowDown' ? 1 : -1
      activeIndex.value = (activeIndex.value + delta + props.options.length) % props.options.length
    }
  } else if (e.key === 'Home' && open.value) {
    e.preventDefault()
    activeIndex.value = 0
  } else if (e.key === 'End' && open.value) {
    e.preventDefault()
    activeIndex.value = props.options.length - 1
  } else if ((e.key === 'Enter' || e.key === ' ') && open.value) {
    e.preventDefault()
    const opt = props.options[activeIndex.value]
    if (opt) choose(opt)
  } else if (e.key === 'Escape' && open.value) {
    e.preventDefault()
    e.stopPropagation()
    closeMenu(true)
  } else if (e.key === 'Tab' && open.value) {
    closeMenu(false)
  }
}

function onOutsidePointerDown(e: PointerEvent) {
  if (!open.value) return
  const target = e.target as Node | null
  if (triggerRef.value?.contains(target) || menuRef.value?.contains(target)) return
  closeMenu(false)
}

function onViewportChange() {
  if (open.value) positionMenu()
}

watch(() => props.disabled, isDisabled => {
  if (isDisabled) closeMenu(false)
})

function onGlobalKeydown(e: KeyboardEvent) {
  if (!open.value) return
  if (e.key === 'Escape') {
    e.preventDefault()
    e.stopPropagation()
    closeMenu(true)
  }
}

function attachListeners() {
  window.addEventListener('pointerdown', onOutsidePointerDown, true)
  window.addEventListener('keydown', onGlobalKeydown, true)
  window.addEventListener('resize', onViewportChange)
  window.addEventListener('scroll', onViewportChange, true)
}

function detachListeners() {
  window.removeEventListener('pointerdown', onOutsidePointerDown, true)
  window.removeEventListener('keydown', onGlobalKeydown, true)
  window.removeEventListener('resize', onViewportChange)
  window.removeEventListener('scroll', onViewportChange, true)
}

watch(open, isOpen => {
  if (isOpen) attachListeners()
  else detachListeners()
})

onUnmounted(detachListeners)
</script>

<template>
  <button
    v-bind="$attrs"
    ref="triggerRef"
    type="button"
    class="select-trigger"
    :class="{ 'is-open': open, mono }"
    :disabled="disabled"
    role="combobox"
    :aria-label="ariaLabel"
    :aria-expanded="open"
    aria-haspopup="listbox"
    @click="toggle"
    @keydown="onTriggerKeydown"
  >
    <span class="select-value" :class="{ 'is-placeholder': !selected }">
      {{ selected ? selected.label : (placeholder || '请选择') }}
    </span>
    <svg class="select-caret" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.6">
      <path d="M2.5 4.25 6 7.75l3.5-3.5" />
    </svg>
  </button>

  <Teleport to="body">
    <Transition name="select-pop">
      <div
        v-if="open"
        ref="menuRef"
        class="select-menu"
        :class="{ mono, 'is-flipped': flipped }"
        :style="menuStyle"
        role="listbox"
        :aria-label="ariaLabel"
      >
        <button
          v-for="(opt, idx) in options"
          :key="opt.value"
          type="button"
          class="select-option"
          :class="{
            'is-selected': opt.value === modelValue,
            'is-active': idx === activeIndex,
          }"
          role="option"
          :aria-selected="opt.value === modelValue"
          @mouseenter="activeIndex = idx"
          @click="choose(opt)"
        >
          <span class="select-opt-main">{{ opt.label }}</span>
          <span v-if="opt.sub" class="select-opt-sub">{{ opt.sub }}</span>
        </button>
      </div>
    </Transition>
  </Teleport>
</template>

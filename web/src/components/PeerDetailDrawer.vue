<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue'
import { ms, rate, type PeerRow } from '@/services/topology'
import LocalPathEditor from '@/components/LocalPathEditor.vue'
import type { MeshStore } from '@/composables/useMesh'
import CopyValue from '@/components/CopyValue.vue'
import PathTable from '@/components/PathTable.vue'

const props = defineProps<{
  mesh: MeshStore
  peer?: PeerRow
  viaName?: string
}>()

const emit = defineEmits<{ close: [] }>()
const detailed = ref(false)
const hideDown = ref(false)
const closeBtn = ref<HTMLButtonElement | null>(null)
const panelRef = ref<HTMLElement | null>(null)
let previousFocus: HTMLElement | null = null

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

function restoreFocus() {
  const prev = previousFocus
  previousFocus = null
  if (prev && document.contains(prev) && !prev.hasAttribute('disabled')) {
    prev.focus()
  }
}

const extraIps = computed(() => {
  const p = props.peer
  if (!p?.managed_ips?.length) return []
  return p.managed_ips.filter(ip => ip !== p.virtual_ip && !ip.startsWith(`${p.virtual_ip}/`))
})

function onKeydown(e: KeyboardEvent) {
  if (!props.peer) return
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

watch(() => props.peer?.node_id, (id, prev) => {
  if (id && !prev) {
    previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
    window.addEventListener('keydown', onKeydown)
    document.body.style.overflow = 'hidden'
    nextTick(() => closeBtn.value?.focus())
  } else if (!id && prev) {
    window.removeEventListener('keydown', onKeydown)
    document.body.style.overflow = ''
    nextTick(restoreFocus)
  }
})

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown)
  document.body.style.overflow = ''
  restoreFocus()
})
</script>

<template>
  <Teleport to="body">
    <Transition name="drawer">
      <div
        v-if="peer"
        class="drawer-backdrop"
        role="dialog"
        aria-modal="true"
        :aria-label="`${peer.nickname || peer.node_id.slice(0, 12)} 节点详情`"
        @click.self="emit('close')"
      >
        <aside ref="panelRef" class="drawer-panel" tabindex="-1">
          <header class="drawer-head">
            <div class="drawer-title-group">
              <div class="drawer-title-row">
                <i class="status-sq" :class="peer.mode === '离线' || peer.mode === '手动不可达' ? 'is-off' : peer.mode.endsWith('直连') ? 'is-direct' : 'is-alt'" />
                <h2 :title="peer.node_id">{{ peer.nickname || peer.node_id.slice(0, 12) }}</h2>
                <span class="tag" :class="{ 'tag-accent': peer.mode.endsWith('直连') }">{{ peer.mode }}</span>
              </div>
              <p v-if="peer.route?.available && !peer.route.is_direct" class="drawer-sub mono">
                多跳经由 {{ viaName || peer.route.next_hop.slice(0, 12) }} · {{ peer.route.hops.length }} 跳 · {{ ms(peer.route.cost_ms) }}
              </p>
            </div>
            <button
              ref="closeBtn"
              type="button"
              class="icon-btn drawer-close"
              aria-label="关闭节点详情"
              title="关闭 (Esc)"
              @click="emit('close')"
            >
              ✕
            </button>
          </header>

          <div class="drawer-body">
            <LocalPathEditor :key="peer.node_id" :mesh="mesh" :peer="peer" />
            <div class="drawer-meta mono">
              <div class="drawer-meta-cell">
                <span class="kpi-label">虚拟 IP</span>
                <CopyValue :value="peer.virtual_ip" />
                <span
                  v-for="extra in extraIps"
                  :key="extra"
                  class="sub mono"
                >
                  {{ extra }}
                </span>
              </div>
              <div class="drawer-meta-cell">
                <span class="kpi-label">Node ID</span>
                <CopyValue :value="peer.node_id" :label="peer.node_id.slice(0, 12)" />
              </div>
              <div class="drawer-meta-cell">
                <span class="kpi-label">最佳 RTT</span>
                <strong>{{ ms(peer.rtt) }}</strong>
              </div>
              <div class="drawer-meta-cell">
                <span class="kpi-label">实时吞吐</span>
                <strong>{{ rate(peer.speed) }}</strong>
              </div>
            </div>

            <div class="drawer-section-head">
              <span class="mono muted">{{ peer.active.length }} / {{ peer.paths.length }} 活跃路径</span>
              <div class="tabs">
                <button
                  type="button"
                  class="tab-btn"
                  :class="{ active: hideDown }"
                  :aria-pressed="hideDown"
                  @click="hideDown = !hideDown"
                >
                  隐藏离线路径
                </button>
                <button
                  type="button"
                  class="tab-btn"
                  :class="{ active: detailed }"
                  :aria-pressed="detailed"
                  @click="detailed = !detailed"
                >
                  详细指标
                </button>
              </div>
            </div>

            <div class="card table-card">
              <PathTable :peer="peer" :hide-down="hideDown" :detailed="detailed" />
            </div>
          </div>
        </aside>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.drawer-backdrop {
  position: fixed;
  inset: 0;
  z-index: 120;
  background: rgba(0, 0, 0, 0.72);
  display: flex;
  justify-content: flex-end;
}

.drawer-panel {
  width: min(860px, 94vw);
  height: 100%;
  background: var(--surface);
  border-left: 1px solid #ffffff;
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.drawer-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 16px 20px;
  background: var(--surface-2);
  border-bottom: 1px solid var(--border);
}

.drawer-title-group {
  min-width: 0;
}

.drawer-title-row {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.drawer-title-row h2 {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  overflow-wrap: anywhere;
}

.drawer-sub {
  margin: 6px 0 0;
  font-size: 12px;
  color: var(--text-dim);
}

.drawer-close {
  flex-shrink: 0;
  font-size: 15px;
  line-height: 1;
  padding: 6px 9px;
}

.drawer-body {
  flex: 1;
  overflow-y: auto;
  padding: 18px 20px 24px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.drawer-meta {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  border-top: 1px solid var(--border);
  border-left: 1px solid var(--border);
}

.drawer-meta-cell {
  padding: 12px 14px;
  background: #000000;
  border-right: 1px solid var(--border);
  border-bottom: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
  min-width: 0;
}

.drawer-meta-cell strong {
  font-size: 15px;
}

.drawer-section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.status-sq {
  display: inline-block;
  width: 8px;
  height: 8px;
  flex-shrink: 0;
}

.status-sq.is-direct {
  background: #ffffff;
}

.status-sq.is-alt {
  background: transparent;
  border: 1.5px solid #ffffff;
}

.status-sq.is-off {
  background: transparent;
  border: 1px dashed #737373;
}

.drawer-enter-active,
.drawer-leave-active {
  transition: opacity 200ms var(--ease-out);
}

.drawer-enter-active .drawer-panel,
.drawer-leave-active .drawer-panel {
  transition: transform 220ms var(--ease-out), opacity 200ms var(--ease-out);
}

.drawer-enter-from,
.drawer-leave-to {
  opacity: 0;
}

.drawer-enter-from .drawer-panel,
.drawer-leave-to .drawer-panel {
  transform: translateX(32px);
  opacity: 0;
}

@media (prefers-reduced-motion: reduce) {
  .drawer-enter-from .drawer-panel,
  .drawer-leave-to .drawer-panel {
    transform: none;
  }
}

@media (max-width: 720px) {
  .drawer-panel {
    width: 100vw;
    border-left: none;
  }

  .drawer-head,
  .drawer-body {
    padding-left: 14px;
    padding-right: 14px;
  }

  .drawer-meta {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>

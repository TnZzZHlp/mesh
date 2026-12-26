<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter, type PageId } from '@/composables/useRouter'
import type { MeshStore } from '@/composables/useMesh'
import CreateNetworkModal from '@/components/CreateNetworkModal.vue'
import SelectMenu from '@/components/SelectMenu.vue'

const props = defineProps<{
  mesh: MeshStore
  locking: boolean
}>()

const emit = defineEmits<{ lock: [] }>()
const { page, navigate, href } = useRouter()
const createOpen = ref(false)

interface NavItem {
  id: PageId
  label: string
  icon: string
}

const navItems: NavItem[] = [
  { id: 'overview', label: '概览', icon: 'M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z' },
  { id: 'members', label: '成员', icon: 'M16 11a4 4 0 1 0-8 0 4 4 0 0 0 8 0zm-4 6c-4.4 0-8 2.2-8 5h16c0-2.8-3.6-5-8-5z' },
  { id: 'topology', label: '拓扑', icon: 'M12 2a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM4 16a3 3 0 1 0 0 6 3 3 0 0 0 0-6zm16 0a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM10.5 7.5 5.5 16.5m8-9 5 9M7 19h10' },
  { id: 'routes', label: '路由', icon: 'M4 6h11m0 0-3-3m3 3-3 3M20 18H9m0 0 3-3m-3 3 3 3' },
  { id: 'upgrades', label: '升级管理', icon: 'M12 16V3M6 9l6-6 6 6M4 15v6h16v-6' },
  { id: 'settings', label: '安全与设置', icon: 'M12 2 4 5v6c0 5.2 3.4 9.9 8 11 4.6-1.1 8-5.8 8-11V5l-8-3z' },
]

const networkOptions = computed(() =>
  props.mesh.choices.value.map(n => ({
    value: n.network_uuid,
    label: `${n.name || '未命名网络'} · ${n.network_uuid.slice(0, 8)}`,
    sub: `${n.active_members} 成员`,
  }))
)
</script>

<template>
  <div class="shell">
    <aside class="sidebar">
      <div
        class="sidebar-brand"
        role="button"
        tabindex="0"
        @click="navigate('overview')"
        @keydown.enter.prevent="navigate('overview')"
        @keydown.space.prevent="navigate('overview')"
      >
        <svg width="24" height="24" viewBox="0 0 32 32" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round">
          <path d="M16 2 29 9.5v13L16 30 3 22.5v-13Z M3 9.5 16 17l13-7.5M16 17v13M3 22.5 16 2l13 20.5Z" />
        </svg>
        <div>
          <strong>Mesh</strong>
          <small>Control Panel</small>
        </div>
      </div>

      <nav class="nav" aria-label="主导航">
        <a
          v-for="item in navItems"
          :key="item.id"
          :href="href(item.id)"
          class="nav-item"
          :class="{ active: page === item.id }"
          @click.prevent="navigate(item.id)"
        >
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path :d="item.icon" />
          </svg>
          <span>{{ item.label }}</span>
          <span
            v-if="item.id === 'members' && mesh.pendingMembers.value.length > 0"
            class="nav-badge"
          >
            {{ mesh.pendingMembers.value.length }}
          </span>
        </a>
      </nav>

      <div class="sidebar-foot">
        <div class="daemon-chip" :class="mesh.daemonOnline.value === true ? 'is-on' : mesh.daemonOnline.value === false ? 'is-off' : ''">
          <i class="dot" />
          <span>{{ mesh.daemonOnline.value === true ? '本机节点在线' : mesh.daemonOnline.value === false ? '本机节点离线' : '探测节点…' }}</span>
        </div>
        <button type="button" class="lock-btn" :disabled="locking" @click="emit('lock')">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="11" width="18" height="11" rx="2" />
            <path d="M7 11V7a5 5 0 0 1 10 0v4" />
          </svg>
          {{ locking ? '锁定中…' : '退出锁定' }}
        </button>
      </div>
    </aside>

    <div class="workspace">
      <header class="topbar">
        <div class="topbar-left">
          <div v-if="mesh.choices.value.length" class="net-select-wrap">
            <span class="net-select-label">网络</span>
            <SelectMenu
              class="net-select"
              :model-value="mesh.selected.value"
              :options="networkOptions"
              :disabled="mesh.busy.value"
              aria-label="切换网络"
              mono
              @change="mesh.switchNetwork"
            />
          </div>
          <span v-else class="muted">暂无网络</span>
          <button type="button" class="btn-sm" :disabled="mesh.busy.value" @click="createOpen = true">
            + 新建网络
          </button>
        </div>

        <div class="topbar-right">
          <button type="button" class="btn-sm" :disabled="mesh.busy.value" @click="mesh.run()">
            {{ mesh.busy.value ? '同步中…' : '刷新' }}
          </button>
        </div>
      </header>

      <main class="content">
        <div v-if="mesh.initialized.value && !mesh.choices.value.length" class="empty-hero">
          <h2>还没有 Mesh 网络</h2>
          <p>创建网络后即可获取 Network ID。</p>
          <button type="button" class="primary" @click="createOpen = true">创建第一个网络</button>
        </div>
        <slot v-else />
      </main>
    </div>

    <CreateNetworkModal
      :open="createOpen"
      :busy="mesh.busy.value"
      :on-create="mesh.handleCreateNetwork"
      @close="createOpen = false"
    />
  </div>
</template>

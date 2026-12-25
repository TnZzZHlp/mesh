<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { status, post } from '@/services/api'
import type { Status } from '@/types/mesh'
import { useRouter } from '@/composables/useRouter'
import { useMesh } from '@/composables/useMesh'
import { useToast } from '@/composables/useToast'
import GateView from '@/views/GateView.vue'
import AppShell from '@/components/AppShell.vue'
import ToastStack from '@/components/ToastStack.vue'
import OverviewView from '@/views/OverviewView.vue'
import MembersView from '@/views/MembersView.vue'
import TopologyView from '@/views/TopologyView.vue'
import RoutesView from '@/views/RoutesView.vue'
import UpgradesView from '@/views/UpgradesView.vue'
import SettingsView from '@/views/SettingsView.vue'

const { page } = useRouter()
const toast = useToast()

const session = ref<Status>()
const error = ref('')
const locking = ref(false)

async function check() {
  error.value = ''
  session.value = undefined
  try {
    session.value = await status()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

const mesh = useMesh(check)

async function lock() {
  locking.value = true
  try {
    mesh.stopPolling()
    await post('auth/logout')
    toast.info('已锁定控制台')
    await check()
  } catch (e) {
    toast.error('退出失败：' + (e instanceof Error ? e.message : String(e)))
  } finally {
    locking.value = false
  }
}

watch(
  () => Boolean(session.value?.authenticated && !session.value.setup_required),
  authed => {
    if (authed) mesh.init()
    else mesh.stopPolling()
  }
)

onMounted(check)
onUnmounted(() => mesh.stopPolling())
</script>

<template>
  <template v-if="!session">
    <div class="boot-screen">
      <p v-if="error" class="callout callout-bad">
        <span>{{ error }}</span>
        <button type="button" class="btn-sm" @click="check">重试</button>
      </p>
      <span v-else class="muted">正在检查认证状态…</span>
    </div>
  </template>

  <template v-else-if="session.setup_required || !session.authenticated">
    <header class="gate-header">
      <div class="brand">
        <svg width="26" height="26" viewBox="0 0 32 32" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round">
          <path d="M16 2 29 9.5v13L16 30 3 22.5v-13Z M3 9.5 16 17l13-7.5M16 17v13M3 22.5 16 2l13 20.5Z" />
        </svg>
        Mesh <span>Control Panel</span>
      </div>
      <code class="rp-chip"><i class="dot" />{{ session.rp_id }}</code>
    </header>
    <GateView :session="session" @check="check" />
  </template>

  <AppShell v-else :mesh="mesh" :locking="locking" @lock="lock">
    <Transition name="page" mode="out-in">
      <OverviewView v-if="page === 'overview'" key="overview" :mesh="mesh" />
      <MembersView v-else-if="page === 'members'" key="members" :mesh="mesh" />
      <TopologyView v-else-if="page === 'topology'" key="topology" :mesh="mesh" />
      <RoutesView v-else-if="page === 'routes'" key="routes" :mesh="mesh" />
      <UpgradesView v-else-if="page === 'upgrades'" :key="mesh.selected.value" :mesh="mesh" />
      <SettingsView v-else key="settings" :mesh="mesh" :session="session" />
    </Transition>
  </AppShell>

  <ToastStack />
</template>

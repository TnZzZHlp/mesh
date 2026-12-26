<script setup lang="ts">
import { ref } from 'vue'
import type { MeshStore } from '@/composables/useMesh'
import { useRouter } from '@/composables/useRouter'
import { useToast } from '@/composables/useToast'
import OnboardingDialog from '@/components/OnboardingDialog.vue'
import StatusBadge from '@/components/StatusBadge.vue'

const props = defineProps<{ mesh: MeshStore }>()
const { navigate } = useRouter()
const toast = useToast()
const copied = ref(false)

async function copyJoinCmd() {
  const id = props.mesh.overview.value?.network_id
  if (!id) return
  try {
    await navigator.clipboard.writeText(`mesh join ${id}`)
    copied.value = true
    toast.success('已复制加入命令')
    window.setTimeout(() => { copied.value = false }, 2000)
  } catch {
    toast.error('剪贴板不可用，请手动复制 Network ID')
  }
}
</script>

<template>
  <div v-if="mesh.overview.value" class="page">
    <div class="page-head">
      <div>
        <h1>网络概览</h1>
        <p class="sub">控制面状态、入网凭据与核心指标</p>
      </div>
      <StatusBadge :value="mesh.daemonOnline.value === true ? 'online' : 'offline'" />
    </div>

    <!-- Pending Alert Banner -->
    <div v-if="mesh.pendingMembers.value.length > 0" class="callout callout-warn">
      <div>
        <strong>{{ mesh.pendingMembers.value.length }} 个节点等待审批</strong>
        <span>前往成员管理为其分配虚拟 IP 或设为中继节点。</span>
      </div>
      <button type="button" class="primary btn-sm" @click="navigate('members')">去审批</button>
    </div>

    <!-- KPI Grid -->
    <div class="kpi-grid">
      <div class="kpi-card">
        <span class="kpi-label">地址池 (IPv4 / IPv6)</span>
        <strong class="kpi-val mono">{{ mesh.overview.value.ip_config.ipv4_pools.length }} / {{ mesh.overview.value.ip_config.ipv6_pools.length }}</strong>
        <span v-if="mesh.overview.value.ip_config?.ipv6_rfc4193" class="sub mono">RFC4193 已启用</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">活跃成员</span>
        <strong class="kpi-val mono">{{ mesh.overview.value.active_members }}</strong>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">在线对端</span>
        <strong class="kpi-val mono">{{ mesh.onlinePeersCount.value ?? '—' }}</strong>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">待审批</span>
        <strong class="kpi-val mono" :class="{ 'text-warn': mesh.overview.value.pending_members > 0 }">
          {{ mesh.overview.value.pending_members }}
        </strong>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">策略版本 (Revision)</span>
        <strong class="kpi-val mono">#{{ mesh.overview.value.revision }}</strong>
      </div>
      <div
        class="kpi-card clickable-card"
        role="button"
        tabindex="0"
        title="点击前往设置修改 Inner MTU"
        @click="navigate('settings')"
        @keydown.enter.prevent="navigate('settings')"
        @keydown.space.prevent="navigate('settings')"
      >
        <span class="kpi-label">Inner MTU</span>
        <strong class="kpi-val mono">{{ mesh.overview.value.inner_mtu }} B</strong>
        <span class="sub mono">
          {{ mesh.overview.value.inner_mtu < 1280 ? 'IPv6 需 ≥ 1280 · 点击修改' : '点击修改' }}
        </span>
      </div>
    </div>

    <!-- Join Command Card -->
    <section class="card">
      <div class="card-head">
        <div>
          <h2>节点加入命令</h2>
          <p class="sub">在新节点上执行以下命令即可自动发现主控并提交入网申请</p>
        </div>
        <div class="head-actions">
          <OnboardingDialog :key="mesh.selected.value" :uuid="mesh.selected.value" />
          <button type="button" class="primary btn-sm" @click="copyJoinCmd">
            {{ copied ? '已复制' : '复制命令' }}
          </button>
        </div>
      </div>
      <pre class="code-block"><code>mesh join {{ mesh.overview.value.network_id }}</code></pre>
      <div class="meta-row">
        <span>UUID: <code class="mono">{{ mesh.overview.value.network_uuid }}</code></span>
        <span>加密套件: <code class="mono">{{ mesh.overview.value.tls_kex }}</code></span>
      </div>
    </section>

    <!-- Quick Navigation Summary -->
    <div class="split-2">
      <section
        class="card clickable-card"
        role="button"
        tabindex="0"
        @click="navigate('routes')"
        @keydown.enter.prevent="navigate('routes')"
        @keydown.space.prevent="navigate('routes')"
      >
        <div class="card-head">
          <h2>子网路由</h2>
          <span class="mono muted">{{ mesh.overview.value.routes.length }} 条</span>
        </div>
        <p class="sub">管理经由单一网关暴露的内网 CIDR 与 SNAT 策略。</p>
      </section>
      <section
        class="card clickable-card"
        role="button"
        tabindex="0"
        @click="navigate('settings')"
        @keydown.enter.prevent="navigate('settings')"
        @keydown.space.prevent="navigate('settings')"
      >
        <div class="card-head">
          <h2>通行密钥 (Passkeys)</h2>
          <span class="mono muted">{{ mesh.overview.value.passkeys.length }} 把</span>
        </div>
        <p class="sub">管理 WebAuthn 硬件/平台通行密钥与多网络配置。</p>
      </section>
    </div>
  </div>
  <div v-else class="loading-box">正在加载网络快照…</div>
</template>

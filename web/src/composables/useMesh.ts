import { computed, ref } from 'vue'
import { createSampler, summarize } from '@/services/topology'
import { setLocalPathOverride, clearLocalPathOverride, localPathOverrides } from '@/services/api'
import { ApiError, createNetwork, deletePasskey, networkApi, networks, peers, topologyRoutes, type CreateNetworkPayload } from '@/services/api'
import { authenticate } from '@/services/webauthn'
import type { IpAssignmentConfig, Member, PeerPathOverride, NetworkSummary, Overview, Topology, TopologyRoute } from '@/types/mesh'
import { useToast } from '@/composables/useToast'

const STORAGE_KEY = 'mesh.network'

export function useMesh(onAuthLost: () => void) {
  const toast = useToast()
  const choices = ref<NetworkSummary[]>([])
  const selected = ref('')
  const overview = ref<Overview>()
  const members = ref<Member[]>([])
  const busy = ref(false)
  const initialized = ref(false)

  // Topology / daemon state
  const topology = ref<Topology>()
  const topologyError = ref('')
  const topologyUpdated = ref('')
  const pollingPaused = ref(false)
  const topologyLoading = ref(false)
  const routes = ref<TopologyRoute[]>([])
  const sample = createSampler()
  const rates = ref(sample([]))
  let pollTimer: number | undefined
  let pendingTopology: Promise<void> | undefined

  const api = computed(() => networkApi(selected.value))

  const activeMembers = computed(() => members.value.filter(m => m.status === 'active'))
  const pendingMembers = computed(() => members.value.filter(m => m.status === 'pending'))

  const peerRows = computed(() => summarize(topology.value?.peers ?? [], routes.value, rates.value.paths))
  const onlinePeersCount = computed(() => {
    if (!topology.value || topology.value.daemon_online === false) return undefined
    return peerRows.value.filter(p => p.mode !== '离线' && p.mode !== '手动不可达').length
  })

  const daemonOnline = computed(() => {
    if (!topology.value) return undefined
    return topology.value.daemon_online !== false && !topologyError.value
  })

  function setSelected(uuid: string) {
    if (selected.value !== uuid) {
      overview.value = undefined
      members.value = []
      selected.value = uuid
    }
    try { localStorage.setItem(STORAGE_KEY, uuid) } catch {}
  }

  async function run(action?: () => Promise<unknown>, successMessage?: string): Promise<boolean> {
    if (busy.value) return false
    busy.value = true
    try {
      await action?.()
      const netRes = await networks()
      choices.value = netRes.networks
      const target = choices.value.find(n => n.network_uuid === selected.value) ?? choices.value[0]
      setSelected(target?.network_uuid ?? '')
      if (target) {
        const [snap, memRes] = await Promise.all([api.value.overview(), api.value.members()])
        overview.value = snap
        members.value = memRes.members.map(m =>
          m.status === 'approved' && !m.virtual_ip && !(m.managed_ips?.length) ? { ...m, status: 'revoked' } : m
        )
      }
      initialized.value = true
      if (successMessage) toast.success(successMessage)
      return true
    } catch (e) {
      if (e instanceof ApiError && [401, 403].includes(e.status)) {
        onAuthLost()
      } else {
        toast.error(e instanceof Error ? e.message : String(e))
      }
      initialized.value = true
      return false
    } finally {
      busy.value = false
    }
  }

  async function saveLocalPath(target: string, relays?: string[]) {
    return run(async () => {
      if (relays) await setLocalPathOverride(target, relays)
      else await clearLocalPathOverride(target)
      await pendingTopology
      await refreshTopology()
    }, relays ? '本机策略已保存' : '已清除本机覆盖')
  }

  function refreshTopology() {
    pendingTopology ??= loadTopology().finally(() => { pendingTopology = undefined })
    return pendingTopology
  }

  async function loadTopology() {
    topologyLoading.value = true
    try {
      const [res, routing] = await Promise.all([peers(), topologyRoutes().catch(() => undefined)])
      routes.value = routing?.routes ?? []
      rates.value = sample(res.peers)
      topology.value = res
      topologyUpdated.value = new Date().toLocaleTimeString()
      topologyError.value = res.daemon_online === false ? (res.error || '守护进程离线') : ''
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        onAuthLost()
      } else {
        topologyError.value = e instanceof Error ? e.message : String(e)
      }
    } finally {
      topologyLoading.value = false
    }
  }

  function startPolling() {
    stopPolling()
    document.addEventListener('visibilitychange', poll)
    poll()
    pollTimer = window.setInterval(poll, 5000)
  }

  function poll() {
    if (!document.hidden && !pollingPaused.value) refreshTopology()
  }

  function stopPolling() {
    document.removeEventListener('visibilitychange', poll)
    if (pollTimer !== undefined) {
      window.clearInterval(pollTimer)
      pollTimer = undefined
    }
  }

  function switchNetwork(uuid: string) {
    if (busy.value || uuid === selected.value) return
    setSelected(uuid)
    run()
  }

  async function handleCreateNetwork(payload: CreateNetworkPayload) {
    return run(async () => {
      const created = await createNetwork(payload)
      setSelected(created.network_uuid)
    }, `网络 ${payload.cidr || payload.ipv6_cidr || 'IPv6 RFC4193'} 已创建`)
  }

  async function handleUpdateIpConfig(ipConfig: IpAssignmentConfig, innerMtu?: number) {
    return run(() => api.value.updateIpConfig(ipConfig, innerMtu), '网络 IP 分配配置已保存')
  }

  async function handleUpdateMtu(innerMtu: number) {
    return run(() => api.value.updateMtu(innerMtu), `Inner MTU 已更新为 ${innerMtu} B`)
  }

  async function handleAddPasskey(label: string) {
    return run(async () => {
      await authenticate(label)
    }, `Passkey「${label}」已绑定`)
  }

  async function handleDeletePasskey(id: string, label: string) {
    return run(() => deletePasskey(id), `已删除 Passkey「${label}」`)
  }

  function init() {
    try { selected.value = localStorage.getItem(STORAGE_KEY) ?? '' } catch {}
    run()
    startPolling()
  }

  return {
    choices,
    selected,
    overview,
    members,
    activeMembers,
    pendingMembers,
    busy,
    initialized,
    api,
    topology,
    topologyError,
    topologyUpdated,
    topologyLoading,
    routes,
    rates,
    pollingPaused,
    peerRows,
    onlinePeersCount,
    daemonOnline,
    run,
    setPeerPath: (rule: PeerPathOverride, both: boolean) => run(() => api.value.setPeerPath(rule, both), '节点路径已保存'),
    deletePeerPath: (rule: PeerPathOverride) => run(() => api.value.deletePeerPath(rule), '节点路径已删除'),
    localPathOverrides,
    setLocalPathOverride: saveLocalPath,
    clearLocalPathOverride: (target: string) => saveLocalPath(target),
    refreshTopology,
    startPolling,
    stopPolling,
    switchNetwork,
    handleCreateNetwork,
    handleUpdateIpConfig,
    handleUpdateMtu,
    handleAddPasskey,
    handleDeletePasskey,
    init,
  }
}

export type MeshStore = ReturnType<typeof useMesh>

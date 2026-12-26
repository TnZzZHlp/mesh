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
  let loadSeq = 0

  const isAuthError = (e: unknown) => e instanceof ApiError && (e.status === 401 || e.status === 403)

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

  async function reloadState(seq: number) {
    const netRes = await networks()
    if (seq !== loadSeq) return
    choices.value = netRes.networks
    const target = choices.value.find(n => n.network_uuid === selected.value) ?? choices.value[0]
    setSelected(target?.network_uuid ?? '')
    if (target) {
      const [snap, memRes] = await Promise.all([api.value.overview(), api.value.members()])
      if (seq !== loadSeq) return
      overview.value = snap
      members.value = memRes.members.map(m =>
        m.status === 'approved' && !m.virtual_ip && !(m.managed_ips?.length) ? { ...m, status: 'revoked' } : m
      )
    }
    initialized.value = true
  }

  async function run(action?: () => Promise<unknown>, successMessage?: string): Promise<boolean> {
    if (action && busy.value) return false
    const seq = ++loadSeq
    busy.value = true
    try {
      await action?.()
      await reloadState(seq)
      if (successMessage) toast.success(successMessage)
      return true
    } catch (e) {
      if (isAuthError(e)) {
        onAuthLost()
      } else {
        toast.error(e instanceof Error ? e.message : String(e))
      }
      initialized.value = true
      return false
    } finally {
      if (seq === loadSeq) busy.value = false
    }
  }

  async function saveLocalPath(target: string, relays?: string[]) {
    const ok = await run(async () => {
      if (relays) await setLocalPathOverride(target, relays)
      else await clearLocalPathOverride(target)
    }, relays ? '本机策略已保存' : '已清除本机覆盖')
    if (ok) void refreshTopology(true)
    return ok
  }

  let topologyGen = 0

  function refreshTopology(force = false) {
    if (pendingTopology && !force) return pendingTopology
    const prev = pendingTopology
    const run: Promise<void> = (prev ? prev.catch(() => {}).then(() => loadTopology()) : loadTopology())
      .finally(() => {
        if (pendingTopology === run) pendingTopology = undefined
      })
    pendingTopology = run
    return run
  }

  async function loadTopology() {
    const gen = ++topologyGen
    topologyLoading.value = true
    try {
      const [res, routing] = await Promise.all([peers(), topologyRoutes().catch(() => undefined)])
      if (gen !== topologyGen) return
      routes.value = routing?.routes ?? []
      rates.value = sample(res.peers)
      topology.value = res
      topologyUpdated.value = new Date().toLocaleTimeString()
      topologyError.value = res.daemon_online === false ? (res.error || '守护进程离线') : ''
    } catch (e) {
      if (gen !== topologyGen) return
      if (isAuthError(e)) {
        onAuthLost()
      } else {
        topologyError.value = e instanceof Error ? e.message : String(e)
      }
    } finally {
      if (gen === topologyGen) topologyLoading.value = false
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
    if (uuid === selected.value) return
    setSelected(uuid)
    void run()
  }

  async function handleCreateNetwork(payload: CreateNetworkPayload) {
    return run(async () => {
      const created = await createNetwork(payload)
      setSelected(created.network_uuid)
    }, payload.name ? `网络 ${payload.name} 已创建` : '网络已创建')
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
    handleAuthLost: onAuthLost,
    init,
  }
}

export type MeshStore = ReturnType<typeof useMesh>

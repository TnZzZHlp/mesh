import { computed, ref, watch } from 'vue'
import { ApiError, post, request } from '@/services/api'
import type { MeshStore } from '@/composables/useMesh'
import type { UpgradeOverview } from '@/types/upgrade'

export function useUpgrades(mesh: MeshStore, options?: { poll?: boolean }) {
  const shouldPoll = options?.poll ?? true
  const data = ref<UpgradeOverview>()
  const error = ref('')
  const query = computed(() => '?network=' + encodeURIComponent(mesh.selected.value))
  const nodes = computed(() => Object.fromEntries((data.value?.nodes ?? []).map(n => [n.node_id, n])))
  let inflightScope = ''
  let pending: Promise<void> | undefined
  let loadGen = 0

  function refresh() {
    const scope = query.value
    if (!mesh.selected.value) return Promise.resolve()
    if (pending && inflightScope === scope) return pending
    inflightScope = scope
    const gen = ++loadGen
    let task: Promise<void> | undefined
    task = (async () => {
      try {
        const result = await request<UpgradeOverview>('upgrade/overview' + scope)
        if (gen === loadGen && scope === query.value) {
          data.value = result
          error.value = ''
        }
      } catch (e) {
        if (e instanceof ApiError && (e.status === 401 || e.status === 403)) {
          mesh.handleAuthLost()
          return
        }
        if (gen === loadGen && scope === query.value) {
          error.value = e instanceof Error ? e.message : String(e)
        }
      } finally {
        if (pending === task) pending = undefined
      }
    })()
    pending = task
    return task
  }

  watch(query, (_, __, cleanup) => {
    loadGen++
    data.value = undefined
    error.value = ''
    void refresh()
    if (!shouldPoll) return
    const poll = () => {
      if (!document.hidden) void refresh()
    }
    document.addEventListener('visibilitychange', poll)
    const timer = window.setInterval(poll, 5000)
    cleanup(() => {
      document.removeEventListener('visibilitychange', poll)
      window.clearInterval(timer)
    })
  }, { immediate: true })

  async function change(path: string, body?: unknown) {
    if (await mesh.run(() => post('upgrade/' + path + query.value, body), '已提交')) await refresh()
  }
  async function upload(file: File, fields: Record<string, string>) {
    const params = new URLSearchParams({ ...fields, filename: file.name })
    const ok = await mesh.run(() => request('upgrade/releases' + query.value + '&' + params, { method: 'POST', body: file }), '已签名发布')
    if (ok) await refresh()
    return ok
  }
  return { data, nodes, change, upload, error, refresh }
}

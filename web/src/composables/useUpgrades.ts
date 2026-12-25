import { computed, ref, watch } from 'vue'
import { post, request } from '@/services/api'
import type { MeshStore } from '@/composables/useMesh'
import type { UpgradeOverview } from '@/types/upgrade'

export function useUpgrades(mesh: MeshStore) {
  const data = ref<UpgradeOverview>()
  const error = ref('')
  const query = computed(() => '?network=' + encodeURIComponent(mesh.selected.value))
  const nodes = computed(() => Object.fromEntries((data.value?.nodes ?? []).map(n => [n.node_id, n])))
  async function refresh() {
    const scope = query.value
    if (!mesh.selected.value) return
    try {
      const result = await request<UpgradeOverview>('upgrade/overview' + scope)
      if (scope === query.value) {
        data.value = result
        error.value = ''
      }
    } catch (e) {
      error.value = String(e)
    }
  }
  watch(query, (_, __, cleanup) => {
    data.value = undefined
    void refresh()
    const timer = window.setInterval(refresh, 5000)
    cleanup(() => clearInterval(timer))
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
  return { data, nodes, change, upload, error }
}

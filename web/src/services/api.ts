import type { IpAssignmentConfig, Member, MemberRole, PeerPathOverride, NetworkSummary, Overview, Status, Topology, TopologyRoute } from '@/types/mesh'

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message)
  }
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch('/api/' + path, { credentials: 'same-origin', cache: 'no-store', ...init })
  const raw = await response.text()
  let data
  try { data = JSON.parse(raw) }
  catch { throw new ApiError(response.status, raw.slice(0, 200) || 'API 无响应') }
  if (!response.ok) throw new ApiError(response.status, data.error || response.statusText)
  return data
}

export function post<T = { ok: boolean }>(path: string, body?: unknown) {
  return request<T>(path, {
    method: 'POST',
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
}

export const status = () => request<Status>('auth/status')
export const topologyRoutes = () => request<{ daemon_online: boolean; routes: TopologyRoute[] }>('topology', {
  signal: AbortSignal.timeout(3000),
})
export const localPathOverrides = () => request<Record<'local' | 'controller' | 'effective', PeerPathOverride[]>>('local-path-overrides')
export const setLocalPathOverride = (target: string, relays: string[]) => post('local-path-overrides/set', { target, relays })
export const clearLocalPathOverride = (target: string) => post('local-path-overrides/delete', { target })
export const peers = () => request<Topology>('peers')
export const networks = () => request<{ networks: NetworkSummary[] }>('networks')
export interface CreateNetworkPayload {
  name?: string
  ip_config: IpAssignmentConfig
  inner_mtu?: number
}

export const createNetwork = (payload: CreateNetworkPayload) =>
  post<Pick<NetworkSummary, 'network_uuid'>>('networks', payload)
export const deletePasskey = (id: string) =>
  request<{ ok: boolean }>('passkeys/' + encodeURIComponent(id), { method: 'DELETE' })

export interface Invite {
  network_id: string
  join_uri: string
  modules: string[]
}

export function networkApi(uuid: string) {
  const query = '?network=' + encodeURIComponent(uuid)
  const change = (path: string, body?: unknown) => post<{ ok: boolean; revision: number }>(path + query, body)
  return {
    onboarding: () => request<Invite>('onboarding' + query),
    manifest: async () => {
      const response = await fetch('/api/manifest' + query, { credentials: 'same-origin', cache: 'no-store' })
      if (!response.ok) {
        const raw = await response.text()
        let message = response.statusText
        try { message = JSON.parse(raw).error || message } catch { if (raw) message = raw.slice(0, 200) }
        throw new ApiError(response.status, message || '下载清单失败')
      }
      return response.blob()
    },
    overview: () => request<Overview>('overview' + query),
    members: () => request<{ members: Member[] }>('members' + query),
    updateIpConfig: (ip_config: IpAssignmentConfig, inner_mtu?: number) =>
      change('network/ip-config', { ip_config, inner_mtu }),
    updateMtu: (inner_mtu: number) =>
      change('network/mtu', { inner_mtu }),
    updateName: (name: string, targetUuid?: string) =>
      post<{ ok: boolean; network_uuid: string; name: string }>(
        'network/name' + (targetUuid ? '?network=' + encodeURIComponent(targetUuid) : query),
        { name }
      ),
    approve: (id: string, fixed_ips?: string[]) =>
      change('members/' + encodeURIComponent(id) + '/approve', fixed_ips?.length ? { fixed_ips } : {}),
    revoke: (id: string) => change('members/' + encodeURIComponent(id) + '/revoke'),
    restore: (id: string, fixed_ips?: string[]) =>
      change('members/' + encodeURIComponent(id) + '/restore', fixed_ips?.length ? { fixed_ips } : {}),
    updateMember: (id: string, nickname: string, roles: MemberRole[], managed_ips?: string[]) =>
      change('members/' + encodeURIComponent(id) + '/update', { nickname, roles, managed_ips }),
    autoAssignMemberIps: (id: string, current_ips?: string[]) =>
      post<{ ok: boolean; added_ips?: string[]; managed_ips?: string[]; revision?: number }>(
        'members/' + encodeURIComponent(id) + '/auto-assign' + query,
        current_ips !== undefined ? { dry_run: true, current_ips } : { dry_run: false }
      ),
    setPeerPath: (rule: PeerPathOverride, bidirectional: boolean) => change('peer-paths/set', { ...rule, bidirectional }),
    deletePeerPath: ({ src_node_id, dst_node_id }: PeerPathOverride) => change('peer-paths/delete', { src_node_id, dst_node_id }),
    deleteRoute: (cidr: string) => change('routes/delete', { cidr }),
    saveRoute(cidr: string, node: string, snat: boolean, old_cidr?: string) {
      if (!/^[a-f0-9]{64}$/i.test(node)) throw new Error('请选择有效网关')
      const gateway = node.match(/../g)!.map(byte => parseInt(byte, 16))
      return old_cidr
        ? change('routes/update', { old_cidr, new_cidr: cidr, gateway, snat })
        : change('routes/approve', { cidr, gateway, snat })
    },
  }
}

export type NetworkApi = ReturnType<typeof networkApi>

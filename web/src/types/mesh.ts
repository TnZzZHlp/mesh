export interface Status {
  setup_required: boolean
  setup_token_required?: boolean
  authenticated: boolean
  passkeys_count: number
  rp_id: string
  rp_origin: string
}

export interface RouteEntry {
  cidr: string
  gateway_node_id: number[]
  snat_enabled: boolean
}

export interface PasskeySummary {
  id: string
  label: string
  created_at: number
}

export interface PeerPathOverride {
  src_node_id: string
  dst_node_id: string
  relays: string[]
}

export interface Ipv4Pool {
  cidr: string
  start?: string | null
  end?: string | null
}

export interface Ipv6Pool {
  cidr: string
  start?: string | null
  end?: string | null
}

export interface IpAssignmentConfig {
  ipv4_auto_assign: boolean
  ipv4_pools: Ipv4Pool[]
  ipv6_rfc4193: boolean
  ipv6_auto_assign: boolean
  ipv6_pools: Ipv6Pool[]
}

export interface Overview {
  peer_path_overrides: PeerPathOverride[]
  network_id: string
  network_uuid: string
  ip_config: IpAssignmentConfig
  rfc4193_prefix: string
  inner_mtu: number
  revision: number
  tls_kex: string
  active_members: number
  pending_members: number
  routes: RouteEntry[]
  passkeys: PasskeySummary[]
}

export interface NetworkSummary extends Pick<Overview, 'network_uuid' | 'network_id' | 'inner_mtu' | 'revision' | 'active_members' | 'pending_members' | 'ip_config'> {
  name: string
  created_at: number
}

export type MemberRole = 'Member' | 'Admin'
export type RunAction = (action: () => Promise<unknown>) => Promise<boolean>

export interface Member {
  node_id: string
  short_id: string
  nickname: string | null
  status: string
  virtual_ip: string | null
  managed_ips: string[]
  roles: MemberRole[]
  created_at: number
}

export interface PeerPath {
  path_id: number
  identity: {
    transport: 'Quic' | 'Tcp'
    family: 'V4' | 'V6'
    remote_addr: string
  }
  state: 'Probing' | 'Healthy' | 'Degraded' | 'Down'
  rtt_ms: number
  effective_mbps: number
  jitter_ms?: number
  loss_rate?: number
  queue_delay_ms?: number
  max_inner_payload?: number
  tx_packets?: number
  rx_packets?: number
  tx_bytes: number
  rx_bytes: number
}

export interface PeerTopologyEntry {
  nickname: string
  node_id: string
  virtual_ip: string
  managed_ips?: string[]
  paths: PeerPath[]
}

export interface TopologyRoute {
  target: string
  next_hop: string
  hops: string[]
  mode: 'direct' | 'auto_multi_hop' | 'manual'
  manual_source: 'local' | 'controller' | null
  available: boolean
  cost_ms: number | null
  is_direct: boolean
}

export interface Topology {
  local_node_id?: string
  local_ip?: string
  mtu?: number
  revision?: number
  policy_expired?: boolean
  daemon_online?: boolean
  error?: string
  peers: PeerTopologyEntry[]
}

export interface Status {
  setup_required: boolean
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

export interface RelayEntry {
  node_id: number[]
  control_addrs: string[]
  data_addrs: string[]
}

export interface PasskeySummary {
  id: string
  label: string
  created_at: number
}

export interface Overview {
  network_id: string
  network_uuid: string
  network_cidr: string
  inner_mtu: number
  revision: number
  tls_kex: string
  active_members: number
  pending_members: number
  routes: RouteEntry[]
  relays: RelayEntry[]
  passkeys: PasskeySummary[]
}

export interface NetworkSummary extends Pick<Overview, 'network_uuid' | 'network_id' | 'inner_mtu' | 'revision' | 'active_members' | 'pending_members'> {
  cidr: string
  created_at: number
}

export type MemberRole = 'Member' | 'Admin' | 'Relay' | 'SubnetRouter'
export type RunAction = (action: () => Promise<unknown>) => Promise<boolean>

export interface Member {
  node_id: string
  short_id: string
  nickname: string | null
  status: string
  virtual_ip: string | null
  roles: MemberRole[]
  created_at: number
}

export interface PeerPath {
  path_id: number
  identity: {
    transport: 'Quic' | 'Tcp' | 'RelayTcp'
    family: 'V4' | 'V6'
    remote_addr: string
  }
  state: 'Probing' | 'Healthy' | 'Degraded' | 'Down'
  rtt_ms: number
  effective_mbps: number
  tx_bytes: number
  rx_bytes: number
}

export interface PeerTopologyEntry {
  nickname: string
  node_id: string
  virtual_ip: string
  paths: PeerPath[]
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

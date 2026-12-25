export interface Policy {
  enabled: boolean
  interval_secs: number
  source: string
  batch_size: number
  drain_wait_secs: number
}

export interface UpgradeOverview {
  policy: Policy
  nodes: Array<{ node_id: string; version: string; git_commit: string; target: string; phase: string; detail: string; self_update_supported: boolean; controller: boolean }>
  releases: Array<{ version: string; notes: string; artifacts: { target: string; size: number }[] }>
  jobs: Array<{ id: number; version: string; status: string; rollback: boolean; targets: { node: string; batch: number; phase: string }[] }>
}

use mesh_protocol::{LinkMetric, NodeLinkReport, PeerPathOverride, validate_relay_path};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
type LinkReports = HashMap<(String, NodeId), (NodeLinkReport, i64)>;

use chrono::Utc;
use ed25519_dalek::SigningKey;
use ipnet::{IpNet, Ipv4Net};
use mesh_protocol::{
    BootstrapManifest, DEFAULT_INNER_MTU, DeviceIdentity, EndpointCandidate, IPV6_MIN_MTU,
    IpAssignmentConfig, MemberRecord, MemberRole, NetworkId, NetworkSnapshot, NodeId,
    RootKeyFingerprint, RouteRecord, SignedBootstrapManifest, SignedSnapshot, SignerDelegation,
    verify_with_domain,
};
use mesh_transport::{MemberCertBundle, NetworkCa, build_control_server_config, cert_spki_sha256};
use rand::Rng;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::ControlError;
use crate::ipam;

fn parse_roles_json(roles_json: &str) -> Vec<MemberRole> {
    let raw: Vec<String> = serde_json::from_str(roles_json).unwrap_or_default();
    let mut roles = Vec::new();
    for r in raw {
        let role = match r.as_str() {
            "Member" => MemberRole::Member,
            "Admin" => MemberRole::Admin,
            _ => continue,
        };
        if !roles.contains(&role) {
            roles.push(role);
        }
    }
    if roles.is_empty() {
        roles.push(MemberRole::Member);
    }
    roles
}

pub const DEFAULT_POLICY_TTL_SECS: i64 = 3600;
pub const DEFAULT_REVOCATION_COOLDOWN_SECS: i64 = 3600;
pub const MAX_CANDIDATES_PER_NODE: usize = 16;
pub const MAX_MANAGED_IPS_PER_MEMBER: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSummary {
    pub network_uuid: String,
    pub network_id: String,
    pub name: String,
    pub inner_mtu: u16,
    pub revision: u64,
    pub active_members: u64,
    pub pending_members: u64,
    pub created_at: i64,
    pub ip_config: IpAssignmentConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedNetwork {
    pub network_id: NetworkId,
    pub network_uuid_hex: String,
    pub name: String,
    pub inner_mtu: u16,
    pub ca_cert_pem: String,
    pub ip_config: IpAssignmentConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinRequestRecord {
    pub request_id: String,
    pub network_uuid_hex: String,
    pub node_id: NodeId,
    pub ed25519_pubkey_hex: String,
    pub nickname: Option<String>,
    pub status: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovedMemberResult {
    pub node_id: NodeId,
    pub virtual_ip: Ipv4Addr,
    pub revision: u64,
    pub cert_der_hex: String,
    pub ca_cert_der_hex: String,
}

/// SQLite-backed Control Plane Store implementing:
/// - Network creation (separate root key, operational CA, and snapshot signing key)
/// - Challenge-response idempotent join requests
/// - Transactional IPAM with `UNIQUE(network_uuid, virtual_ip)` and revocation cooldown
/// - Monotonic signed CBOR snapshots
/// - Short-lived candidate endpoint store (decoupled from signed snapshots)
#[derive(Default)]
struct RpcReplayGuard {
    /// Recently seen (node_id, nonce) pairs for read RPC replay rejection within the 120s window.
    seen_reads: HashMap<(NodeId, u64), i64>,
}

impl RpcReplayGuard {
    const MAX_ENTRIES: usize = 16_384;

    fn check_and_record_read(
        &mut self,
        node_id: NodeId,
        nonce: u64,
        now: i64,
    ) -> Result<(), ControlError> {
        let ttl_cutoff = now - 150;
        if self.seen_reads.len() >= Self::MAX_ENTRIES {
            self.seen_reads.retain(|_, seen_at| *seen_at > ttl_cutoff);
            if self.seen_reads.len() >= Self::MAX_ENTRIES {
                // Evict oldest half if still full under burst load.
                let mut entries: Vec<((NodeId, u64), i64)> =
                    self.seen_reads.iter().map(|(&k, &t)| (k, t)).collect();
                entries.sort_unstable_by_key(|&(_, t)| t);
                for (k, _) in entries.into_iter().take(self.seen_reads.len() / 2) {
                    self.seen_reads.remove(&k);
                }
            }
        }
        let key = (node_id, nonce);
        if let Some(&seen_at) = self.seen_reads.get(&key)
            && seen_at > ttl_cutoff
        {
            return Err(ControlError::Unauthorized("replayed RPC nonce".into()));
        }
        self.seen_reads.insert(key, now);
        Ok(())
    }
}

#[derive(Clone)]
pub struct ControlStore {
    link_reports: Arc<Mutex<LinkReports>>,
    rpc_replay: Arc<Mutex<RpcReplayGuard>>,
    pub(crate) conn: Arc<Mutex<Connection>>,
}

impl ControlStore {
    pub fn report_links(
        &self,
        network_uuid_hex: &str,
        node_id: NodeId,
        allow_relay: bool,
        relay_up_mbps: Option<f32>,
        relay_down_mbps: Option<f32>,
        links: Vec<LinkMetric>,
        ttl_secs: u32,
    ) -> Result<(), ControlError> {
        self.report_links_with_caps(
            network_uuid_hex,
            node_id,
            allow_relay,
            relay_up_mbps,
            relay_down_mbps,
            false,
            links,
            ttl_secs,
        )
    }

    /// Atomically authenticate a member, verify & persist the monotonic mutation nonce in SQLite,
    /// and update the member's topology link report while holding the serialized store lock so
    /// out-of-order requests can never overwrite a newer mutation.
    #[allow(clippy::too_many_arguments)]
    pub fn report_links_with_caps_authed(
        &self,
        network_uuid_hex: &str,
        node_id: NodeId,
        timestamp: i64,
        nonce: u64,
        signature: &[u8],
        payload: &[u8],
        allow_relay: bool,
        relay_up_mbps: Option<f32>,
        relay_down_mbps: Option<f32>,
        supports_forward_v2: bool,
        links: Vec<LinkMetric>,
        ttl_secs: u32,
    ) -> Result<(), ControlError> {
        if links.len() > 100 {
            return Err(ControlError::BadRequest("too many links".into()));
        }
        let now = Utc::now().timestamp();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let ip = Self::verify_and_advance_member_nonce_tx(
            &tx,
            network_uuid_hex,
            &node_id,
            timestamp,
            nonce,
            "report_links",
            signature,
            payload,
            now,
        )?;
        let virtual_ip = ip
            .parse()
            .map_err(|_| ControlError::BadRequest("invalid member VIP".into()))?;
        let links: Vec<LinkMetric> = links
            .into_iter()
            .filter(|m| {
                m.neighbor_node_id != node_id
                    && m.rtt_ms.is_finite()
                    && m.rtt_ms >= 0.0
                    && m.loss_rate.is_finite()
                    && m.effective_mbps.is_finite()
                    && m.jitter_ms.is_finite()
                    && m.jitter_ms >= 0.0
            })
            .collect();
        let ttl_secs = ttl_secs.min(300);
        let report = NodeLinkReport {
            node_id,
            virtual_ip,
            allow_relay,
            relay_up_mbps: relay_up_mbps.filter(|v| v.is_finite() && *v > 0.0),
            relay_down_mbps: relay_down_mbps.filter(|v| v.is_finite() && *v > 0.0),
            links,
            updated_at: now,
            supports_forward_v2,
        };
        tx.commit()?;
        // Still holding `conn` mutex so link_reports update preserves exact SQLite nonce commit order.
        let mut reports = self.link_reports.lock().unwrap();
        reports.retain(|_, (_, expires)| *expires > now);
        reports.insert(
            (network_uuid_hex.into(), node_id),
            (report, now + i64::from(ttl_secs)),
        );
        Ok(())
    }

    pub fn report_links_with_caps(
        &self,
        network_uuid_hex: &str,
        node_id: NodeId,
        allow_relay: bool,
        relay_up_mbps: Option<f32>,
        relay_down_mbps: Option<f32>,
        supports_forward_v2: bool,
        links: Vec<LinkMetric>,
        ttl_secs: u32,
    ) -> Result<(), ControlError> {
        let ip: String = self.conn.lock().unwrap().query_row(
            "SELECT virtual_ip FROM members WHERE network_uuid = ?1 AND node_id = ?2 AND status = 'active'",
            params![network_uuid_hex,node_id.to_hex()], |r| r.get(0)
        ).optional()?.ok_or_else(|| ControlError::Unauthorized("not an active member".into()))?;
        if links.len() > 100 {
            return Err(ControlError::BadRequest("too many links".into()));
        }
        let links: Vec<LinkMetric> = links
            .into_iter()
            .filter(|m| {
                m.neighbor_node_id != node_id
                    && m.rtt_ms.is_finite()
                    && m.rtt_ms >= 0.0
                    && m.loss_rate.is_finite()
                    && m.effective_mbps.is_finite()
                    && m.jitter_ms.is_finite()
                    && m.jitter_ms >= 0.0
            })
            .collect();
        let ttl_secs = ttl_secs.min(300);
        let now = Utc::now().timestamp();
        let report = NodeLinkReport {
            node_id,
            virtual_ip: ip
                .parse()
                .map_err(|_| ControlError::BadRequest("invalid member VIP".into()))?,
            allow_relay,
            relay_up_mbps: relay_up_mbps.filter(|v| v.is_finite() && *v > 0.0),
            relay_down_mbps: relay_down_mbps.filter(|v| v.is_finite() && *v > 0.0),
            links,
            updated_at: now,
            supports_forward_v2,
        };
        let mut reports = self.link_reports.lock().unwrap();
        reports.retain(|_, (_, expires)| *expires > now);
        reports.insert(
            (network_uuid_hex.into(), node_id),
            (report, now + i64::from(ttl_secs)),
        );
        Ok(())
    }

    pub fn get_topology(
        &self,
        network_uuid_hex: &str,
    ) -> Result<Vec<NodeLinkReport>, ControlError> {
        let now = Utc::now().timestamp();
        let mut reports = self.link_reports.lock().unwrap();
        reports.retain(|_, (_, expires)| *expires > now);
        Ok(reports
            .iter()
            .filter(|((uuid, _), _)| uuid == network_uuid_hex)
            .map(|(_, (r, _))| r.clone())
            .collect())
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, ControlError> {
        let path = path.as_ref();
        #[cfg(unix)]
        if !path.exists() {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path);
        }
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        let store = Self {
            link_reports: Default::default(),
            rpc_replay: Default::default(),
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Verify signature, check member active/revoked status, and atomically advance the persistent
    /// SQLite mutation high-water nonce inside an already-open `IMMEDIATE` transaction.
    /// Returns the active member's `virtual_ip`.
    #[allow(clippy::too_many_arguments)]
    fn verify_and_advance_member_nonce_tx(
        tx: &rusqlite::Transaction<'_>,
        network_uuid_hex: &str,
        node_id: &NodeId,
        timestamp: i64,
        nonce: u64,
        op: &'static str,
        signature: &[u8],
        payload: &[u8],
        now: i64,
    ) -> Result<String, ControlError> {
        if timestamp.abs_diff(now) > 120 {
            return Err(ControlError::Unauthorized("stale RPC authentication".into()));
        }
        if nonce == 0 || nonce > i64::MAX as u64 {
            return Err(ControlError::Unauthorized("invalid RPC nonce".into()));
        }
        let sig: [u8; 64] = signature
            .try_into()
            .map_err(|_| ControlError::Unauthorized("invalid RPC signature length".into()))?;
        let node_hex = node_id.to_hex();
        let (status, pk_hex, vip): (String, String, String) = tx
            .query_row(
                "SELECT status, ed25519_pubkey_hex, virtual_ip FROM members
                 WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, &node_hex],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::Unauthorized("not a member".into()))?;
        let pubkey = Self::decode_hex_array::<32>(&pk_hex, "member ed25519 pubkey")?;
        verify_with_domain(&pubkey, crate::rpc::RPC_AUTH_DOMAIN, payload, &sig)
            .map_err(|_| ControlError::Unauthorized("invalid RPC signature".into()))?;
        if status == "revoked" {
            return Err(ControlError::MemberRevoked(
                "member revoked from network".into(),
            ));
        }
        if status != "active" {
            return Err(ControlError::Unauthorized("not an active member".into()));
        }
        let nonce_i64 = nonce as i64;
        let prev: Option<i64> = tx
            .query_row(
                "SELECT last_nonce FROM rpc_member_nonces
                 WHERE network_uuid = ?1 AND node_id = ?2 AND op = ?3",
                params![network_uuid_hex, &node_hex, op],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(prev_nonce) = prev
            && nonce_i64 <= prev_nonce
        {
            return Err(ControlError::Unauthorized(
                "replayed or out-of-order RPC nonce".into(),
            ));
        }
        tx.execute(
            "INSERT INTO rpc_member_nonces (network_uuid, node_id, op, last_nonce, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(network_uuid, node_id, op) DO UPDATE SET
                last_nonce = excluded.last_nonce,
                updated_at = excluded.updated_at",
            params![network_uuid_hex, &node_hex, op, nonce_i64, now],
        )?;
        Ok(vip)
    }

    /// Verify a signed RPC authentication envelope from a member of `network_uuid_hex`.
    /// Verifies signature BEFORE distinguishing active vs revoked status so unauthenticated callers
    /// cannot probe membership status, while genuinely revoked members receive `MemberRevoked`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_active_member_rpc_auth(
        &self,
        network_uuid_hex: &str,
        node_id: &NodeId,
        timestamp: i64,
        nonce: u64,
        op: &'static str,
        is_mutation: bool,
        signature: &[u8],
        payload: &[u8],
    ) -> Result<(), ControlError> {
        let now = Utc::now().timestamp();
        if is_mutation {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            Self::verify_and_advance_member_nonce_tx(
                &tx,
                network_uuid_hex,
                node_id,
                timestamp,
                nonce,
                op,
                signature,
                payload,
                now,
            )?;
            tx.commit()?;
            return Ok(());
        }
        if timestamp.abs_diff(now) > 120 {
            return Err(ControlError::Unauthorized("stale RPC authentication".into()));
        }
        if nonce == 0 || nonce > i64::MAX as u64 {
            return Err(ControlError::Unauthorized("invalid RPC nonce".into()));
        }
        let sig: [u8; 64] = signature
            .try_into()
            .map_err(|_| ControlError::Unauthorized("invalid RPC signature length".into()))?;
        let (status, pk_hex): (String, String) = {
            let conn = self.conn.lock().unwrap();
            conn.query_row(
                "SELECT status, ed25519_pubkey_hex FROM members
                 WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, node_id.to_hex()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::Unauthorized("not a member".into()))?
        };
        let pubkey = Self::decode_hex_array::<32>(&pk_hex, "member ed25519 pubkey")?;
        verify_with_domain(&pubkey, crate::rpc::RPC_AUTH_DOMAIN, payload, &sig)
            .map_err(|_| ControlError::Unauthorized("invalid RPC signature".into()))?;
        if status == "revoked" {
            return Err(ControlError::MemberRevoked(
                "member revoked from network".into(),
            ));
        }
        if status != "active" {
            return Err(ControlError::Unauthorized("not an active member".into()));
        }
        self.rpc_replay
            .lock()
            .unwrap()
            .check_and_record_read(*node_id, nonce, now)?;
        Ok(())
    }

    fn decode_hex_array<const N: usize>(hex_str: &str, field: &str) -> Result<[u8; N], ControlError> {
        hex::decode(hex_str)
            .map_err(|e| ControlError::BadRequest(format!("corrupt {field} hex: {e}")))?
            .try_into()
            .map_err(|_| ControlError::BadRequest(format!("corrupt {field} length")))
    }

    pub fn open_in_memory() -> Result<Self, ControlError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            link_reports: Default::default(),
            rpc_replay: Default::default(),
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), ControlError> {
        let mut conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS networks (
                network_uuid TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                inner_mtu INTEGER NOT NULL,
                policy_ttl_secs INTEGER NOT NULL,
                revision INTEGER NOT NULL,
                root_key_hex TEXT NOT NULL,
                snapshot_key_hex TEXT NOT NULL,
                ca_cert_pem TEXT NOT NULL,
                ca_key_pem TEXT NOT NULL,
                bootstrap_endpoint_hex TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                ip_config_json TEXT
            );

            CREATE TABLE IF NOT EXISTS control_advertisements (
                network_uuid TEXT PRIMARY KEY REFERENCES networks(network_uuid),
                url TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS challenges (
                challenge_hex TEXT PRIMARY KEY,
                network_uuid TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS rpc_member_nonces (
                network_uuid TEXT NOT NULL,
                node_id TEXT NOT NULL,
                op TEXT NOT NULL,
                last_nonce INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (network_uuid, node_id, op)
            );

            CREATE TABLE IF NOT EXISTS join_requests (
                request_id TEXT PRIMARY KEY,
                network_uuid TEXT NOT NULL,
                node_id TEXT NOT NULL,
                ed25519_pubkey_hex TEXT NOT NULL,
                nickname TEXT,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                UNIQUE(network_uuid, node_id)
            );

            CREATE TABLE IF NOT EXISTS members (
                network_uuid TEXT NOT NULL,
                node_id TEXT NOT NULL,
                ed25519_pubkey_hex TEXT NOT NULL,
                virtual_ip TEXT NOT NULL,
                roles_json TEXT NOT NULL,
                nickname TEXT,
                status TEXT NOT NULL,
                revoked_at INTEGER,
                cooldown_until INTEGER,
                revoked_ips_json TEXT,
                PRIMARY KEY(network_uuid, node_id)
            );

            CREATE TABLE IF NOT EXISTS member_ips (
                network_uuid TEXT NOT NULL,
                node_id TEXT NOT NULL,
                ip TEXT NOT NULL,
                prefix_len INTEGER NOT NULL,
                family TEXT NOT NULL,
                auto_assigned INTEGER NOT NULL DEFAULT 0,
                ord INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(network_uuid, node_id, ip),
                UNIQUE(network_uuid, ip)
            );

            CREATE TABLE IF NOT EXISTS ip_cooldowns (
                network_uuid TEXT NOT NULL,
                ip TEXT NOT NULL,
                cooldown_until INTEGER NOT NULL,
                owner_node_id TEXT,
                PRIMARY KEY(network_uuid, ip)
            );

            CREATE TABLE IF NOT EXISTS peer_path_overrides (
                network_uuid TEXT NOT NULL,
                src_node_id TEXT NOT NULL,
                dst_node_id TEXT NOT NULL,
                relays_json TEXT NOT NULL,
                PRIMARY KEY(network_uuid,src_node_id,dst_node_id)
            );
            CREATE TABLE IF NOT EXISTS routes (
                network_uuid TEXT NOT NULL,
                cidr TEXT NOT NULL,
                gateway_node_id TEXT NOT NULL,
                snat_enabled INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(network_uuid, cidr)
            );

            CREATE TABLE IF NOT EXISTS candidates (
                network_uuid TEXT NOT NULL,
                node_id TEXT NOT NULL,
                candidates_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY(network_uuid, node_id)
            );

            CREATE TABLE IF NOT EXISTS snapshot_cache (
                network_uuid TEXT PRIMARY KEY,
                revision INTEGER NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                relays_json TEXT NOT NULL,
                signed_snapshot_json TEXT NOT NULL
            );
            ",
        )?;
        Self::migrate_schema(&mut conn)?;
        conn.execute_batch(crate::upgrade::SCHEMA)?;
        Ok(())
    }

    fn migrate_schema(conn: &mut Connection) -> Result<(), ControlError> {
        conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
        let res = (|| -> Result<(), ControlError> {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

            // 1. Add ip_config_json column to existing networks tables if missing.
            let network_columns = {
                let mut stmt = tx.prepare("PRAGMA table_info(networks)")?;
                stmt.query_map([], |r| r.get::<_, String>(1))?
                    .collect::<Result<Vec<_>, _>>()?
            };
            if !network_columns.iter().any(|c| c == "name") {
                tx.execute(
                    "ALTER TABLE networks ADD COLUMN name TEXT NOT NULL DEFAULT ''",
                    [],
                )?;
            }
            if !network_columns.iter().any(|c| c == "ip_config_json") {
                tx.execute("ALTER TABLE networks ADD COLUMN ip_config_json TEXT", [])?;
            }

            // 2. Add ord column to existing member_ips tables if missing.
            let has_ord: bool = {
                let mut stmt = tx.prepare("PRAGMA table_info(member_ips)")?;
                let cols: Vec<String> = stmt
                    .query_map([], |r| r.get::<_, String>(1))?
                    .collect::<Result<_, _>>()?;
                cols.iter().any(|c| c == "ord")
            };
            if !has_ord {
                tx.execute(
                    "ALTER TABLE member_ips ADD COLUMN ord INTEGER NOT NULL DEFAULT 0",
                    [],
                )?;
            }

            // 2b. Add owner_node_id column to existing ip_cooldowns tables if missing.
            let has_cooldown_owner: bool = {
                let mut stmt = tx.prepare("PRAGMA table_info(ip_cooldowns)")?;
                let cols: Vec<String> = stmt
                    .query_map([], |r| r.get::<_, String>(1))?
                    .collect::<Result<_, _>>()?;
                cols.iter().any(|c| c == "owner_node_id")
            };
            if !has_cooldown_owner {
                tx.execute(
                    "ALTER TABLE ip_cooldowns ADD COLUMN owner_node_id TEXT",
                    [],
                )?;
            }

            // 3. Drop legacy UNIQUE(network_uuid, virtual_ip) on members if present.
            let members_sql: Option<String> = tx
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='members'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            if members_sql
                .as_deref()
                .is_some_and(|s| s.contains("UNIQUE(network_uuid, virtual_ip)"))
            {
                tx.execute_batch(
                    "
                    CREATE TABLE members_new (
                        network_uuid TEXT NOT NULL,
                        node_id TEXT NOT NULL,
                        ed25519_pubkey_hex TEXT NOT NULL,
                        virtual_ip TEXT NOT NULL,
                        roles_json TEXT NOT NULL,
                        nickname TEXT,
                        status TEXT NOT NULL,
                        revoked_at INTEGER,
                        cooldown_until INTEGER,
                        PRIMARY KEY(network_uuid, node_id)
                    );
                    INSERT INTO members_new
                        SELECT network_uuid, node_id, ed25519_pubkey_hex, virtual_ip, roles_json, nickname, status, revoked_at, cooldown_until
                        FROM members;
                    DROP TABLE members;
                    ALTER TABLE members_new RENAME TO members;
                    ",
                )?;
            }

            // 3b. Add revoked_ips_json column to existing members tables if missing.
            let has_revoked_ips_json: bool = {
                let mut stmt = tx.prepare("PRAGMA table_info(members)")?;
                let cols: Vec<String> = stmt
                    .query_map([], |r| r.get::<_, String>(1))?
                    .collect::<Result<_, _>>()?;
                cols.iter().any(|c| c == "revoked_ips_json")
            };
            if !has_revoked_ips_json {
                tx.execute("ALTER TABLE members ADD COLUMN revoked_ips_json TEXT", [])?;
            }

            // 4. Backfill ip_config_json and member_ips / ip_cooldowns atomically.
            if network_columns.iter().any(|c| c == "cidr") {
                let nets: Vec<(String, String, Option<String>)> = {
                    let mut net_stmt =
                        tx.prepare("SELECT network_uuid, cidr, ip_config_json FROM networks")?;
                    let rows = net_stmt
                        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                        .collect::<Result<_, _>>()?;
                    rows
                };
                for (uuid, cidr, ip_cfg_opt) in nets {
                    if let Some(json) = ip_cfg_opt.filter(|j| !j.trim().is_empty()) {
                        serde_json::from_str::<IpAssignmentConfig>(&json).map_err(|e| {
                            ControlError::BadRequest(format!("corrupt ip_config_json: {e}"))
                        })?;
                    } else {
                        let cfg = IpAssignmentConfig::from_legacy_cidr(&cidr);
                        let json = serde_json::to_string(&cfg)
                            .map_err(|e| ControlError::BadRequest(e.to_string()))?;
                        tx.execute(
                            "UPDATE networks SET ip_config_json = ?1 WHERE network_uuid = ?2",
                            params![json, uuid],
                        )?;
                    }
                    let prefix_len = if cidr.trim().is_empty() {
                        24
                    } else {
                        cidr.parse::<Ipv4Net>()
                            .map_err(|e| {
                                ControlError::BadRequest(format!(
                                    "migration failed: invalid legacy CIDR '{cidr}': {e}"
                                ))
                            })?
                            .prefix_len()
                    };
                    let rows: Vec<(String, String, String, Option<i64>)> = {
                        let mut m_stmt = tx.prepare(
                            "SELECT m.node_id, m.virtual_ip, m.status, m.cooldown_until
                         FROM members m
                         WHERE m.network_uuid = ?1
                           AND NOT EXISTS (
                               SELECT 1 FROM member_ips mi
                               WHERE mi.network_uuid = m.network_uuid AND mi.node_id = m.node_id
                           )",
                        )?;
                        let r = m_stmt
                            .query_map(params![uuid], |r| {
                                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                            })?
                            .collect::<Result<_, _>>()?;
                        r
                    };
                    for (nid, vip, status, cooldown_until) in rows {
                        let ip: Ipv4Addr = vip.parse().map_err(|e| {
                            ControlError::BadRequest(format!(
                                "migration failed: invalid legacy virtual_ip '{vip}' for {nid}: {e}"
                            ))
                        })?;
                        if !ip.is_unspecified() {
                            if status == "active" {
                                tx.execute(
                                "INSERT OR IGNORE INTO member_ips (network_uuid, node_id, ip, prefix_len, family, auto_assigned, ord)
                                 VALUES (?1, ?2, ?3, ?4, 'v4', 1, 0)",
                                params![uuid, nid, ip.to_string(), i64::from(prefix_len)],
                            )?;
                            } else if let Some(until) = cooldown_until {
                                tx.execute(
                                "INSERT OR IGNORE INTO ip_cooldowns (network_uuid, ip, cooldown_until)
                                 VALUES (?1, ?2, ?3)",
                                params![uuid, ip.to_string(), until],
                            )?;
                            }
                        }
                    }
                }
                tx.execute("ALTER TABLE networks DROP COLUMN cidr", [])?;
            }
            tx.commit()?;
            Ok(())
        })();
        let fk_res = conn.execute_batch("PRAGMA foreign_keys = ON;");
        res?;
        fk_res?;
        Ok(())
    }

    fn decode_uuid(network_uuid_hex: &str) -> Result<[u8; 16], ControlError> {
        hex::decode(network_uuid_hex)
            .map_err(|e| ControlError::BadRequest(e.to_string()))?
            .try_into()
            .map_err(|_| ControlError::BadRequest("invalid network uuid".into()))
    }

    fn load_ip_config(
        conn: &Connection,
        network_uuid_hex: &str,
    ) -> Result<(IpAssignmentConfig, u16), ControlError> {
        let (mtu, json): (u16, String) = conn
            .query_row(
                "SELECT inner_mtu, ip_config_json FROM networks WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;
        let cfg = serde_json::from_str(&json)
            .map_err(|e| ControlError::BadRequest(format!("corrupt ip_config_json: {e}")))?;
        Ok((cfg, mtu))
    }

    fn load_member_ips(
        conn: &Connection,
        network_uuid_hex: &str,
        node_id_hex: &str,
    ) -> Result<Vec<IpNet>, ControlError> {
        let mut stmt = conn.prepare(
            "SELECT ip, prefix_len FROM member_ips
             WHERE network_uuid = ?1 AND node_id = ?2
             ORDER BY ord ASC, family ASC, ip ASC",
        )?;
        let rows = stmt.query_map(params![network_uuid_hex, node_id_hex], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (ip_s, pfx) = row?;
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                if let Ok(net) = IpNet::new(ip, pfx as u8) {
                    out.push(net);
                }
            }
        }
        Ok(out)
    }

    fn check_member_ips_against_routes(
        tx: &rusqlite::Transaction<'_>,
        network_uuid_hex: &str,
        ips: &[IpNet],
    ) -> Result<(), ControlError> {
        let mut stmt = tx.prepare("SELECT cidr FROM routes WHERE network_uuid = ?1")?;
        let mut routes = Vec::new();
        for row in stmt.query_map(params![network_uuid_hex], |r| r.get::<_, String>(0))? {
            let cidr = row?;
            let net = cidr.parse::<IpNet>().map_err(|e| {
                ControlError::BadRequest(format!("corrupt route CIDR '{cidr}' in database: {e}"))
            })?;
            routes.push(net);
        }
        for &ip in ips {
            for &route in &routes {
                if ipam::nets_overlap(ip.trunc(), route.trunc()) {
                    return Err(ControlError::Conflict(format!(
                        "member IP {ip} overlaps existing subnet route {route}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn load_unavailable_ips(
        tx: &rusqlite::Transaction<'_>,
        network_uuid_hex: &str,
        now: i64,
    ) -> Result<HashSet<IpAddr>, ControlError> {
        let mut set = HashSet::new();
        {
            let mut stmt = tx.prepare("SELECT ip FROM member_ips WHERE network_uuid = ?1")?;
            for row in stmt.query_map(params![network_uuid_hex], |r| r.get::<_, String>(0))? {
                if let Ok(ip) = row?.parse::<IpAddr>() {
                    set.insert(ip);
                }
            }
        }
        {
            let mut stmt = tx.prepare(
                "SELECT ip FROM ip_cooldowns WHERE network_uuid = ?1 AND cooldown_until > ?2",
            )?;
            for row in stmt.query_map(params![network_uuid_hex, now], |r| r.get::<_, String>(0))? {
                if let Ok(ip) = row?.parse::<IpAddr>() {
                    set.insert(ip);
                }
            }
        }
        Ok(set)
    }

    /// Create a new network with full IPv4/IPv6 pool configuration.
    pub fn create_network_with_config(
        &self,
        ip_config: IpAssignmentConfig,
        inner_mtu: Option<u16>,
        bootstrap_endpoint_id: [u8; 32],
    ) -> Result<CreatedNetwork, ControlError> {
        self.create_named_network("", ip_config, inner_mtu, bootstrap_endpoint_id)
    }

    pub fn create_named_network(
        &self,
        name: &str,
        ip_config: IpAssignmentConfig,
        inner_mtu: Option<u16>,
        bootstrap_endpoint_id: [u8; 32],
    ) -> Result<CreatedNetwork, ControlError> {
        let name = name.trim();
        if name.chars().count() > 80 || name.chars().any(char::is_control) {
            return Err(ControlError::BadRequest("invalid network name".into()));
        }
        let mut root_secret = [0u8; 32];
        let mut snap_secret = [0u8; 32];
        rand::rng().fill_bytes(&mut root_secret);
        rand::rng().fill_bytes(&mut snap_secret);

        let root_key = SigningKey::from_bytes(&root_secret);
        let root_fp = RootKeyFingerprint::from_verifying_key(&root_key.verifying_key());
        let net_id = NetworkId::new_random(root_fp, bootstrap_endpoint_id);
        let uuid_hex = hex::encode(net_id.network_uuid);
        let mtu = inner_mtu.unwrap_or(DEFAULT_INNER_MTU);
        let normalized_cfg =
            ipam::validate_and_normalize_ip_config(&ip_config, &net_id.network_uuid, mtu, &[])?;
        let cfg_json = serde_json::to_string(&normalized_cfg)
            .map_err(|e| ControlError::BadRequest(e.to_string()))?;

        let ca = NetworkCa::generate(&uuid_hex[..8])?;
        let now = Utc::now().timestamp();

        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO networks (network_uuid, name, inner_mtu, policy_ttl_secs, revision, root_key_hex, snapshot_key_hex, ca_cert_pem, ca_key_pem, bootstrap_endpoint_hex, created_at, ip_config_json)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                uuid_hex,
                name,
                i64::from(mtu),
                DEFAULT_POLICY_TTL_SECS,
                hex::encode(root_secret),
                hex::encode(snap_secret),
                ca.cert_pem(),
                ca.key_pem(),
                hex::encode(bootstrap_endpoint_id),
                now,
                cfg_json,
            ],
        )?;

        Ok(CreatedNetwork {
            network_id: net_id,
            network_uuid_hex: uuid_hex,
            name: name.to_owned(),
            inner_mtu: mtu,
            ca_cert_pem: ca.cert_pem().to_string(),
            ip_config: normalized_cfg,
        })
    }

    /// Create a new network with an IPv4 CIDR (convenience wrapper).
    pub fn create_network(
        &self,
        cidr: &str,
        inner_mtu: Option<u16>,
        bootstrap_endpoint_id: [u8; 32],
    ) -> Result<CreatedNetwork, ControlError> {
        let cfg = IpAssignmentConfig::from_legacy_cidr(cidr);
        self.create_network_with_config(cfg, inner_mtu, bootstrap_endpoint_id)
    }

    /// Dynamically update a network's IPv4/IPv6 pool configuration and optional Inner MTU.
    /// Existing member IPs are preserved (ZeroTier behavior).
    pub fn update_network_ip_config(
        &self,
        network_uuid_hex: &str,
        ip_config: IpAssignmentConfig,
        inner_mtu: Option<u16>,
    ) -> Result<u64, ControlError> {
        let uuid_bytes = Self::decode_uuid(network_uuid_hex)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let (current_mtu, current_rev): (i64, i64) = tx
            .query_row(
                "SELECT inner_mtu, revision FROM networks WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;
        let new_mtu = inner_mtu.unwrap_or(current_mtu as u16);
        let (current_cfg, _) = Self::load_ip_config(&tx, network_uuid_hex)?;

        let existing_routes: Vec<IpNet> = {
            let mut stmt = tx.prepare("SELECT cidr FROM routes WHERE network_uuid = ?1")?;
            let mut out = Vec::new();
            for row in stmt.query_map(params![network_uuid_hex], |r| r.get::<_, String>(0))? {
                if let Ok(net) = row?.parse::<IpNet>() {
                    out.push(net.trunc());
                }
            }
            out
        };

        // If any active member has IPv6 or any existing subnet route is IPv6, forbid lowering MTU below 1280.
        if new_mtu < IPV6_MIN_MTU {
            let has_v6_member: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM member_ips WHERE network_uuid = ?1 AND family = 'v6')",
                params![network_uuid_hex],
                |r| r.get(0),
            )?;
            let has_v6_route = existing_routes.iter().any(|r| matches!(r, IpNet::V6(_)));
            if has_v6_member || has_v6_route {
                return Err(ControlError::BadRequest(format!(
                    "cannot lower inner_mtu below {IPV6_MIN_MTU} while active members or subnet routes use IPv6"
                )));
            }
        }

        let normalized = ipam::validate_and_normalize_ip_config(
            &ip_config,
            &uuid_bytes,
            new_mtu,
            &existing_routes,
        )?;
        if normalized == current_cfg && new_mtu == current_mtu as u16 {
            return Ok(current_rev as u64);
        }
        let cfg_json = serde_json::to_string(&normalized)
            .map_err(|e| ControlError::BadRequest(e.to_string()))?;

        tx.execute(
            "UPDATE networks SET inner_mtu = ?1, ip_config_json = ?2 WHERE network_uuid = ?3",
            params![i64::from(new_mtu), cfg_json, network_uuid_hex],
        )?;
        Self::commit_revision(tx, network_uuid_hex)
    }

    /// Atomically update only a network's `inner_mtu` inside a single SQLite transaction without
    /// touching its IP assignment pools. Returns `(old_mtu, revision)`. If `new_mtu == old_mtu`,
    /// returns the current revision without bumping it.
    pub fn update_network_mtu(
        &self,
        network_uuid_hex: &str,
        new_mtu: u16,
    ) -> Result<(u16, u64), ControlError> {
        let _ = Self::decode_uuid(network_uuid_hex)?;
        if !(576..=1500).contains(&new_mtu) {
            return Err(ControlError::BadRequest(
                "inner_mtu must be between 576 and 1500".into(),
            ));
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let (old_mtu, current_rev): (i64, i64) = tx
            .query_row(
                "SELECT inner_mtu, revision FROM networks WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;
        let old_mtu = old_mtu as u16;
        if new_mtu == old_mtu {
            return Ok((old_mtu, current_rev as u64));
        }

        if new_mtu < IPV6_MIN_MTU {
            let (cfg, _) = Self::load_ip_config(&tx, network_uuid_hex)?;
            if cfg.has_ipv6() {
                return Err(ControlError::BadRequest(format!(
                    "IPv6 requires inner_mtu >= {IPV6_MIN_MTU} (got {new_mtu})"
                )));
            }
            let has_v6_member: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM member_ips WHERE network_uuid = ?1 AND family = 'v6')",
                params![network_uuid_hex],
                |r| r.get(0),
            )?;
            let has_v6_route: bool = {
                let mut stmt = tx.prepare("SELECT cidr FROM routes WHERE network_uuid = ?1")?;
                let mut found = false;
                for row in stmt.query_map(params![network_uuid_hex], |r| r.get::<_, String>(0))? {
                    if let Ok(IpNet::V6(_)) = row?.parse::<IpNet>() {
                        found = true;
                        break;
                    }
                }
                found
            };
            if has_v6_member || has_v6_route {
                return Err(ControlError::BadRequest(format!(
                    "cannot lower inner_mtu below {IPV6_MIN_MTU} while active members or subnet routes use IPv6"
                )));
            }
        }

        tx.execute(
            "UPDATE networks SET inner_mtu = ?1 WHERE network_uuid = ?2",
            params![i64::from(new_mtu), network_uuid_hex],
        )?;
        let rev = Self::commit_revision(tx, network_uuid_hex)?;
        Ok((old_mtu, rev))
    }

    /// Update the display name of an existing network (trimmed, <= 80 chars, no control chars).
    /// Empty string clears the name. Does not bump policy revision or affect node connectivity.
    pub fn update_network_name(
        &self,
        network_uuid_hex: &str,
        new_name: &str,
    ) -> Result<String, ControlError> {
        let _ = Self::decode_uuid(network_uuid_hex)?;
        let name = new_name.trim();
        if name.chars().count() > 80 || name.chars().any(char::is_control) {
            return Err(ControlError::BadRequest("invalid network name".into()));
        }
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE networks SET name = ?1 WHERE network_uuid = ?2",
            params![name, network_uuid_hex],
        )?;
        if updated == 0 {
            return Err(ControlError::NetworkNotFound(network_uuid_hex.to_string()));
        }
        Ok(name.to_string())
    }

    pub fn get_network_ip_config(
        &self,
        network_uuid_hex: &str,
    ) -> Result<(IpAssignmentConfig, u16), ControlError> {
        Self::load_ip_config(&self.conn.lock().unwrap(), network_uuid_hex)
    }

    /// Issue a short-lived single-use challenge for join proof-of-possession.
    pub fn issue_challenge(&self, network_uuid_hex: &str) -> Result<String, ControlError> {
        const MAX_ACTIVE_CHALLENGES_PER_NETWORK: i64 = 1024;
        let now = Utc::now().timestamp();
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        let challenge_hex = hex::encode(bytes);
        let expires_at = now + 120;
        let conn = self.conn.lock().unwrap();
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM networks WHERE network_uuid = ?1)",
            params![network_uuid_hex],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(ControlError::NetworkNotFound(network_uuid_hex.to_string()));
        }
        conn.execute(
            "DELETE FROM challenges WHERE expires_at < ?1 OR used = 1",
            params![now],
        )?;
        let active_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM challenges WHERE network_uuid = ?1",
            params![network_uuid_hex],
            |r| r.get(0),
        )?;
        if active_count >= MAX_ACTIVE_CHALLENGES_PER_NETWORK {
            return Err(ControlError::BadRequest(
                "too many pending join challenges; retry shortly".into(),
            ));
        }
        conn.execute(
            "INSERT INTO challenges (challenge_hex, network_uuid, expires_at, used) VALUES (?1, ?2, ?3, 0)",
            params![challenge_hex, network_uuid_hex, expires_at],
        )?;
        Ok(challenge_hex)
    }

    /// Submit a signed join request (proving possession of the NodeId's Ed25519 private key).
    /// Idempotent per `(network_uuid, node_id)`.
    pub fn submit_join_request(
        &self,
        network_uuid_hex: &str,
        ed25519_pubkey: [u8; 32],
        challenge_hex: &str,
        signature: [u8; 64],
        nickname: Option<String>,
    ) -> Result<JoinRequestRecord, ControlError> {
        let now = Utc::now().timestamp();
        let node_id = NodeId::from_ed25519_pubkey_bytes(&ed25519_pubkey);
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        // Validate and consume single-use challenge
        let ch_row: Option<(i64, i64)> = tx
            .query_row(
                "SELECT expires_at, used FROM challenges WHERE challenge_hex = ?1 AND network_uuid = ?2",
                params![challenge_hex, network_uuid_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (expires_at, used) =
            ch_row.ok_or_else(|| ControlError::Unauthorized("unknown join challenge".into()))?;
        if used != 0 || now > expires_at {
            return Err(ControlError::Unauthorized(
                "join challenge expired or already used".into(),
            ));
        }

        // Verify proof-of-possession signature over (network_uuid || challenge)
        let mut payload = Vec::new();
        payload.extend_from_slice(network_uuid_hex.as_bytes());
        payload.push(b':');
        payload.extend_from_slice(challenge_hex.as_bytes());
        verify_with_domain(
            &ed25519_pubkey,
            mesh_protocol::snapshot::JOIN_REQUEST_DOMAIN,
            &payload,
            &signature,
        )?;

        tx.execute(
            "UPDATE challenges SET used = 1 WHERE challenge_hex = ?1",
            params![challenge_hex],
        )?;

        // Idempotent check
        let existing: Option<(String, String, i64)> = tx
            .query_row(
                "SELECT request_id, status, created_at FROM join_requests WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, node_id.to_hex()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let (request_id, status, created_at) = if let Some(ex) = existing {
            ex
        } else {
            let mut rid = [0u8; 16];
            rand::rng().fill_bytes(&mut rid);
            let req_id = hex::encode(rid);
            tx.execute(
                "INSERT INTO join_requests (request_id, network_uuid, node_id, ed25519_pubkey_hex, nickname, status, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6)",
                params![
                    req_id,
                    network_uuid_hex,
                    node_id.to_hex(),
                    hex::encode(ed25519_pubkey),
                    nickname,
                    now
                ],
            )?;
            (req_id, "pending".to_string(), now)
        };

        tx.commit()?;
        Ok(JoinRequestRecord {
            request_id,
            network_uuid_hex: network_uuid_hex.to_string(),
            node_id,
            ed25519_pubkey_hex: hex::encode(ed25519_pubkey),
            nickname,
            status,
            created_at,
        })
    }

    /// Approve a pending member in a single SQLite transaction.
    /// When `fixed_ips` is `None` or empty, auto-allocates from enabled IPv4/IPv6 pools and RFC4193.
    pub fn approve_member_with_ips(
        &self,
        network_uuid_hex: &str,
        node_id: &NodeId,
        roles: Vec<MemberRole>,
        fixed_ips: Option<Vec<String>>,
    ) -> Result<(Vec<IpNet>, u64), ControlError> {
        let now = Utc::now().timestamp();
        let uuid_bytes = Self::decode_uuid(network_uuid_hex)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let (cfg, inner_mtu) = Self::load_ip_config(&tx, network_uuid_hex)?;

        let (pubkey_hex, nickname): (String, Option<String>) = tx
            .query_row(
                "SELECT ed25519_pubkey_hex, nickname FROM join_requests WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, node_id.to_hex()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::MemberNotFound(node_id.to_hex()))?;

        let existing_ips = Self::load_member_ips(&tx, network_uuid_hex, &node_id.to_hex())?;
        let mut unavailable = Self::load_unavailable_ips(&tx, network_uuid_hex, now)?;
        for existing in &existing_ips {
            unavailable.remove(&existing.addr());
        }

        let explicit_list: Vec<String> = match fixed_ips {
            Some(list) if !list.is_empty() => {
                let mut trimmed = Vec::with_capacity(list.len());
                for raw in list {
                    let s = raw.trim().to_string();
                    if s.is_empty() {
                        return Err(ControlError::BadRequest(
                            "fixed_ips contains an empty entry".into(),
                        ));
                    }
                    trimmed.push(s);
                }
                trimmed
            }
            _ => Vec::new(),
        };

        let (assigned_ips, is_auto) = if !explicit_list.is_empty() {
            let mut parsed = Vec::with_capacity(explicit_list.len());
            let mut seen = HashSet::new();
            for raw in &explicit_list {
                let net = ipam::parse_managed_ip(raw, &uuid_bytes, &cfg)?;
                if matches!(net, IpNet::V6(_)) && inner_mtu < IPV6_MIN_MTU {
                    return Err(ControlError::BadRequest(format!(
                        "IPv6 address {} requires network inner_mtu >= {IPV6_MIN_MTU} (currently {inner_mtu})",
                        net.addr()
                    )));
                }
                if !seen.insert(net.addr()) {
                    return Err(ControlError::BadRequest(format!(
                        "duplicate IP {} in request",
                        net.addr()
                    )));
                }
                if unavailable.contains(&net.addr()) {
                    return Err(ControlError::Conflict(format!(
                        "IP {} is already allocated or in revocation cooldown",
                        net.addr()
                    )));
                }
                parsed.push(net);
            }
            if parsed.is_empty() {
                return Err(ControlError::BadRequest(
                    "active member must have at least one managed IP".into(),
                ));
            }
            if parsed.len() > MAX_MANAGED_IPS_PER_MEMBER {
                return Err(ControlError::BadRequest(format!(
                    "at most {MAX_MANAGED_IPS_PER_MEMBER} managed IPs per member"
                )));
            }
            Self::check_member_ips_against_routes(&tx, network_uuid_hex, &parsed)?;
            (parsed, false)
        } else if !existing_ips.is_empty() {
            (existing_ips.clone(), true)
        } else {
            let alloc =
                ipam::auto_allocate_for_member(&uuid_bytes, node_id, &cfg, &unavailable, &[])?;
            if alloc.is_empty() {
                return Err(ControlError::BadRequest(
                    "no IPs allocated: enable auto-assign in network IP config or provide fixed_ips".into(),
                ));
            }
            if alloc.len() > MAX_MANAGED_IPS_PER_MEMBER {
                return Err(ControlError::BadRequest(format!(
                    "at most {MAX_MANAGED_IPS_PER_MEMBER} managed IPs per member"
                )));
            }
            (alloc, true)
        };

        // Put any removed previously-owned IPs into cooldown (re-approval with different fixed_ips).
        let new_addr_set: HashSet<IpAddr> = assigned_ips.iter().map(IpNet::addr).collect();
        let policy_ttl: i64 = tx.query_row(
            "SELECT policy_ttl_secs FROM networks WHERE network_uuid = ?1",
            params![network_uuid_hex],
            |r| r.get(0),
        )?;
        let cooldown_until = now + policy_ttl.max(DEFAULT_REVOCATION_COOLDOWN_SECS);
        for old in &existing_ips {
            if !new_addr_set.contains(&old.addr()) {
                tx.execute(
                    "INSERT INTO ip_cooldowns (network_uuid, ip, cooldown_until, owner_node_id)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(network_uuid, ip) DO UPDATE SET
                        cooldown_until = excluded.cooldown_until,
                        owner_node_id = excluded.owner_node_id",
                    params![
                        network_uuid_hex,
                        old.addr().to_string(),
                        cooldown_until,
                        node_id.to_hex()
                    ],
                )?;
            }
        }

        let primary_v4 = assigned_ips
            .iter()
            .find_map(|n| match n {
                IpNet::V4(v4) => Some(v4.addr()),
                IpNet::V6(_) => None,
            })
            .unwrap_or(Ipv4Addr::UNSPECIFIED);

        let roles_json =
            serde_json::to_string(&roles).map_err(|e| ControlError::BadRequest(e.to_string()))?;

        tx.execute(
            "INSERT INTO members (network_uuid, node_id, ed25519_pubkey_hex, virtual_ip, roles_json, nickname, status, revoked_at, cooldown_until, revoked_ips_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', NULL, NULL, NULL)
             ON CONFLICT(network_uuid, node_id) DO UPDATE SET
                virtual_ip = excluded.virtual_ip,
                roles_json = excluded.roles_json,
                status = 'active',
                revoked_at = NULL,
                cooldown_until = NULL,
                revoked_ips_json = NULL",
            params![
                network_uuid_hex,
                node_id.to_hex(),
                pubkey_hex,
                primary_v4.to_string(),
                roles_json,
                nickname
            ],
        )?;

        tx.execute(
            "DELETE FROM member_ips WHERE network_uuid = ?1 AND node_id = ?2",
            params![network_uuid_hex, node_id.to_hex()],
        )?;
        for (ord, net) in assigned_ips.iter().enumerate() {
            let family = match net {
                IpNet::V4(_) => "v4",
                IpNet::V6(_) => "v6",
            };
            tx.execute(
                "DELETE FROM ip_cooldowns WHERE network_uuid = ?1 AND ip = ?2",
                params![network_uuid_hex, net.addr().to_string()],
            )?;
            tx.execute(
                "INSERT INTO member_ips (network_uuid, node_id, ip, prefix_len, family, auto_assigned, ord)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    network_uuid_hex,
                    node_id.to_hex(),
                    net.addr().to_string(),
                    i64::from(net.prefix_len()),
                    family,
                    if is_auto { 1 } else { 0 },
                    ord as i64
                ],
            )?;
        }

        tx.execute(
            "UPDATE join_requests SET status = 'approved' WHERE network_uuid = ?1 AND node_id = ?2",
            params![network_uuid_hex, node_id.to_hex()],
        )?;

        let new_rev = Self::commit_revision(tx, network_uuid_hex)?;
        Ok((assigned_ips, new_rev))
    }

    /// Approve a pending member (convenience wrapper returning primary IPv4 or `0.0.0.0`).
    pub fn approve_member(
        &self,
        network_uuid_hex: &str,
        node_id: &NodeId,
        roles: Vec<MemberRole>,
        fixed_ip: Option<Ipv4Addr>,
    ) -> Result<(Ipv4Addr, u64), ControlError> {
        let fixed_ips = fixed_ip.map(|ip| vec![ip.to_string()]);
        let (ips, rev) =
            self.approve_member_with_ips(network_uuid_hex, node_id, roles, fixed_ips)?;
        let v4 = ips
            .iter()
            .find_map(|n| match n {
                IpNet::V4(v4) => Some(v4.addr()),
                IpNet::V6(_) => None,
            })
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        Ok((v4, rev))
    }

    /// Revoke a member: marks status='revoked', moves its IPs to cooldown window, removes its routes,
    /// and increments policy revision.
    pub fn revoke_member(
        &self,
        network_uuid_hex: &str,
        node_id: &NodeId,
    ) -> Result<u64, ControlError> {
        let now = Utc::now().timestamp();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let (policy_ttl, current_rev): (i64, i64) = tx
            .query_row(
                "SELECT policy_ttl_secs, revision FROM networks WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;

        let existing_status: String = tx
            .query_row(
                "SELECT status FROM members WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, node_id.to_hex()],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| ControlError::MemberNotFound(node_id.to_hex()))?;
        if existing_status == "revoked" {
            return Ok(current_rev as u64);
        }

        let old_ips = Self::load_member_ips(&tx, network_uuid_hex, &node_id.to_hex())?;
        let revoked_ips_json = serde_json::to_string(
            &old_ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
        )
        .map_err(|e| ControlError::BadRequest(e.to_string()))?;

        let cooldown_until = now + policy_ttl.max(DEFAULT_REVOCATION_COOLDOWN_SECS);
        tx.execute(
            "UPDATE members SET status = 'revoked', revoked_at = ?1, cooldown_until = ?2, revoked_ips_json = ?3
             WHERE network_uuid = ?4 AND node_id = ?5",
            params![
                now,
                cooldown_until,
                revoked_ips_json,
                network_uuid_hex,
                node_id.to_hex()
            ],
        )?;

        for net in old_ips {
            tx.execute(
                "INSERT INTO ip_cooldowns (network_uuid, ip, cooldown_until, owner_node_id)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(network_uuid, ip) DO UPDATE SET
                    cooldown_until = excluded.cooldown_until,
                    owner_node_id = excluded.owner_node_id",
                params![
                    network_uuid_hex,
                    net.addr().to_string(),
                    cooldown_until,
                    node_id.to_hex()
                ],
            )?;
        }
        tx.execute(
            "DELETE FROM member_ips WHERE network_uuid = ?1 AND node_id = ?2",
            params![network_uuid_hex, node_id.to_hex()],
        )?;

        tx.execute(
            "DELETE FROM routes WHERE network_uuid = ?1 AND gateway_node_id = ?2",
            params![network_uuid_hex, node_id.to_hex()],
        )?;
        tx.execute(
            "DELETE FROM candidates WHERE network_uuid = ?1 AND node_id = ?2",
            params![network_uuid_hex, node_id.to_hex()],
        )?;

        tx.execute(
            "DELETE FROM peer_path_overrides WHERE network_uuid=?1 AND
             (src_node_id=?2 OR dst_node_id=?2 OR EXISTS(SELECT 1 FROM json_each(relays_json) WHERE value=?2))",
            params![network_uuid_hex, node_id.to_hex()],
        )?;
        let new_rev = (current_rev as u64) + 1;
        tx.execute(
            "UPDATE networks SET revision = ?1 WHERE network_uuid = ?2",
            params![new_rev as i64, network_uuid_hex],
        )?;
        tx.commit()?;
        Ok(new_rev)
    }

    /// Restore (un-revoke) a previously revoked member back to `active` status.
    ///
    /// Preserves the member's nickname and roles. When `fixed_ips` is `None` or empty, attempts to
    /// restore the member's previous primary IPv4 (if still available in the configured IPv4 pools)
    /// and auto-allocates any remaining enabled IP families (including deterministic RFC4193 IPv6,
    /// bypassing the member's own revocation cooldown).
    pub fn restore_member(
        &self,
        network_uuid_hex: &str,
        node_id: &NodeId,
        fixed_ips: Option<Vec<String>>,
    ) -> Result<(Vec<IpNet>, u64), ControlError> {
        let now = Utc::now().timestamp();
        let uuid_bytes = Self::decode_uuid(network_uuid_hex)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let (cfg, inner_mtu) = Self::load_ip_config(&tx, network_uuid_hex)?;

        let (status, prev_vip_str, revoked_ips_raw): (
            String,
            String,
            Result<Option<String>, String>,
        ) = tx
            .query_row(
                "SELECT status, virtual_ip, revoked_ips_json FROM members WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, node_id.to_hex()],
                |r| {
                    let snap = match r.get_ref(2)? {
                        rusqlite::types::ValueRef::Null => Ok(None),
                        rusqlite::types::ValueRef::Text(bytes) => std::str::from_utf8(bytes)
                            .map(|s| Some(s.to_string()))
                            .map_err(|e| format!("corrupt revoked_ips_json (invalid UTF-8): {e}")),
                        other => Err(format!(
                            "corrupt revoked_ips_json (unexpected SQLite type: {:?})",
                            other.data_type()
                        )),
                    };
                    Ok((r.get(0)?, r.get(1)?, snap))
                },
            )
            .optional()?
            .ok_or_else(|| ControlError::MemberNotFound(node_id.to_hex()))?;

        if status != "revoked" {
            return Err(ControlError::BadRequest(format!(
                "member {} is not revoked (status: {status})",
                node_id.to_hex()
            )));
        }

        let revoked_ips_json = revoked_ips_raw.map_err(ControlError::BadRequest)?;

        // Active IPs currently held by other members cannot be reused.
        let active_ips: HashSet<IpAddr> = {
            let mut stmt = tx.prepare("SELECT ip FROM member_ips WHERE network_uuid = ?1")?;
            let mut set = HashSet::new();
            for row in stmt.query_map(params![network_uuid_hex], |r| r.get::<_, String>(0))? {
                if let Ok(ip) = row?.parse::<IpAddr>() {
                    set.insert(ip);
                }
            }
            set
        };

        let mut unavailable = Self::load_unavailable_ips(&tx, network_uuid_hex, now)?;

        // Only cooldown records explicitly owned by this member are eligible for exemption
        // (never bypass another member's cooldown or legacy unowned cooldown entries).
        let own_cooldown_set: HashSet<IpAddr> = {
            let mut stmt = tx.prepare(
                "SELECT ip FROM ip_cooldowns
                 WHERE network_uuid = ?1 AND owner_node_id = ?2 AND cooldown_until > ?3",
            )?;
            let mut set = HashSet::new();
            for row in stmt.query_map(params![network_uuid_hex, node_id.to_hex(), now], |r| {
                r.get::<_, String>(0)
            })? {
                if let Ok(ip) = row?.parse::<IpAddr>() {
                    set.insert(ip);
                }
            }
            set
        };

        // Validate and parse `revoked_ips_json` up front for BOTH explicit and automatic restore
        // paths so corrupt persisted snapshots are never silently ignored or cleared.
        // - `None` (SQL NULL): legacy revoked record without snapshot.
        // - `Some(json)`: must be valid JSON array of valid IP/CIDR strings (empty/blank string is corrupt).
        let snapshot_ips: Option<Vec<IpAddr>> = match revoked_ips_json.as_deref() {
            None => None,
            Some(json) => {
                let recorded: Vec<String> = serde_json::from_str(json).map_err(|e| {
                    ControlError::BadRequest(format!("corrupt revoked_ips_json: {e}"))
                })?;
                let mut parsed_snapshot = Vec::with_capacity(recorded.len());
                let mut seen_snap = HashSet::new();
                for raw in recorded {
                    let ip = raw
                        .parse::<IpNet>()
                        .map(|n| n.addr())
                        .or_else(|_| raw.parse::<IpAddr>())
                        .map_err(|e| {
                            ControlError::BadRequest(format!(
                                "corrupt IP entry '{raw}' in revoked_ips_json: {e}"
                            ))
                        })?;
                    if seen_snap.insert(ip) {
                        parsed_snapshot.push(ip);
                    }
                }
                Some(parsed_snapshot)
            }
        };

        let explicit_list: Vec<String> = match fixed_ips {
            Some(list) if !list.is_empty() => {
                let mut trimmed = Vec::with_capacity(list.len());
                for raw in list {
                    let s = raw.trim().to_string();
                    if s.is_empty() {
                        return Err(ControlError::BadRequest(
                            "fixed_ips contains an empty entry".into(),
                        ));
                    }
                    trimmed.push(s);
                }
                trimmed
            }
            _ => Vec::new(),
        };

        let (assigned_ips, is_auto) = if !explicit_list.is_empty() {
            // Explicit restore may reclaim any cooldown IP owned by this member.
            for ip in &own_cooldown_set {
                if !active_ips.contains(ip) {
                    unavailable.remove(ip);
                }
            }
            let mut parsed = Vec::with_capacity(explicit_list.len());
            let mut seen = HashSet::new();
            for raw in &explicit_list {
                let net = ipam::parse_managed_ip(raw, &uuid_bytes, &cfg)?;
                if matches!(net, IpNet::V6(_)) && inner_mtu < IPV6_MIN_MTU {
                    return Err(ControlError::BadRequest(format!(
                        "IPv6 address {} requires network inner_mtu >= {IPV6_MIN_MTU} (currently {inner_mtu})",
                        net.addr()
                    )));
                }
                if !seen.insert(net.addr()) {
                    return Err(ControlError::BadRequest(format!(
                        "duplicate IP {} in request",
                        net.addr()
                    )));
                }
                if unavailable.contains(&net.addr()) {
                    return Err(ControlError::Conflict(format!(
                        "IP {} is already allocated or in revocation cooldown",
                        net.addr()
                    )));
                }
                parsed.push(net);
            }
            if parsed.is_empty() {
                return Err(ControlError::BadRequest(
                    "active member must have at least one managed IP".into(),
                ));
            }
            if parsed.len() > MAX_MANAGED_IPS_PER_MEMBER {
                return Err(ControlError::BadRequest(format!(
                    "at most {MAX_MANAGED_IPS_PER_MEMBER} managed IPs per member"
                )));
            }
            Self::check_member_ips_against_routes(&tx, network_uuid_hex, &parsed)?;
            (parsed, false)
        } else {
            let prev_v4 = prev_vip_str
                .parse::<Ipv4Addr>()
                .ok()
                .filter(|ip| !ip.is_unspecified());
            let rfc_v6 = cfg
                .ipv6_rfc4193
                .then(|| mesh_protocol::rfc4193_address(&uuid_bytes, node_id).addr());

            // Collect candidate IPs strictly from the snapshot captured at revocation time
            // (so IPs removed earlier via update_member are never resurrected). For legacy
            // revoked records without `revoked_ips_json` (SQL NULL), fall back conservatively
            // to `prev_v4`.
            let candidates: Vec<IpAddr> = match snapshot_ips {
                Some(ips) => ips,
                None => prev_v4.into_iter().map(IpAddr::V4).collect(),
            };

            // In automatic restore mode, ONLY exempt cooldown entries that belong to the
            // revocation snapshot (and are owned by this member). Previously removed IPs stay
            // blocked in `unavailable` so `auto_allocate_for_member` cannot resurrect them.
            for ip in &candidates {
                if own_cooldown_set.contains(ip) && !active_ips.contains(ip) {
                    unavailable.remove(ip);
                }
            }

            let mut restored = Vec::new();
            let mut restored_addrs = HashSet::new();
            for ip in candidates {
                if unavailable.contains(&ip) || active_ips.contains(&ip) {
                    continue;
                }
                if restored.len() >= MAX_MANAGED_IPS_PER_MEMBER {
                    break;
                }
                let candidate_net = match ip {
                    IpAddr::V4(v4) => ipam::match_ipv4_pool_prefix(&cfg, v4)
                        .and_then(|prefix_len| Ipv4Net::new(v4, prefix_len).ok())
                        .map(IpNet::V4),
                    IpAddr::V6(v6) => {
                        if rfc_v6 == Some(v6) {
                            // Let auto_allocate_for_member emit the deterministic RFC4193 address.
                            None
                        } else if inner_mtu >= IPV6_MIN_MTU {
                            ipam::match_ipv6_pool_prefix(&cfg, v6)
                                .and_then(|prefix_len| ipnet::Ipv6Net::new(v6, prefix_len).ok())
                                .map(IpNet::V6)
                        } else {
                            None
                        }
                    }
                };
                if let Some(net) = candidate_net {
                    match Self::check_member_ips_against_routes(&tx, network_uuid_hex, &[net]) {
                        Ok(()) => {
                            if restored_addrs.insert(net.addr()) {
                                restored.push(net);
                            }
                        }
                        Err(ControlError::Conflict(_)) => {
                            // Route now overlaps this previous IP; fall back to fresh allocation.
                        }
                        Err(e) => return Err(e),
                    }
                }
            }

            let alloc = ipam::auto_allocate_for_member(
                &uuid_bytes,
                node_id,
                &cfg,
                &unavailable,
                &restored,
            )?;
            restored.extend(alloc);
            if restored.is_empty() {
                return Err(ControlError::BadRequest(
                    "no IPs allocated: enable auto-assign in network IP config or provide fixed_ips".into(),
                ));
            }
            if restored.len() > MAX_MANAGED_IPS_PER_MEMBER {
                return Err(ControlError::BadRequest(format!(
                    "at most {MAX_MANAGED_IPS_PER_MEMBER} managed IPs per member"
                )));
            }
            if restored.iter().any(|n| matches!(n, IpNet::V6(_))) && inner_mtu < IPV6_MIN_MTU {
                return Err(ControlError::BadRequest(format!(
                    "IPv6 allocation requires network inner_mtu >= {IPV6_MIN_MTU} (currently {inner_mtu})"
                )));
            }
            Self::check_member_ips_against_routes(&tx, network_uuid_hex, &restored)?;
            (restored, true)
        };

        let primary_v4 = assigned_ips
            .iter()
            .find_map(|n| match n {
                IpNet::V4(v4) => Some(v4.addr()),
                IpNet::V6(_) => None,
            })
            .unwrap_or(Ipv4Addr::UNSPECIFIED);

        tx.execute(
            "UPDATE members
             SET status = 'active', virtual_ip = ?1, revoked_at = NULL, cooldown_until = NULL, revoked_ips_json = NULL
             WHERE network_uuid = ?2 AND node_id = ?3",
            params![primary_v4.to_string(), network_uuid_hex, node_id.to_hex()],
        )?;

        tx.execute(
            "DELETE FROM member_ips WHERE network_uuid = ?1 AND node_id = ?2",
            params![network_uuid_hex, node_id.to_hex()],
        )?;
        for (ord, net) in assigned_ips.iter().enumerate() {
            let family = match net {
                IpNet::V4(_) => "v4",
                IpNet::V6(_) => "v6",
            };
            tx.execute(
                "DELETE FROM ip_cooldowns WHERE network_uuid = ?1 AND ip = ?2",
                params![network_uuid_hex, net.addr().to_string()],
            )?;
            tx.execute(
                "INSERT INTO member_ips (network_uuid, node_id, ip, prefix_len, family, auto_assigned, ord)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    network_uuid_hex,
                    node_id.to_hex(),
                    net.addr().to_string(),
                    i64::from(net.prefix_len()),
                    family,
                    if is_auto { 1 } else { 0 },
                    ord as i64
                ],
            )?;
        }

        tx.execute(
            "UPDATE join_requests SET status = 'approved' WHERE network_uuid = ?1 AND node_id = ?2",
            params![network_uuid_hex, node_id.to_hex()],
        )?;

        let new_rev = Self::commit_revision(tx, network_uuid_hex)?;
        Ok((assigned_ips, new_rev))
    }

    pub fn set_peer_path_override(
        &self,
        uuid: &str,
        src: &NodeId,
        dst: &NodeId,
        relays: Vec<NodeId>,
    ) -> Result<u64, ControlError> {
        self.set_peer_path_pair(uuid, src, dst, relays, false)
    }

    pub fn set_peer_path_pair(
        &self,
        uuid: &str,
        src: &NodeId,
        dst: &NodeId,
        relays: Vec<NodeId>,
        bidirectional: bool,
    ) -> Result<u64, ControlError> {
        validate_relay_path(*src, *dst, &relays)
            .map_err(|e| ControlError::BadRequest(e.to_string()))?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        for id in [src, dst].into_iter().chain(&relays) {
            let active: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM members
                 WHERE network_uuid=?1 AND node_id=?2 AND status='active')",
                params![uuid, id.to_hex()],
                |row| row.get(0),
            )?;
            if !active {
                return Err(ControlError::BadRequest(format!(
                    "not an active member: {id}"
                )));
            }
        }
        let reverse = bidirectional.then(|| relays.iter().rev().copied().collect::<Vec<_>>());
        if let Some(path) = &reverse {
            validate_relay_path(*dst, *src, path)
                .map_err(|e| ControlError::BadRequest(e.to_string()))?;
        }
        let forward = std::iter::once((src, dst, relays));
        for (src, dst, relays) in forward.chain(reverse.map(|path| (dst, src, path))) {
            let json =
                serde_json::to_string(&relays.iter().map(NodeId::to_hex).collect::<Vec<_>>())
                    .map_err(|e| ControlError::BadRequest(e.to_string()))?;
            tx.execute(
                "INSERT INTO peer_path_overrides(network_uuid,src_node_id,dst_node_id,relays_json)
             VALUES(?1,?2,?3,?4) ON CONFLICT(network_uuid,src_node_id,dst_node_id)
             DO UPDATE SET relays_json=excluded.relays_json",
                params![uuid, src.to_hex(), dst.to_hex(), json],
            )?;
        }
        Self::commit_revision(tx, uuid)
    }

    pub fn delete_peer_path_override(
        &self,
        uuid: &str,
        src: &NodeId,
        dst: &NodeId,
    ) -> Result<u64, ControlError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let deleted = tx.execute(
            "DELETE FROM peer_path_overrides
             WHERE network_uuid=?1 AND src_node_id=?2 AND dst_node_id=?3",
            params![uuid, src.to_hex(), dst.to_hex()],
        )?;
        if deleted == 0 {
            return Err(ControlError::BadRequest("path override not found".into()));
        }
        Self::commit_revision(tx, uuid)
    }

    pub fn list_peer_path_overrides(
        &self,
        uuid: &str,
    ) -> Result<Vec<PeerPathOverride>, ControlError> {
        Self::read_peer_paths(&self.conn.lock().unwrap(), uuid)
    }

    fn read_peer_paths(
        conn: &Connection,
        uuid: &str,
    ) -> Result<Vec<PeerPathOverride>, ControlError> {
        let mut stmt = conn.prepare(
            "SELECT src_node_id,dst_node_id,relays_json FROM peer_path_overrides
             WHERE network_uuid=?1 ORDER BY src_node_id,dst_node_id",
        )?;
        let mut rows = stmt.query([uuid])?;
        let mut paths = Vec::new();
        while let Some(row) = rows.next()? {
            let ids: Vec<String> = serde_json::from_str(&row.get::<_, String>(2)?)
                .map_err(|e| ControlError::BadRequest(e.to_string()))?;
            paths.push(PeerPathOverride {
                src_node_id: row.get::<_, String>(0)?.parse()?,
                dst_node_id: row.get::<_, String>(1)?.parse()?,
                relays: ids.iter().map(|s| s.parse()).collect::<Result<_, _>>()?,
            });
        }
        Ok(paths)
    }

    fn commit_revision(tx: rusqlite::Transaction<'_>, uuid: &str) -> Result<u64, ControlError> {
        let revision = tx.query_row(
            "UPDATE networks SET revision = revision + 1 WHERE network_uuid = ?1 RETURNING revision",
            [uuid], |row| row.get(0),
        )?;
        tx.commit()?;
        Ok(revision)
    }

    pub fn update_member(
        &self,
        uuid: &str,
        node_id: &NodeId,
        nickname: Option<String>,
        roles: Option<Vec<MemberRole>>,
        managed_ips: Option<Vec<String>>,
    ) -> Result<u64, ControlError> {
        if roles.is_none() && nickname.is_none() && managed_ips.is_none() {
            return Err(ControlError::BadRequest(
                "no member changes supplied".into(),
            ));
        }
        let roles = roles
            .map(|roles| {
                let mut normalized = vec![MemberRole::Member];
                for role in roles {
                    if !normalized.contains(&role) {
                        normalized.push(role);
                    }
                }
                serde_json::to_string(&normalized)
            })
            .transpose()
            .map_err(|e| ControlError::BadRequest(e.to_string()))?;
        let update_nick = nickname.is_some();
        let nick_val: Option<String> = nickname.and_then(|n| {
            let trimmed = n.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        });
        let uuid_bytes = Self::decode_uuid(uuid)?;
        let now = Utc::now().timestamp();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let node = node_id.to_hex();

        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM members WHERE network_uuid = ?1 AND node_id = ?2 AND status = 'active')",
            params![uuid, node],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(ControlError::MemberNotFound(node));
        }

        if let Some(raw_ips) = managed_ips {
            let (cfg, inner_mtu) = Self::load_ip_config(&tx, uuid)?;
            let old_ips = Self::load_member_ips(&tx, uuid, &node)?;
            let old_addr_set: HashSet<IpAddr> = old_ips.iter().map(IpNet::addr).collect();
            let mut parsed = Vec::with_capacity(raw_ips.len());
            let mut seen = HashSet::new();
            for raw in raw_ips {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let net = ipam::parse_managed_ip(trimmed, &uuid_bytes, &cfg)?;
                if matches!(net, IpNet::V6(_)) && inner_mtu < IPV6_MIN_MTU {
                    return Err(ControlError::BadRequest(format!(
                        "IPv6 address {} requires network inner_mtu >= {IPV6_MIN_MTU} (currently {inner_mtu})",
                        net.addr()
                    )));
                }
                if !seen.insert(net.addr()) {
                    return Err(ControlError::BadRequest(format!(
                        "duplicate IP {} in managed_ips",
                        net.addr()
                    )));
                }
                // Check conflict with any other active member in this network.
                let other_owner: Option<String> = tx
                    .query_row(
                        "SELECT node_id FROM member_ips WHERE network_uuid = ?1 AND ip = ?2 AND node_id != ?3",
                        params![uuid, net.addr().to_string(), node],
                        |r| r.get(0),
                    )
                    .optional()?;
                if other_owner.is_some() {
                    return Err(ControlError::Conflict(format!(
                        "IP {} is already assigned to another member",
                        net.addr()
                    )));
                }
                // Check revocation cooldown consistency for newly added IPs.
                if !old_addr_set.contains(&net.addr()) {
                    let in_cooldown: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM ip_cooldowns WHERE network_uuid = ?1 AND ip = ?2 AND cooldown_until > ?3)",
                        params![uuid, net.addr().to_string(), now],
                        |r| r.get(0),
                    )?;
                    if in_cooldown {
                        return Err(ControlError::Conflict(format!(
                            "IP {} is currently in revocation cooldown",
                            net.addr()
                        )));
                    }
                }
                parsed.push(net);
            }
            if parsed.is_empty() {
                return Err(ControlError::BadRequest(
                    "active member must have at least one managed IP".into(),
                ));
            }
            if parsed.len() > MAX_MANAGED_IPS_PER_MEMBER {
                return Err(ControlError::BadRequest(format!(
                    "at most {MAX_MANAGED_IPS_PER_MEMBER} managed IPs per member"
                )));
            }
            Self::check_member_ips_against_routes(&tx, uuid, &parsed)?;

            let new_addr_set: HashSet<IpAddr> = parsed.iter().map(IpNet::addr).collect();
            let policy_ttl: i64 = tx.query_row(
                "SELECT policy_ttl_secs FROM networks WHERE network_uuid = ?1",
                params![uuid],
                |r| r.get(0),
            )?;
            let cooldown_until = now + policy_ttl.max(DEFAULT_REVOCATION_COOLDOWN_SECS);
            for old in old_ips {
                if !new_addr_set.contains(&old.addr()) {
                    tx.execute(
                        "INSERT INTO ip_cooldowns (network_uuid, ip, cooldown_until, owner_node_id)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(network_uuid, ip) DO UPDATE SET
                            cooldown_until = excluded.cooldown_until,
                            owner_node_id = excluded.owner_node_id",
                        params![uuid, old.addr().to_string(), cooldown_until, node],
                    )?;
                }
            }

            tx.execute(
                "DELETE FROM member_ips WHERE network_uuid = ?1 AND node_id = ?2",
                params![uuid, node],
            )?;
            for (ord, net) in parsed.iter().enumerate() {
                let family = match net {
                    IpNet::V4(_) => "v4",
                    IpNet::V6(_) => "v6",
                };
                tx.execute(
                    "DELETE FROM ip_cooldowns WHERE network_uuid = ?1 AND ip = ?2",
                    params![uuid, net.addr().to_string()],
                )?;
                tx.execute(
                    "INSERT INTO member_ips (network_uuid, node_id, ip, prefix_len, family, auto_assigned, ord)
                     VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
                    params![
                        uuid,
                        node,
                        net.addr().to_string(),
                        i64::from(net.prefix_len()),
                        family,
                        ord as i64
                    ],
                )?;
            }
            let primary_v4 = parsed
                .iter()
                .find_map(|n| match n {
                    IpNet::V4(v4) => Some(v4.addr()),
                    IpNet::V6(_) => None,
                })
                .unwrap_or(Ipv4Addr::UNSPECIFIED);
            tx.execute(
                "UPDATE members SET virtual_ip = ?3 WHERE network_uuid = ?1 AND node_id = ?2",
                params![uuid, node, primary_v4.to_string()],
            )?;
        }

        if update_nick || roles.is_some() {
            tx.execute(
                "UPDATE members
                 SET nickname = CASE WHEN ?3 THEN ?4 ELSE nickname END,
                     roles_json = COALESCE(?5, roles_json)
                 WHERE network_uuid = ?1 AND node_id = ?2 AND status = 'active'",
                params![uuid, node, update_nick, nick_val, roles],
            )?;
            if update_nick {
                tx.execute(
                    "UPDATE join_requests SET nickname = ?3 WHERE network_uuid = ?1 AND node_id = ?2",
                    params![uuid, node, nick_val],
                )?;
            }
        }
        Self::commit_revision(tx, uuid)
    }

    /// Auto-assign any missing enabled IP families (IPv4 pool, IPv6 RFC4193, IPv6 pool)
    /// to an active member without removing its existing IPs.
    pub fn auto_assign_member_ips(
        &self,
        uuid: &str,
        node_id: &NodeId,
    ) -> Result<(Vec<IpNet>, u64), ControlError> {
        let uuid_bytes = Self::decode_uuid(uuid)?;
        let now = Utc::now().timestamp();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let node = node_id.to_hex();

        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM members WHERE network_uuid = ?1 AND node_id = ?2 AND status = 'active')",
            params![uuid, node],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(ControlError::MemberNotFound(node));
        }

        let (cfg, _) = Self::load_ip_config(&tx, uuid)?;
        let mut current = Self::load_member_ips(&tx, uuid, &node)?;
        let unavailable = Self::load_unavailable_ips(&tx, uuid, now)?;
        let added =
            ipam::auto_allocate_for_member(&uuid_bytes, node_id, &cfg, &unavailable, &current)?;
        if current.len() + added.len() > MAX_MANAGED_IPS_PER_MEMBER {
            return Err(ControlError::BadRequest(format!(
                "at most {MAX_MANAGED_IPS_PER_MEMBER} managed IPs per member"
            )));
        }
        let base_ord = current.len();
        for (i, net) in added.iter().enumerate() {
            let family = match net {
                IpNet::V4(_) => "v4",
                IpNet::V6(_) => "v6",
            };
            tx.execute(
                "INSERT INTO member_ips (network_uuid, node_id, ip, prefix_len, family, auto_assigned, ord)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
                params![
                    uuid,
                    node,
                    net.addr().to_string(),
                    i64::from(net.prefix_len()),
                    family,
                    (base_ord + i) as i64
                ],
            )?;
            current.push(*net);
        }
        let primary_v4 = current
            .iter()
            .find_map(|n| match n {
                IpNet::V4(v4) => Some(v4.addr()),
                IpNet::V6(_) => None,
            })
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        tx.execute(
            "UPDATE members SET virtual_ip = ?3 WHERE network_uuid = ?1 AND node_id = ?2",
            params![uuid, node, primary_v4.to_string()],
        )?;
        let rev = Self::commit_revision(tx, uuid)?;
        Ok((current, rev))
    }

    /// Preview auto-allocated IPs for an active member without mutating the database,
    /// respecting unsaved `current_raw_ips` in the edit form.
    pub fn preview_auto_assign_member_ips(
        &self,
        uuid: &str,
        node_id: &NodeId,
        current_raw_ips: &[String],
    ) -> Result<Vec<IpNet>, ControlError> {
        let uuid_bytes = Self::decode_uuid(uuid)?;
        let now = Utc::now().timestamp();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let node = node_id.to_hex();

        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM members WHERE network_uuid = ?1 AND node_id = ?2 AND status = 'active')",
            params![uuid, node],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(ControlError::MemberNotFound(node));
        }

        let (cfg, _) = Self::load_ip_config(&tx, uuid)?;
        let mut current = Vec::new();
        for raw in current_raw_ips {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                current.push(ipam::parse_managed_ip(trimmed, &uuid_bytes, &cfg)?);
            }
        }
        let persisted_own = Self::load_member_ips(&tx, uuid, &node)?;
        let mut unavailable = Self::load_unavailable_ips(&tx, uuid, now)?;
        for own in &persisted_own {
            unavailable.remove(&own.addr());
        }
        for existing in &current {
            unavailable.insert(existing.addr());
        }
        let added =
            ipam::auto_allocate_for_member(&uuid_bytes, node_id, &cfg, &unavailable, &current)?;
        if current.len() + added.len() > MAX_MANAGED_IPS_PER_MEMBER {
            return Err(ControlError::BadRequest(format!(
                "at most {MAX_MANAGED_IPS_PER_MEMBER} managed IPs per member"
            )));
        }
        Ok(added)
    }

    fn remove_route(
        tx: &rusqlite::Transaction<'_>,
        uuid: &str,
        cidr: &str,
    ) -> Result<(), ControlError> {
        let net: IpNet = cidr
            .trim()
            .parse()
            .map_err(|e| ControlError::BadRequest(format!("invalid CIDR: {e}")))?;
        if tx.execute(
            "DELETE FROM routes WHERE network_uuid = ?1 AND cidr = ?2",
            params![uuid, net.trunc().to_string()],
        )? == 0
        {
            return Err(ControlError::BadRequest("route not found".into()));
        }
        Ok(())
    }

    pub fn delete_route(&self, uuid: &str, cidr: &str) -> Result<u64, ControlError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        Self::remove_route(&tx, uuid, cidr)?;
        Self::commit_revision(tx, uuid)
    }

    pub fn update_route(
        &self,
        uuid: &str,
        old_cidr: &str,
        new_cidr: &str,
        gateway_node_id: &NodeId,
        snat_enabled: bool,
    ) -> Result<u64, ControlError> {
        self.write_route(
            uuid,
            Some(old_cidr),
            new_cidr,
            gateway_node_id,
            snat_enabled,
        )
    }

    /// Approve a single-owner subnet route and increment policy revision.
    pub fn approve_route(
        &self,
        network_uuid_hex: &str,
        cidr: &str,
        gateway_node_id: &NodeId,
        snat_enabled: bool,
    ) -> Result<u64, ControlError> {
        self.write_route(network_uuid_hex, None, cidr, gateway_node_id, snat_enabled)
    }

    fn write_route(
        &self,
        network_uuid_hex: &str,
        old_cidr: Option<&str>,
        cidr: &str,
        gateway_node_id: &NodeId,
        snat_enabled: bool,
    ) -> Result<u64, ControlError> {
        let uuid_bytes = Self::decode_uuid(network_uuid_hex)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let net: IpNet = cidr
            .trim()
            .parse()
            .map_err(|e| ControlError::BadRequest(format!("invalid CIDR: {e}")))?;
        if net.prefix_len() == 0 {
            return Err(ControlError::BadRequest(
                "default route (0.0.0.0/0 or ::/0) is forbidden as a subnet route".into(),
            ));
        }
        let net = net.trunc();
        if ipam::is_protected_net(net) {
            return Err(ControlError::BadRequest(format!(
                "subnet route {net} overlaps protected local/multicast range"
            )));
        }

        let (cfg, inner_mtu) = Self::load_ip_config(&tx, network_uuid_hex)?;
        if matches!(net, IpNet::V6(_)) && inner_mtu < IPV6_MIN_MTU {
            return Err(ControlError::BadRequest(format!(
                "IPv6 subnet route requires network inner_mtu >= {IPV6_MIN_MTU} (currently {inner_mtu})"
            )));
        }
        for overlay_net in ipam::overlay_nets_from_config(&cfg, &uuid_bytes) {
            if ipam::nets_overlap(overlay_net, net) {
                return Err(ControlError::Conflict(format!(
                    "subnet route {net} overlaps overlay pool {overlay_net}"
                )));
            }
        }
        // Also forbid overlapping any retained/static active member prefix.
        {
            let mut m_stmt =
                tx.prepare("SELECT ip, prefix_len FROM member_ips WHERE network_uuid = ?1")?;
            for row in m_stmt.query_map(params![network_uuid_hex], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })? {
                let (ip_s, pfx) = row?;
                if let Ok(ip) = ip_s.parse::<IpAddr>()
                    && let Ok(member_net) = IpNet::new(ip, pfx as u8)
                    && ipam::nets_overlap(member_net.trunc(), net)
                {
                    return Err(ControlError::Conflict(format!(
                        "subnet route {net} overlaps active member prefix {}",
                        member_net.trunc()
                    )));
                }
            }
        }

        // Verify gateway is an active member
        let active: Option<String> = tx
            .query_row(
                "SELECT status FROM members WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, gateway_node_id.to_hex()],
                |r| r.get(0),
            )
            .optional()?;
        if active.as_deref() != Some("active") {
            return Err(ControlError::Unauthorized(
                "gateway is not an active member".into(),
            ));
        }

        if let Some(old) = old_cidr {
            Self::remove_route(&tx, network_uuid_hex, old)?;
        }
        {
            let mut stmt = tx.prepare("SELECT cidr FROM routes WHERE network_uuid = ?1")?;
            for row in stmt.query_map([network_uuid_hex], |r| r.get::<_, String>(0))? {
                let other: IpNet = row?
                    .parse()
                    .map_err(|e| ControlError::BadRequest(format!("invalid stored route: {e}")))?;
                if ipam::nets_overlap(other, net) {
                    return Err(ControlError::Conflict(
                        "subnet overlaps existing route".into(),
                    ));
                }
            }
        }
        tx.execute(
            "INSERT INTO routes (network_uuid, cidr, gateway_node_id, snat_enabled)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                network_uuid_hex,
                net.to_string(),
                gateway_node_id.to_hex(),
                if snat_enabled { 1 } else { 0 }
            ],
        )?;

        Self::commit_revision(tx, network_uuid_hex)
    }

    /// Issue a member TLS certificate bundle if and only if the member is currently active.
    pub fn issue_member_cert(
        &self,
        network_uuid_hex: &str,
        member_identity: &DeviceIdentity,
    ) -> Result<MemberCertBundle, ControlError> {
        let conn = self.conn.lock().unwrap();
        let status: Option<String> = conn
            .query_row(
                "SELECT status FROM members WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, member_identity.node_id().to_hex()],
                |r| r.get(0),
            )
            .optional()?;
        if status.as_deref() != Some("active") {
            return Err(ControlError::Unauthorized(
                "member is not active (pending or revoked)".into(),
            ));
        }

        let (ca_cert_pem, ca_key_pem): (String, String) = conn.query_row(
            "SELECT ca_cert_pem, ca_key_pem FROM networks WHERE network_uuid = ?1",
            params![network_uuid_hex],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let ca = NetworkCa::from_pem(&ca_cert_pem, &ca_key_pem)?;
        Ok(ca.issue_member_cert(member_identity)?)
    }

    /// Build and sign the current deterministic CBOR `SignedSnapshot` for a network.
    pub fn build_signed_snapshot(
        &self,
        network_uuid_hex: &str,
    ) -> Result<SignedSnapshot, ControlError> {
        let now = Utc::now().timestamp();
        let mut conn = self.conn.lock().unwrap();

        // Fast read-only cache check (avoids taking a SQLite write lock on cache hits).
        {
            let row: Option<(i64, i64)> = conn
                .query_row(
                    "SELECT policy_ttl_secs, revision FROM networks WHERE network_uuid = ?1",
                    params![network_uuid_hex],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((policy_ttl, revision)) = row else {
                return Err(ControlError::NetworkNotFound(network_uuid_hex.to_string()));
            };
            let cached: Option<(i64, i64, String)> = conn
                .query_row(
                    "SELECT revision, expires_at, signed_snapshot_json
                     FROM snapshot_cache WHERE network_uuid = ?1",
                    params![network_uuid_hex],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((cached_rev, cached_exp, cached_signed_json)) = cached
                && cached_rev == revision
            {
                let refresh_margin = (policy_ttl / 2).max(60);
                if now < cached_exp - refresh_margin
                    && let Ok(signed) = serde_json::from_str::<SignedSnapshot>(&cached_signed_json)
                {
                    return Ok(signed);
                }
            }
        }

        // Slow path (cache miss or nearing expiry): run under an IMMEDIATE transaction so
        // reading network config, bumping revision, and writing snapshot_cache are atomic
        // across concurrent ControlStore connections.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let (inner_mtu, policy_ttl, mut revision, root_key_hex, snap_key_hex): (
            i64,
            i64,
            i64,
            String,
            String,
        ) = tx
            .query_row(
                "SELECT inner_mtu, policy_ttl_secs, revision, root_key_hex, snapshot_key_hex
                 FROM networks WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;

        let cached: Option<(i64, i64, String)> = tx
            .query_row(
                "SELECT revision, expires_at, signed_snapshot_json
                 FROM snapshot_cache WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((cached_rev, cached_exp, cached_signed_json)) = cached
            && cached_rev == revision
        {
            let refresh_margin = (policy_ttl / 2).max(60);
            if now < cached_exp - refresh_margin
                && let Ok(signed) = serde_json::from_str::<SignedSnapshot>(&cached_signed_json)
            {
                return Ok(signed);
            }
            // Snapshot for this revision is nearing expiry:
            // strictly bump revision atomically inside this IMMEDIATE transaction.
            revision += 1;
            tx.execute(
                "UPDATE networks SET revision = ?2 WHERE network_uuid = ?1",
                params![network_uuid_hex, revision],
            )?;
        }

        let uuid_bytes: [u8; 16] = hex::decode(network_uuid_hex)
            .map_err(|e| ControlError::BadRequest(e.to_string()))?
            .try_into()
            .map_err(|_| ControlError::BadRequest("invalid network uuid".into()))?;
        let root_secret: [u8; 32] = Self::decode_hex_array(&root_key_hex, "root_key_hex")?;
        let snap_secret: [u8; 32] = Self::decode_hex_array(&snap_key_hex, "snapshot_key_hex")?;
        let root_key = SigningKey::from_bytes(&root_secret);
        let snap_key = SigningKey::from_bytes(&snap_secret);
        let root_fp = RootKeyFingerprint::from_verifying_key(&root_key.verifying_key());

        let (ip_config, _) = Self::load_ip_config(&tx, network_uuid_hex)?;

        let mut members = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT node_id, ed25519_pubkey_hex, virtual_ip, roles_json, nickname
                 FROM members WHERE network_uuid = ?1 AND status = 'active' ORDER BY node_id ASC",
            )?;
            let rows = stmt.query_map(params![network_uuid_hex], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })?;
            for row in rows {
                let (nid_s, pk_s, ip_s, roles_s, nick) = row?;
                let node_id: NodeId = nid_s.parse()?;
                let pk: [u8; 32] = Self::decode_hex_array(&pk_s, "ed25519_pubkey_hex")?;
                let managed_nets = Self::load_member_ips(&tx, network_uuid_hex, &nid_s)?;
                let managed_ips: Vec<String> =
                    managed_nets.iter().map(ToString::to_string).collect();
                let virtual_ip: Ipv4Addr = managed_nets
                    .iter()
                    .find_map(|n| match n {
                        IpNet::V4(v4) => Some(v4.addr()),
                        IpNet::V6(_) => None,
                    })
                    .or_else(|| ip_s.parse().ok())
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                let roles = parse_roles_json(&roles_s);
                members.push(MemberRecord {
                    node_id,
                    ed25519_pubkey: pk,
                    virtual_ip,
                    roles,
                    nickname: nick,
                    managed_ips,
                });
            }
        }

        let mut routes = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT cidr, gateway_node_id, snat_enabled FROM routes WHERE network_uuid = ?1 ORDER BY cidr ASC",
            )?;
            let rows = stmt.query_map(params![network_uuid_hex], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (r_cidr, gw_s, snat) = row?;
                routes.push(RouteRecord {
                    cidr: r_cidr,
                    gateway_node_id: gw_s.parse()?,
                    snat_enabled: snat != 0,
                });
            }
        }

        let snapshot = NetworkSnapshot {
            peer_path_overrides: Self::read_peer_paths(&tx, network_uuid_hex)?,
            version: 1,
            network_uuid: uuid_bytes,
            root_fingerprint: root_fp,
            revision: revision as u64,
            issued_at: now,
            expires_at: now + policy_ttl,
            inner_mtu: inner_mtu as u16,
            network_cidr: String::new(),
            members,
            routes,
            ip_config: Some(ip_config),
        };

        let delegation = SignerDelegation::create(
            &root_key,
            uuid_bytes,
            snap_key.verifying_key().to_bytes(),
            "snapshot-signer",
            now - 60,
            now + 86400 * 30,
        )?;
        let signed = SignedSnapshot::sign(&snapshot, &snap_key, delegation)?;
        let signed_json =
            serde_json::to_string(&signed).map_err(|e| ControlError::BadRequest(e.to_string()))?;
        tx.execute(
            "INSERT OR REPLACE INTO snapshot_cache
             (network_uuid, revision, issued_at, expires_at, relays_json, signed_snapshot_json)
             VALUES (?1, ?2, ?3, ?4, '[]', ?5)",
            params![
                network_uuid_hex,
                revision,
                now,
                now + policy_ttl,
                signed_json
            ],
        )?;
        tx.commit()?;
        Ok(signed)
    }

    /// Atomically authenticate a member, verify & persist the monotonic mutation nonce, and
    /// update short-lived candidate endpoints inside a single SQLite `IMMEDIATE` transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn put_candidates_authed(
        &self,
        network_uuid_hex: &str,
        node_id: &NodeId,
        timestamp: i64,
        nonce: u64,
        signature: &[u8],
        payload: &[u8],
        candidates: Vec<EndpointCandidate>,
        ttl_secs: u32,
    ) -> Result<(), ControlError> {
        if candidates.len() > MAX_CANDIDATES_PER_NODE {
            return Err(ControlError::BadRequest(format!(
                "too many candidates (max {MAX_CANDIDATES_PER_NODE})"
            )));
        }
        let now = Utc::now().timestamp();
        let capped_ttl = i64::from(ttl_secs.clamp(10, 600));
        let json = serde_json::to_string(&candidates)
            .map_err(|e| ControlError::BadRequest(e.to_string()))?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        Self::verify_and_advance_member_nonce_tx(
            &tx,
            network_uuid_hex,
            node_id,
            timestamp,
            nonce,
            "put_endpoints",
            signature,
            payload,
            now,
        )?;
        tx.execute("DELETE FROM candidates WHERE expires_at < ?1", params![now])?;
        tx.execute(
            "INSERT INTO candidates (network_uuid, node_id, candidates_json, updated_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(network_uuid, node_id) DO UPDATE SET
                candidates_json = excluded.candidates_json,
                updated_at = excluded.updated_at,
                expires_at = excluded.expires_at",
            params![
                network_uuid_hex,
                node_id.to_hex(),
                json,
                now,
                now + capped_ttl
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Update short-lived candidate endpoints for an active member (decoupled from signed snapshots).
    pub fn put_candidates(
        &self,
        network_uuid_hex: &str,
        node_id: &NodeId,
        candidates: Vec<EndpointCandidate>,
        ttl_secs: u32,
    ) -> Result<(), ControlError> {
        if candidates.len() > MAX_CANDIDATES_PER_NODE {
            return Err(ControlError::BadRequest(format!(
                "too many candidates (max {MAX_CANDIDATES_PER_NODE})"
            )));
        }
        let now = Utc::now().timestamp();
        let capped_ttl = i64::from(ttl_secs.clamp(10, 600));
        let conn = self.conn.lock().unwrap();

        let status: Option<String> = conn
            .query_row(
                "SELECT status FROM members WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, node_id.to_hex()],
                |r| r.get(0),
            )
            .optional()?;
        if status.as_deref() != Some("active") {
            return Err(ControlError::Unauthorized(
                "only active members may publish endpoint candidates".into(),
            ));
        }

        conn.execute(
            "DELETE FROM candidates WHERE expires_at < ?1",
            params![now],
        )?;
        let json = serde_json::to_string(&candidates)
            .map_err(|e| ControlError::BadRequest(e.to_string()))?;
        conn.execute(
            "INSERT INTO candidates (network_uuid, node_id, candidates_json, updated_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(network_uuid, node_id) DO UPDATE SET
                candidates_json = excluded.candidates_json,
                updated_at = excluded.updated_at,
                expires_at = excluded.expires_at",
            params![network_uuid_hex, node_id.to_hex(), json, now, now + capped_ttl],
        )?;
        Ok(())
    }

    /// Fetch non-expired candidate endpoints for all active members in a network.
    pub fn get_candidates(
        &self,
        network_uuid_hex: &str,
    ) -> Result<Vec<(NodeId, Vec<EndpointCandidate>)>, ControlError> {
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT c.node_id, c.candidates_json
             FROM candidates c
             JOIN members m ON c.network_uuid = m.network_uuid AND c.node_id = m.node_id
             WHERE c.network_uuid = ?1 AND m.status = 'active' AND c.expires_at >= ?2",
        )?;
        let rows = stmt.query_map(params![network_uuid_hex, now], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (nid_s, json) = row?;
            let nid: NodeId = nid_s.parse()?;
            let cands: Vec<EndpointCandidate> = serde_json::from_str(&json).unwrap_or_default();
            out.push((nid, cands));
        }
        Ok(out)
    }

    /// Sign a member's PKCS#10 CSR if and only if the member is currently active and
    /// proved possession of its Ed25519 private key via `signature`.
    pub fn sign_member_csr_if_active(
        &self,
        network_uuid_hex: &str,
        node_id: &NodeId,
        csr_pem: &str,
        timestamp: i64,
        signature: [u8; 64],
    ) -> Result<(Vec<u8>, Vec<u8>, Ipv4Addr), ControlError> {
        let now = Utc::now().timestamp();
        if (now - timestamp).abs() > 300 {
            return Err(ControlError::Unauthorized(
                "credential request timestamp out of window".into(),
            ));
        }

        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT ed25519_pubkey_hex, virtual_ip, status FROM members
                 WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, node_id.to_hex()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (pubkey_hex, ip_str, status) = row
            .ok_or_else(|| ControlError::Unauthorized("member not found or not approved".into()))?;
        if status != "active" {
            return Err(ControlError::Unauthorized(
                "member is revoked; credential renewal forbidden".into(),
            ));
        }

        let pubkey: [u8; 32] = hex::decode(&pubkey_hex)
            .map_err(|e| ControlError::BadRequest(e.to_string()))?
            .try_into()
            .map_err(|_| ControlError::BadRequest("invalid stored pubkey".into()))?;
        let payload = format!("{network_uuid_hex}:{timestamp}:{csr_pem}");
        verify_with_domain(
            &pubkey,
            b"mesh-cred-renew-v1",
            payload.as_bytes(),
            &signature,
        )?;

        let (ca_cert_pem, ca_key_pem): (String, String) = conn.query_row(
            "SELECT ca_cert_pem, ca_key_pem FROM networks WHERE network_uuid = ?1",
            params![network_uuid_hex],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let ca = NetworkCa::from_pem(&ca_cert_pem, &ca_key_pem)?;
        let (leaf_der, ca_der) = ca.sign_member_csr(csr_pem, &pubkey)?;
        let virtual_ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|e| ControlError::BadRequest(format!("invalid ip: {e}")))?;

        Ok((
            leaf_der.as_ref().to_vec(),
            ca_der.as_ref().to_vec(),
            virtual_ip,
        ))
    }

    /// Build the controller's TLS 1.3 (X25519MLKEM768, ALPN `mesh-control/1`) ServerConfig and its pinned SPKI SHA-256.
    pub fn build_controller_tls(
        &self,
        network_uuid_hex: &str,
    ) -> Result<(Arc<rustls::ServerConfig>, [u8; 32]), ControlError> {
        let conn = self.conn.lock().unwrap();
        let (ca_cert_pem, ca_key_pem, snap_key_hex): (String, String, String) = conn
            .query_row(
                "SELECT ca_cert_pem, ca_key_pem, snapshot_key_hex FROM networks WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;
        let snap_secret: [u8; 32] = Self::decode_hex_array(&snap_key_hex, "snapshot_key_hex")?;
        let snap_key = SigningKey::from_bytes(&snap_secret);
        let ca = NetworkCa::from_pem(&ca_cert_pem, &ca_key_pem)?;
        let bundle = ca.issue_cert_for_key(&snap_key, &["control.mesh.local", "localhost"])?;
        let spki = cert_spki_sha256(bundle.leaf_cert_der.as_ref())?;
        let srv_cfg =
            build_control_server_config(bundle.leaf_cert_der.clone(), bundle.leaf_key_der.clone())?;
        Ok((srv_cfg, spki))
    }

    /// Build a root-signed `SignedBootstrapManifest` for first-time member discovery.
    pub fn build_bootstrap_manifest(
        &self,
        network_uuid_hex: &str,
        control_urls: Vec<String>,
        control_cert_spki_sha256: [u8; 32],
    ) -> Result<SignedBootstrapManifest, ControlError> {
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        let root_key_hex: String = conn
            .query_row(
                "SELECT root_key_hex FROM networks WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;
        let uuid_bytes: [u8; 16] = Self::decode_hex_array(network_uuid_hex, "network_uuid")?;
        let root_secret: [u8; 32] = Self::decode_hex_array(&root_key_hex, "root_key_hex")?;
        let root_key = SigningKey::from_bytes(&root_secret);
        let root_fp = RootKeyFingerprint::from_verifying_key(&root_key.verifying_key());

        let manifest = BootstrapManifest {
            version: 1,
            network_uuid: uuid_bytes,
            root_fingerprint: root_fp,
            control_urls,
            control_cert_spki_sha256,
            issued_at: now - 10,
            expires_at: now + 86400 * 7,
        };
        Ok(SignedBootstrapManifest::sign(&manifest, &root_key)?)
    }

    pub fn set_control_urls(&self, uuid: &str, urls: &[String]) -> Result<(), ControlError> {
        let encoded =
            serde_json::to_string(urls).map_err(|e| ControlError::BadRequest(e.to_string()))?;
        self.set_control_url(uuid, &encoded)
    }

    pub fn control_urls(&self, uuid: &str) -> Result<Vec<String>, ControlError> {
        let Some(raw) = self.control_url(uuid)? else {
            return Ok(Vec::new());
        };
        if !raw.starts_with('[') {
            return Ok(vec![raw]);
        }
        serde_json::from_str(&raw).map_err(|e| ControlError::BadRequest(e.to_string()))
    }

    pub fn set_control_url(&self, uuid: &str, url: &str) -> Result<(), ControlError> {
        self.conn.lock().unwrap().execute(
            "INSERT OR REPLACE INTO control_advertisements (network_uuid, url) VALUES (?1, ?2)",
            params![uuid, url],
        )?;
        Ok(())
    }

    pub fn control_url(&self, uuid: &str) -> Result<Option<String>, ControlError> {
        Ok(self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT url FROM control_advertisements WHERE network_uuid = ?1",
                params![uuid],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn snapshot_signer_pubkey(&self, network_uuid_hex: &str) -> Result<[u8; 32], ControlError> {
        let conn = self.conn.lock().unwrap();
        let snap_key_hex: String = conn
            .query_row(
                "SELECT snapshot_key_hex FROM networks WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;
        let snap_secret: [u8; 32] = Self::decode_hex_array(&snap_key_hex, "snapshot_key_hex")?;
        Ok(SigningKey::from_bytes(&snap_secret)
            .verifying_key()
            .to_bytes())
    }

    pub fn list_join_requests(
        &self,
        network_uuid_hex: &str,
    ) -> Result<Vec<JoinRequestRecord>, ControlError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT request_id, node_id, ed25519_pubkey_hex, nickname, status, created_at
             FROM join_requests WHERE network_uuid = ?1 ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map(params![network_uuid_hex], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (request_id, nid_s, pk_hex, nickname, status, created_at) = row?;
            out.push(JoinRequestRecord {
                request_id,
                network_uuid_hex: network_uuid_hex.to_string(),
                node_id: nid_s.parse()?,
                ed25519_pubkey_hex: pk_hex,
                nickname,
                status,
                created_at,
            });
        }
        Ok(out)
    }

    pub fn list_network_uuids(&self) -> Result<Vec<String>, ControlError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT network_uuid FROM networks ORDER BY created_at ASC, rowid")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_networks(&self) -> Result<Vec<NetworkSummary>, ControlError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT network_uuid, name, inner_mtu, revision, created_at, root_key_hex, bootstrap_endpoint_hex, ip_config_json,
                (SELECT COUNT(*) FROM members WHERE network_uuid = n.network_uuid AND status = 'active'),
                (SELECT COUNT(*) FROM join_requests WHERE network_uuid = n.network_uuid AND status = 'pending')
             FROM networks n ORDER BY created_at, rowid")?;
        let mut rows = stmt.query([])?;
        let mut networks = Vec::new();
        while let Some(row) = rows.next()? {
            let network_uuid: String = row.get(0)?;
            let ip_cfg_json: String = row.get(7)?;
            let ip_config = serde_json::from_str(&ip_cfg_json)
                .map_err(|e| ControlError::BadRequest(format!("corrupt ip_config_json: {e}")))?;
            let id = Self::network_id(&network_uuid, row.get(5)?, row.get(6)?)?;
            networks.push(NetworkSummary {
                network_uuid,
                network_id: id.encode(),
                name: row.get(1)?,
                inner_mtu: row.get(2)?,
                revision: row.get(3)?,
                created_at: row.get(4)?,
                active_members: row.get(8)?,
                pending_members: row.get(9)?,
                ip_config,
            });
        }
        Ok(networks)
    }

    pub fn get_network_id(&self, network_uuid_hex: &str) -> Result<NetworkId, ControlError> {
        let conn = self.conn.lock().unwrap();
        let (root_key_hex, bs_hex): (String, String) = conn
            .query_row(
                "SELECT root_key_hex, bootstrap_endpoint_hex FROM networks WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;
        Self::network_id(network_uuid_hex, root_key_hex, bs_hex)
    }

    fn network_id(
        network_uuid_hex: &str,
        root_key_hex: String,
        bs_hex: String,
    ) -> Result<NetworkId, ControlError> {
        fn decode<const N: usize>(value: &str) -> Result<[u8; N], ControlError> {
            let mut bytes = [0; N];
            hex::decode_to_slice(value, &mut bytes)
                .map_err(|_| ControlError::BadRequest("invalid stored network identity".into()))?;
            Ok(bytes)
        }
        let uuid = decode(network_uuid_hex)?;
        let root_secret = decode(&root_key_hex)?;
        let bs = decode(&bs_hex)?;
        let root_key = SigningKey::from_bytes(&root_secret);
        let root_fp = RootKeyFingerprint::from_verifying_key(&root_key.verifying_key());
        Ok(NetworkId {
            version: mesh_protocol::NETWORK_ID_VERSION,
            network_uuid: uuid,
            root_fingerprint: root_fp,
            bootstrap_endpoint_id: bs,
        })
    }

    /// Derive a stable 32-byte Iroh bootstrap SecretKey for this network without exposing root/snapshot keys.
    pub fn iroh_bootstrap_secret(&self, network_uuid_hex: &str) -> Result<[u8; 32], ControlError> {
        use sha2::{Digest, Sha256};
        let conn = self.conn.lock().unwrap();
        let snap_key_hex: String = conn
            .query_row(
                "SELECT snapshot_key_hex FROM networks WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;
        let mut h = Sha256::new();
        h.update(b"mesh-iroh-bootstrap-v1");
        h.update(network_uuid_hex.as_bytes());
        h.update(snap_key_hex.as_bytes());
        Ok(h.finalize().into())
    }

    /// Persist the network's current Iroh Endpoint ID (does NOT alter NetworkKey).
    pub fn update_bootstrap_endpoint(
        &self,
        network_uuid_hex: &str,
        endpoint_id: [u8; 32],
    ) -> Result<NetworkId, ControlError> {
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "UPDATE networks SET bootstrap_endpoint_hex = ?1 WHERE network_uuid = ?2",
                params![hex::encode(endpoint_id), network_uuid_hex],
            )?;
        }
        self.get_network_id(network_uuid_hex)
    }

    /// Ensure the local host's own identity is registered and approved in one step (for `mesh host`).
    pub fn ensure_member_approved(
        &self,
        network_uuid_hex: &str,
        identity: &DeviceIdentity,
        nickname: Option<String>,
        roles: Vec<MemberRole>,
    ) -> Result<(Ipv4Addr, u64), ControlError> {
        let ch = self.issue_challenge(network_uuid_hex)?;
        let msg = format!("{network_uuid_hex}:{ch}");
        let sig =
            identity.sign_domain(mesh_protocol::snapshot::JOIN_REQUEST_DOMAIN, msg.as_bytes());
        let _ = self.submit_join_request(
            network_uuid_hex,
            identity.public_key_bytes(),
            &ch,
            sig,
            nickname,
        )?;
        self.approve_member(network_uuid_hex, &identity.node_id(), roles, None)
    }
}

#[cfg(test)]
mod network_tests {
    use super::*;

    #[test]
    fn clearing_pools_preserves_member_prefixes_and_routes() -> Result<(), ControlError> {
        let store = ControlStore::open_in_memory()?;
        let cfg = IpAssignmentConfig::from_pool_cidrs(
            vec!["10.8.0.0/20".into(), "10.9.0.0/24".into()],
            Vec::new(),
            false,
        );
        let net = store.create_network_with_config(cfg, None, [0; 32])?;
        let uuid = &net.network_uuid_hex;
        let id = DeviceIdentity::from_secret_bytes([8; 32]);
        let (ip, _) = store.ensure_member_approved(uuid, &id, None, vec![MemberRole::Member])?;
        let expected = net
            .ip_config
            .ipv4_pools
            .iter()
            .map(|p| p.cidr.parse::<IpNet>().unwrap())
            .find(|n| n.contains(&IpAddr::V4(ip)))
            .unwrap();
        store.approve_route(uuid, "192.168.10.0/24", &id.node_id(), false)?;
        store.update_network_ip_config(uuid, IpAssignmentConfig::default(), None)?;
        let snapshot = store.build_signed_snapshot(uuid)?.verify(
            &net.network_id.key(),
            Utc::now().timestamp(),
            None,
        )?;
        assert_eq!(
            snapshot.effective_ip_config(),
            IpAssignmentConfig::default()
        );
        assert_eq!(snapshot.overlay_cidrs(), [expected]);
        assert_eq!(snapshot.routes[0].cidr, "192.168.10.0/24");
        Ok(())
    }

    #[test]
    fn legacy_migration_preserves_explicit_empty_config() -> Result<(), ControlError> {
        let store = ControlStore::open_in_memory()?;
        let legacy = store.create_network("10.8.0.0/20", None, [0; 32])?;
        let empty =
            store.create_network_with_config(IpAssignmentConfig::default(), None, [0; 32])?;
        {
            let mut conn = store.conn.lock().unwrap();
            conn.execute_batch(
                "ALTER TABLE networks DROP COLUMN name;
                ALTER TABLE networks ADD COLUMN cidr TEXT NOT NULL DEFAULT '10.8.0.0/20';",
            )?;
            conn.execute(
                "UPDATE networks SET ip_config_json = NULL WHERE network_uuid = ?1",
                [&legacy.network_uuid_hex],
            )?;
            ControlStore::migrate_schema(&mut conn)?;
            ControlStore::migrate_schema(&mut conn)?;
        }
        let networks = store.list_networks()?;
        assert_eq!(networks[0].ip_config, legacy.ip_config);
        assert_eq!(networks[1].ip_config, empty.ip_config);
        Ok(())
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn override_revision_snapshot_and_revocation() -> Result<(), ControlError> {
        let store = ControlStore::open_in_memory()?;
        let net = store.create_network("10.1.0.0/24", None, [1; 32])?;
        let uuid = &net.network_uuid_hex;
        let members = [2, 3, 4].map(|n| DeviceIdentity::from_secret_bytes([n; 32]));
        for id in &members {
            store.ensure_member_approved(uuid, id, None, vec![MemberRole::Member])?;
        }
        let [a, b, c] = members.map(|m| m.node_id());
        let set = |r| store.set_peer_path_override(uuid, &a, &b, r);
        let rev = set(vec![])?;
        for path in [vec![a], vec![c, c], vec![c; 4], vec![NodeId([9; 32])]] {
            assert!(set(path).is_err());
        }
        assert_eq!(set(vec![c])?, rev + 1);
        let paths = store.list_peer_path_overrides(uuid)?;
        assert_eq!(
            paths,
            vec![PeerPathOverride {
                src_node_id: a,
                dst_node_id: b,
                relays: vec![c]
            }]
        );
        let snap = store.build_signed_snapshot(uuid)?.verify(
            &net.network_id.key(),
            Utc::now().timestamp(),
            None,
        )?;
        assert_eq!(snap.peer_path_overrides, paths);
        assert_eq!(store.delete_peer_path_override(uuid, &a, &b)?, rev + 2);
        assert!(store.delete_peer_path_override(uuid, &a, &b).is_err());
        set(vec![c])?;
        store.set_peer_path_override(uuid, &c, &a, vec![])?;
        store.set_peer_path_override(uuid, &b, &c, vec![])?;
        store.set_peer_path_override(uuid, &b, &a, vec![])?;
        store.revoke_member(uuid, &c)?;
        let remaining = store.list_peer_path_overrides(uuid)?;
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].src_node_id, b);
        assert!(set(vec![c]).is_err());
        Ok(())
    }

    #[test]
    fn restore_revoked_member_reclaims_ips_and_preserves_metadata() -> Result<(), ControlError> {
        let store = ControlStore::open_in_memory()?;
        let mut cfg = IpAssignmentConfig::from_legacy_cidr("10.203.0.0/24");
        cfg.ipv6_rfc4193 = true;
        let net = store.create_named_network("dual-stack", cfg, Some(1280), [1; 32])?;
        let uuid = &net.network_uuid_hex;

        let dev = DeviceIdentity::from_secret_bytes([7; 32]);
        let node_id = dev.node_id();
        store.ensure_member_approved(
            uuid,
            &dev,
            Some("Phone".to_string()),
            vec![MemberRole::Member, MemberRole::Admin],
        )?;
        let snap_before = store.build_signed_snapshot(uuid)?.verify(
            &net.network_id.key(),
            Utc::now().timestamp(),
            None,
        )?;
        let before = snap_before
            .members
            .into_iter()
            .find(|m| m.node_id == node_id)
            .expect("member exists in snapshot");
        assert_eq!(before.managed_ips.len(), 2);

        // Restoring an active member must be rejected.
        assert!(store.restore_member(uuid, &node_id, None).is_err());

        let rev_after_revoke = store.revoke_member(uuid, &node_id)?;
        let snap_revoked = store.build_signed_snapshot(uuid)?.verify(
            &net.network_id.key(),
            Utc::now().timestamp(),
            None,
        )?;
        assert!(!snap_revoked.members.iter().any(|m| m.node_id == node_id));

        // Immediate un-revoke bypasses own cooldown for both previous IPv4 and RFC4193 IPv6.
        let (restored_ips, rev_after_restore) = store.restore_member(uuid, &node_id, None)?;
        assert_eq!(rev_after_restore, rev_after_revoke + 1);
        let restored_strs: Vec<String> = restored_ips.iter().map(ToString::to_string).collect();
        assert_eq!(restored_strs, before.managed_ips);

        let snap_after = store.build_signed_snapshot(uuid)?.verify(
            &net.network_id.key(),
            Utc::now().timestamp(),
            None,
        )?;
        let after = snap_after
            .members
            .into_iter()
            .find(|m| m.node_id == node_id)
            .expect("restored member exists in snapshot");
        assert_eq!(after.nickname.as_deref(), Some("Phone"));
        assert_eq!(after.roles, before.roles);
        assert_eq!(after.managed_ips, before.managed_ips);
        Ok(())
    }

    #[test]
    fn restore_cannot_bypass_other_members_cooldown_or_unowned_cooldown() -> Result<(), ControlError>
    {
        let store = ControlStore::open_in_memory()?;
        let cfg = IpAssignmentConfig {
            ipv4_auto_assign: true,
            ipv4_pools: vec![mesh_protocol::Ipv4Pool {
                cidr: "10.10.0.0/24".into(),
                start: Some("10.10.0.5".parse().unwrap()),
                end: Some("10.10.0.7".parse().unwrap()),
            }],
            ipv6_rfc4193: false,
            ipv6_auto_assign: false,
            ipv6_pools: vec![],
        };
        let net = store.create_named_network("cooldown-owner", cfg, Some(1280), [2; 32])?;
        let uuid = &net.network_uuid_hex;

        let dev_a = DeviceIdentity::from_secret_bytes([21; 32]);
        let dev_b = DeviceIdentity::from_secret_bytes([22; 32]);
        store.ensure_member_approved(uuid, &dev_a, Some("A".into()), vec![MemberRole::Member])?;
        store.update_member(uuid, &dev_a.node_id(), None, None, Some(vec!["10.10.0.5/24".into()]))?;
        // 1. Revoke A -> 10.10.0.5 enters cooldown owned by A.
        store.revoke_member(uuid, &dev_a.node_id())?;

        // 2. Simulate cooldown expiry, then B claims 10.10.0.5 and is revoked -> cooldown owned by B.
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE ip_cooldowns SET cooldown_until = 0 WHERE network_uuid = ?1",
                params![uuid],
            )?;
        }
        store.ensure_member_approved(uuid, &dev_b, Some("B".into()), vec![MemberRole::Member])?;
        store.update_member(uuid, &dev_b.node_id(), None, None, Some(vec!["10.10.0.5/24".into()]))?;
        store.revoke_member(uuid, &dev_b.node_id())?;

        // 3. Restoring A must NOT reclaim 10.10.0.5 (owned by B's cooldown); it must allocate
        //    another free IP in the pool and preserve B's cooldown row.
        let (ips_a, _) = store.restore_member(uuid, &dev_a.node_id(), None)?;
        assert_eq!(ips_a.len(), 1);
        assert_ne!(ips_a[0].addr(), IpAddr::V4("10.10.0.5".parse().unwrap()));
        let assigned_a_ip = ips_a[0].addr().to_string();
        {
            let conn = store.conn.lock().unwrap();
            let owner: String = conn.query_row(
                "SELECT owner_node_id FROM ip_cooldowns WHERE network_uuid = ?1 AND ip = '10.10.0.5'",
                params![uuid],
                |r| r.get(0),
            )?;
            assert_eq!(owner, dev_b.node_id().to_hex());
        }

        // 4. Legacy unowned cooldown (owner_node_id IS NULL) must NOT be bypassed either.
        store.revoke_member(uuid, &dev_a.node_id())?;
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE ip_cooldowns SET owner_node_id = NULL WHERE network_uuid = ?1 AND ip = ?2",
                params![uuid, assigned_a_ip],
            )?;
        }
        let err = store
            .restore_member(uuid, &dev_a.node_id(), Some(vec![format!("{assigned_a_ip}/24")]))
            .unwrap_err();
        assert!(matches!(err, ControlError::Conflict(_)));
        Ok(())
    }

    #[test]
    fn restore_respects_updated_pool_start_end_bounds() -> Result<(), ControlError> {
        let store = ControlStore::open_in_memory()?;
        let net = store.create_network("10.20.0.0/24", Some(1280), [3; 32])?;
        let uuid = &net.network_uuid_hex;

        let dev = DeviceIdentity::from_secret_bytes([31; 32]);
        store.ensure_member_approved(uuid, &dev, Some("A".into()), vec![MemberRole::Member])?;
        store.update_member(uuid, &dev.node_id(), None, None, Some(vec!["10.20.0.20/24".into()]))?;
        store.revoke_member(uuid, &dev.node_id())?;

        // Narrow pool to .100-.200; restoring A without fixed_ips must allocate inside .100-.200.
        let narrowed = IpAssignmentConfig {
            ipv4_auto_assign: true,
            ipv4_pools: vec![mesh_protocol::Ipv4Pool {
                cidr: "10.20.0.0/24".into(),
                start: Some("10.20.0.100".parse().unwrap()),
                end: Some("10.20.0.200".parse().unwrap()),
            }],
            ipv6_rfc4193: false,
            ipv6_auto_assign: false,
            ipv6_pools: vec![],
        };
        store.update_network_ip_config(uuid, narrowed, None)?;

        let (ips, _) = store.restore_member(uuid, &dev.node_id(), None)?;
        assert_eq!(ips.len(), 1);
        match ips[0] {
            IpNet::V4(v4) => {
                let oct = v4.addr().octets();
                assert_eq!(&oct[..3], &[10, 20, 0]);
                assert!((100..=200).contains(&oct[3]), "unexpected ip: {}", v4.addr());
            }
            other => panic!("expected IPv4, got {other}"),
        }
        Ok(())
    }

    #[test]
    fn restore_single_ipv6_pool_and_dual_ipv6_modes() -> Result<(), ControlError> {
        let store = ControlStore::open_in_memory()?;
        // Case 1: IPv6-only with a single-address custom pool (no IPv4, no RFC4193).
        let cfg_v6_only = IpAssignmentConfig {
            ipv4_auto_assign: false,
            ipv4_pools: vec![],
            ipv6_rfc4193: false,
            ipv6_auto_assign: true,
            ipv6_pools: vec![mesh_protocol::Ipv6Pool {
                cidr: "fd12:3456::/120".into(),
                start: Some("fd12:3456::10".parse().unwrap()),
                end: Some("fd12:3456::10".parse().unwrap()),
            }],
        };
        let net1 = store.create_named_network("v6-only", cfg_v6_only, Some(1280), [4; 32])?;
        let dev1 = DeviceIdentity::from_secret_bytes([41; 32]);
        store.ensure_member_approved(&net1.network_uuid_hex, &dev1, Some("V6".into()), vec![MemberRole::Member])?;
        store.revoke_member(&net1.network_uuid_hex, &dev1.node_id())?;
        let (ips1, _) = store.restore_member(&net1.network_uuid_hex, &dev1.node_id(), None)?;
        assert_eq!(ips1, vec!["fd12:3456::10/120".parse::<IpNet>().unwrap()]);

        // Case 2: RFC4193 + single-address custom IPv6 pool together.
        let cfg_both_v6 = IpAssignmentConfig {
            ipv4_auto_assign: false,
            ipv4_pools: vec![],
            ipv6_rfc4193: true,
            ipv6_auto_assign: true,
            ipv6_pools: vec![mesh_protocol::Ipv6Pool {
                cidr: "fd12:7890::/120".into(),
                start: Some("fd12:7890::20".parse().unwrap()),
                end: Some("fd12:7890::20".parse().unwrap()),
            }],
        };
        let net2 = store.create_named_network("both-v6", cfg_both_v6, Some(1280), [5; 32])?;
        let dev2 = DeviceIdentity::from_secret_bytes([42; 32]);
        store.ensure_member_approved(&net2.network_uuid_hex, &dev2, Some("BothV6".into()), vec![MemberRole::Member])?;
        store.revoke_member(&net2.network_uuid_hex, &dev2.node_id())?;
        let (ips2, _) = store.restore_member(&net2.network_uuid_hex, &dev2.node_id(), None)?;
        assert_eq!(ips2.len(), 2);
        assert!(ips2.contains(&"fd12:7890::20/120".parse::<IpNet>().unwrap()));
        Ok(())
    }

    #[test]
    fn restore_validation_rollback_and_cert_renewal() -> Result<(), ControlError> {
        let store = ControlStore::open_in_memory()?;
        let net = store.create_network("10.30.0.0/24", Some(1120), [6; 32])?;
        let uuid = &net.network_uuid_hex;

        let dev = DeviceIdentity::from_secret_bytes([51; 32]);
        store.ensure_member_approved(uuid, &dev, Some("Node".into()), vec![MemberRole::Member])?;
        let rev_after_revoke = store.revoke_member(uuid, &dev.node_id())?;

        // Revoked member cannot issue cert.
        assert!(store.issue_member_cert(uuid, &dev).is_err());

        // Validation failures: empty entry, duplicate IP, IPv6 with MTU < 1280.
        for bad in [
            vec![" ".to_string()],
            vec!["10.30.0.50/24".to_string(), "10.30.0.50/24".to_string()],
            vec!["fd00::1/64".to_string()],
        ] {
            assert!(store.restore_member(uuid, &dev.node_id(), Some(bad)).is_err());
        }

        // Verify transaction rolled back cleanly: revision and revoked status unchanged.
        let snap_still_revoked = store.build_signed_snapshot(uuid)?.verify(
            &net.network_id.key(),
            Utc::now().timestamp(),
            None,
        )?;
        assert_eq!(snap_still_revoked.revision, rev_after_revoke);
        assert!(!snap_still_revoked.members.iter().any(|m| m.node_id == dev.node_id()));

        // Valid restore succeeds and allows cert issuance again.
        let (_, rev_after_restore) = store.restore_member(uuid, &dev.node_id(), None)?;
        assert_eq!(rev_after_restore, rev_after_revoke + 1);
        let bundle = store.issue_member_cert(uuid, &dev)?;
        assert!(!bundle.leaf_cert_der.is_empty());
        Ok(())
    }

    #[test]
    fn restore_does_not_resurrect_ips_removed_before_revoke() -> Result<(), ControlError> {
        let store = ControlStore::open_in_memory()?;
        let net = store.create_network("10.40.0.0/24", Some(1280), [7; 32])?;
        let uuid = &net.network_uuid_hex;

        let dev = DeviceIdentity::from_secret_bytes([61; 32]);
        store.ensure_member_approved(uuid, &dev, Some("A".into()), vec![MemberRole::Member])?;
        store.update_member(uuid, &dev.node_id(), None, None, Some(vec!["10.40.0.5/24".into()]))?;
        // Replace .5 with .6; .5 enters A's cooldown.
        store.update_member(uuid, &dev.node_id(), None, None, Some(vec!["10.40.0.6/24".into()]))?;
        // Revoke A while .5 is still in cooldown; .6 also enters cooldown.
        store.revoke_member(uuid, &dev.node_id())?;
        // Immediate auto-restore must restore ONLY .6 (not the previously removed .5).
        let (ips, _) = store.restore_member(uuid, &dev.node_id(), None)?;
        assert_eq!(ips, vec!["10.40.0.6/24".parse::<IpNet>().unwrap()]);
        Ok(())
    }

    #[test]
    fn restore_propagates_corrupt_route_cidr_and_rolls_back() -> Result<(), ControlError> {
        let store = ControlStore::open_in_memory()?;
        let net = store.create_network("10.50.0.0/24", Some(1280), [8; 32])?;
        let uuid = &net.network_uuid_hex;

        let dev = DeviceIdentity::from_secret_bytes([71; 32]);
        store.ensure_member_approved(uuid, &dev, Some("A".into()), vec![MemberRole::Member])?;
        let rev = store.revoke_member(uuid, &dev.node_id())?;

        // Inject a corrupt route CIDR directly into SQLite.
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO routes (network_uuid, cidr, gateway_node_id, snat_enabled)
                 VALUES (?1, 'not-a-cidr', ?2, 0)",
                params![uuid, dev.node_id().to_hex()],
            )?;
        }

        let err = store.restore_member(uuid, &dev.node_id(), None).unwrap_err();
        assert!(matches!(err, ControlError::BadRequest(_)));

        let snap = store.build_signed_snapshot(uuid)?.verify(
            &net.network_id.key(),
            Utc::now().timestamp(),
            None,
        )?;
        assert_eq!(snap.revision, rev);
        assert!(!snap.members.iter().any(|m| m.node_id == dev.node_id()));
        Ok(())
    }

    #[test]
    fn legacy_db_migrates_cooldown_owner_and_revoked_ips_json() -> Result<(), ControlError> {
        let mut b = [0u8; 8];
        rand::rng().fill_bytes(&mut b);
        let dir = std::env::temp_dir().join(format!("mesh-mig-{}", hex::encode(b)));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("control.db");

        // Create a legacy database lacking ip_cooldowns.owner_node_id and members.revoked_ips_json.
        {
            let conn = Connection::open(&db_path)?;
            conn.execute_batch(
                "
                CREATE TABLE networks (
                    network_uuid TEXT PRIMARY KEY,
                    name TEXT NOT NULL DEFAULT '',
                    inner_mtu INTEGER NOT NULL,
                    policy_ttl_secs INTEGER NOT NULL,
                    revision INTEGER NOT NULL,
                    root_key_hex TEXT NOT NULL,
                    snapshot_key_hex TEXT NOT NULL,
                    ca_cert_pem TEXT NOT NULL,
                    ca_key_pem TEXT NOT NULL,
                    bootstrap_endpoint_hex TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    ip_config_json TEXT
                );
                CREATE TABLE members (
                    network_uuid TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    ed25519_pubkey_hex TEXT NOT NULL,
                    virtual_ip TEXT NOT NULL,
                    roles_json TEXT NOT NULL,
                    nickname TEXT,
                    status TEXT NOT NULL,
                    revoked_at INTEGER,
                    cooldown_until INTEGER,
                    PRIMARY KEY(network_uuid, node_id)
                );
                CREATE TABLE member_ips (
                    network_uuid TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    prefix_len INTEGER NOT NULL,
                    family TEXT NOT NULL,
                    auto_assigned INTEGER NOT NULL DEFAULT 0,
                    ord INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(network_uuid, node_id, ip),
                    UNIQUE(network_uuid, ip)
                );
                CREATE TABLE ip_cooldowns (
                    network_uuid TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    cooldown_until INTEGER NOT NULL,
                    PRIMARY KEY(network_uuid, ip)
                );
                ",
            )?;
        }

        let store = ControlStore::open(&db_path)?;
        let net = store.create_network("10.60.0.0/24", Some(1280), [9; 32])?;
        let dev = DeviceIdentity::from_secret_bytes([81; 32]);
        store.ensure_member_approved(
            &net.network_uuid_hex,
            &dev,
            Some("Legacy".into()),
            vec![MemberRole::Member],
        )?;
        store.revoke_member(&net.network_uuid_hex, &dev.node_id())?;
        let (ips, _) = store.restore_member(&net.network_uuid_hex, &dev.node_id(), None)?;
        assert_eq!(ips.len(), 1);
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    #[test]
    fn restore_auto_alloc_does_not_resurrect_removed_family_ip_in_cooldown(
    ) -> Result<(), ControlError> {
        let store = ControlStore::open_in_memory()?;
        let cfg = IpAssignmentConfig {
            ipv4_auto_assign: true,
            ipv4_pools: vec![mesh_protocol::Ipv4Pool {
                cidr: "10.70.0.0/24".into(),
                start: Some("10.70.0.5".parse().unwrap()),
                end: Some("10.70.0.5".parse().unwrap()),
            }],
            ipv6_rfc4193: true,
            ipv6_auto_assign: false,
            ipv6_pools: vec![],
        };
        let net = store.create_named_network("no-resurrect-v4", cfg, Some(1280), [10; 32])?;
        let uuid = &net.network_uuid_hex;

        let dev = DeviceIdentity::from_secret_bytes([91; 32]);
        store.ensure_member_approved(uuid, &dev, Some("A".into()), vec![MemberRole::Member])?;
        let rfc_v6 = mesh_protocol::rfc4193_address(&net.network_id.network_uuid, &dev.node_id());
        // Admin explicitly removes the IPv4, leaving only IPv6.
        store.update_member(uuid, &dev.node_id(), None, None, Some(vec![rfc_v6.to_string()]))?;
        // Revoke while 10.70.0.5 is still in A's cooldown.
        store.revoke_member(uuid, &dev.node_id())?;
        // Auto-restore tries to allocate an IPv4 from the 1-IP pool; 10.70.0.5 must remain
        // blocked in cooldown and NOT be resurrected (resulting in IpPoolExhausted).
        let err = store.restore_member(uuid, &dev.node_id(), None).unwrap_err();
        assert!(matches!(err, ControlError::IpPoolExhausted(_)));
        Ok(())
    }

    #[test]
    fn repeated_revoke_is_idempotent_and_preserves_revoked_ips_snapshot() -> Result<(), ControlError>
    {
        let store = ControlStore::open_in_memory()?;
        let net = store.create_network("10.80.0.0/24", Some(1280), [11; 32])?;
        let uuid = &net.network_uuid_hex;

        let dev = DeviceIdentity::from_secret_bytes([92; 32]);
        store.ensure_member_approved(uuid, &dev, Some("Multi".into()), vec![MemberRole::Member])?;
        store.update_member(
            uuid,
            &dev.node_id(),
            None,
            None,
            Some(vec!["10.80.0.5/24".into(), "10.80.0.6/24".into()]),
        )?;

        let rev1 = store.revoke_member(uuid, &dev.node_id())?;
        let rev2 = store.revoke_member(uuid, &dev.node_id())?;
        assert_eq!(rev1, rev2, "repeated revoke must be idempotent");

        let (ips, rev3) = store.restore_member(uuid, &dev.node_id(), None)?;
        assert_eq!(rev3, rev1 + 1);
        assert_eq!(
            ips,
            vec![
                "10.80.0.5/24".parse::<IpNet>().unwrap(),
                "10.80.0.6/24".parse::<IpNet>().unwrap(),
            ]
        );
        Ok(())
    }

    #[test]
    fn restore_rejects_corrupt_entry_in_revoked_ips_json() -> Result<(), ControlError> {
        let store = ControlStore::open_in_memory()?;
        let net = store.create_network("10.81.0.0/24", Some(1280), [12; 32])?;
        let uuid = &net.network_uuid_hex;

        let dev = DeviceIdentity::from_secret_bytes([93; 32]);
        store.ensure_member_approved(uuid, &dev, Some("Corrupt".into()), vec![MemberRole::Member])?;
        let rev = store.revoke_member(uuid, &dev.node_id())?;

        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE members SET revoked_ips_json = '[\"10.81.0.5/24\", \"not-an-ip\"]'
                 WHERE network_uuid = ?1 AND node_id = ?2",
                params![uuid, dev.node_id().to_hex()],
            )?;
        }

        // Both automatic and explicit fixed_ips restore must reject the corrupt snapshot and roll back.
        let err_auto = store.restore_member(uuid, &dev.node_id(), None).unwrap_err();
        assert!(matches!(err_auto, ControlError::BadRequest(_)));
        let err_explicit = store
            .restore_member(uuid, &dev.node_id(), Some(vec!["10.81.0.8/24".into()]))
            .unwrap_err();
        assert!(matches!(err_explicit, ControlError::BadRequest(_)));

        // Non-NULL blank snapshot must also be rejected rather than treated as NULL.
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE members SET revoked_ips_json = '   '
                 WHERE network_uuid = ?1 AND node_id = ?2",
                params![uuid, dev.node_id().to_hex()],
            )?;
        }
        let err_blank = store
            .restore_member(uuid, &dev.node_id(), Some(vec!["10.81.0.8/24".into()]))
            .unwrap_err();
        assert!(matches!(err_blank, ControlError::BadRequest(_)));

        // Non-UTF-8 / BLOB snapshot must also map to BadRequest rather than Db/500.
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE members SET revoked_ips_json = X'FFFE'
                 WHERE network_uuid = ?1 AND node_id = ?2",
                params![uuid, dev.node_id().to_hex()],
            )?;
        }
        let err_blob = store
            .restore_member(uuid, &dev.node_id(), Some(vec!["10.81.0.8/24".into()]))
            .unwrap_err();
        assert!(matches!(err_blob, ControlError::BadRequest(_)));

        let snap = store.build_signed_snapshot(uuid)?.verify(
            &net.network_id.key(),
            Utc::now().timestamp(),
            None,
        )?;
        assert_eq!(snap.revision, rev);
        assert!(!snap.members.iter().any(|m| m.node_id == dev.node_id()));
        Ok(())
    }

    #[test]
    fn update_network_name_validates_and_persists() -> Result<(), ControlError> {
        let store = ControlStore::open_in_memory()?;
        let net = store.create_network("10.82.0.0/24", Some(1280), [13; 32])?;
        let uuid = &net.network_uuid_hex;

        // Valid rename trims surrounding whitespace
        let saved = store.update_network_name(uuid, "  Home Lab  ")?;
        assert_eq!(saved, "Home Lab");
        let list = store.list_networks()?;
        assert_eq!(list[0].name, "Home Lab");

        // Clearing name is allowed
        let cleared = store.update_network_name(uuid, "   ")?;
        assert_eq!(cleared, "");

        // > 80 chars or control chars rejected
        assert!(matches!(
            store.update_network_name(uuid, &"a".repeat(81)),
            Err(ControlError::BadRequest(_))
        ));
        assert!(matches!(
            store.update_network_name(uuid, "bad\nname"),
            Err(ControlError::BadRequest(_))
        ));

        // Unknown network UUID -> NetworkNotFound
        assert!(matches!(
            store.update_network_name(&"ff".repeat(16), "Ghost"),
            Err(ControlError::NetworkNotFound(_))
        ));
        Ok(())
    }
}

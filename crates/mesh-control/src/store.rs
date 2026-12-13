use mesh_protocol::{LinkMetric, NodeLinkReport};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
type LinkReports = HashMap<(String, NodeId), (NodeLinkReport, i64)>;

use chrono::Utc;
use ed25519_dalek::SigningKey;
use ipnet::Ipv4Net;
use mesh_protocol::{
    BootstrapManifest, DEFAULT_INNER_MTU, DeviceIdentity, EndpointCandidate, MemberRecord,
    MemberRole, NetworkId, NetworkSnapshot, NodeId, RelayRecord, RelayTicket, RootKeyFingerprint,
    RouteRecord, SignedBootstrapManifest, SignedRelayTicket, SignedSnapshot, SignerDelegation,
    verify_with_domain,
};
use mesh_transport::{MemberCertBundle, NetworkCa, build_control_server_config, cert_spki_sha256};
use rand::Rng;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::ControlError;

pub const DEFAULT_POLICY_TTL_SECS: i64 = 3600;
pub const DEFAULT_REVOCATION_COOLDOWN_SECS: i64 = 3600;
pub const MAX_CANDIDATES_PER_NODE: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSummary {
    pub network_uuid: String,
    pub network_id: String,
    pub cidr: String,
    pub inner_mtu: u16,
    pub revision: u64,
    pub active_members: u64,
    pub pending_members: u64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedNetwork {
    pub network_id: NetworkId,
    pub network_uuid_hex: String,
    pub cidr: String,
    pub inner_mtu: u16,
    pub ca_cert_pem: String,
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

/// Short-lived rendezvous invitation queued by controller when an initiator requests a relay ticket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRelayOffer {
    pub network_uuid_hex: String,
    pub initiator_node_id: NodeId,
    pub responder_node_id: NodeId,
    pub relay_node_id: NodeId,
    pub relay_addr: SocketAddr,
    pub ticket: SignedRelayTicket,
    pub expires_at: i64,
}

/// SQLite-backed Control Plane Store implementing:
/// - Network creation (separate root key, operational CA, and snapshot signing key)
/// - Challenge-response idempotent join requests
/// - Transactional IPAM with `UNIQUE(network_uuid, virtual_ip)` and revocation cooldown
/// - Monotonic signed CBOR snapshots
/// - Short-lived candidate endpoint store (decoupled from signed snapshots)
/// - Ephemeral relay rendezvous offer queue
#[derive(Clone)]
pub struct ControlStore {
    link_reports: Arc<Mutex<LinkReports>>,
    conn: Arc<Mutex<Connection>>,
    relay_offers: Arc<Mutex<Vec<PendingRelayOffer>>>,
}

impl ControlStore {
    pub fn report_links(
        &self,
        network_uuid_hex: &str,
        node_id: NodeId,
        allow_relay: bool,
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
            links,
            updated_at: now,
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
        let conn = Connection::open(path)?;
        let store = Self {
            link_reports: Default::default(),
            conn: Arc::new(Mutex::new(conn)),
            relay_offers: Arc::new(Mutex::new(Vec::new())),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, ControlError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            link_reports: Default::default(),
            conn: Arc::new(Mutex::new(conn)),
            relay_offers: Arc::new(Mutex::new(Vec::new())),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), ControlError> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS networks (
                network_uuid TEXT PRIMARY KEY,
                cidr TEXT NOT NULL,
                inner_mtu INTEGER NOT NULL,
                policy_ttl_secs INTEGER NOT NULL,
                revision INTEGER NOT NULL,
                root_key_hex TEXT NOT NULL,
                snapshot_key_hex TEXT NOT NULL,
                ca_cert_pem TEXT NOT NULL,
                ca_key_pem TEXT NOT NULL,
                bootstrap_endpoint_hex TEXT NOT NULL,
                created_at INTEGER NOT NULL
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
                PRIMARY KEY(network_uuid, node_id),
                UNIQUE(network_uuid, virtual_ip)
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
        Ok(())
    }

    /// Create a new network with distinct root key, snapshot signing key, and operational CA.
    pub fn create_network(
        &self,
        cidr: &str,
        inner_mtu: Option<u16>,
        bootstrap_endpoint_id: [u8; 32],
    ) -> Result<CreatedNetwork, ControlError> {
        let parsed_cidr: Ipv4Net = cidr
            .parse()
            .map_err(|e| ControlError::BadRequest(format!("invalid CIDR '{cidr}': {e}")))?;
        if parsed_cidr.prefix_len() > 29 {
            return Err(ControlError::BadRequest(
                "CIDR prefix must be <= /29 to hold usable hosts".into(),
            ));
        }

        let mut root_secret = [0u8; 32];
        let mut snap_secret = [0u8; 32];
        rand::rng().fill_bytes(&mut root_secret);
        rand::rng().fill_bytes(&mut snap_secret);

        let root_key = SigningKey::from_bytes(&root_secret);
        let root_fp = RootKeyFingerprint::from_verifying_key(&root_key.verifying_key());
        let net_id = NetworkId::new_random(root_fp, bootstrap_endpoint_id);
        let uuid_hex = hex::encode(net_id.network_uuid);
        let ca = NetworkCa::generate(&uuid_hex[..8])?;
        let mtu = inner_mtu.unwrap_or(DEFAULT_INNER_MTU);
        let now = Utc::now().timestamp();

        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO networks (network_uuid, cidr, inner_mtu, policy_ttl_secs, revision, root_key_hex, snapshot_key_hex, ca_cert_pem, ca_key_pem, bootstrap_endpoint_hex, created_at)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                uuid_hex,
                parsed_cidr.trunc().to_string(),
                i64::from(mtu),
                DEFAULT_POLICY_TTL_SECS,
                hex::encode(root_secret),
                hex::encode(snap_secret),
                ca.cert_pem(),
                ca.key_pem(),
                hex::encode(bootstrap_endpoint_id),
                now,
            ],
        )?;

        Ok(CreatedNetwork {
            network_id: net_id,
            network_uuid_hex: uuid_hex,
            cidr: parsed_cidr.trunc().to_string(),
            inner_mtu: mtu,
            ca_cert_pem: ca.cert_pem().to_string(),
        })
    }

    /// Issue a short-lived single-use challenge for join proof-of-possession.
    pub fn issue_challenge(&self, network_uuid_hex: &str) -> Result<String, ControlError> {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        let challenge_hex = hex::encode(bytes);
        let expires_at = Utc::now().timestamp() + 120;
        let conn = self.conn.lock().unwrap();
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
        let tx = conn.transaction()?;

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

    /// Approve a pending member in a single SQLite transaction:
    /// allocates a unique virtual IP (skipping .0, .1, .255 and cooldown IPs),
    /// updates member record, and increments policy revision.
    pub fn approve_member(
        &self,
        network_uuid_hex: &str,
        node_id: &NodeId,
        roles: Vec<MemberRole>,
        fixed_ip: Option<Ipv4Addr>,
    ) -> Result<(Ipv4Addr, u64), ControlError> {
        let now = Utc::now().timestamp();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        let (cidr_str, current_rev): (String, i64) = tx
            .query_row(
                "SELECT cidr, revision FROM networks WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;

        let (pubkey_hex, nickname): (String, Option<String>) = tx
            .query_row(
                "SELECT ed25519_pubkey_hex, nickname FROM join_requests WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, node_id.to_hex()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::MemberNotFound(node_id.to_hex()))?;

        // Check if member already has an existing lease to reuse
        let existing_ip: Option<String> = tx
            .query_row(
                "SELECT virtual_ip FROM members WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, node_id.to_hex()],
                |r| r.get(0),
            )
            .optional()?;

        let assigned_ip = if let Some(ip_str) = existing_ip {
            ip_str
                .parse::<Ipv4Addr>()
                .map_err(|e| ControlError::BadRequest(e.to_string()))?
        } else {
            let net: Ipv4Net = cidr_str.parse().unwrap();
            let used_ips: std::collections::HashSet<Ipv4Addr> = {
                let mut stmt = tx.prepare(
                    "SELECT virtual_ip FROM members WHERE network_uuid = ?1 AND (status = 'active' OR cooldown_until > ?2)",
                )?;
                let rows =
                    stmt.query_map(params![network_uuid_hex, now], |r| r.get::<_, String>(0))?;
                let mut set = std::collections::HashSet::new();
                for r in rows {
                    if let Ok(ip) = r?.parse::<Ipv4Addr>() {
                        set.insert(ip);
                    }
                }
                set
            };

            if let Some(req_ip) = fixed_ip {
                if !net.contains(&req_ip) || req_ip == net.network() || req_ip == net.broadcast() {
                    return Err(ControlError::BadRequest(format!(
                        "fixed IP {req_ip} outside usable pool of {net}"
                    )));
                }
                if used_ips.contains(&req_ip) {
                    return Err(ControlError::Conflict(format!(
                        "IP {req_ip} is already allocated or in revocation cooldown"
                    )));
                }
                req_ip
            } else {
                // Allocate from .2 .. broadcast-1 (skipping .0 network, .1 reserved, .255 broadcast)
                let start = u32::from(net.network()) + 2;
                let end = u32::from(net.broadcast());
                let mut found = None;
                for addr_u32 in start..end {
                    let cand = Ipv4Addr::from(addr_u32);
                    if !used_ips.contains(&cand) {
                        found = Some(cand);
                        break;
                    }
                }
                found.ok_or_else(|| ControlError::IpPoolExhausted(network_uuid_hex.to_string()))?
            }
        };

        let roles_json =
            serde_json::to_string(&roles).map_err(|e| ControlError::BadRequest(e.to_string()))?;

        tx.execute(
            "INSERT INTO members (network_uuid, node_id, ed25519_pubkey_hex, virtual_ip, roles_json, nickname, status, revoked_at, cooldown_until)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', NULL, NULL)
             ON CONFLICT(network_uuid, node_id) DO UPDATE SET
                roles_json = excluded.roles_json,
                status = 'active',
                revoked_at = NULL,
                cooldown_until = NULL",
            params![
                network_uuid_hex,
                node_id.to_hex(),
                pubkey_hex,
                assigned_ip.to_string(),
                roles_json,
                nickname
            ],
        )?;

        tx.execute(
            "UPDATE join_requests SET status = 'approved' WHERE network_uuid = ?1 AND node_id = ?2",
            params![network_uuid_hex, node_id.to_hex()],
        )?;

        let new_rev = (current_rev as u64) + 1;
        tx.execute(
            "UPDATE networks SET revision = ?1 WHERE network_uuid = ?2",
            params![new_rev as i64, network_uuid_hex],
        )?;

        tx.commit()?;
        Ok((assigned_ip, new_rev))
    }

    /// Revoke a member: marks status='revoked', sets IP cooldown window, removes its routes,
    /// and increments policy revision.
    pub fn revoke_member(
        &self,
        network_uuid_hex: &str,
        node_id: &NodeId,
    ) -> Result<u64, ControlError> {
        let now = Utc::now().timestamp();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        let (policy_ttl, current_rev): (i64, i64) = tx
            .query_row(
                "SELECT policy_ttl_secs, revision FROM networks WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;

        let cooldown_until = now + policy_ttl.max(DEFAULT_REVOCATION_COOLDOWN_SECS);
        let updated = tx.execute(
            "UPDATE members SET status = 'revoked', revoked_at = ?1, cooldown_until = ?2
             WHERE network_uuid = ?3 AND node_id = ?4",
            params![now, cooldown_until, network_uuid_hex, node_id.to_hex()],
        )?;
        if updated == 0 {
            return Err(ControlError::MemberNotFound(node_id.to_hex()));
        }

        tx.execute(
            "DELETE FROM routes WHERE network_uuid = ?1 AND gateway_node_id = ?2",
            params![network_uuid_hex, node_id.to_hex()],
        )?;
        tx.execute(
            "DELETE FROM candidates WHERE network_uuid = ?1 AND node_id = ?2",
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
    ) -> Result<u64, ControlError> {
        if roles.is_none() && nickname.is_none() {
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
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let node = node_id.to_hex();
        if tx.execute(
            "UPDATE members
             SET nickname = CASE WHEN ?3 THEN ?4 ELSE nickname END,
                 roles_json = COALESCE(?5, roles_json)
             WHERE network_uuid = ?1 AND node_id = ?2 AND status = 'active'",
            params![uuid, node, update_nick, nick_val, roles],
        )? == 0
        {
            return Err(ControlError::MemberNotFound(node));
        }
        if update_nick {
            tx.execute(
                "UPDATE join_requests SET nickname = ?3 WHERE network_uuid = ?1 AND node_id = ?2",
                params![uuid, node, nick_val],
            )?;
        }
        Self::commit_revision(tx, uuid)
    }

    fn remove_route(
        tx: &rusqlite::Transaction<'_>,
        uuid: &str,
        cidr: &str,
    ) -> Result<(), ControlError> {
        let net: Ipv4Net = cidr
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
        let tx = conn.transaction()?;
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
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let net: Ipv4Net = cidr
            .parse()
            .map_err(|e| ControlError::BadRequest(format!("invalid CIDR: {e}")))?;
        if net.prefix_len() == 0 {
            return Err(ControlError::BadRequest(
                "0.0.0.0/0 is forbidden in v0.1".into(),
            ));
        }
        let overlay_cidr_str: String = tx
            .query_row(
                "SELECT cidr FROM networks WHERE network_uuid = ?1",
                [network_uuid_hex],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;
        let overlay_net: Ipv4Net = overlay_cidr_str
            .parse()
            .map_err(|e| ControlError::BadRequest(format!("invalid overlay: {e}")))?;
        if overlay_net.contains(&net.network()) || net.contains(&overlay_net.network()) {
            return Err(ControlError::Conflict(
                "subnet route overlaps overlay CIDR".into(),
            ));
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
                let other: Ipv4Net = row?
                    .parse()
                    .map_err(|e| ControlError::BadRequest(format!("invalid stored route: {e}")))?;
                if other.contains(&net.network()) || net.contains(&other.network()) {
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
                net.trunc().to_string(),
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
        let conn = self.conn.lock().unwrap();

        let (cidr, inner_mtu, policy_ttl, revision, root_key_hex, snap_key_hex): (
            String,
            i64,
            i64,
            i64,
            String,
            String,
        ) = conn
            .query_row(
                "SELECT cidr, inner_mtu, policy_ttl_secs, revision, root_key_hex, snapshot_key_hex
                 FROM networks WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| ControlError::NetworkNotFound(network_uuid_hex.to_string()))?;

        let uuid_bytes: [u8; 16] = hex::decode(network_uuid_hex)
            .map_err(|e| ControlError::BadRequest(e.to_string()))?
            .try_into()
            .map_err(|_| ControlError::BadRequest("invalid network uuid".into()))?;
        let root_secret: [u8; 32] = hex::decode(root_key_hex).unwrap().try_into().unwrap();
        let snap_secret: [u8; 32] = hex::decode(snap_key_hex).unwrap().try_into().unwrap();
        let root_key = SigningKey::from_bytes(&root_secret);
        let snap_key = SigningKey::from_bytes(&snap_secret);
        let root_fp = RootKeyFingerprint::from_verifying_key(&root_key.verifying_key());

        let mut members = Vec::new();
        {
            let mut stmt = conn.prepare(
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
                let pk: [u8; 32] = hex::decode(pk_s).unwrap().try_into().unwrap();
                let virtual_ip: Ipv4Addr = ip_s.parse().unwrap();
                let roles: Vec<MemberRole> = serde_json::from_str(&roles_s).unwrap_or_default();
                members.push(MemberRecord {
                    node_id,
                    ed25519_pubkey: pk,
                    virtual_ip,
                    roles,
                    nickname: nick,
                });
            }
        }

        let mut routes = Vec::new();
        {
            let mut stmt = conn.prepare(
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

        let mut relays: Vec<RelayRecord> = Vec::new();
        for m in &members {
            if m.roles.contains(&MemberRole::Relay) {
                let cands_json: Option<String> = conn
                    .query_row(
                        "SELECT candidates_json FROM candidates WHERE network_uuid = ?1 AND node_id = ?2 AND expires_at >= ?3",
                        params![network_uuid_hex, m.node_id.to_hex(), now],
                        |r| r.get(0),
                    )
                    .optional()?;
                let data_addrs: Vec<SocketAddr> = cands_json
                    .and_then(|j| serde_json::from_str::<Vec<EndpointCandidate>>(&j).ok())
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|c| c.transport == mesh_protocol::CandidateTransport::RelayTcp)
                    .map(|c| c.addr)
                    .collect();
                if !data_addrs.is_empty() {
                    relays.push(RelayRecord {
                        node_id: m.node_id,
                        control_addrs: data_addrs.clone(),
                        data_addrs,
                    });
                }
            }
        }
        let relays_json = serde_json::to_string(&relays)
            .map_err(|e| ControlError::BadRequest(e.to_string()))?;

        let mut revision = revision;
        let cached: Option<(i64, i64, String, String)> = conn
            .query_row(
                "SELECT revision, expires_at, relays_json, signed_snapshot_json
                 FROM snapshot_cache WHERE network_uuid = ?1",
                params![network_uuid_hex],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        if let Some((cached_rev, cached_exp, cached_relays_json, cached_signed_json)) = cached {
            if cached_rev == revision {
                let refresh_margin = (policy_ttl / 2).max(60);
                if now < cached_exp - refresh_margin && cached_relays_json == relays_json {
                    if let Ok(signed) = serde_json::from_str::<SignedSnapshot>(&cached_signed_json)
                    {
                        return Ok(signed);
                    }
                }
                // Snapshot for this revision is nearing expiry or its dynamic relay set changed:
                // strictly bump revision so peers never see conflicting bytes for the same revision.
                revision += 1;
                conn.execute(
                    "UPDATE networks SET revision = ?2 WHERE network_uuid = ?1",
                    params![network_uuid_hex, revision],
                )?;
            }
        }

        let snapshot = NetworkSnapshot {
            version: 1,
            network_uuid: uuid_bytes,
            root_fingerprint: root_fp,
            revision: revision as u64,
            issued_at: now,
            expires_at: now + policy_ttl,
            inner_mtu: inner_mtu as u16,
            network_cidr: cidr,
            members,
            routes,
            relays,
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
        if let Ok(signed_json) = serde_json::to_string(&signed) {
            let _ = conn.execute(
                "INSERT OR REPLACE INTO snapshot_cache
                 (network_uuid, revision, issued_at, expires_at, relays_json, signed_snapshot_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    network_uuid_hex,
                    revision,
                    now,
                    now + policy_ttl,
                    relays_json,
                    signed_json
                ],
            );
        }
        Ok(signed)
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

    /// Issue a short-lived single-use peer-bound `SignedRelayTicket` for two active members
    /// via an authorized relay node in the same network.
    pub fn issue_relay_ticket(
        &self,
        network_uuid_hex: &str,
        initiator_node_id: &NodeId,
        relay_node_id: &NodeId,
        responder_node_id: &NodeId,
        timestamp: i64,
        signature: [u8; 64],
    ) -> Result<SignedRelayTicket, ControlError> {
        let now = Utc::now().timestamp();
        if (now - timestamp).abs() > 120 {
            return Err(ControlError::Unauthorized(
                "relay ticket request expired".into(),
            ));
        }
        let conn = self.conn.lock().unwrap();

        // Check initiator active + verify signature
        let (init_pk_hex, init_status): (String, String) = conn
            .query_row(
                "SELECT ed25519_pubkey_hex, status FROM members WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, initiator_node_id.to_hex()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ControlError::Unauthorized("initiator not a member".into()))?;
        if init_status != "active" {
            return Err(ControlError::Unauthorized("initiator revoked".into()));
        }
        let init_pk: [u8; 32] = hex::decode(init_pk_hex).unwrap().try_into().unwrap();
        let req_payload = format!(
            "{network_uuid_hex}:{}:{}:{timestamp}",
            relay_node_id.to_hex(),
            responder_node_id.to_hex()
        );
        verify_with_domain(
            &init_pk,
            b"mesh-relay-ticket-req-v1",
            req_payload.as_bytes(),
            &signature,
        )?;

        // Check responder active
        let resp_status: Option<String> = conn
            .query_row(
                "SELECT status FROM members WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, responder_node_id.to_hex()],
                |r| r.get(0),
            )
            .optional()?;
        if resp_status.as_deref() != Some("active") {
            return Err(ControlError::Unauthorized("responder is not active".into()));
        }

        // Check relay active and holds MemberRole::Relay
        let relay_row: Option<(String, String)> = conn
            .query_row(
                "SELECT roles_json, status FROM members WHERE network_uuid = ?1 AND node_id = ?2",
                params![network_uuid_hex, relay_node_id.to_hex()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (roles_json, relay_status) = relay_row
            .ok_or_else(|| ControlError::Unauthorized("relay node is not a member".into()))?;
        let roles: Vec<MemberRole> = serde_json::from_str(&roles_json).unwrap_or_default();
        if relay_status != "active" || !roles.contains(&MemberRole::Relay) {
            return Err(ControlError::Unauthorized(
                "target node is not an authorized active relay".into(),
            ));
        }

        let snap_key_hex: String = conn.query_row(
            "SELECT snapshot_key_hex FROM networks WHERE network_uuid = ?1",
            params![network_uuid_hex],
            |r| r.get(0),
        )?;
        let snap_secret: [u8; 32] = hex::decode(snap_key_hex).unwrap().try_into().unwrap();
        let snap_key = SigningKey::from_bytes(&snap_secret);
        let uuid_bytes: [u8; 16] = hex::decode(network_uuid_hex).unwrap().try_into().unwrap();
        let mut ticket_id = [0u8; 16];
        rand::rng().fill_bytes(&mut ticket_id);

        let ticket = RelayTicket {
            version: 1,
            network_uuid: uuid_bytes,
            ticket_id,
            relay_node_id: *relay_node_id,
            initiator_node_id: *initiator_node_id,
            responder_node_id: *responder_node_id,
            issued_at: now - 5,
            expires_at: now + 60,
        };
        let signed_ticket = SignedRelayTicket::sign(&ticket, &snap_key)?;

        // If the relay has published a RelayTcp candidate address, enqueue an offer for the responder
        let relay_addr_opt: Option<SocketAddr> = conn
            .query_row(
                "SELECT candidates_json FROM candidates WHERE network_uuid = ?1 AND node_id = ?2 AND expires_at >= ?3",
                params![network_uuid_hex, relay_node_id.to_hex(), now],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|j| serde_json::from_str::<Vec<EndpointCandidate>>(&j).ok())
            .and_then(|cands| {
                cands
                    .into_iter()
                    .find(|c| c.transport == mesh_protocol::CandidateTransport::RelayTcp)
                    .map(|c| c.addr)
            });

        if let Some(relay_addr) = relay_addr_opt {
            let mut offers = self.relay_offers.lock().unwrap();
            offers.retain(|o| o.expires_at >= now);
            offers.push(PendingRelayOffer {
                network_uuid_hex: network_uuid_hex.to_string(),
                initiator_node_id: *initiator_node_id,
                responder_node_id: *responder_node_id,
                relay_node_id: *relay_node_id,
                relay_addr,
                ticket: signed_ticket.clone(),
                expires_at: now + 30,
            });
        }

        Ok(signed_ticket)
    }

    /// Drain all non-expired pending relay offers addressed to `responder_node_id`.
    pub fn take_relay_offers(
        &self,
        network_uuid_hex: &str,
        responder_node_id: &NodeId,
    ) -> Vec<PendingRelayOffer> {
        let now = Utc::now().timestamp();
        let mut offers = self.relay_offers.lock().unwrap();
        offers.retain(|o| o.expires_at >= now);
        let mut matched = Vec::new();
        let mut remaining = Vec::with_capacity(offers.len());
        for o in offers.drain(..) {
            if o.network_uuid_hex == network_uuid_hex && o.responder_node_id == *responder_node_id {
                matched.push(o);
            } else {
                remaining.push(o);
            }
        }
        *offers = remaining;
        matched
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
        let snap_secret: [u8; 32] = hex::decode(snap_key_hex).unwrap().try_into().unwrap();
        let snap_key = SigningKey::from_bytes(&snap_secret);
        let ca = NetworkCa::from_pem(&ca_cert_pem, &ca_key_pem)?;
        let bundle = ca.issue_cert_for_key(&snap_key, &["control.mesh.local", "localhost"])?;
        let spki = cert_spki_sha256(bundle.leaf_cert_der.as_ref())?;
        let srv_cfg = build_control_server_config(bundle.leaf_cert_der, bundle.leaf_key_der)?;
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
        let uuid_bytes: [u8; 16] = hex::decode(network_uuid_hex).unwrap().try_into().unwrap();
        let root_secret: [u8; 32] = hex::decode(root_key_hex).unwrap().try_into().unwrap();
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

    pub fn set_control_url(&self, uuid: &str, url: &str) -> Result<(), ControlError> {
        self.conn.lock().unwrap().execute(
            "INSERT OR REPLACE INTO control_advertisements (network_uuid, url) VALUES (?1, ?2)",
            params![uuid, url],
        )?;
        Ok(())
    }

    pub fn control_url(&self, uuid: &str) -> Result<Option<String>, ControlError> {
        Ok(self.conn.lock().unwrap().query_row(
            "SELECT url FROM control_advertisements WHERE network_uuid = ?1",
            params![uuid], |row| row.get(0),
        ).optional()?)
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
        let snap_secret: [u8; 32] = hex::decode(snap_key_hex).unwrap().try_into().unwrap();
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
            "SELECT network_uuid, cidr, inner_mtu, revision, created_at, root_key_hex, bootstrap_endpoint_hex,
                (SELECT COUNT(*) FROM members WHERE network_uuid = n.network_uuid AND status = 'active'),
                (SELECT COUNT(*) FROM join_requests WHERE network_uuid = n.network_uuid AND status = 'pending')
             FROM networks n ORDER BY created_at, rowid")?;
        let mut rows = stmt.query([])?;
        let mut networks = Vec::new();
        while let Some(row) = rows.next()? {
            let network_uuid: String = row.get(0)?;
            let id = Self::network_id(&network_uuid, row.get(5)?, row.get(6)?)?;
            networks.push(NetworkSummary {
                network_uuid,
                network_id: id.encode(),
                cidr: row.get(1)?,
                inner_mtu: row.get(2)?,
                revision: row.get(3)?,
                created_at: row.get(4)?,
                active_members: row.get(7)?,
                pending_members: row.get(8)?,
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

use crate::{ControlError as Error, ControlStore};
use chrono::Utc;
use mesh_protocol::{cbor::*, *};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
};
type Result<T> = std::result::Result<T, Error>;
pub(crate) const SCHEMA:&str="
CREATE TABLE IF NOT EXISTS releases(seq INTEGER PRIMARY KEY AUTOINCREMENT,net TEXT,version TEXT,manifest BLOB,UNIQUE(net,version));
CREATE TABLE IF NOT EXISTS release_artifacts(net TEXT,version TEXT,target TEXT,filename TEXT,size INTEGER,PRIMARY KEY(net,version,target));
CREATE TABLE IF NOT EXISTS node_upgrade_status(net TEXT,node TEXT,body TEXT,stamp INTEGER,PRIMARY KEY(net,node));
CREATE TABLE IF NOT EXISTS upgrade_jobs(id INTEGER PRIMARY KEY,net TEXT,version TEXT,status TEXT,batch_size INTEGER,drain INTEGER,rollback INTEGER,started INTEGER);
CREATE TABLE IF NOT EXISTS upgrade_job_targets(job INTEGER,node TEXT,batch INTEGER,phase TEXT,previous TEXT,issued INTEGER,manifest BLOB,PRIMARY KEY(job,node));
CREATE TABLE IF NOT EXISTS upgrade_policy(net TEXT PRIMARY KEY,body TEXT);";
fn bad(e: impl std::fmt::Display) -> Error {
    Error::BadRequest(e.to_string())
}
fn now() -> i64 {
    Utc::now().timestamp()
}
fn valid(s: &str) -> Result<()> {
    if s.len() > 128
        || !s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        || s.ends_with('.')
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))
    {
        return Err(bad("invalid release path component"));
    }
    Ok(())
}
fn directory(c: &Connection, n: &str, v: &str, t: &str, create: bool) -> Result<PathBuf> {
    valid(n)?;
    valid(v)?;
    valid(t)?;
    let mut p = PathBuf::from(
        c.path()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| bad("file database required"))?,
    );
    p.pop();
    for part in ["releases", n, v, t] {
        p.push(part);
        if create && !p.try_exists().map_err(bad)? {
            fs::create_dir(&p).map_err(bad)?
        }
        if !fs::symlink_metadata(&p).map_err(bad)?.is_dir() {
            return Err(bad("unsafe directory"));
        }
    }
    Ok(p)
}
fn root(c: &Connection, n: &str) -> Result<DeviceIdentity> {
    let key: String = c.query_row(
        "SELECT root_key_hex FROM networks WHERE network_uuid=?",
        [n],
        |r| r.get(0),
    )?;
    Ok(DeviceIdentity::from_secret_bytes(
        hex::decode(key)
            .map_err(bad)?
            .try_into()
            .map_err(|_| bad("root key"))?,
    ))
}
fn active_key(c: &Connection, n: &str, node: &str) -> Result<[u8; 32]> {
    let pk: String = c
        .query_row(
            "SELECT ed25519_pubkey_hex FROM members
         WHERE network_uuid=? AND node_id=? AND status='active'",
            params![n, node],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| Error::Unauthorized("inactive node".into()))?;
    hex::decode(pk)
        .map_err(bad)?
        .try_into()
        .map_err(|_| bad("key"))
}
fn signed(c: &Connection, n: &str, v: &str) -> Result<SignedReleaseManifest> {
    let bytes: Vec<u8> = c.query_row(
        "SELECT manifest FROM releases WHERE net=? AND version=?",
        params![n, v],
        |r| r.get(0),
    )?;
    Ok(from_cbor(&bytes)?)
}
fn json_rows<T: DeserializeOwned>(c: &Connection, sql: &str, n: &str) -> Result<Vec<T>> {
    c.prepare(sql)?
        .query_map([n], |r| r.get::<_, String>(0))?
        .map(|s| serde_json::from_str(&s?).map_err(bad))
        .collect()
}
#[derive(Serialize, Debug)]
pub struct Overview {
    pub releases: Vec<ReleaseManifest>,
    pub nodes: Vec<NodeUpgradeStatus>,
    pub jobs: Vec<Job>,
    pub policy: UpgradePolicy,
}
#[derive(Serialize, Debug)]
pub struct Job {
    pub id: i64,
    pub version: String,
    pub status: String,
    pub batch_size: u32,
    pub drain_wait_secs: u32,
    pub rollback: bool,
    pub targets: Vec<Target>,
}
#[derive(Serialize, Debug)]
pub struct Target {
    pub node: String,
    pub batch: u32,
    pub phase: String,
    pub previous: String,
    pub issued: Option<i64>,
}
fn jobs(c: &Connection, n: &str, running_only: bool) -> Result<Vec<Job>> {
    let mut js = c
        .prepare(
            "
            SELECT id,version,status,batch_size,drain,rollback
            FROM upgrade_jobs
            WHERE net=? AND (NOT ? OR status='Running')
            ORDER BY id DESC",
        )?
        .query_map(params![n, running_only], |r| {
            Ok(Job {
                id: r.get(0)?,
                version: r.get(1)?,
                status: r.get(2)?,
                batch_size: r.get(3)?,
                drain_wait_secs: r.get(4)?,
                rollback: r.get(5)?,
                targets: vec![],
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for j in &mut js {
        j.targets = c
            .prepare(
                "
            SELECT node,batch,phase,previous,issued
            FROM upgrade_job_targets
            WHERE job=?
            ORDER BY batch,node",
            )?
            .query_map([j.id], |r| {
                Ok(Target {
                    node: r.get(0)?,
                    batch: r.get(1)?,
                    phase: r.get(2)?,
                    previous: r.get(3)?,
                    issued: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?
    }
    Ok(js)
}
fn nodes(c: &Connection, n: &str) -> Result<Vec<NodeUpgradeStatus>> {
    json_rows(
        c,
        "SELECT body FROM node_upgrade_status JOIN members ON network_uuid=net AND node_id=node WHERE net=? AND status='active'",
        n,
    )
}
fn immediate(c: &mut Connection) -> Result<rusqlite::Transaction<'_>> {
    Ok(c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?)
}
impl ControlStore {
    pub fn publish_release(
        &self,
        n: &str,
        v: &str,
        commit: &str,
        notes: &str,
        files: Vec<(String, String, Vec<u8>)>,
    ) -> Result<ReleaseManifest> {
        valid(v)?;
        if files.is_empty() || files.len() > 32 || notes.len() > 16384 || commit.len() > 100 {
            return Err(bad("invalid release"));
        }
        let mut artifacts = vec![];
        for (t, f, b) in &files {
            valid(t)?;
            valid(f)?;
            if b.is_empty()
                || artifacts
                    .iter()
                    .any(|a: &ReleaseArtifactMeta| a.target == *t)
            {
                return Err(bad("empty or duplicate artifact"));
            }
            artifacts.push(ReleaseArtifactMeta {
                target: t.clone(),
                filename: f.clone(),
                size: b.len() as u64,
                sha256: Sha256::digest(b).into(),
            })
        }
        let mut guard = self.conn.lock().unwrap();
        let c = immediate(&mut guard)?;
        let key = root(&c, n)?;
        let prior = c
            .query_row(
                "SELECT manifest FROM releases WHERE net=? AND version=?",
                params![n, v],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        let mut m = if let Some(bytes) = prior {
            let mut m =
                from_cbor::<SignedReleaseManifest>(&bytes)?.verify(&key.verifying_key(), 0)?;
            if m.artifacts.len() + artifacts.len() > 32
                || artifacts
                    .iter()
                    .any(|a| m.artifacts.iter().any(|b| a.target == b.target))
            {
                return Err(bad("duplicate target or too many artifacts"));
            }
            m.artifacts.extend(artifacts);
            m
        } else {
            ReleaseManifest {
                release_seq: 0,
                version: v.into(),
                git_commit: commit.into(),
                notes: notes.into(),
                published_at: now(),
                artifacts,
            }
        };
        m.published_at = now();
        m.release_seq = c.query_row(
            "INSERT INTO releases(net,version) VALUES(?,?)
             ON CONFLICT(net,version) DO UPDATE SET seq=excluded.seq RETURNING seq",
            params![n, v],
            |r| r.get(0),
        )?;
        let mut created = vec![];
        let result = (|| -> Result<()> {
            for (t, f, b) in files {
                let p = directory(&c, n, v, &t, true)?.join(&f);
                if p.try_exists().map_err(bad)? {
                    if !fs::symlink_metadata(&p).map_err(bad)?.is_file()
                        || fs::read(&p).map_err(bad)? != b
                    {
                        return Err(bad("artifact collision"));
                    }
                } else {
                    let mut out = fs::File::create_new(&p).map_err(bad)?;
                    created.push(p);
                    out.write_all(&b).map_err(bad)?;
                    out.sync_all().map_err(bad)?;
                }
                c.execute(
                    "INSERT INTO release_artifacts VALUES(?,?,?,?,?)",
                    params![n, v, t, f, b.len()],
                )?;
            }
            c.execute(
                "UPDATE releases SET manifest=? WHERE seq=?",
                params![
                    to_deterministic_cbor(&m.sign(key.signing_key())?)?,
                    m.release_seq
                ],
            )?;
            c.commit()?;
            Ok(())
        })();
        if result.is_err() {
            for p in created {
                let _ = fs::remove_file(p);
            }
        }
        result?;
        Ok(m)
    }
    pub fn fetch_release_chunk(
        &self,
        n: &str,
        v: &str,
        t: &str,
        offset: u64,
        len: u32,
    ) -> Result<(Vec<u8>, u64)> {
        if len == 0 || len > CHUNK_LIMIT {
            return Err(bad("invalid chunk length"));
        }
        let c = self.conn.lock().unwrap();
        let (f, size): (String, u64) = c.query_row(
            "SELECT filename,size FROM release_artifacts WHERE net=? AND version=? AND target=?",
            params![n, v, t],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if offset >= size {
            return Err(bad("offset outside artifact"));
        }
        valid(&f)?;
        let p = directory(&c, n, v, t, false)?.join(f);
        drop(c);
        let meta = fs::symlink_metadata(&p).map_err(bad)?;
        if !meta.is_file() || meta.len() != size {
            return Err(bad("invalid artifact"));
        }
        let mut file = fs::File::open(p).map_err(bad)?;
        file.seek(SeekFrom::Start(offset)).map_err(bad)?;
        let mut data = vec![0; (size - offset).min(len as u64) as usize];
        file.read_exact(&mut data).map_err(bad)?;
        Ok((data, size))
    }
    pub fn upgrade_overview(&self, n: &str) -> Result<Overview> {
        let c = self.conn.lock().unwrap();
        let key = root(&c, n)?.verifying_key();
        let releases = c
            .prepare("SELECT manifest FROM releases WHERE net=? ORDER BY seq DESC")?
            .query_map([n], |r| r.get::<_, Vec<u8>>(0))?
            .map(|b| Ok(from_cbor::<SignedReleaseManifest>(&b?)?.verify(&key, 0)?))
            .collect::<Result<_>>()?;
        Ok(Overview {
            releases,
            nodes: nodes(&c, n)?,
            jobs: jobs(&c, n, false)?,
            policy: json_rows(&c, "SELECT body FROM upgrade_policy WHERE net=?", n)?
                .pop()
                .unwrap_or_default(),
        })
    }
    pub fn upgrade_policy(&self, n: &str) -> Result<UpgradePolicy> {
        let c = self.conn.lock().unwrap();
        Ok(
            json_rows(&c, "SELECT body FROM upgrade_policy WHERE net=?", n)?
                .pop()
                .unwrap_or_default(),
        )
    }
    pub fn set_upgrade_policy(&self, n: &str, p: &UpgradePolicy) -> Result<()> {
        if p.interval_secs < 60
            || !(1..=100).contains(&p.batch_size)
            || p.drain_wait_secs > 600
            || p.enabled && !p.source.starts_with("https://")
        {
            return Err(bad("invalid policy"));
        }
        self.conn.lock().unwrap().execute(
            "INSERT OR REPLACE INTO upgrade_policy VALUES(?,?)",
            params![n, serde_json::to_string(p).map_err(bad)?],
        )?;
        Ok(())
    }
    pub fn rollout(&self, n: &str, v: &str, ids: &[String], batch: u32, drain: u32) -> Result<i64> {
        if !(1..=100).contains(&batch) || drain > 600 {
            return Err(bad("invalid rollout limits"));
        }
        let mut g = self.conn.lock().unwrap();
        let c = immediate(&mut g)?;
        let m = signed(&c, n, v)?.verify(&root(&c, n)?.verifying_key(), 0)?;
        let all = nodes(&c, n)?;
        let id = new_job(&c, n, v, batch, drain, false)?;
        let mut count = 0;
        for s in &all {
            let node = s.node_id.to_hex();
            if !ids.is_empty() && !ids.contains(&node)
                || !s.self_update_supported
                || !m.artifacts.iter().any(|a| a.target == s.target)
                || s.version == v
            {
                continue;
            }
            let role = if s.controller {
                3
            } else if s.relay || all.iter().any(|a| a.exit_node == Some(s.node_id)) {
                2
            } else {
                1
            };
            c.execute(
                "INSERT INTO upgrade_job_targets VALUES(?,?,?,'Queued',?,NULL,NULL)",
                params![id, node, role, s.version],
            )?;
            count += 1
        }
        if count == 0 || !ids.is_empty() && count != ids.len() {
            return Err(bad("no eligible targets or unsupported selection"));
        }
        c.commit()?;
        Ok(id)
    }
    pub fn pause_upgrade(&self, n: &str, id: i64) -> Result<()> {
        if self.conn.lock().unwrap().execute(
            "UPDATE upgrade_jobs SET status='Paused' WHERE net=? AND id=? AND status='Running'",
            params![n, id],
        )? == 0
        {
            return Err(bad("job not running"));
        }
        Ok(())
    }
    pub fn resume_upgrade(&self, n: &str, id: i64) -> Result<()> {
        let mut g = self.conn.lock().unwrap();
        let c = immediate(&mut g)?;
        if c.execute(
            "UPDATE upgrade_jobs SET status='Running' WHERE net=?1 AND id=?2
          AND status IN ('Paused','PausedOnFailure')
          AND NOT EXISTS(SELECT 1 FROM upgrade_jobs WHERE net=?1 AND status='Running')",
            params![n, id],
        )? == 0
        {
            return Err(bad("job not paused or another rollout in progress"));
        }
        c.execute(
            "UPDATE upgrade_job_targets SET phase='Queued',issued=NULL
             WHERE job=? AND phase IN ('Failed','RolledBack')",
            [id],
        )?;
        c.commit()?;
        Ok(())
    }
    pub fn rollback_upgrade(&self, n: &str, id: i64) -> Result<i64> {
        let mut g = self.conn.lock().unwrap();
        let c = immediate(&mut g)?;
        let j = jobs(&c, n, false)?
            .into_iter()
            .find(|j| j.id == id && !j.rollback && j.status != "Reverted")
            .ok_or_else(|| bad("unknown job"))?;
        if j.targets.iter().any(|t| {
            t.issued.is_some() && !matches!(t.phase.as_str(), "Healthy" | "Failed" | "RolledBack")
        }) {
            return Err(bad("targets still switching"));
        }
        c.execute("UPDATE upgrade_jobs SET status='Reverted' WHERE id=?", [id])?;
        let next = new_job(&c, n, &j.version, j.batch_size, j.drain_wait_secs, true)?;
        let key = root(&c, n)?;
        let mut count = 0;
        for t in j.targets.iter().filter(|t| t.phase == "Healthy") {
            if c.query_row(
                "
            SELECT EXISTS(SELECT 1
            FROM upgrade_job_targets
            WHERE node=?
            AND job>?
            AND phase='Healthy'
            AND job IN (SELECT id
            FROM upgrade_jobs
            WHERE net=?))",
                params![t.node, id, n],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(bad("node has already installed a newer job"));
            }
            let mut m = signed(&c, n, &j.version)?.verify(&key.verifying_key(), 0)?;
            m.notes = format!("rollback:{}:{}", t.node, j.version);
            m.version = t.previous.clone();
            m.artifacts.clear();
            m.release_seq = c.query_row(
                "UPDATE sqlite_sequence SET seq=seq+1 WHERE name='releases' RETURNING seq",
                [],
                |r| r.get(0),
            )?;
            c.execute(
                "INSERT INTO upgrade_job_targets VALUES(?,?,?,'Queued',?,NULL,?)",
                params![
                    next,
                    t.node,
                    t.batch,
                    j.version,
                    to_deterministic_cbor(&m.sign(key.signing_key())?)?
                ],
            )?;
            count += 1
        }
        if count == 0 {
            return Err(bad("nothing to roll back"));
        }
        c.commit()?;
        Ok(next)
    }
    pub fn report_upgrade_status(
        &self,
        n: &str,
        mut s: NodeUpgradeStatus,
        signature: Vec<u8>,
    ) -> Result<()> {
        let mut g = self.conn.lock().unwrap();
        let c = immediate(&mut g)?;
        let node = s.node_id.to_hex();
        verify_with_domain(
            &active_key(&c, n, &node)?,
            b"mesh-upgrade-report-v1",
            &to_deterministic_cbor(&(n, &s))?,
            &signature[..].try_into().map_err(|_| bad("signature"))?,
        )?;
        if s.updated_at.abs_diff(Utc::now().timestamp_millis()) > 120000 || s.detail.len() > 2048 {
            return Err(bad("stale or oversized report"));
        }
        let stamp = s.updated_at;
        s.updated_at = now();
        if c.execute(
            "
            INSERT INTO node_upgrade_status VALUES(?,?,?,?)
            ON CONFLICT(net,node)
            DO UPDATE
            SET body=excluded.body,stamp=excluded.stamp
            WHERE stamp<excluded.stamp",
            params![n, node, serde_json::to_string(&s).map_err(bad)?, stamp],
        )? == 0
        {
            return Ok(());
        }
        if let Some(id) = s.active_job_id {
            let failed = matches!(s.phase, UpgradePhase::Failed | UpgradePhase::RolledBack);
            let phase = if s.phase == UpgradePhase::Idle {
                "Healthy".to_owned()
            } else {
                format!("{:?}", s.phase)
            };
            let changed = c.execute(
                "
            UPDATE upgrade_job_targets
            SET phase=?
            WHERE job=?
            AND node=?
            AND issued IS NOT NULL
            AND phase NOT IN ('Healthy','Failed','RolledBack')
            AND job IN (SELECT id
            FROM upgrade_jobs
            WHERE net=?
            AND (? OR rollback OR version=?))",
                params![phase, id, node, n, s.phase != UpgradePhase::Idle, s.version],
            )?;
            if changed > 0 {
                if failed {
                    c.execute(
                        "UPDATE upgrade_jobs SET status='PausedOnFailure' WHERE id=?",
                        [id],
                    )?;
                } else {
                    c.execute(
                        "
            UPDATE upgrade_jobs
            SET status='Completed'
            WHERE id=?
            AND NOT EXISTS(SELECT 1
            FROM upgrade_job_targets
            WHERE job=?
            AND phase!='Healthy')",
                        params![id, id],
                    )?;
                }
            }
        }
        c.commit()?;
        Ok(())
    }
    pub fn upgrade_directive(
        &self,
        n: &str,
        node: NodeId,
        current: &str,
        target: &str,
        timestamp: i64,
        signature: Vec<u8>,
    ) -> Result<Option<UpgradeDirective>> {
        if timestamp.abs_diff(now()) > 120 {
            return Err(Error::Unauthorized("stale directive request".into()));
        }
        let mut g = self.conn.lock().unwrap();
        let c = immediate(&mut g)?;
        verify_with_domain(
            &active_key(&c, n, &node.to_hex())?,
            b"mesh-upgrade-directive-v1",
            &to_deterministic_cbor(&(n, node, current, target, timestamp))?,
            &signature
                .as_slice()
                .try_into()
                .map_err(|_| Error::Unauthorized("invalid signature".into()))?,
        )
        .map_err(|_| Error::Unauthorized("invalid signature".into()))?;
        if target == "android-arm64-v8a" {
            let version: Option<String> = c
                .query_row(
                    "
            SELECT r.version
            FROM releases r
            JOIN release_artifacts a ON r.net=a.net
            AND r.version=a.version
            WHERE r.net=?
            AND target=?
            ORDER BY seq DESC LIMIT 1",
                    params![n, target],
                    |r| r.get(0),
                )
                .optional()?;
            return Ok(match version {
                Some(v) if newer_version(&v, current) => Some(UpgradeDirective {
                    job_id: 0,
                    manifest: signed(&c, n, &v)?,
                    drain_wait_secs: 0,
                    rollback: false,
                }),
                _ => None,
            });
        }
        if !c.query_row(
            "SELECT EXISTS(SELECT 1 FROM upgrade_jobs WHERE net=? AND status='Running')",
            [n],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(None);
        }
        let Some(j) = jobs(&c, n, true)?.into_iter().next() else {
            return Ok(None);
        };
        let Some(t) = j
            .targets
            .iter()
            .find(|t| t.node == node.to_hex() && t.phase != "Healthy")
        else {
            return Ok(None);
        };
        if !eligible(&j, t, now()) || current != t.previous {
            return Ok(None);
        }
        let registered: String = c.query_row(
            "SELECT body FROM node_upgrade_status WHERE net=? AND node=?",
            params![n, t.node],
            |r| r.get(0),
        )?;
        let status: NodeUpgradeStatus = serde_json::from_str(&registered).map_err(bad)?;
        if !status.self_update_supported || status.target != target {
            return Ok(None);
        }
        let manifest = if j.rollback {
            from_cbor(&c.query_row(
                "SELECT manifest FROM upgrade_job_targets WHERE job=? AND node=?",
                params![j.id, t.node],
                |r| r.get::<_, Vec<u8>>(0),
            )?)?
        } else {
            signed(&c, n, &j.version)?
        };
        c.execute("
            UPDATE upgrade_job_targets
            SET issued=COALESCE(issued,?),phase=CASE WHEN phase='Queued' THEN 'Issued' ELSE phase END
            WHERE job=?
            AND node=?",params![now(),j.id,t.node])?;
        c.commit()?;
        Ok(Some(UpgradeDirective {
            job_id: j.id,
            manifest,
            rollback: j.rollback,
            drain_wait_secs: if t.batch > 1 { j.drain_wait_secs } else { 0 },
        }))
    }
}
fn new_job(c: &Connection, n: &str, v: &str, b: u32, d: u32, r: bool) -> Result<i64> {
    if c.query_row(
        "SELECT EXISTS(SELECT 1 FROM upgrade_jobs WHERE net=? AND status='Running')",
        [n],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(bad("rollout in progress"));
    }
    c.execute("INSERT INTO upgrade_jobs(net,version,status,batch_size,drain,rollback,started) VALUES(?,?,'Running',?,?,?,?)",params![n,v,b,d,r,now()])?;
    Ok(c.last_insert_rowid())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn leaf_stagger_and_limit() {
        let mut job = Job {
            id: 1,
            version: "v2".into(),
            status: "Running".into(),
            batch_size: 2,
            drain_wait_secs: 6,
            rollback: false,
            targets: (0..3)
                .map(|i| Target {
                    node: i.to_string(),
                    batch: 1,
                    phase: "Queued".into(),
                    previous: "v1".into(),
                    issued: None,
                })
                .collect(),
        };
        job.targets[0].issued = Some(100);
        assert!(!eligible(&job, &job.targets[1], 104));
        assert!(eligible(&job, &job.targets[1], 105));
        job.targets[1].issued = Some(105);
        assert!(!eligible(&job, &job.targets[2], 111));
        job.targets[0].phase = "Healthy".into();
        assert!(eligible(&job, &job.targets[2], 111));
    }
    #[test]
    fn network_isolation_and_signed_append() {
        let dir = std::env::temp_dir().join(format!("mesh-net-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let store = ControlStore::open(dir.join("control.db")).unwrap();
        let [a, b] = [1, 2].map(|i| {
            store
                .create_network(&format!("10.{i}.0.0/24"), None, [i; 32])
                .unwrap()
                .network_uuid_hex
        });
        let v = "v0.2.0";
        let publish = |n: &str, t: &str, i| {
            store.publish_release(n, v, "a", "", vec![(t.into(), "mesh".into(), vec![i])])
        };
        publish(&a, "x86_64", 1).unwrap();
        let prior = publish(&b, "x86_64", 2).unwrap();
        let merged = publish(&a, "aarch64", 3).unwrap();
        assert!(merged.release_seq > prior.release_seq);
        assert!(publish(&a, "x86_64", 4).is_err());
        let verified = store.upgrade_overview(&a).unwrap().releases.remove(0);
        assert_eq!(verified.release_seq, merged.release_seq);
        assert_eq!(verified.artifacts.len(), 2);
        let base = dir.join("releases").join(&a).join(v);
        fs::write(base.join("blocked"), b"not a directory").unwrap();
        assert!(
            store
                .publish_release(
                    &a,
                    v,
                    "",
                    "",
                    vec![
                        ("windows".into(), "mesh".into(), vec![4]),
                        ("blocked".into(), "mesh".into(), vec![5]),
                    ]
                )
                .is_err()
        );
        assert!(!base.join("windows/mesh").exists());
        assert_eq!(store.upgrade_overview(&a).unwrap().releases[0], verified);
        for (n, t, i) in [(&a, "x86_64", 1), (&b, "x86_64", 2), (&a, "aarch64", 3)] {
            assert_eq!(store.fetch_release_chunk(n, v, t, 0, 1).unwrap().0, vec![i]);
        }
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn artifact_boundaries() {
        let dir = std::env::temp_dir().join(format!("mesh-release-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let store = ControlStore::open(dir.join("control.db")).unwrap();
        let n = store
            .create_network("10.1.0.0/24", None, [2; 32])
            .unwrap()
            .network_uuid_hex;
        for bad in [".", "..", "a/b", "../mesh", "a\\b", "/abs", "C:mesh"] {
            assert!(valid(bad).is_err())
        }
        store
            .publish_release(
                &n,
                "v1",
                "a",
                "",
                vec![("linux".into(), "mesh".into(), vec![1, 2, 3])],
            )
            .unwrap();
        assert_eq!(
            store
                .fetch_release_chunk(&n, "v1", "linux", 1, CHUNK_LIMIT)
                .unwrap(),
            (vec![2, 3], 3)
        );
        for (o, l) in [(0, 0), (3, 1), (u64::MAX, 1), (0, CHUNK_LIMIT + 1)] {
            assert!(store.fetch_release_chunk(&n, "v1", "linux", o, l).is_err())
        }
        drop(store);
        fs::remove_dir_all(dir).unwrap()
    }
    #[test]
    fn role_order_and_failure_circuit_breaker() {
        let dir = std::env::temp_dir().join(format!("mesh-job-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let store = ControlStore::open(dir.join("control.db")).unwrap();
        let n = store
            .create_network("10.1.0.0/24", None, [2; 32])
            .unwrap()
            .network_uuid_hex;
        store
            .publish_release(
                &n,
                "v2",
                "a",
                "",
                vec![("linux".into(), "mesh".into(), vec![1])],
            )
            .unwrap();
        let report = |i, phase, active_job_id: Option<i64>| {
            let id = DeviceIdentity::from_secret_bytes([i; 32]);
            if active_job_id.is_none() {
                store
                    .ensure_member_approved(&n, &id, None, vec![MemberRole::Member])
                    .unwrap();
            }
            let s = NodeUpgradeStatus {
                node_id: id.node_id(),
                version: if phase == UpgradePhase::Idle && active_job_id.is_some() {
                    "v2"
                } else {
                    "v1"
                }
                .into(),
                git_commit: String::new(),
                target: "linux".into(),
                self_update_supported: true,
                phase,
                active_job_id,
                detail: String::new(),
                updated_at: Utc::now().timestamp_millis()
                    + i64::from(active_job_id.is_some())
                    + i64::from(phase == UpgradePhase::RolledBack),
                controller: i == 3,
                relay: i == 2,
                exit_node: None,
            };
            let sig = sign_with_domain(
                id.signing_key(),
                b"mesh-upgrade-report-v1",
                &to_deterministic_cbor(&(&n, &s)).unwrap(),
            );
            store.report_upgrade_status(&n, s, sig.to_vec()).unwrap();
            id.node_id()
        };
        let [a, b, c] = [1, 2, 3].map(|i| report(i, UpgradePhase::Idle, None));
        let job = store.rollout(&n, "v2", &[], 2, 6).unwrap();
        let request = |node, i, time| {
            let key = DeviceIdentity::from_secret_bytes([i; 32]);
            let sig = sign_with_domain(
                key.signing_key(),
                b"mesh-upgrade-directive-v1",
                &to_deterministic_cbor(&(&n, node, "v1", "linux", time)).unwrap(),
            );
            store.upgrade_directive(&n, node, "v1", "linux", time, sig.to_vec())
        };
        assert!(request(a, 2, now()).is_err());
        assert!(request(a, 1, now() - 121).is_err());
        assert!(request(a, 1, now() + 130).is_err());
        assert!(
            store.upgrade_overview(&n).unwrap().jobs[0]
                .targets
                .iter()
                .all(|t| t.issued.is_none())
        );
        let poll = |id| {
            request(
                id,
                if id == a {
                    1
                } else if id == b {
                    2
                } else {
                    3
                },
                now(),
            )
            .unwrap()
        };
        assert!(poll(b).is_none() && poll(c).is_none());
        assert_eq!(poll(a).unwrap().drain_wait_secs, 0);
        report(1, UpgradePhase::Idle, Some(job));
        assert_eq!(poll(b).unwrap().drain_wait_secs, 6);
        report(2, UpgradePhase::Failed, Some(job));
        assert!(poll(c).is_none());
        assert_eq!(
            store.upgrade_overview(&n).unwrap().jobs[0].status,
            "PausedOnFailure"
        );
        store.resume_upgrade(&n, job).unwrap();
        let j = &store.upgrade_overview(&n).unwrap().jobs[0];
        assert_eq!(j.targets[0].phase, "Healthy");
        assert_eq!(j.targets[1].phase, "Queued");
        assert!(j.targets[1].issued.is_none());
        assert!(poll(b).is_some());
        report(2, UpgradePhase::RolledBack, Some(job));
        store.resume_upgrade(&n, job).unwrap();
        let retried = &store.upgrade_overview(&n).unwrap().jobs[0].targets[1];
        assert_eq!(retried.phase, "Queued");
        assert!(retried.issued.is_none());
        store.pause_upgrade(&n, job).unwrap();
        let other = store.rollout(&n, "v2", &[], 1, 0).unwrap();
        assert!(store.resume_upgrade(&n, job).is_err());
        store.pause_upgrade(&n, other).unwrap();
        store.resume_upgrade(&n, job).unwrap();
        drop(store);
        fs::remove_dir_all(dir).unwrap()
    }
}
fn newer_version(candidate: &str, current: &str) -> bool {
    let numbers = |v: &str| {
        v.trim_start_matches('v')
            .split('.')
            .map(str::parse::<u64>)
            .collect::<std::result::Result<Vec<_>, _>>()
    };
    match (numbers(candidate), numbers(current)) {
        (Ok(mut a), Ok(mut b)) => {
            let len = a.len().max(b.len());
            a.resize(len, 0);
            b.resize(len, 0);
            a > b
        }
        _ => candidate != current,
    }
}
fn eligible(j: &Job, t: &Target, time: i64) -> bool {
    if t.issued.is_some() {
        return true;
    }
    let pending = j
        .targets
        .iter()
        .filter(|x| x.phase != "Healthy")
        .collect::<Vec<_>>();
    if pending.first().is_none_or(|x| x.batch != t.batch) {
        return false;
    }
    if t.batch != 1 {
        return pending[0].node == t.node;
    }
    pending.iter().filter(|x| x.issued.is_some()).count() < j.batch_size as usize
        && !j
            .targets
            .iter()
            .any(|x| x.issued.is_some_and(|s| s + 5 > time))
}

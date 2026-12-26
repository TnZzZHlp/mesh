use super::*;
use mesh_protocol::UpgradePolicy;
#[cfg(test)]
mod tests;
type Reply = Result<Json<serde_json::Value>, ApiError>;
pub(super) fn routes(state: WebState) -> Router<WebState> {
    Router::new()
        .route("/api/upgrade/overview", get(overview))
        .route("/api/upgrade/releases", post(publish))
        .route("/api/upgrade/sync", post(sync))
        .route("/api/upgrade/rollout", post(rollout))
        .route("/api/upgrade/controller-self", post(controller))
        .route("/api/upgrade/jobs/{job_id}/resume", post(resume))
        .route("/api/upgrade/jobs/{job_id}/pause", post(pause))
        .route("/api/upgrade/jobs/{job_id}/rollback", post(rollback))
        .route("/api/upgrade/policy", post(policy))
        .route_layer(axum::middleware::from_fn_with_state(state, authenticate))
}
async fn authenticate(
    State(st): State<WebState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<Response, ApiError> {
    st.require_auth(req.headers())?;
    Ok(next.run(req).await)
}
fn open(st: WebState, q: NetworkQuery) -> Result<(ControlStore, String), ApiError> {
    let store = st.store()?;
    let n = q.resolve_strict(&store)?;
    Ok((store, n))
}
fn ok(id: i64) -> Reply {
    Ok(Json(serde_json::json!({"ok":true,"job_id":id})))
}
async fn overview(State(st): State<WebState>, Query(q): Query<NetworkQuery>) -> Reply {
    let (s, n) = open(st, q)?;
    let o = s.upgrade_overview(&n).map_err(map_control_error)?;
    let mut v = serde_json::to_value(&o).map_err(internal)?;
    for (i, node) in o.nodes.iter().enumerate() {
        v["nodes"][i]["node_id"] = node.node_id.to_hex().into()
    }
    Ok(Json(v))
}
#[derive(Deserialize)]
struct Publish {
    version: String,
    target: String,
    filename: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    git_commit: String,
    path: Option<PathBuf>,
}
/// Open `rel` strictly beneath `base` without pathname TOCTOU races.
/// On Unix, walks each validated normal path segment using `openat` + `O_NOFOLLOW` + `O_DIRECTORY`
/// on every directory component and `O_NOFOLLOW` on the final file so symlinks or concurrent renames
/// can never escape `base`.
fn open_contained_incoming_file(base: &std::path::Path, rel: &std::path::Path) -> Result<std::fs::File, ApiError> {
    use std::path::Component;
    let mut segments = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) if !seg.is_empty() => segments.push(seg.to_os_string()),
            _ => {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "expected relative path under incoming without '..' or root",
                ));
            }
        }
    }
    if segments.is_empty() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "expected artifact path under incoming",
        ));
    }

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let base_c = CString::new(base.as_os_str().as_bytes())
            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid incoming path"))?;
        let base_fd = unsafe {
            libc::open(
                base_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if base_fd < 0 {
            return Err(internal(std::io::Error::last_os_error()));
        }
        let mut dir_fd = unsafe { OwnedFd::from_raw_fd(base_fd) };
        let last_idx = segments.len() - 1;
        for (i, seg) in segments.iter().enumerate() {
            let seg_c = CString::new(seg.as_bytes())
                .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid artifact path segment"))?;
            let is_last = i == last_idx;
            let flags = if is_last {
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK
            } else {
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
            };
            let fd = unsafe {
                use std::os::fd::AsRawFd;
                libc::openat(dir_fd.as_raw_fd(), seg_c.as_ptr(), flags)
            };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                return match err.raw_os_error() {
                    Some(libc::ELOOP) | Some(libc::ENOTDIR) => Err(api_error(
                        StatusCode::BAD_REQUEST,
                        "expected regular file under incoming (symlinks disallowed)",
                    )),
                    Some(libc::ENOENT) => Err(api_error(
                        StatusCode::NOT_FOUND,
                        "artifact not found under incoming",
                    )),
                    _ => Err(internal(err)),
                };
            }
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            if is_last {
                let file = std::fs::File::from(owned);
                let meta = file.metadata().map_err(internal)?;
                if !meta.is_file() {
                    return Err(api_error(
                        StatusCode::BAD_REQUEST,
                        "expected regular file under incoming",
                    ));
                }
                return Ok(file);
            }
            dir_fd = owned;
        }
        unreachable!()
    }

    #[cfg(not(unix))]
    {
        let _ = (base, segments);
        Err(api_error(
            StatusCode::NOT_IMPLEMENTED,
            "local incoming path import is only supported on Unix; upload artifact body directly",
        ))
    }
}

async fn publish(
    State(st): State<WebState>,
    Query(q): Query<NetworkQuery>,
    Query(p): Query<Publish>,
    body: axum::body::Body,
) -> Reply {
    const MAX_ARTIFACT_BYTES: usize = 256 * 1024 * 1024;
    let base = st.db_path.with_file_name("incoming");
    let (s, n) = open(st, q)?;
    let data = if let Some(path) = p.path {
        use tokio::io::AsyncReadExt;
        let std_file = tokio::task::spawn_blocking(move || open_contained_incoming_file(&base, &path))
            .await
            .map_err(internal)??;
        let f = tokio::fs::File::from_std(std_file);
        let meta = f.metadata().await.map_err(internal)?;
        if !meta.is_file() {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "expected regular file under incoming",
            ));
        }
        if meta.len() > MAX_ARTIFACT_BYTES as u64 {
            return Err(api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "artifact exceeds maximum size limit",
            ));
        }
        let mut buf = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
        let mut limited = f.take((MAX_ARTIFACT_BYTES as u64) + 1);
        limited.read_to_end(&mut buf).await.map_err(internal)?;
        if buf.len() > MAX_ARTIFACT_BYTES {
            return Err(api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "artifact exceeds maximum size limit",
            ));
        }
        buf
    } else {
        use http_body_util::BodyExt;
        let limited = http_body_util::Limited::new(body, MAX_ARTIFACT_BYTES);
        let collected = limited.collect().await.map_err(|_| {
            api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "artifact exceeds maximum size limit",
            )
        })?;
        collected.to_bytes().to_vec()
    };
    let m = tokio::task::spawn_blocking(move || {
        s.publish_release(
            &n,
            &p.version,
            &p.git_commit,
            &p.notes,
            vec![(p.target, p.filename, data)],
        )
    })
    .await
    .map_err(internal)?
    .map_err(map_control_error)?;
    Ok(Json(serde_json::to_value(m).map_err(internal)?))
}
#[derive(Deserialize)]
struct Source {
    from: String,
}
async fn sync(
    State(st): State<WebState>,
    Query(q): Query<NetworkQuery>,
    Json(p): Json<Source>,
) -> Reply {
    let (s, n) = open(st, q)?;
    let version = crate::upgrade::admin::sync(&s, &n, &p.from)
        .await
        .map_err(internal)?;
    Ok(Json(serde_json::json!({"version":version})))
}
#[derive(Deserialize)]
struct Rollout {
    version: String,
    #[serde(default)]
    nodes: Vec<String>,
    batch_size: Option<u32>,
    drain_wait_secs: Option<u32>,
}
fn start(s: ControlStore, n: String, mut p: Rollout, controller: bool) -> Reply {
    let overview = s.upgrade_overview(&n).map_err(map_control_error)?;
    if controller {
        p.nodes = overview
            .nodes
            .iter()
            .filter(|x| x.controller)
            .map(|x| x.node_id.to_hex())
            .collect();
        if p.nodes.len() != 1 {
            return Err(api_error(StatusCode::CONFLICT, "expected one controller"));
        }
    }
    ok(s.rollout(
        &n,
        &p.version,
        &p.nodes,
        p.batch_size.unwrap_or(overview.policy.batch_size),
        p.drain_wait_secs.unwrap_or(overview.policy.drain_wait_secs),
    )
    .map_err(map_control_error)?)
}
async fn rollout(
    State(st): State<WebState>,
    Query(q): Query<NetworkQuery>,
    Json(p): Json<Rollout>,
) -> Reply {
    let (s, n) = open(st, q)?;
    start(s, n, p, false)
}
async fn controller(
    State(st): State<WebState>,
    Query(q): Query<NetworkQuery>,
    Json(p): Json<Rollout>,
) -> Reply {
    let (s, n) = open(st, q)?;
    start(s, n, p, true)
}
async fn pause(
    State(st): State<WebState>,
    Query(q): Query<NetworkQuery>,
    AxumPath(id): AxumPath<i64>,
) -> Reply {
    let (s, n) = open(st, q)?;
    s.pause_upgrade(&n, id).map_err(map_control_error)?;
    ok(id)
}
async fn resume(
    State(st): State<WebState>,
    Query(q): Query<NetworkQuery>,
    AxumPath(id): AxumPath<i64>,
) -> Reply {
    let (s, n) = open(st, q)?;
    s.resume_upgrade(&n, id).map_err(map_control_error)?;
    ok(id)
}
async fn rollback(
    State(st): State<WebState>,
    Query(q): Query<NetworkQuery>,
    AxumPath(id): AxumPath<i64>,
) -> Reply {
    let (s, n) = open(st, q)?;
    ok(s.rollback_upgrade(&n, id).map_err(map_control_error)?)
}
async fn policy(
    State(st): State<WebState>,
    Query(q): Query<NetworkQuery>,
    Json(p): Json<UpgradePolicy>,
) -> Reply {
    let (s, n) = open(st, q)?;
    s.set_upgrade_policy(&n, &p).map_err(map_control_error)?;
    ok(0)
}

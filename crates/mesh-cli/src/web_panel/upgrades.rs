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
async fn publish(
    State(st): State<WebState>,
    Query(q): Query<NetworkQuery>,
    Query(p): Query<Publish>,
    body: axum::body::Body,
) -> Reply {
    let base = st.db_path.with_file_name("incoming");
    let (s, n) = open(st, q)?;
    let data = if let Some(path) = p.path {
        let file = base.join(path).canonicalize().map_err(internal)?;
        if !file.starts_with(base.canonicalize().map_err(internal)?) || !file.is_file() {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "expected artifact under incoming",
            ));
        }
        tokio::fs::read(file).await.map_err(internal)?
    } else {
        axum::body::to_bytes(body, 256 * 1024 * 1024)
            .await
            .map_err(internal)?
            .to_vec()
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

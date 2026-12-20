use super::*;

pub(super) type ApiError = (StatusCode, Json<serde_json::Value>);
type Reply = Result<Json<serde_json::Value>, ApiError>;

pub(super) fn api_error(status: StatusCode, message: &str) -> ApiError {
    (status, Json(serde_json::json!({"error": message})))
}

pub(super) fn internal(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "panel operation failed");
    api_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
}

fn invalid(error: impl std::fmt::Display) -> ApiError {
    api_error(StatusCode::BAD_REQUEST, &error.to_string())
}

pub(super) fn map_control_error(error: mesh_control::ControlError) -> ApiError {
    if error.is_busy() {
        tracing::warn!(%error, "control database busy");
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Database is busy, please retry",
        );
    }
    match &error {
        mesh_control::ControlError::NetworkNotFound(_) => {
            api_error(StatusCode::NOT_FOUND, "Network not found")
        }
        mesh_control::ControlError::MemberNotFound(_) => {
            api_error(StatusCode::NOT_FOUND, "Member not found")
        }
        mesh_control::ControlError::BadRequest(msg) => api_error(StatusCode::BAD_REQUEST, msg),
        mesh_control::ControlError::Conflict(msg) => api_error(StatusCode::CONFLICT, msg),
        mesh_control::ControlError::IpPoolExhausted(msg) => {
            api_error(StatusCode::CONFLICT, &format!("IP pool exhausted: {msg}"))
        }
        _ => internal(error),
    }
}

#[derive(Deserialize, Default)]
pub(super) struct NetworkQuery {
    network: Option<String>,
}

impl NetworkQuery {
    pub(super) fn resolve(self, store: &ControlStore) -> Result<String, ApiError> {
        let ids = store.list_network_uuids().map_err(map_control_error)?;
        ids.into_iter()
            .find(|id| {
                self.network
                    .as_ref()
                    .is_none_or(|requested| requested == id)
            })
            .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "Network not found"))
    }

    pub(super) fn resolve_strict(self, store: &ControlStore) -> Result<String, ApiError> {
        let ids = store.list_network_uuids().map_err(map_control_error)?;
        match self.network {
            Some(requested) => ids
                .into_iter()
                .find(|id| id == &requested)
                .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "Network not found")),
            None => match ids.as_slice() {
                [] => Err(api_error(StatusCode::NOT_FOUND, "Network not found")),
                [only] => Ok(only.clone()),
                _ => Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "Multiple networks exist; specify ?network=<uuid>",
                )),
            },
        }
    }
}

fn invite_payload(store: &ControlStore, uuid: &str) -> Reply {
    let network = store.get_network_id(uuid).map_err(internal)?;
    let uri = mesh_node::join_uri(&network, None);
    let qr = qrcode::QrCode::new(&uri).map_err(internal)?;
    let modules: Vec<String> = qr
        .to_colors()
        .chunks(qr.width())
        .map(|row| {
            row.iter()
                .map(|color| {
                    if *color == qrcode::Color::Dark {
                        '1'
                    } else {
                        '0'
                    }
                })
                .collect()
        })
        .collect();
    Ok(Json(serde_json::json!({
        "network_id": network.encode(), "join_uri": uri, "modules": modules
    })))
}

pub(super) async fn onboarding(
    State(st): State<WebState>,
    Query(query): Query<NetworkQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    st.require_auth(&headers)?;
    let (store, uuid) = st.open_store(query)?;
    Ok((
        [("cache-control", "no-store")],
        invite_payload(&store, &uuid)?,
    )
        .into_response())
}

pub(super) async fn download_manifest(
    State(st): State<WebState>,
    Query(query): Query<NetworkQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    st.require_auth(&headers)?;
    let (store, uuid) = st.open_store(query)?;
    let signed = crate::onboarding::manifest(&store, &uuid, None)
        .map_err(internal)?
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "该网络尚未公布可用的控制器地址"))?;
    Ok((
        [
            ("cache-control", "no-store".to_owned()),
            (
                "content-disposition",
                format!("attachment; filename=mesh-{uuid}.json"),
            ),
        ],
        Json(signed),
    )
        .into_response())
}

fn removal_index<'a>(
    mut ids: impl ExactSizeIterator<Item = &'a str>,
    id: &str,
) -> Result<usize, ApiError> {
    let count = ids.len();
    let index = ids
        .position(|value| value == id)
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "Passkey not found"))?;
    if count <= 1 {
        return Err(invalid("Cannot remove the last Passkey"));
    }
    Ok(index)
}

pub(super) async fn delete_passkey(
    State(st): State<WebState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Reply {
    st.require_auth(&headers)?;
    let mut keys = st.passkeys.lock().unwrap();
    let index = removal_index(keys.credentials.iter().map(|key| key.id.as_str()), &id)?;
    let mut next = keys.clone();
    next.credentials.remove(index);
    next.save(&st.passkeys_path).map_err(internal)?;
    *keys = next;
    Ok(Json(serde_json::json!({"ok": true})))
}

pub(super) async fn list_networks(State(st): State<WebState>, headers: HeaderMap) -> Reply {
    st.require_auth(&headers)?;
    let networks = st.store()?.list_networks().map_err(internal)?;
    Ok(Json(serde_json::json!({"networks": networks})))
}

#[derive(Deserialize)]
pub(super) struct NewNetwork {
    name: Option<String>,
    #[serde(default)]
    cidr: Option<String>,
    #[serde(default)]
    ipv6_rfc4193: Option<bool>,
    #[serde(default)]
    ipv6_cidr: Option<String>,
    #[serde(default)]
    ip_config: Option<mesh_protocol::IpAssignmentConfig>,
    inner_mtu: Option<u16>,
}

impl NewNetwork {
    fn create(self, store: &ControlStore) -> Reply {
        if self
            .inner_mtu
            .is_some_and(|mtu| !(576..=1500).contains(&mtu))
        {
            return Err(invalid("MTU must be between 576 and 1500"));
        }
        let ip_config = self.ip_config.unwrap_or_else(|| {
            mesh_protocol::IpAssignmentConfig::from_pool_cidrs(
                self.cidr
                    .filter(|s| !s.trim().is_empty())
                    .into_iter()
                    .collect(),
                self.ipv6_cidr
                    .filter(|s| !s.trim().is_empty())
                    .into_iter()
                    .collect(),
                self.ipv6_rfc4193.unwrap_or(false),
            )
        });
        let mut endpoint = [0; 32];
        rand::rng().fill_bytes(&mut endpoint);
        let network = store
            .create_named_network(
                self.name.as_deref().unwrap_or_default(),
                ip_config,
                self.inner_mtu,
                endpoint,
            )
            .map_err(invalid)?;
        Ok(Json(serde_json::json!({
            "network_uuid": network.network_uuid_hex,
            "network_id": network.network_id.encode(),
            "name": network.name,
            "inner_mtu": network.inner_mtu,
            "ip_config": network.ip_config
        })))
    }
}

pub(super) async fn create_network(
    State(st): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<NewNetwork>,
) -> Reply {
    st.require_auth(&headers)?;
    body.create(&st.store()?)
}

#[derive(Deserialize)]
pub(super) struct NetworkIpConfigUpdate {
    ip_config: mesh_protocol::IpAssignmentConfig,
    inner_mtu: Option<u16>,
}

pub(super) async fn update_network_ip_config(
    State(st): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<NetworkQuery>,
    Json(body): Json<NetworkIpConfigUpdate>,
) -> Reply {
    st.require_auth(&headers)?;
    let store = st.store()?;
    let uuid = query.resolve_strict(&store)?;
    let rev = store
        .update_network_ip_config(&uuid, body.ip_config, body.inner_mtu)
        .map_err(map_control_error)?;
    Ok(Json(serde_json::json!({"ok": true, "revision": rev})))
}

#[derive(Deserialize)]
pub(super) struct NetworkMtuUpdate {
    inner_mtu: u16,
}

pub(super) async fn update_network_mtu(
    State(st): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<NetworkQuery>,
    Json(body): Json<NetworkMtuUpdate>,
) -> Reply {
    st.require_auth(&headers)?;
    let store = st.store()?;
    let uuid = query.resolve_strict(&store)?;
    let (_, rev) = store
        .update_network_mtu(&uuid, body.inner_mtu)
        .map_err(map_control_error)?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "inner_mtu": body.inner_mtu,
        "revision": rev
    })))
}

#[derive(Deserialize)]
pub(super) struct NetworkNameUpdate {
    name: String,
}

fn rename_network_response(
    store: &ControlStore,
    uuid: &str,
    name: &str,
) -> Reply {
    let saved = store
        .update_network_name(uuid, name)
        .map_err(map_control_error)?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "network_uuid": uuid,
        "name": saved
    })))
}

pub(super) async fn update_network_name(
    State(st): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<NetworkQuery>,
    Json(body): Json<NetworkNameUpdate>,
) -> Reply {
    st.require_auth(&headers)?;
    let store = st.store()?;
    let uuid = query.resolve_strict(&store)?;
    rename_network_response(&store, &uuid, &body.name)
}

#[derive(Deserialize)]
pub(super) struct MemberUpdate {
    nickname: Option<String>,
    roles: Option<Vec<MemberRole>>,
    managed_ips: Option<Vec<String>>,
}

fn revision(result: Result<u64, mesh_control::ControlError>) -> Reply {
    let revision = result.map_err(invalid)?;
    Ok(Json(serde_json::json!({"ok": true, "revision": revision})))
}

pub(super) async fn update_member(
    State(st): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<NetworkQuery>,
    AxumPath(node): AxumPath<String>,
    Json(body): Json<MemberUpdate>,
) -> Reply {
    st.require_auth(&headers)?;
    let (store, uuid) = st.open_store(query)?;
    revision(store.update_member(
        &uuid,
        &node.parse().map_err(invalid)?,
        body.nickname,
        body.roles,
        body.managed_ips,
    ))
}

#[derive(Deserialize, Default)]
pub(super) struct AutoAssignRequest {
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    current_ips: Option<Vec<String>>,
}

pub(super) async fn auto_assign_member_ips(
    State(st): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<NetworkQuery>,
    AxumPath(node): AxumPath<String>,
    body: Option<Json<AutoAssignRequest>>,
) -> Reply {
    st.require_auth(&headers)?;
    let (store, uuid) = st.open_store(query)?;
    let node_id = node.parse().map_err(invalid)?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    if req.dry_run {
        let added = store
            .preview_auto_assign_member_ips(&uuid, &node_id, &req.current_ips.unwrap_or_default())
            .map_err(invalid)?;
        return Ok(Json(serde_json::json!({
            "ok": true,
            "added_ips": added.iter().map(ToString::to_string).collect::<Vec<_>>()
        })));
    }
    let (ips, rev) = store
        .auto_assign_member_ips(&uuid, &node_id)
        .map_err(invalid)?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "managed_ips": ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "revision": rev
    })))
}

#[derive(Deserialize)]
pub(super) struct RouteUpdate {
    old_cidr: String,
    new_cidr: String,
    gateway: NodeId,
    snat: bool,
}

pub(super) async fn update_route(
    State(st): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<NetworkQuery>,
    Json(body): Json<RouteUpdate>,
) -> Reply {
    st.require_auth(&headers)?;
    let (store, uuid) = st.open_store(query)?;
    revision(store.update_route(
        &uuid,
        &body.old_cidr,
        &body.new_cidr,
        &body.gateway,
        body.snat,
    ))
}

#[derive(Deserialize)]
pub(super) struct RouteDelete {
    cidr: String,
}

pub(super) async fn delete_route(
    State(st): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<NetworkQuery>,
    Json(body): Json<RouteDelete>,
) -> Reply {
    st.require_auth(&headers)?;
    let (store, uuid) = st.open_store(query)?;
    revision(store.delete_route(&uuid, &body.cidr))
}

#[derive(Deserialize)]
pub(super) struct PathPair {
    src_node_id: String,
    dst_node_id: String,
}
#[derive(Deserialize)]
pub(super) struct PathRule {
    #[serde(flatten)]
    pair: PathPair,
    relays: Vec<String>,
    #[serde(default)]
    bidirectional: bool,
}
pub(super) async fn set_peer_path(
    State(st): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<NetworkQuery>,
    Json(body): Json<PathRule>,
) -> Reply {
    st.require_auth(&headers)?;
    let (store, uuid) = st.open_store(query)?;
    save_path_rule(&store, &uuid, body)
}
fn save_path_rule(store: &ControlStore, uuid: &str, body: PathRule) -> Reply {
    let relays = body
        .relays
        .iter()
        .map(|s| s.parse())
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid)?;
    revision(store.set_peer_path_pair(
        uuid,
        &body.pair.src_node_id.parse().map_err(invalid)?,
        &body.pair.dst_node_id.parse().map_err(invalid)?,
        relays,
        body.bidirectional,
    ))
}
pub(super) async fn delete_peer_path(
    State(st): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<NetworkQuery>,
    Json(body): Json<PathPair>,
) -> Reply {
    st.require_auth(&headers)?;
    let (store, uuid) = st.open_store(query)?;
    remove_path_rule(&store, &uuid, body)
}
fn remove_path_rule(store: &ControlStore, uuid: &str, body: PathPair) -> Reply {
    revision(store.delete_peer_path_override(
        uuid,
        &body.src_node_id.parse().map_err(invalid)?,
        &body.dst_node_id.parse().map_err(invalid)?,
    ))
}
pub(super) async fn local_paths(State(st): State<WebState>, headers: HeaderMap) -> Reply {
    st.require_auth(&headers)?;
    crate::fetch_admin_json(st.daemon_admin, "/admin/path-overrides")
        .await
        .map(Json)
        .map_err(invalid)
}
pub(super) async fn set_local_path(
    State(st): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<crate::path_policy::LocalPath>,
) -> Reply {
    st.require_auth(&headers)?;
    crate::post_admin_json(st.daemon_admin, "/admin/path-overrides", &body)
        .await
        .map(Json)
        .map_err(invalid)
}
#[derive(Deserialize)]
pub(super) struct LocalTarget {
    target: String,
}
pub(super) async fn delete_local_path(
    State(st): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<LocalTarget>,
) -> Reply {
    st.require_auth(&headers)?;
    crate::path_policy::clear(st.daemon_admin, &body.target)
        .await
        .map(Json)
        .map_err(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passkey_deletion_preserves_last_key() {
        assert_eq!(
            removal_index(["a"].into_iter(), "a").unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            removal_index(["a", "b"].into_iter(), "c").unwrap_err().0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(removal_index(["a", "b"].into_iter(), "b").unwrap(), 1);
    }

    #[tokio::test]
    async fn onboarding_and_topology_require_session() {
        let addr = "127.0.0.1:9999".parse().unwrap();
        let state = panel_state(&WebPanelArgs {
            listen: addr,
            daemon_admin: addr,
            rp_id: "localhost".into(),
            rp_origin: "http://localhost:9999".into(),
            static_dir: None,
            data_dir: std::env::temp_dir().join(Uuid::new_v4().to_string()),
        })
        .unwrap();
        assert_eq!(
            super::super::api_topology(State(state.clone()), HeaderMap::new())
                .await
                .unwrap_err()
                .0,
            StatusCode::UNAUTHORIZED
        );
        let query = || Query(NetworkQuery { network: None });
        assert_eq!(
            onboarding(State(state.clone()), query(), HeaderMap::new())
                .await
                .unwrap_err()
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            download_manifest(State(state.clone()), query(), HeaderMap::new())
                .await
                .unwrap_err()
                .0,
            StatusCode::UNAUTHORIZED
        );
        let pair = || PathPair {
            src_node_id: String::new(),
            dst_node_id: String::new(),
        };
        let s = || State(state.clone());
        let h = HeaderMap::new;
        for result in [
            local_paths(s(), h()).await,
            set_local_path(
                s(),
                h(),
                Json(crate::path_policy::LocalPath {
                    target: String::new(),
                    relays: vec![],
                }),
            )
            .await,
            delete_local_path(
                s(),
                h(),
                Json(LocalTarget {
                    target: String::new(),
                }),
            )
            .await,
            set_peer_path(
                s(),
                h(),
                query(),
                Json(PathRule {
                    pair: pair(),
                    relays: vec![],
                    bidirectional: false,
                }),
            )
            .await,
            delete_peer_path(s(), h(), query(), Json(pair())).await,
        ] {
            assert_eq!(result.unwrap_err().0, StatusCode::UNAUTHORIZED);
        }
        std::fs::remove_dir(state.db_path.parent().unwrap()).unwrap();
    }

    #[test]
    fn symmetric_path_rules_and_validation() {
        let store = ControlStore::open_in_memory().unwrap();
        let uuid = &store
            .create_network("10.1.0.0/24", None, [1; 32])
            .unwrap()
            .network_uuid_hex;
        let ids: Vec<_> = (0..6)
            .map(|_| {
                let id = mesh_protocol::DeviceIdentity::generate();
                store
                    .ensure_member_approved(uuid, &id, None, vec![MemberRole::Member])
                    .unwrap();
                id.node_id().to_hex()
            })
            .collect();
        let pair = || PathPair {
            src_node_id: ids[0].clone(),
            dst_node_id: ids[1].clone(),
        };
        let save = |relays| {
            save_path_rule(
                &store,
                uuid,
                PathRule {
                    pair: pair(),
                    relays,
                    bidirectional: true,
                },
            )
        };
        for invalid in [vec![ids[0].clone()], ids[2..].to_vec()] {
            assert_eq!(save(invalid).unwrap_err().0, StatusCode::BAD_REQUEST);
        }
        let list = || crate::path_policy::view(&store.list_peer_path_overrides(uuid).unwrap());
        assert!(list().is_empty());
        let _ = save(ids[2..4].to_vec()).unwrap();
        let paths = list();
        assert_eq!(paths.len(), 2);
        for p in paths {
            let forward = p["src_node_id"] == ids[0];
            assert_eq!(p["dst_node_id"], ids[forward as usize]);
            assert_eq!(
                p["relays"],
                if forward {
                    serde_json::json!([ids[2], ids[3]])
                } else {
                    serde_json::json!([ids[3], ids[2]])
                }
            );
        }
        let _ = remove_path_rule(&store, uuid, pair()).unwrap();
        assert_eq!(list().len(), 1);
    }

    #[test]
    fn onboarding_matches_selected_network() {
        let store = ControlStore::open_in_memory().unwrap();
        let first = store.create_network("10.1.0.0/24", None, [1; 32]).unwrap();
        let second = store.create_network("10.2.0.0/24", None, [2; 32]).unwrap();
        let uuid = &second.network_uuid_hex;
        let payload = invite_payload(&store, uuid).unwrap().0;
        assert_eq!(payload["network_id"], second.network_id.encode());
        assert_eq!(
            mesh_node::parse_invite(payload["join_uri"].as_str().unwrap()).unwrap(),
            (second.network_id, None)
        );
        store
            .set_control_url(uuid, "mesh://192.0.2.1:8443")
            .unwrap();
        let signed = crate::onboarding::manifest(&store, uuid, None)
            .unwrap()
            .unwrap();
        let now = Utc::now().timestamp();
        assert!(signed.verify(&first.network_id.key(), now).is_err());
        let verified = signed.verify(&second.network_id.key(), now).unwrap();
        assert_eq!(verified.control_urls, ["mesh://192.0.2.1:8443"]);
        assert_eq!(
            verified.control_cert_spki_sha256,
            store.build_controller_tls(uuid).unwrap().1
        );
    }

    #[test]
    fn explicit_network_never_falls_back() {
        let store = ControlStore::open_in_memory().unwrap();
        let create = |cidr: &str, inner_mtu| {
            NewNetwork {
                name: None,
                cidr: Some(cidr.into()),
                ipv6_rfc4193: None,
                ipv6_cidr: None,
                ip_config: None,
                inner_mtu,
            }
            .create(&store)
        };
        assert!(create("10.0.0.0/24", Some(0)).is_err());
        assert!(create("invalid", None).is_err());
        let first = create("10.0.0.0/24", None).unwrap();
        let second = create("10.0.1.0/24", Some(1120)).unwrap();
        let resolve = |network| NetworkQuery { network }.resolve(&store);
        assert_eq!(first.0["network_uuid"], resolve(None).unwrap());
        let id = second.0["network_uuid"].as_str().unwrap();
        let uri = format!("/api/overview?network={id}").parse().unwrap();
        let Query(query) = Query::<NetworkQuery>::try_from_uri(&uri).unwrap();
        assert_eq!(query.resolve(&store).unwrap(), id);
        assert_eq!(
            resolve(Some("missing".into())).unwrap_err().0,
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn rename_network_validates_and_updates_name() {
        let store = ControlStore::open_in_memory().unwrap();
        let net = store.create_network("10.10.0.0/24", None, [1; 32]).unwrap();
        let uuid = &net.network_uuid_hex;

        let ok = rename_network_response(&store, uuid, "  Prod Mesh  ")
            .unwrap()
            .0;
        assert_eq!(ok["ok"], true);
        assert_eq!(ok["name"], "Prod Mesh");

        assert_eq!(
            rename_network_response(&store, uuid, &"x".repeat(81))
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            rename_network_response(&store, &"ee".repeat(16), "Ghost")
                .unwrap_err()
                .0,
            StatusCode::NOT_FOUND
        );
    }
}

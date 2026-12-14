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

#[derive(Deserialize)]
pub(super) struct NetworkQuery {
    network: Option<String>,
}

impl NetworkQuery {
    pub(super) fn resolve(self, store: &ControlStore) -> Result<String, ApiError> {
        let ids = store.list_network_uuids().map_err(internal)?;
        ids.into_iter()
            .find(|id| {
                self.network
                    .as_ref()
                    .is_none_or(|requested| requested == id)
            })
            .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "Network not found"))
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
    cidr: String,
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
        let cidr = self
            .cidr
            .trim()
            .parse::<ipnet::Ipv4Net>()
            .map_err(invalid)?;
        if cidr.prefix_len() == 0 {
            return Err(invalid("Overlay cannot cover all IPv4 addresses"));
        }
        let mut endpoint = [0; 32];
        rand::rng().fill_bytes(&mut endpoint);
        let network = store
            .create_network(&cidr.to_string(), self.inner_mtu, endpoint)
            .map_err(invalid)?;
        Ok(Json(
            serde_json::json!({"network_uuid": network.network_uuid_hex, "network_id": network.network_id.encode(), "cidr": network.cidr, "inner_mtu": network.inner_mtu}),
        ))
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
pub(super) struct MemberUpdate {
    nickname: Option<String>,
    roles: Option<Vec<MemberRole>>,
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
    ))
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
        std::fs::remove_dir(state.db_path.parent().unwrap()).unwrap();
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
                cidr: cidr.into(),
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
}

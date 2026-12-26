use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use mesh_control::ControlStore;
use mesh_protocol::{MemberRole, NodeId};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tracing::info;
use uuid::Uuid;
use webauthn_rs::prelude::*;

mod assets;
mod management;
mod upgrades;
use management::*;

const SESSION_COOKIE_NAME: &str = "mesh_session";
const SESSION_TTL_SECS: i64 = 86400;
const MAX_PENDING_CHALLENGES: usize = 128;
const MAX_ACTIVE_SESSIONS: usize = 1024;
const AUTH_RATE_WINDOW_SECS: i64 = 60;
const AUTH_RATE_MAX_REQUESTS: usize = 30;
const AUTH_RATE_MAX_KEYS: usize = 2048;
const MAX_SETUP_TOKEN_LEN: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPasskeyRecord {
    id: String,
    label: String,
    created_at: i64,
    passkey: Passkey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPasskeys {
    user_id: Uuid,
    credentials: Vec<StoredPasskeyRecord>,
}

impl StoredPasskeys {
    fn load_or_new(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str::<Self>(&raw)
                .with_context(|| format!("failed to parse passkeys file {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                user_id: Uuid::new_v4(),
                credentials: Vec::new(),
            }),
            Err(e) => {
                Err(e).with_context(|| format!("failed to read passkeys file {}", path.display()))
            }
        }
    }

    fn save(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!("json.tmp.{}", Uuid::new_v4()));
        let payload = serde_json::to_string_pretty(self)?;
        let write_res = (|| -> std::io::Result<()> {
            #[cfg(unix)]
            let mut f = {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp)?
            };
            #[cfg(not(unix))]
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(payload.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }
}

struct PendingReg {
    state: PasskeyRegistration,
    label: String,
    is_initial_setup: bool,
    expires_at: i64,
}

struct PendingAuth {
    state: PasskeyAuthentication,
    expires_at: i64,
}

#[derive(Clone)]
struct WebState {
    webauthn: Arc<Webauthn>,
    rp_id: String,
    rp_origin: String,
    passkeys_path: PathBuf,
    db_path: PathBuf,
    daemon_admin: SocketAddr,
    trusted_proxies: Arc<Vec<ipnet::IpNet>>,
    setup_token: Arc<Mutex<Option<String>>>,
    passkeys: Arc<Mutex<StoredPasskeys>>,
    passkeys_io: Arc<tokio::sync::Mutex<()>>,
    pending_regs: Arc<Mutex<HashMap<String, PendingReg>>>,
    pending_auths: Arc<Mutex<HashMap<String, PendingAuth>>>,
    sessions: Arc<Mutex<HashMap<String, i64>>>,
    auth_rate: Arc<Mutex<HashMap<String, Vec<i64>>>>,
}

impl WebState {
    fn is_setup_required(&self) -> bool {
        self.passkeys.lock().unwrap().credentials.is_empty()
    }

    fn has_setup_token(&self) -> bool {
        self.setup_token.lock().unwrap().is_some()
    }

    fn cookie_secure_attr(&self) -> &'static str {
        if self.rp_origin.starts_with("https://") {
            "; Secure"
        } else {
            ""
        }
    }

    fn is_trusted_proxy(&self, ip: std::net::IpAddr) -> bool {
        self.trusted_proxies.iter().any(|net| net.contains(&ip))
    }

    fn rate_limit_key(&self, peer_ip: Option<std::net::IpAddr>, headers: &HeaderMap) -> String {
        if let Some(ip) = peer_ip {
            if self.is_trusted_proxy(ip)
                && let Some(forwarded) = headers
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
            {
                // Walk right-to-left skipping trusted proxy hops to resist spoofed leftmost headers.
                let client = forwarded
                    .split(',')
                    .rev()
                    .map(str::trim)
                    .find(|part| {
                        part.parse::<std::net::IpAddr>()
                            .ok()
                            .is_some_and(|parsed| !self.is_trusted_proxy(parsed))
                    })
                    .or_else(|| {
                        forwarded
                            .split(',')
                            .map(str::trim)
                            .find(|part| part.parse::<std::net::IpAddr>().is_ok())
                    })
                    .filter(|s| !s.is_empty());
                if let Some(c) = client {
                    return format!("xff:{c}");
                }
            }
            return format!("ip:{ip}");
        }
        "local-test".to_string()
    }

    fn check_auth_rate(
        &self,
        peer_ip: Option<std::net::IpAddr>,
        headers: &HeaderMap,
    ) -> Result<(), ApiError> {
        let key = self.rate_limit_key(peer_ip, headers);
        let now = Utc::now().timestamp();
        let cutoff = now - AUTH_RATE_WINDOW_SECS;
        let mut map = self.auth_rate.lock().unwrap();
        if map.len() >= AUTH_RATE_MAX_KEYS && !map.contains_key(&key) {
            map.retain(|_, hits| {
                hits.retain(|&ts| ts > cutoff);
                !hits.is_empty()
            });
            if map.len() >= AUTH_RATE_MAX_KEYS {
                return Err(api_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many authentication attempts; retry shortly",
                ));
            }
        }
        let hits = map.entry(key).or_default();
        hits.retain(|&ts| ts > cutoff);
        if hits.len() >= AUTH_RATE_MAX_REQUESTS {
            return Err(api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many authentication attempts; retry shortly",
            ));
        }
        hits.push(now);
        Ok(())
    }

    fn verify_setup_token(&self, provided: Option<&str>) -> bool {
        use subtle::ConstantTimeEq;
        let guard = self.setup_token.lock().unwrap();
        let Some(expected) = guard.as_deref() else {
            return true;
        };
        let Some(given) = provided.map(str::trim) else {
            return false;
        };
        given.len() == expected.len() && bool::from(given.as_bytes().ct_eq(expected.as_bytes()))
    }

    /// Execute a passkey state mutation + atomic disk persistence inside a detached task so
    /// cancelling the calling HTTP request cannot release `passkeys_io` while disk I/O is in flight.
    async fn mutate_passkeys<F, R>(&self, mutate: F) -> Result<R, ApiError>
    where
        F: FnOnce(&mut StoredPasskeys) -> Result<R, ApiError> + Send + 'static,
        R: Send + 'static,
    {
        let st = self.clone();
        tokio::spawn(async move {
            let _io_guard = st.passkeys_io.lock().await;
            let mut next = st.passkeys.lock().unwrap().clone();
            let result = mutate(&mut next)?;
            let save_copy = next.clone();
            let path = st.passkeys_path.clone();
            tokio::task::spawn_blocking(move || save_copy.save(&path))
                .await
                .map_err(internal)?
                .map_err(internal)?;
            *st.passkeys.lock().unwrap() = next;
            Ok(result)
        })
        .await
        .map_err(internal)?
    }

    fn extract_session_token(headers: &HeaderMap) -> Option<String> {
        let cookie_hdr = headers.get(COOKIE)?.to_str().ok()?;
        let prefix = format!("{SESSION_COOKIE_NAME}=");
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix(&prefix)
                && !val.is_empty()
            {
                return Some(val.to_string());
            }
        }
        None
    }

    fn is_authenticated(&self, headers: &HeaderMap) -> bool {
        if self.is_setup_required() {
            return false;
        }
        let Some(token) = Self::extract_session_token(headers) else {
            return false;
        };
        let now = Utc::now().timestamp();
        let mut map = self.sessions.lock().unwrap();
        map.retain(|_, exp| *exp > now);
        map.get(&token).map(|exp| *exp > now).unwrap_or(false)
    }

    fn issue_session_cookie(&self) -> HeaderValue {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        let token = hex::encode(bytes);
        let now = Utc::now().timestamp();
        let exp = now + SESSION_TTL_SECS;
        {
            let mut sessions = self.sessions.lock().unwrap();
            sessions.retain(|_, e| *e > now);
            while sessions.len() >= MAX_ACTIVE_SESSIONS {
                if let Some(oldest) = sessions
                    .iter()
                    .min_by_key(|(_, e)| **e)
                    .map(|(k, _)| k.clone())
                {
                    sessions.remove(&oldest);
                } else {
                    break;
                }
            }
            sessions.insert(token.clone(), exp);
        }
        let secure = self.cookie_secure_attr();
        let cookie = format!(
            "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SECS}{secure}"
        );
        HeaderValue::from_str(&cookie).unwrap()
    }

    fn require_auth(
        &self,
        headers: &HeaderMap,
    ) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
        if self.is_setup_required() {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": "Passkey binding required before accessing admin panel",
                    "setup_required": true
                })),
            ));
        }
        if !self.is_authenticated(headers) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "Passkey authentication required" })),
            ));
        }
        Ok(())
    }

    fn store(&self) -> Result<ControlStore, ApiError> {
        ControlStore::open(&self.db_path).map_err(map_control_error)
    }

    fn open_store(&self, query: NetworkQuery) -> Result<(ControlStore, String), ApiError> {
        let store = self.store()?;
        let uuid = query.resolve(&store)?;
        Ok((store, uuid))
    }
}

pub struct WebPanelArgs {
    pub listen: SocketAddr,
    pub rp_id: String,
    pub rp_origin: String,
    pub data_dir: PathBuf,
    pub daemon_admin: SocketAddr,
    pub static_dir: Option<PathBuf>,
}

fn panel_state(args: &WebPanelArgs) -> Result<WebState> {
    std::fs::create_dir_all(&args.data_dir)?;
    let rp_origin_url = Url::parse(&args.rp_origin)
        .with_context(|| format!("invalid rp_origin '{}'", args.rp_origin))?;
    let webauthn = WebauthnBuilder::new(&args.rp_id, &rp_origin_url)
        .context("WebauthnBuilder init failed")?
        .rp_name("Mesh Control Panel")
        .build()
        .context("Webauthn build failed")?;

    let passkeys_path = args.data_dir.join("passkeys.json");
    let db_path = args.data_dir.join("control.db");
    let stored = StoredPasskeys::load_or_new(&passkeys_path)?;
    let setup_token = if stored.credentials.is_empty() {
        let configured = std::env::var("MESH_WEB_SETUP_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref tok) = configured {
            anyhow::ensure!(
                tok.len() <= MAX_SETUP_TOKEN_LEN,
                "MESH_WEB_SETUP_TOKEN must be at most {MAX_SETUP_TOKEN_LEN} characters"
            );
        }
        Some(configured.unwrap_or_else(|| {
            let mut raw = [0u8; 24];
            rand::rng().fill_bytes(&mut raw);
            hex::encode(raw)
        }))
    } else {
        None
    };

    let trusted_proxies: Vec<ipnet::IpNet> = std::env::var("MESH_TRUSTED_PROXIES")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| {
            s.parse::<ipnet::IpNet>().ok().or_else(|| {
                s.parse::<std::net::IpAddr>()
                    .ok()
                    .map(ipnet::IpNet::from)
            })
        })
        .collect();

    let state = WebState {
        webauthn: Arc::new(webauthn),
        rp_id: args.rp_id.clone(),
        rp_origin: args.rp_origin.trim_end_matches('/').to_string(),
        passkeys_path,
        db_path,
        daemon_admin: args.daemon_admin,
        trusted_proxies: Arc::new(trusted_proxies),
        setup_token: Arc::new(Mutex::new(setup_token)),
        passkeys: Arc::new(Mutex::new(stored)),
        passkeys_io: Arc::new(tokio::sync::Mutex::new(())),
        pending_regs: Arc::new(Mutex::new(HashMap::new())),
        pending_auths: Arc::new(Mutex::new(HashMap::new())),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        auth_rate: Arc::new(Mutex::new(HashMap::new())),
    };

    Ok(state)
}

async fn security_middleware(
    State(st): State<WebState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let is_mutation = !matches!(
        *req.method(),
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    );
    if is_mutation
        && let Some(origin) = req
            .headers()
            .get(axum::http::header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        && origin.trim_end_matches('/') != st.rp_origin
    {
        return api_error(StatusCode::FORBIDDEN, "Origin mismatch").into_response();
    }
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        axum::http::header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        axum::http::header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
        ),
    );
    resp
}

pub async fn run_web_panel(args: WebPanelArgs) -> Result<()> {
    let state = panel_state(&args)?;
    let setup_required = state.is_setup_required();
    let setup_token_banner = state.setup_token.lock().unwrap().clone();
    let middleware_state = state.clone();
    let api_router = Router::new()
        .merge(upgrades::routes(state.clone()))
        .route("/api/onboarding", get(onboarding))
        .route("/api/manifest", get(download_manifest))
        .route("/api/auth/status", get(auth_status))
        .route("/api/auth/register/start", post(auth_register_start))
        .route("/api/auth/register/finish", post(auth_register_finish))
        .route("/api/auth/login/start", post(auth_login_start))
        .route("/api/auth/login/finish", post(auth_login_finish))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/passkeys/{id}", axum::routing::delete(delete_passkey))
        .route("/api/networks", get(list_networks).post(create_network))
        .route("/api/network/ip-config", post(update_network_ip_config))
        .route("/api/network/mtu", post(update_network_mtu))
        .route("/api/network/name", post(update_network_name))
        .route("/api/routes/update", post(update_route))
        .route("/api/peer-paths/set", post(set_peer_path))
        .route("/api/peer-paths/delete", post(delete_peer_path))
        .route("/api/local-path-overrides", get(local_paths))
        .route("/api/local-path-overrides/set", post(set_local_path))
        .route("/api/local-path-overrides/delete", post(delete_local_path))
        .route("/api/routes/delete", post(delete_route))
        .route("/api/members/{node}/update", post(update_member))
        .route(
            "/api/members/{node}/auto-assign",
            post(auto_assign_member_ips),
        )
        .route("/api/overview", get(api_overview))
        .route("/api/members", get(api_members))
        .route("/api/members/{node}/approve", post(api_member_approve))
        .route("/api/members/{node}/revoke", post(api_member_revoke))
        .route("/api/members/{node}/restore", post(api_member_restore))
        .route("/api/peers", get(api_peers))
        .route("/api/topology", get(api_topology))
        .route("/api/routes/approve", post(api_route_approve))
        .with_state(state);

    let app = api_router
        .fallback_service(get(assets::serve).with_state(args.static_dir.clone()))
        .layer(axum::middleware::from_fn_with_state(
            middleware_state,
            security_middleware,
        ));

    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    println!("============================================================");
    println!("  Mesh Web Panel (Vue 3 + Mandatory Passkey / WebAuthn)");
    println!("============================================================");
    println!("  URL:            {}", args.rp_origin);
    println!("  Listen:         {}", args.listen);
    println!("  RP ID:          {}", args.rp_id);
    println!("  Data Dir:       {}", args.data_dir.display());
    println!(
        "  Static Assets:  {}",
        args.static_dir
            .as_deref()
            .map_or_else(|| "embedded".into(), |path| path.display().to_string())
    );
    if setup_required {
        println!("  Auth Status:    FIRST-TIME SETUP — Passkey binding required!");
        if let Some(tok) = setup_token_banner {
            println!("  Setup Token:    {tok}");
        }
    } else {
        println!("  Auth Status:    Passkey bound (unlock with hardware/platform Passkey)");
    }
    println!("============================================================");
    info!(listen = %args.listen, rp_origin = %args.rp_origin, "mesh web panel listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = crate::upgrade::shutdown().await;
        info!("mesh web panel received shutdown signal");
    })
    .await?;
    Ok(())
}

fn peer_ip_from_ext(ext: &axum::http::Extensions) -> Option<std::net::IpAddr> {
    ext.get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
}

async fn auth_status(State(st): State<WebState>, headers: HeaderMap) -> Json<serde_json::Value> {
    let creds_count = st.passkeys.lock().unwrap().credentials.len();
    let setup_required = creds_count == 0;
    let authenticated = st.is_authenticated(&headers);
    Json(serde_json::json!({
        "setup_required": setup_required,
        "setup_token_required": setup_required && st.has_setup_token(),
        "authenticated": authenticated,
        "passkeys_count": creds_count,
        "rp_id": st.rp_id,
        "rp_origin": st.rp_origin
    }))
}

#[derive(Deserialize)]
struct RegisterStartReq {
    label: Option<String>,
    #[serde(default)]
    setup_token: Option<String>,
}

async fn auth_register_start(
    State(st): State<WebState>,
    ext: axum::http::Extensions,
    headers: HeaderMap,
    Json(req): Json<RegisterStartReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    st.check_auth_rate(peer_ip_from_ext(&ext), &headers)?;
    let setup_required = st.is_setup_required();
    // Allowed ONLY during first-time setup (with valid setup token) OR when already authenticated with an existing Passkey!
    if setup_required {
        if !st.verify_setup_token(req.setup_token.as_deref()) {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "Invalid or missing first-time setup token",
            ));
        }
    } else if !st.is_authenticated(&headers) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "A Passkey is already bound. Authenticate first to add a backup Passkey."
            })),
        ));
    }

    let (user_id, exclude_ids) = {
        let guard = st.passkeys.lock().unwrap();
        let ex: Vec<CredentialID> = guard
            .credentials
            .iter()
            .map(|c| c.passkey.cred_id().clone())
            .collect();
        (guard.user_id, if ex.is_empty() { None } else { Some(ex) })
    };

    let (ccr, reg_state) = st
        .webauthn
        .start_passkey_registration(user_id, "admin", "Mesh Admin", exclude_ids)
        .map_err(internal)?;

    let mut id_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut id_bytes);
    let reg_id = hex::encode(id_bytes);
    let label = req
        .label
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Primary Passkey".into());
    let now = Utc::now().timestamp();
    {
        let mut pending = st.pending_regs.lock().unwrap();
        pending.retain(|_, v| v.expires_at > now);
        if pending.len() >= MAX_PENDING_CHALLENGES {
            return Err(api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many pending registrations; retry shortly",
            ));
        }
        pending.insert(
            reg_id.clone(),
            PendingReg {
                state: reg_state,
                label,
                is_initial_setup: setup_required,
                expires_at: now + 300,
            },
        );
    }

    Ok(Json(serde_json::json!({
        "reg_id": reg_id,
        "publicKey": ccr.public_key
    })))
}

#[derive(Deserialize)]
struct RegisterFinishReq {
    reg_id: String,
    credential: RegisterPublicKeyCredential,
}

async fn auth_register_finish(
    State(st): State<WebState>,
    ext: axum::http::Extensions,
    headers: HeaderMap,
    Json(req): Json<RegisterFinishReq>,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    st.check_auth_rate(peer_ip_from_ext(&ext), &headers)?;
    let caller_authenticated = st.is_authenticated(&headers);
    if !st.is_setup_required() && !caller_authenticated {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Unauthorized Passkey registration" })),
        ));
    }

    let pending = st
        .pending_regs
        .lock()
        .unwrap()
        .remove(&req.reg_id)
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Registration challenge expired or unknown" })),
            )
        })?;
    if Utc::now().timestamp() > pending.expires_at {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Registration challenge expired" })),
        ));
    }

    let passkey = st
        .webauthn
        .finish_passkey_registration(&req.credential, &pending.state)
        .map_err(|e| {
            tracing::warn!(error = %e, "passkey registration verification failed");
            api_error(StatusCode::BAD_REQUEST, "Passkey verification failed")
        })?;

    let mut rec_id_bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut rec_id_bytes);
    let rec = StoredPasskeyRecord {
        id: hex::encode(rec_id_bytes),
        label: pending.label.clone(),
        created_at: Utc::now().timestamp(),
        passkey,
    };
    let is_initial_setup = pending.is_initial_setup;

    // Re-check setup/auth authorization atomically inside the serialized, cancellation-safe persistence task.
    let completed_initial_setup = st
        .mutate_passkeys(move |keys| {
            let currently_uninitialized = keys.credentials.is_empty();
            if currently_uninitialized {
                if !is_initial_setup {
                    return Err(api_error(
                        StatusCode::FORBIDDEN,
                        "Unauthorized Passkey registration",
                    ));
                }
            } else if !caller_authenticated || is_initial_setup {
                return Err(api_error(
                    StatusCode::FORBIDDEN,
                    "Initial setup already completed; authenticate to bind backup Passkeys",
                ));
            }
            keys.credentials.push(rec);
            Ok(currently_uninitialized)
        })
        .await?;

    if completed_initial_setup {
        *st.setup_token.lock().unwrap() = None;
        st.pending_regs
            .lock()
            .unwrap()
            .retain(|_, reg| !reg.is_initial_setup);
    }

    let cookie = st.issue_session_cookie();
    let mut resp = Json(serde_json::json!({
        "ok": true,
        "label": pending.label
    }))
    .into_response();
    resp.headers_mut().insert(SET_COOKIE, cookie);
    Ok(resp)
}

async fn auth_login_start(
    State(st): State<WebState>,
    ext: axum::http::Extensions,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    st.check_auth_rate(peer_ip_from_ext(&ext), &headers)?;
    let allow: Vec<Passkey> = st
        .passkeys
        .lock()
        .unwrap()
        .credentials
        .iter()
        .map(|c| c.passkey.clone())
        .collect();
    if allow.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "No Passkey bound yet; bind one first" })),
        ));
    }

    let (rcr, auth_state) = st
        .webauthn
        .start_passkey_authentication(&allow)
        .map_err(internal)?;

    let mut id_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut id_bytes);
    let auth_id = hex::encode(id_bytes);
    let now = Utc::now().timestamp();
    {
        let mut pending = st.pending_auths.lock().unwrap();
        pending.retain(|_, v| v.expires_at > now);
        if pending.len() >= MAX_PENDING_CHALLENGES {
            return Err(api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many pending login attempts; retry shortly",
            ));
        }
        pending.insert(
            auth_id.clone(),
            PendingAuth {
                state: auth_state,
                expires_at: now + 300,
            },
        );
    }

    Ok(Json(serde_json::json!({
        "auth_id": auth_id,
        "publicKey": rcr.public_key
    })))
}

#[derive(Deserialize)]
struct LoginFinishReq {
    auth_id: String,
    credential: PublicKeyCredential,
}

async fn auth_login_finish(
    State(st): State<WebState>,
    ext: axum::http::Extensions,
    headers: HeaderMap,
    Json(req): Json<LoginFinishReq>,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    st.check_auth_rate(peer_ip_from_ext(&ext), &headers)?;
    let pending = st
        .pending_auths
        .lock()
        .unwrap()
        .remove(&req.auth_id)
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Authentication challenge expired or unknown" })),
            )
        })?;
    if Utc::now().timestamp() > pending.expires_at {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Authentication challenge expired" })),
        ));
    }

    let auth_res = st
        .webauthn
        .finish_passkey_authentication(&req.credential, &pending.state)
        .map_err(|e| {
            tracing::warn!(error = %e, "passkey login verification failed");
            api_error(StatusCode::UNAUTHORIZED, "Passkey login failed")
        })?;

    // Update stored credential counter (anti-cloning check) via cancellation-safe serialized persistence.
    if let Err(err) = st
        .mutate_passkeys(move |keys| {
            let credential = keys
                .credentials
                .iter_mut()
                .find(|c| c.passkey.cred_id() == auth_res.cred_id())
                .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "Passkey removed"))?;
            let _ = credential.passkey.update_credential(&auth_res);
            Ok(())
        })
        .await
    {
        if err.0 == StatusCode::UNAUTHORIZED {
            return Err(err);
        }
        tracing::warn!("failed to persist passkey counter update");
    }

    let cookie = st.issue_session_cookie();
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    resp.headers_mut().insert(SET_COOKIE, cookie);
    Ok(resp)
}

async fn auth_logout(State(st): State<WebState>, headers: HeaderMap) -> Response {
    if let Some(token) = WebState::extract_session_token(&headers) {
        st.sessions.lock().unwrap().remove(&token);
    }
    let secure = st.cookie_secure_attr();
    let clear = format!(
        "{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure}"
    );
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    resp.headers_mut()
        .insert(SET_COOKIE, HeaderValue::from_str(&clear).unwrap());
    resp
}

async fn api_overview(
    State(st): State<WebState>,
    Query(query): Query<NetworkQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    st.require_auth(&headers)?;
    let passkeys_meta: Vec<serde_json::Value> = st
        .passkeys
        .lock()
        .unwrap()
        .credentials
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id,
                "label": c.label,
                "created_at": c.created_at
            })
        })
        .collect();

    let (store, uuid) = st.open_store(query)?;
    let net_id = store.get_network_id(&uuid).map_err(internal)?;
    let signed = store.build_signed_snapshot(&uuid).map_err(internal)?;
    let snap = signed
        .verify(&net_id.key(), Utc::now().timestamp(), None)
        .map_err(internal)?;
    let reqs = store.list_join_requests(&uuid).map_err(internal)?;
    let pending_count = reqs.iter().filter(|r| r.status == "pending").count();

    let ip_config = snap.effective_ip_config();
    let rfc4193_prefix = mesh_protocol::rfc4193_prefix(&snap.network_uuid).to_string();

    Ok(Json(serde_json::json!({
        "network_id": net_id.encode(),
        "network_uuid": uuid,
        "ip_config": ip_config,
        "rfc4193_prefix": rfc4193_prefix,
        "inner_mtu": snap.inner_mtu,
        "revision": snap.revision,
        "tls_kex": "TLS 1.3 + X25519MLKEM768",
        "active_members": snap.members.len(),
        "pending_members": pending_count,
        "routes": snap.routes,
        "peer_path_overrides": crate::path_policy::view(&snap.peer_path_overrides),
        "passkeys": passkeys_meta
    })))
}

async fn api_members(
    State(st): State<WebState>,
    Query(query): Query<NetworkQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    st.require_auth(&headers)?;
    let (store, uuid) = st.open_store(query)?;
    let net_id = store.get_network_id(&uuid).map_err(internal)?;
    let signed = store.build_signed_snapshot(&uuid).map_err(internal)?;
    let snap = signed
        .verify(&net_id.key(), Utc::now().timestamp(), None)
        .map_err(internal)?;
    let reqs = store.list_join_requests(&uuid).map_err(internal)?;

    let fallback_pfx = snap.fallback_v4_prefix();
    let mut list = Vec::new();
    for r in reqs {
        let active = snap.member_by_node_id(&r.node_id);
        let managed_ips: Vec<String> = active
            .map(|m| {
                m.effective_ips(fallback_pfx)
                    .into_iter()
                    .map(|n| n.to_string())
                    .collect()
            })
            .unwrap_or_default();
        let virtual_ip = active.and_then(|m| {
            m.primary_ipv4()
                .map(|ip| ip.to_string())
                .or_else(|| m.primary_ipv6().map(|ip| ip.to_string()))
        });
        list.push(serde_json::json!({
            "node_id": r.node_id.to_hex(),
            "short_id": r.node_id.short_hex(),
            "nickname": active.and_then(|m| m.nickname.as_deref()).or(r.nickname.as_deref()),
            "status": if active.is_some() { "active" } else { r.status.as_str() },
            "virtual_ip": virtual_ip,
            "managed_ips": managed_ips,
            "roles": active.map(|m| m.roles.clone()).unwrap_or_default(),
            "created_at": r.created_at
        }));
    }
    Ok(Json(serde_json::json!({ "members": list })))
}

#[derive(Deserialize)]
struct ApproveBody {
    #[serde(default)]
    fixed_ip: Option<String>,
    #[serde(default)]
    fixed_ips: Option<Vec<String>>,
}

fn approve_member_response(
    store: &ControlStore,
    uuid: &str,
    node_hex: &str,
    body: ApproveBody,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let node_id: NodeId = node_hex.parse().map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("invalid node_id: {e}") })),
        )
    })?;
    let fixed_opt = match body.fixed_ips {
        Some(list) if !list.is_empty() => Some(list),
        _ => match body.fixed_ip {
            Some(single) => {
                let s = single.trim().to_string();
                if s.is_empty() {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": "fixed_ip cannot be empty" })),
                    ));
                }
                Some(vec![s])
            }
            None => None,
        },
    };
    let (ips, rev) = store
        .approve_member_with_ips(uuid, &node_id, vec![MemberRole::Member], fixed_opt)
        .map_err(management::map_control_error)?;
    let primary = ips
        .iter()
        .find_map(|n| match n {
            ipnet::IpNet::V4(v4) => Some(v4.addr().to_string()),
            ipnet::IpNet::V6(_) => None,
        })
        .or_else(|| ips.first().map(|n| n.addr().to_string()))
        .unwrap_or_default();
    Ok(Json(serde_json::json!({
        "ok": true,
        "virtual_ip": primary,
        "managed_ips": ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "revision": rev
    })))
}

async fn api_member_approve(
    State(st): State<WebState>,
    Query(query): Query<NetworkQuery>,
    headers: HeaderMap,
    AxumPath(node_hex): AxumPath<String>,
    Json(body): Json<ApproveBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    st.require_auth(&headers)?;
    let (store, uuid) = st.open_store(query)?;
    approve_member_response(&store, &uuid, &node_hex, body)
}

async fn api_member_revoke(
    State(st): State<WebState>,
    Query(query): Query<NetworkQuery>,
    headers: HeaderMap,
    AxumPath(node_hex): AxumPath<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    st.require_auth(&headers)?;
    let (store, uuid) = st.open_store(query)?;
    let node_id: NodeId = node_hex.parse().map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("invalid node_id: {e}") })),
        )
    })?;
    let rev = store
        .revoke_member(&uuid, &node_id)
        .map_err(management::map_control_error)?;
    Ok(Json(serde_json::json!({ "ok": true, "revision": rev })))
}

fn restore_member_response(
    store: &ControlStore,
    uuid: &str,
    node_hex: &str,
    body: ApproveBody,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let node_id: NodeId = node_hex.parse().map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("invalid node_id: {e}") })),
        )
    })?;
    let fixed_opt = match body.fixed_ips {
        Some(list) if !list.is_empty() => Some(list),
        _ => match body.fixed_ip {
            Some(single) => {
                let s = single.trim().to_string();
                if s.is_empty() {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": "fixed_ip cannot be empty" })),
                    ));
                }
                Some(vec![s])
            }
            None => None,
        },
    };
    let (ips, rev) = store
        .restore_member(uuid, &node_id, fixed_opt)
        .map_err(management::map_control_error)?;
    let primary = ips
        .iter()
        .find_map(|n| match n {
            ipnet::IpNet::V4(v4) => Some(v4.addr().to_string()),
            ipnet::IpNet::V6(_) => None,
        })
        .or_else(|| ips.first().map(|n| n.addr().to_string()))
        .unwrap_or_default();
    Ok(Json(serde_json::json!({
        "ok": true,
        "virtual_ip": primary,
        "managed_ips": ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "revision": rev
    })))
}

async fn api_member_restore(
    State(st): State<WebState>,
    Query(query): Query<NetworkQuery>,
    headers: HeaderMap,
    AxumPath(node_hex): AxumPath<String>,
    Json(body): Json<ApproveBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    st.require_auth(&headers)?;
    let (store, uuid) = st.open_store(query)?;
    restore_member_response(&store, &uuid, &node_hex, body)
}

async fn api_topology(
    State(st): State<WebState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    st.require_auth(&headers)?;
    let routes = crate::fetch_admin_json(st.daemon_admin, "/admin/topology").await;
    Ok(Json(match routes {
        Ok(v) if v.is_array() => serde_json::json!({"daemon_online": true, "routes": v}),
        _ => serde_json::json!({"daemon_online": false, "routes": []}),
    }))
}

async fn api_peers(
    State(st): State<WebState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    st.require_auth(&headers)?;
    match crate::fetch_admin_json(st.daemon_admin, "/admin/peers").await {
        Ok(v) => Ok(Json(v)),
        Err(e) => {
            tracing::debug!(error = %e, "failed to fetch local daemon peers");
            Ok(Json(serde_json::json!({
                "daemon_online": false,
                "error": "Local mesh daemon is offline or unreachable",
                "peers": []
            })))
        }
    }
}

#[derive(Deserialize)]
struct ApproveRouteBody {
    cidr: String,
    gateway: NodeId,
    #[serde(default)]
    snat: bool,
}

async fn api_route_approve(
    State(st): State<WebState>,
    Query(query): Query<NetworkQuery>,
    headers: HeaderMap,
    Json(body): Json<ApproveRouteBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    st.require_auth(&headers)?;
    let (store, uuid) = st.open_store(query)?;
    let rev = store
        .approve_route(&uuid, &body.cidr, &body.gateway, body.snat)
        .map_err(management::map_control_error)?;
    Ok(Json(serde_json::json!({ "ok": true, "revision": rev })))
}

#[cfg(test)]
mod restore_tests {
    use super::*;
    use mesh_protocol::{DeviceIdentity, IpAssignmentConfig};

    #[tokio::test]
    async fn restore_requires_session() {
        let addr = "127.0.0.1:9999".parse().unwrap();
        let data_dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
        let state = panel_state(&WebPanelArgs {
            listen: addr,
            daemon_admin: addr,
            rp_id: "localhost".into(),
            rp_origin: "http://localhost:9999".into(),
            static_dir: None,
            data_dir: data_dir.clone(),
        })
        .unwrap();
        let err = api_member_restore(
            State(state),
            Query(NetworkQuery::default()),
            HeaderMap::new(),
            AxumPath("00".repeat(32)),
            Json(ApproveBody {
                fixed_ip: None,
                fixed_ips: None,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        let _ = std::fs::remove_dir_all(data_dir);
    }

    #[test]
    fn restore_response_handles_revoked_active_and_missing_members() {
        let store = ControlStore::open_in_memory().unwrap();
        let mut cfg = IpAssignmentConfig::from_legacy_cidr("10.203.0.0/24");
        cfg.ipv6_rfc4193 = true;
        let net = store
            .create_named_network("prod", cfg, Some(1280), [1; 32])
            .unwrap();
        let uuid = &net.network_uuid_hex;

        let dev = DeviceIdentity::from_secret_bytes([9; 32]);
        let node_hex = dev.node_id().to_hex();
        store
            .ensure_member_approved(uuid, &dev, Some("Phone".into()), vec![MemberRole::Member])
            .unwrap();

        let empty_body = || ApproveBody {
            fixed_ip: None,
            fixed_ips: None,
        };

        // Invalid node id -> 400
        assert_eq!(
            restore_member_response(&store, uuid, "not-hex", empty_body())
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );

        // Missing member -> 404
        assert_eq!(
            restore_member_response(&store, uuid, &"11".repeat(32), empty_body())
                .unwrap_err()
                .0,
            StatusCode::NOT_FOUND
        );

        // Active member -> 400
        assert_eq!(
            restore_member_response(&store, uuid, &node_hex, empty_body())
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );

        // Revoke then restore -> 200 with both IPv4 & RFC4193 IPv6 restored
        let rev = store.revoke_member(uuid, &dev.node_id()).unwrap();
        // Whitespace-only fixed_ips must be rejected with 400 rather than silently auto-assigning.
        assert_eq!(
            restore_member_response(
                &store,
                uuid,
                &node_hex,
                ApproveBody {
                    fixed_ip: None,
                    fixed_ips: Some(vec![" ".into()]),
                }
            )
            .unwrap_err()
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            restore_member_response(
                &store,
                uuid,
                &node_hex,
                ApproveBody {
                    fixed_ip: Some("  ".into()),
                    fixed_ips: None,
                }
            )
            .unwrap_err()
            .0,
            StatusCode::BAD_REQUEST
        );
        let resp = restore_member_response(&store, uuid, &node_hex, empty_body())
            .unwrap()
            .0;
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["revision"], rev + 1);
        assert_eq!(resp["managed_ips"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn restore_response_maps_ip_pool_exhausted_to_conflict() {
        let store = ControlStore::open_in_memory().unwrap();
        let cfg = IpAssignmentConfig {
            ipv4_auto_assign: true,
            ipv4_pools: vec![mesh_protocol::Ipv4Pool {
                cidr: "10.99.0.0/24".into(),
                start: Some("10.99.0.10".parse().unwrap()),
                end: Some("10.99.0.11".parse().unwrap()),
            }],
            ipv6_rfc4193: false,
            ipv6_auto_assign: false,
            ipv6_pools: vec![],
        };
        let net = store
            .create_named_network("tiny", cfg, Some(1280), [2; 32])
            .unwrap();
        let uuid = &net.network_uuid_hex;

        let dev_a = DeviceIdentity::from_secret_bytes([10; 32]);
        let dev_b = DeviceIdentity::from_secret_bytes([11; 32]);
        let (ip_a, _) = store
            .ensure_member_approved(uuid, &dev_a, Some("A".into()), vec![MemberRole::Member])
            .unwrap();
        let (ip_b, _) = store
            .ensure_member_approved(uuid, &dev_b, Some("B".into()), vec![MemberRole::Member])
            .unwrap();
        assert_ne!(ip_a, ip_b);
        store.revoke_member(uuid, &dev_a.node_id()).unwrap();

        // Shrink pool to only B's active IP so A's old IP is outside the pool and the pool is full.
        let shrunk = IpAssignmentConfig {
            ipv4_auto_assign: true,
            ipv4_pools: vec![mesh_protocol::Ipv4Pool {
                cidr: "10.99.0.0/24".into(),
                start: Some(ip_b),
                end: Some(ip_b),
            }],
            ipv6_rfc4193: false,
            ipv6_auto_assign: false,
            ipv6_pools: vec![],
        };
        store.update_network_ip_config(uuid, shrunk, None).unwrap();

        let err = restore_member_response(
            &store,
            uuid,
            &dev_a.node_id().to_hex(),
            ApproveBody {
                fixed_ip: None,
                fixed_ips: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
    }

    #[test]
    fn approve_response_rejects_blank_fixed_ips_and_maps_pool_exhausted_to_conflict() {
        let store = ControlStore::open_in_memory().unwrap();
        let cfg = IpAssignmentConfig {
            ipv4_auto_assign: true,
            ipv4_pools: vec![mesh_protocol::Ipv4Pool {
                cidr: "10.98.0.0/24".into(),
                start: Some("10.98.0.10".parse().unwrap()),
                end: Some("10.98.0.10".parse().unwrap()),
            }],
            ipv6_rfc4193: false,
            ipv6_auto_assign: false,
            ipv6_pools: vec![],
        };
        let net = store
            .create_named_network("tiny-approve", cfg, Some(1280), [3; 32])
            .unwrap();
        let uuid = &net.network_uuid_hex;

        let dev_a = DeviceIdentity::from_secret_bytes([12; 32]);
        let dev_b = DeviceIdentity::from_secret_bytes([13; 32]);
        store
            .ensure_member_approved(uuid, &dev_a, Some("A".into()), vec![MemberRole::Member])
            .unwrap();

        let challenge = store.issue_challenge(uuid).unwrap();
        let sig = dev_b.sign_domain(
            mesh_protocol::snapshot::JOIN_REQUEST_DOMAIN,
            format!("{uuid}:{challenge}").as_bytes(),
        );
        store
            .submit_join_request(
                uuid,
                dev_b.public_key_bytes(),
                &challenge,
                sig,
                Some("B".into()),
            )
            .unwrap();

        // Blank fixed_ips entry -> 400 Bad Request
        let blank_err = approve_member_response(
            &store,
            uuid,
            &dev_b.node_id().to_hex(),
            ApproveBody {
                fixed_ip: None,
                fixed_ips: Some(vec!["   ".into()]),
            },
        )
        .unwrap_err();
        assert_eq!(blank_err.0, StatusCode::BAD_REQUEST);

        // Auto-assign when pool is exhausted -> 409 Conflict
        let full_err = approve_member_response(
            &store,
            uuid,
            &dev_b.node_id().to_hex(),
            ApproveBody {
                fixed_ip: None,
                fixed_ips: None,
            },
        )
        .unwrap_err();
        assert_eq!(full_err.0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn panel_security_fail_closed_setup_token_and_secure_cookie() {
        let addr = "127.0.0.1:9999".parse().unwrap();
        let data_dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
        std::fs::create_dir_all(&data_dir).unwrap();

        // 1. Corrupt passkeys.json MUST fail-closed instead of silently resetting to setup mode.
        std::fs::write(data_dir.join("passkeys.json"), "{corrupt json").unwrap();
        assert!(
            panel_state(&WebPanelArgs {
                listen: addr,
                daemon_admin: addr,
                rp_id: "mesh.example".into(),
                rp_origin: "https://mesh.example".into(),
                static_dir: None,
                data_dir: data_dir.clone(),
            })
            .is_err()
        );
        std::fs::remove_file(data_dir.join("passkeys.json")).unwrap();

        // 2. Fresh state generates a setup token and issues Secure cookies for HTTPS rp_origin.
        let state = panel_state(&WebPanelArgs {
            listen: addr,
            daemon_admin: addr,
            rp_id: "mesh.example".into(),
            rp_origin: "https://mesh.example".into(),
            static_dir: None,
            data_dir: data_dir.clone(),
        })
        .unwrap();
        let token = state
            .setup_token
            .lock()
            .unwrap()
            .clone()
            .expect("setup token required");
        assert!(
            state
                .issue_session_cookie()
                .to_str()
                .unwrap()
                .contains("; Secure")
        );

        // 3. First-time registration rejects missing or wrong setup token, accepts exact token.
        let missing = auth_register_start(
            State(state.clone()),
            axum::http::Extensions::new(),
            HeaderMap::new(),
            Json(RegisterStartReq {
                label: Some("Mac".into()),
                setup_token: None,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(missing.0, StatusCode::FORBIDDEN);

        let wrong = auth_register_start(
            State(state.clone()),
            axum::http::Extensions::new(),
            HeaderMap::new(),
            Json(RegisterStartReq {
                label: Some("Mac".into()),
                setup_token: Some("wrong-token".into()),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(wrong.0, StatusCode::FORBIDDEN);

        let ok = auth_register_start(
            State(state.clone()),
            axum::http::Extensions::new(),
            HeaderMap::new(),
            Json(RegisterStartReq {
                label: Some("Mac".into()),
                setup_token: Some(token),
            }),
        )
        .await
        .unwrap();
        assert!(ok.0["reg_id"].as_str().is_some());

        // 4. Rate limit keying ignores spoofed X-Forwarded-For from BOTH untrusted remote peers
        //    and unconfigured loopback peers; only explicitly configured trusted proxies are honored.
        let mut xff = HeaderMap::new();
        xff.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 203.0.113.9, 127.0.0.1"),
        );
        assert_eq!(
            state.rate_limit_key(Some("198.51.100.7".parse().unwrap()), &xff),
            "ip:198.51.100.7"
        );
        assert_eq!(
            state.rate_limit_key(Some("127.0.0.1".parse().unwrap()), &xff),
            "ip:127.0.0.1"
        );
        let mut trusted_state = state.clone();
        trusted_state.trusted_proxies = Arc::new(vec!["127.0.0.1/32".parse().unwrap()]);
        assert_eq!(
            trusted_state.rate_limit_key(Some("127.0.0.1".parse().unwrap()), &xff),
            "xff:203.0.113.9"
        );

        let _ = std::fs::remove_dir_all(data_dir);
    }
}

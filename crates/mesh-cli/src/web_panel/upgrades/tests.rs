use super::*;
use http_body_util::BodyExt;
use mesh_protocol::{
    DeviceIdentity, NodeUpgradeStatus, UpgradePhase, cbor::to_deterministic_cbor, sign_with_domain,
};

#[tokio::test]
async fn authenticated_multitarget_rollout() -> Result<()> {
    let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let state = panel_state(&WebPanelArgs {
        listen: addr,
        daemon_admin: addr,
        rp_id: "localhost".into(),
        rp_origin: "http://localhost:9999".into(),
        static_dir: None,
        data_dir: dir.clone(),
    })?;
    let store = ControlStore::open(&state.db_path)?;
    let n = store
        .create_network("10.1.0.0/24", None, [2; 32])?
        .network_uuid_hex;
    let passkey = serde_json::from_value(serde_json::json!({"cred":{
        "cred_id":"AQ", "cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}}},
        "counter":0,"user_verified":true,"backup_eligible":false,"backup_state":false,"registration_policy":"required","extensions":{},"attestation":{"data":"None","metadata":"None"},"attestation_format":"none"
    }}))?;
    state
        .passkeys
        .lock()
        .unwrap()
        .credentials
        .push(StoredPasskeyRecord {
            id: "1".into(),
            label: "key".into(),
            created_at: 0,
            passkey,
        });
    let cookie = state.issue_session_cookie();
    let app = routes(state.clone()).with_state(state);
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let request = |path: String, body: &'static str, login: bool| {
        let mut req = hyper::Request::builder()
            .method(if path == "overview" { "GET" } else { "POST" })
            .uri(format!(
                "/api/upgrade/{path}{}network={n}",
                if path.contains('?') { '&' } else { '?' }
            ))
            .header("host", "localhost")
            .header("content-type", "application/json");
        if login {
            req = req.header(COOKIE, cookie.clone());
        }
        async move {
            let io = hyper_util::rt::TokioIo::new(tokio::net::TcpStream::connect(addr).await?);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(conn);
            let res = sender
                .send_request(req.body(axum::body::Body::from(body))?)
                .await?;
            assert_eq!(
                res.status(),
                if login {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                }
            );
            Ok::<serde_json::Value, anyhow::Error>(serde_json::from_slice(
                &res.into_body().collect().await?.to_bytes(),
            )?)
        }
    };
    for path in [
        "overview",
        "releases",
        "sync",
        "policy",
        "rollout",
        "controller-self",
        "jobs/1/pause",
        "jobs/1/resume",
        "jobs/1/rollback",
    ] {
        request(path.into(), "", false).await?;
    }
    for (i, target) in ["x86_64", "aarch64"].iter().enumerate() {
        let m = request(
            format!("releases?version=v2&filename=mesh&target={target}"),
            target,
            true,
        )
        .await?;
        assert_eq!(m["artifacts"].as_array().unwrap().len(), i + 1);
    }
    let id = DeviceIdentity::generate();
    store.ensure_member_approved(&n, &id, None, vec![MemberRole::Member])?;
    let report = |job: Option<i64>| -> Result<()> {
        let s = NodeUpgradeStatus {
            node_id: id.node_id(),
            version: if job.is_some() { "v2" } else { "v1" }.into(),
            git_commit: String::new(),
            target: "aarch64".into(),
            self_update_supported: true,
            phase: UpgradePhase::Idle,
            active_job_id: job,
            detail: String::new(),
            updated_at: Utc::now().timestamp_millis() + i64::from(job.is_some()),
            controller: false,
            relay: false,
            exit_node: None,
        };
        let sig = sign_with_domain(
            id.signing_key(),
            b"mesh-upgrade-report-v1",
            &to_deterministic_cbor(&(&n, &s))?,
        );
        store.report_upgrade_status(&n, s, sig.to_vec())?;
        Ok(())
    };
    report(None)?;
    let job = request("rollout".into(), r#"{"version":"v2"}"#, true).await?["job_id"]
        .as_i64()
        .unwrap();
    for (action, status) in [("pause", "Paused"), ("resume", "Running")] {
        request(format!("jobs/{job}/{action}"), "", true).await?;
        assert_eq!(store.upgrade_overview(&n)?.jobs[0].status, status);
    }
    let time = Utc::now().timestamp();
    let sig = sign_with_domain(
        id.signing_key(),
        b"mesh-upgrade-directive-v1",
        &to_deterministic_cbor(&(&n, id.node_id(), "v1", "aarch64", time))?,
    );
    assert!(
        store
            .upgrade_directive(&n, id.node_id(), "v1", "aarch64", time, sig.to_vec())?
            .is_some()
    );
    report(Some(job))?;
    request(format!("jobs/{job}/rollback"), "", true).await?;
    assert!(store.upgrade_overview(&n)?.jobs[0].rollback);
    server.abort();
    drop(store);
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn contained_incoming_open_rejects_traversal_and_symlinks() -> Result<()> {
    let root = std::env::temp_dir().join(format!("mesh-inc-{}", Uuid::new_v4()));
    let incoming = root.join("incoming");
    let sub = incoming.join("sub");
    std::fs::create_dir_all(&sub)?;
    let secret = root.join("secret.txt");
    std::fs::write(&secret, b"top-secret")?;
    std::fs::write(sub.join("good.bin"), b"ok-payload")?;
    std::os::unix::fs::symlink(&secret, incoming.join("link.bin"))?;
    std::os::unix::fs::symlink(&root, incoming.join("dirlink"))?;

    // Valid relative regular file succeeds
    let mut f = open_contained_incoming_file(&incoming, std::path::Path::new("sub/good.bin"))
        .expect("regular file under incoming must open");
    let mut content = Vec::new();
    std::io::Read::read_to_end(&mut f, &mut content)?;
    assert_eq!(content, b"ok-payload");

    // Traversal, absolute path, leaf symlink, and directory symlink must all be rejected
    for bad in [
        "../secret.txt",
        "/etc/passwd",
        "link.bin",
        "dirlink/secret.txt",
    ] {
        assert!(
            open_contained_incoming_file(&incoming, std::path::Path::new(bad)).is_err(),
            "path '{bad}' must be rejected"
        );
    }
    std::fs::remove_dir_all(root)?;
    Ok(())
}

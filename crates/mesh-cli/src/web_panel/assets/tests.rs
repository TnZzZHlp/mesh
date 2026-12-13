use super::*;
use axum::body::to_bytes;

#[tokio::test]
async fn negotiates_embedded_brotli() {
    let &(name, data, _, _) = FILES.iter().find(|file| file.2).unwrap();
    let uri: Uri = format!("/{name}").parse().unwrap();
    let original = std::fs::read(Path::new("../../web/dist").join(name)).unwrap();
    assert!(data.len() < original.len());
    for (encoding, br) in [
        ("gzip, BR;q=0.5", true),
        ("br", true),
        ("gzip", false),
        ("br;q=0", false),
        ("xbr", false),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_ENCODING, encoding.parse().unwrap());
        let response = serve(State(None), uri.clone(), headers).await.unwrap();
        assert_eq!(response.headers()[VARY], "Accept-Encoding");
        assert_eq!(
            response
                .headers()
                .get(CONTENT_ENCODING)
                .map(|v| v.as_bytes()),
            br.then_some(&b"br"[..])
        );
        let body = to_bytes(response.into_body(), original.len())
            .await
            .unwrap();
        assert_eq!(body, if br { data } else { &original });
    }
}

#[tokio::test]
async fn index_and_spa_share_validator() {
    let index = serve(State(None), Uri::from_static("/"), HeaderMap::new())
        .await
        .unwrap();
    assert_eq!(index.headers()[CACHE_CONTROL], "no-cache");
    let tag = index.headers()[ETAG].clone();
    let html = to_bytes(index.into_body(), usize::MAX).await.unwrap();
    for path in ["/index.html", "/settings/network?tab=1"] {
        let uri = Uri::from_static(path);
        let response = serve(State(None), uri.clone(), HeaderMap::new())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], "text/html");
        assert_eq!(
            to_bytes(response.into_body(), usize::MAX).await.unwrap(),
            html
        );
        let mut headers = HeaderMap::new();
        headers.insert(IF_NONE_MATCH, tag.clone());
        let cached = serve(State(None), uri, headers).await.unwrap();
        assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(cached.headers()[CACHE_CONTROL], "no-cache");
        assert_eq!(cached.headers()[ETAG], tag);
        assert!(to_bytes(cached.into_body(), 0).await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn rejects_reserved_misses_and_traversal() {
    for root in [None, Some(PathBuf::from("../../web/dist"))] {
        for path in [
            "/assets/missing.js",
            "/api/unknown",
            "/../index.html",
            "/%2e%2e%2fpackage.json",
            "/..%5cindex.html",
        ] {
            assert_eq!(
                serve(
                    State(root.clone()),
                    Uri::from_static(path),
                    HeaderMap::new()
                )
                .await
                .unwrap_err(),
                StatusCode::NOT_FOUND
            );
        }
    }
}

#[tokio::test]
async fn disk_override_uses_uncompressed_file() {
    let root = PathBuf::from("../../web");
    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT_ENCODING, "br".parse().unwrap());
    let response = serve(
        State(Some(root.clone())),
        Uri::from_static("/package.json"),
        headers,
    )
    .await
    .unwrap();
    assert!(!response.headers().contains_key(CONTENT_ENCODING));
    assert_eq!(response.headers()[CACHE_CONTROL], "no-cache");
    assert_eq!(
        to_bytes(response.into_body(), usize::MAX).await.unwrap(),
        std::fs::read(root.join("package.json")).unwrap()
    );
}

#[test]
fn vite_cache_and_content_types() {
    for (ext, mime) in [
        ("js", "text/javascript"),
        ("css", "text/css"),
        ("svg", "image/svg+xml"),
        ("png", "image/png"),
        ("ico", "image/x-icon"),
        ("json", "application/json"),
        ("woff2", "font/woff2"),
        ("wasm", "application/wasm"),
    ] {
        let name = format!("assets/index-BTcFeEwB.{ext}");
        let response = respond(
            &name,
            Asset {
                data: Bytes::new(),
                br: false,
                hash: "abc".into(),
            },
            &HeaderMap::new(),
        )
        .unwrap();
        assert_eq!(
            response.headers()[CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );
        assert_eq!(response.headers()[CONTENT_TYPE], mime);
    }
    assert!(!hashed("assets/logo.svg"));
}

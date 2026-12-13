use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, StatusCode, Uri, header::*},
    response::Response,
};
use bytes::Bytes;
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    io,
    path::{Path, PathBuf},
};

#[cfg(test)]
mod tests;

static FILES: &[(&str, &[u8], bool, &str)] = include!(concat!(env!("OUT_DIR"), "/assets.rs"));

struct Asset {
    data: Bytes,
    br: bool,
    hash: Cow<'static, str>,
}

async fn load(root: Option<&Path>, name: &str) -> Result<Option<Asset>, StatusCode> {
    let Some(root) = root else {
        return Ok(FILES
            .binary_search_by_key(&name, |file| file.0)
            .ok()
            .map(|idx| {
                let (_, data, br, hash) = FILES[idx];
                Asset {
                    data: Bytes::from_static(data),
                    br,
                    hash: Cow::Borrowed(hash),
                }
            }));
    };
    let root = tokio::fs::canonicalize(root)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let path = match tokio::fs::canonicalize(root.join(name)).await {
        Ok(path) if path.starts_with(&root) => path,
        Ok(_) => return Err(StatusCode::NOT_FOUND),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(_) => return Err(StatusCode::NOT_FOUND),
    };
    if !tokio::fs::metadata(&path)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?
        .is_file()
    {
        return Ok(None);
    }
    let data = tokio::fs::read(path)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let hash = hex::encode(Sha256::digest(&data));
    Ok(Some(Asset {
        data: data.into(),
        br: false,
        hash: hash.into(),
    }))
}

fn accepts_br(headers: &HeaderMap) -> bool {
    headers
        .get_all(ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|item| {
            let mut parts = item.split(';');
            parts.next().unwrap().trim().eq_ignore_ascii_case("br")
                && parts.all(|param| {
                    param.split_once('=').is_some_and(|(key, value)| {
                        key.trim().eq_ignore_ascii_case("q")
                            && value
                                .trim()
                                .parse::<f32>()
                                .is_ok_and(|q| q > 0.0 && q <= 1.0)
                    })
                })
        })
}

fn hashed(name: &str) -> bool {
    let file = name.rsplit('/').next().unwrap();
    let Some((stem, _)) = file.rsplit_once('.') else {
        return false;
    };
    let bytes = stem.as_bytes();
    name.starts_with("assets/")
        && bytes.len() > 9
        && bytes[bytes.len() - 9] == b'-'
        && bytes[bytes.len() - 8..]
            .iter()
            .all(|&ch| ch.is_ascii_alphanumeric() || matches!(ch, b'_' | b'-'))
}

pub(super) async fn serve(
    State(root): State<Option<PathBuf>>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let path = percent_encoding::percent_decode_str(uri.path())
        .decode_utf8()
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let mut name = path.trim_start_matches('/');
    if name.contains(['\\', ':', '\0'])
        || name.split('/').any(|part| matches!(part, ".." | "."))
        || name == "api"
        || name.starts_with("api/")
    {
        return Err(StatusCode::NOT_FOUND);
    }
    if name.is_empty() {
        name = "index.html";
    }
    let asset = match load(root.as_deref(), name).await? {
        Some(asset) => asset,
        None if name == "assets" || name.starts_with("assets/") || name == "index.html" => {
            return Err(StatusCode::NOT_FOUND);
        }
        None => {
            name = "index.html";
            load(root.as_deref(), name)
                .await?
                .ok_or(StatusCode::NOT_FOUND)?
        }
    };
    respond(name, asset, &headers)
}

fn respond(name: &str, asset: Asset, headers: &HeaderMap) -> Result<Response, StatusCode> {
    let mut response = Response::builder().header(
        CONTENT_TYPE,
        mime_guess::from_path(name).first_or_octet_stream().as_ref(),
    );
    if asset.br {
        response = response.header(VARY, "Accept-Encoding");
    }
    if hashed(name) {
        response = response.header(CACHE_CONTROL, "public, max-age=31536000, immutable");
    } else {
        let tag = format!("\"{}\"", asset.hash);
        response = response
            .header(CACHE_CONTROL, "no-cache")
            .header(ETAG, format!("W/{tag}"));
        if headers
            .get_all(IF_NONE_MATCH)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .any(|v| v == "*" || v.trim_start_matches("W/") == tag)
        {
            return Ok(response
                .status(StatusCode::NOT_MODIFIED)
                .body(Body::empty())
                .unwrap());
        }
    }
    let body = if asset.br && !accepts_br(headers) {
        let mut data = Vec::new();
        brotli_decompressor::BrotliDecompress(&mut asset.data.as_ref(), &mut data)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        Body::from(data)
    } else {
        if asset.br {
            response = response.header(CONTENT_ENCODING, "br");
        }
        Body::from(asset.data)
    };
    Ok(response.body(body).unwrap())
}

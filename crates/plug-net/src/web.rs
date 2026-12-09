use super::*;
use axum::{body::Bytes, http::header};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use lol_html::{HtmlRewriter, Settings, element, end_tag};
use plug_model::{Digest, NodeId};
use plug_std::surfaces::{BUNDLE_CSP, SURFACE_TYPE};
use ring::digest;
use std::{cell::RefCell, collections::BTreeSet, rc::Rc};

pub(super) async fn upload(
    State(app): State<App>,
    Path(id): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, HttpError> {
    if auth::one(&headers, "content-type")?
        .and_then(|s| s.split(';').next())
        .map(str::trim)
        != Some("application/octet-stream")
    {
        return Ok((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(invalid("expected application/octet-stream")),
        )
            .into_response());
    }
    let s = SpaceId::parse(id)?;
    let a = app.actor(&s, peer, &headers).await?;
    let size = body.len();
    let digest = app.kernel.put_blob(&a, &s, body).await?;
    Ok(Json(json!({"digest":digest,"size_bytes":size})).into_response())
}
pub(super) async fn download(
    State(app): State<App>,
    Path((id, d)): Path<(String, String)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, HttpError> {
    let s = SpaceId::parse(id)?;
    let a = app.actor(&s, peer, &headers).await?;
    let bytes = app.kernel.get_blob(&a, &s, Digest::from_hex(&d)?).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "private, immutable"),
            (header::VARY, "Authorization, Cookie, X-Plug-WebAuthn"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        bytes,
    )
        .into_response())
}

/// Locate inline blocks with an HTML tokenizer. Source offsets preserve every
/// byte of whitespace, case and escaping in the content addressed by the CSP.
fn bundle_policy(bytes: &[u8]) -> Result<String, ApiError> {
    std::str::from_utf8(bytes).map_err(|_| invalid("bundle must be UTF-8 HTML"))?;
    let ranges = Rc::new(RefCell::new(Vec::new()));
    let found = ranges.clone();
    let settings = Settings {
        element_content_handlers: vec![element!("script:not([src]), style", move |el| {
            let ranges = found.clone();
            let script = el.tag_name() == "script";
            let start = el.source_location().bytes().end;
            el.on_end_tag(end_tag!(move |end| {
                ranges
                    .borrow_mut()
                    .push((script, start..end.source_location().bytes().start));
                Ok(())
            }))
        })],
        ..Settings::default()
    };
    let mut rewriter = HtmlRewriter::new(settings, |_: &[u8]| {});
    rewriter
        .write(bytes)
        .and_then(|()| rewriter.end())
        .map_err(|_| invalid("invalid bundle HTML"))?;
    let mut scripts = BTreeSet::new();
    let mut styles = BTreeSet::new();
    for (script, r) in ranges.take() {
        let content = bytes
            .get(r)
            .ok_or_else(|| invalid("invalid inline content range"))?;
        let hash = format!(
            "'sha256-{}'",
            STANDARD.encode(digest::digest(&digest::SHA256, content))
        );
        if script {
            scripts.insert(hash);
        } else {
            styles.insert(hash);
        }
    }
    if scripts.is_empty() && styles.is_empty() {
        return Ok(BUNDLE_CSP.to_owned());
    }
    fn sources(hashes: BTreeSet<String>) -> String {
        std::iter::once("'self'".to_owned())
            .chain(hashes)
            .collect::<Vec<_>>()
            .join(" ")
    }
    Ok(format!(
        "sandbox allow-scripts; default-src 'none'; script-src {}; style-src {}; img-src 'self' data:; connect-src 'none'; form-action 'none'",
        sources(scripts),
        sources(styles)
    ))
}

pub(super) async fn bundle(
    State(app): State<App>,
    Path((id, node)): Path<(String, NodeId)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, HttpError> {
    let s = SpaceId::parse(id)?;
    let a = app.actor(&s, peer, &headers).await?;
    let node = app.kernel.get_node(&a, &s, node).await?;
    if node.node_type.as_str() != SURFACE_TYPE
        || node.fields.get("surface_kind") != Some(&json!("bundle"))
    {
        return Err(missing("surface bundle not found").into());
    }
    let d = node
        .fields
        .get("blob_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| missing("bundle digest missing"))?;
    let bytes = app.kernel.get_blob(&a, &s, Digest::from_hex(d)?).await?;
    let csp = bundle_policy(&bytes)?;
    Ok((
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, csp.as_str()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CACHE_CONTROL, "private, no-cache"),
        ],
        bytes,
    )
        .into_response())
}

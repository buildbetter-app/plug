//! Trusted, in-process extensions of the authenticated space API.
use super::*;
use async_trait::async_trait;
use axum::{body::Bytes, http::Method};
use plug_plugin_api::ActorContext;

/// The path is relative to the plugin mount (e.g. `items/123`).
pub struct PluginRequestContext<'a> {
    pub space_id: &'a SpaceId,
    pub actor: &'a ActorContext,
    pub kernel: &'a Kernel,
    pub method: Method,
    pub path: &'a str,
    pub body: Bytes,
    pub query: BTreeMap<String, String>,
}

pub struct PluginQueryContext<'a> {
    pub space_id: &'a SpaceId,
    pub actor: &'a ActorContext,
    pub kernel: &'a Kernel,
    pub name: &'a str,
    pub params: &'a Value,
}

#[async_trait]
pub trait PluginExtension: Send + Sync {
    fn plugin_id(&self) -> &str;

    fn start(&self, _kernel: Arc<Kernel>, _stop: tokio::sync::watch::Receiver<bool>) {}

    /// Dispatch a GET or POST in this extension's namespace.
    async fn http(&self, _ctx: PluginRequestContext<'_>) -> Result<Value, ApiError> {
        Err(missing("unknown plugin route"))
    }

    /// Dispatch a read-only operation. Queries must be safe for clients to retry.
    async fn query(&self, _ctx: PluginQueryContext<'_>) -> Result<Value, ApiError> {
        Err(missing("unknown plugin query"))
    }
}

impl Server {
    pub(super) fn extension(&self, id: &str) -> Result<&dyn PluginExtension, ApiError> {
        self.extensions.get(id).map(Arc::as_ref).ok_or_else(|| {
            missing("plugin not registered").with_details(json!({"unregistered_plugin": id}))
        })
    }
}

pub(super) async fn list(
    State(app): State<App>,
    Path(id): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Value>, HttpError> {
    let space = SpaceId::parse(id)?;
    app.actor(&space, peer, &headers).await?;
    Ok(Json(
        json!({ "plugins": app.extensions.keys().collect::<Vec<_>>() }),
    ))
}

pub(super) async fn handle(
    State(app): State<App>,
    Path((space, id, path)): Path<(String, String, String)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    axum::extract::Query(query): axum::extract::Query<BTreeMap<String, String>>,
    body: Bytes,
) -> Result<Json<Value>, HttpError> {
    let space = SpaceId::parse(space)?;
    let actor = app.actor(&space, peer, &headers).await?;
    if method == Method::POST && auth::one(&headers, "plug-rpc")? != Some("1") {
        return Err(ApiError::new(ErrorCode::Forbidden, "Plug-RPC: 1 required").into());
    }
    let value = app
        .extension(&id)?
        .http(PluginRequestContext {
            space_id: &space,
            actor: &actor,
            kernel: &app.kernel,
            method,
            path: &path,
            body,
            query,
        })
        .await?;
    Ok(Json(value))
}

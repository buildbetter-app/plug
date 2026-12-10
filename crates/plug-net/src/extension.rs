//! Trusted, in-process extensions of the authenticated space API.
use super::*;
use async_trait::async_trait;
use axum::{body::Bytes, http::Method};
use plug_model::OntologyDocument;
use plug_plugin_api::{ActorContext, GraphPluginManifest, SkillFragment};

pub struct PluginSkillContext<'a> {
    pub space_id: &'a SpaceId,
    pub ontology: &'a OntologyDocument,
    pub actor: &'a ActorContext,
}

/// A read-only view of the registrations used by this server.
#[derive(Default)]
pub struct PluginCatalog {
    pub(crate) manifests: Vec<GraphPluginManifest>,
    pub(crate) extensions: BTreeMap<String, Arc<dyn PluginExtension>>,
}

impl PluginCatalog {
    pub fn manifests(&self) -> &[GraphPluginManifest] {
        &self.manifests
    }

    pub fn extensions(&self) -> impl Iterator<Item = (&str, &dyn PluginExtension)> {
        self.extensions
            .iter()
            .map(|(id, e)| (id.as_str(), e.as_ref()))
    }
}

/// The path is relative to the plugin mount (e.g. `items/123`).
pub struct PluginRequestContext<'a> {
    pub space_id: &'a SpaceId,
    pub actor: &'a ActorContext,
    pub kernel: &'a Kernel,
    pub catalog: &'a PluginCatalog,
    pub method: Method,
    pub path: &'a str,
    pub body: Bytes,
    pub query: BTreeMap<String, String>,
}

pub struct PluginQueryContext<'a> {
    pub space_id: &'a SpaceId,
    pub actor: &'a ActorContext,
    pub kernel: &'a Kernel,
    pub catalog: &'a PluginCatalog,
    pub name: &'a str,
    pub params: &'a Value,
}

#[async_trait]
pub trait PluginExtension: Send + Sync {
    fn plugin_id(&self) -> &str;

    fn skills(&self, _ctx: &PluginSkillContext<'_>) -> Vec<SkillFragment> {
        Vec::new()
    }

    fn start(&self, _kernel: Arc<Kernel>, _stop: tokio::sync::watch::Receiver<bool>) {}

    /// Dispatch a GET or POST in this extension's namespace.
    async fn http(&self, _ctx: PluginRequestContext<'_>) -> Result<Value, ApiError> {
        Err(missing("unknown plugin route"))
    }

    /// Override when an HTTP route serves a media type other than JSON.
    async fn http_response(&self, ctx: PluginRequestContext<'_>) -> Result<Response, ApiError> {
        Ok(Json(self.http(ctx).await?).into_response())
    }

    /// Dispatch a read-only operation. Queries must be safe for clients to retry.
    async fn query(&self, _ctx: PluginQueryContext<'_>) -> Result<Value, ApiError> {
        Err(missing("unknown plugin query"))
    }
}

impl Server {
    pub(super) fn extension(&self, id: &str) -> Result<&dyn PluginExtension, ApiError> {
        self.catalog
            .extensions
            .get(id)
            .map(Arc::as_ref)
            .ok_or_else(|| {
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
        json!({ "plugins": app.catalog.extensions.keys().collect::<Vec<_>>() }),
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
) -> Result<Response, HttpError> {
    let space = SpaceId::parse(space)?;
    let actor = app.actor(&space, peer, &headers).await?;
    if method == Method::POST && auth::one(&headers, "plug-rpc")? != Some("1") {
        return Err(ApiError::new(ErrorCode::Forbidden, "Plug-RPC: 1 required").into());
    }
    let value = app
        .extension(&id)?
        .http_response(PluginRequestContext {
            space_id: &space,
            actor: &actor,
            kernel: &app.kernel,
            catalog: &app.catalog,
            method,
            path: &path,
            body,
            query,
        })
        .await?;
    Ok(value)
}

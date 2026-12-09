//! HTTP transport for the Plug kernel. Use ConnectInfo when serving the router
//! so local development authentication sees the actual TCP peer.
mod auth;
mod events;
pub mod llm;
pub mod paseo;
pub mod policy_guard;
mod rpc;
mod web;

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use plug_kernel::Kernel;
use plug_model::{ApiError, ErrorCode, SpaceId};
use plug_plugin_api::{AuthenticationPlugin, AuthorizationPlugin, StorageDriver, SystemClock};
use plug_std::{
    StdBundle,
    auth::{RegisteredPasskey, WebAuthnPresenceService},
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf, sync::Arc};
use tower_http::services::{ServeDir, ServeFile};

pub struct Config {
    pub driver: &'static str,
    pub allow_anonymous_loopback: bool,
    pub web_dir: Option<PathBuf>,
    pub rp_id: String,
    pub origin: String,
    pub passkeys: BTreeMap<(SpaceId, String), RegisteredPasskey>,
    /// Additional trusted bearer verifiers (e.g. a configured OIDC issuer).
    /// Their subjects must have graph principal bindings.
    pub bearer_verifiers: Vec<Arc<dyn AuthenticationPlugin>>,
    pub paseo: paseo::PaseoConfig,
    pub llm: llm::LlmPolicyConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            driver: "sqlite",
            allow_anonymous_loopback: false,
            web_dir: None,
            rp_id: "localhost".into(),
            origin: "http://localhost:7789".into(),
            passkeys: BTreeMap::new(),
            bearer_verifiers: Vec::new(),
            paseo: paseo::PaseoConfig::default(),
            llm: llm::LlmPolicyConfig::default(),
        }
    }
}

pub struct Server {
    kernel: Arc<Kernel>,
    authorization: Vec<Arc<dyn AuthorizationPlugin>>,
    bundle: StdBundle,
    presence: Arc<WebAuthnPresenceService>,
    subjects: BTreeMap<(SpaceId, String), plug_model::ActorId>,
    events: Arc<events::BroadcastHook>,
    sessions: auth::Sessions,
    paseo: Arc<paseo::PaseoBridge>,
    llm: Arc<llm::LlmService>,
    stopping: tokio::sync::watch::Sender<bool>,
    driver: &'static str,
    web_dir: Option<PathBuf>,
    secure_cookie: bool,
}

pub type App = Arc<Server>;

impl Server {
    pub fn new(store: Arc<dyn StorageDriver>, config: Config) -> Result<App, ApiError> {
        let clock = Arc::new(SystemClock);
        let bundle = StdBundle::new(store.clone(), clock.clone());
        let events = Arc::new(events::BroadcastHook::default());
        let subjects = config
            .passkeys
            .iter()
            .map(|(k, v)| (k.clone(), v.actor_id.clone()))
            .collect();
        let secure_cookie = config.origin.starts_with("https://");
        let paseo = Arc::new(paseo::PaseoBridge::new(config.paseo));
        let llm = Arc::new(llm::LlmService::new(config.llm)?);
        let mut authorization = bundle.authorization_plugins();
        authorization.push(Arc::new(auth::HostAuthorization));
        authorization.push(Arc::new(policy_guard::EditorialGuardPlugin::new(llm.clone())));
        let mut service = None;
        let kernel = Arc::new_cyclic(|weak| {
            let presence = WebAuthnPresenceService::new(
                weak.clone(),
                store.clone(),
                clock.clone(),
                config.rp_id,
                config.origin,
                config.passkeys,
            )
            .map(Arc::new);
            let mut graph = bundle.graph_plugins();
            let mut inner = config.bearer_verifiers;
            inner.push(bundle.api_key_auth.clone());
            if let Ok(p) = &presence {
                graph.push(p.clone());
                inner.insert(0, p.clone());
            }
            service = Some(presence);
            let mut authentication: Vec<Arc<dyn AuthenticationPlugin>> = vec![
                Arc::new(auth::UnboundKeys(bundle.api_key_auth.clone())),
                bundle.principal_auth_chain(inner),
            ];
            if config.allow_anonymous_loopback {
                authentication.push(bundle.loopback_auth.clone());
            }
            Kernel::new(
                store,
                authentication,
                authorization.clone(),
                graph,
                vec![events.clone()],
            )
        });
        Ok(Arc::new(Self {
            kernel,
            bundle,
            authorization,
            presence: service.expect("cyclic constructor ran")?,
            subjects,
            events,
            stopping: tokio::sync::watch::channel(false).0,
            sessions: auth::Sessions::new()?,
            paseo,
            llm,
            driver: config.driver,
            web_dir: config.web_dir,
            secure_cookie,
        }))
    }

    pub fn shutdown(&self) {
        self.stopping.send_replace(true);
    }
    pub fn kernel(&self) -> &Kernel {
        &self.kernel
    }

    pub fn router(self: &Arc<Self>) -> Router {
        let api = Router::new()
            .route("/spaces", get(spaces))
            .route("/spaces/{space}/rpc", post(rpc::handle))
            .route("/spaces/{space}/events", get(events::stream))
            .route(
                "/spaces/{space}/blobs",
                post(web::upload).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
            )
            .route("/spaces/{space}/blobs/{digest}", get(web::download))
            .route("/spaces/{space}/surfaces/{node}/bundle", get(web::bundle))
            .route("/spaces/{space}/auth/login/token", post(auth::login))
            .route(
                "/spaces/{space}/auth/webauthn/challenge",
                post(auth::challenge),
            )
            .route("/spaces/{space}/auth/webauthn/verify", post(auth::verify))
            .route("/spaces/{space}/auth/logout", post(auth::logout))
            .route("/spaces/{space}/auth/me", get(auth::me))
            .route("/spaces/{space}/paseo/agents", get(paseo::agents))
            .route("/spaces/{space}/paseo/route/{obligation}", get(paseo::route_decision))
            .route("/spaces/{space}/paseo/deliver", post(paseo::deliver))
            .route("/spaces/{space}/decisions/{obligation}/explain", post(llm::explain_decision))
            .route("/spaces/{space}/policy/guide", get(llm::policy_guide))
            .fallback(|| async { StatusCode::NOT_FOUND })
            .layer(axum::middleware::from_fn(auth::same_origin_write));
        let mut router = Router::new()
            .route("/healthz", get(health))
            .nest("/v1", api);
        if let Some(dir) = &self.web_dir {
            router = router
                .nest_service("/assets", ServeDir::new(dir.join("assets")))
                .fallback_service(ServeFile::new(dir.join("index.html")));
        }
        router.with_state(self.clone())
    }
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::InvalidRequest, message)
}
fn denied() -> ApiError {
    ApiError::new(ErrorCode::Forbidden, "permission denied")
}
fn unauth() -> ApiError {
    ApiError::new(ErrorCode::Unauthenticated, "invalid or missing credential")
}
fn missing(message: &str) -> ApiError {
    ApiError::new(ErrorCode::NotFound, message)
}

struct HttpError(ApiError);
impl From<ApiError> for HttpError {
    fn from(e: ApiError) -> Self {
        Self(e)
    }
}
impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        use ErrorCode::*;
        let status = match self.0.code {
            Unauthenticated | TokenExpired => StatusCode::UNAUTHORIZED,
            Forbidden => StatusCode::FORBIDDEN,
            NotFound | BlobNotFound => StatusCode::NOT_FOUND,
            InternalError => StatusCode::INTERNAL_SERVER_ERROR,
            AuthenticationUnavailable | AuthorizationUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            AlreadyExists | PreconditionFailed | WriteConflict | IdempotencyKeyReused | Fenced => {
                StatusCode::CONFLICT
            }
            HistoryGone => StatusCode::GONE,
            _ => StatusCode::BAD_REQUEST,
        };
        (status, Json(self.0)).into_response()
    }
}

async fn health(State(app): State<App>) -> Result<Json<Value>, HttpError> {
    let ids: Vec<_> = app
        .kernel
        .list_spaces()
        .await?
        .into_iter()
        .map(|m| m.space_id)
        .collect();
    Ok(Json(
        json!({"ok":true,"version":"2.0.0","driver":app.driver,"spaces":ids}),
    ))
}

async fn spaces(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Value>, HttpError> {
    let spaces = app.kernel.list_spaces().await?;
    let mut result = Vec::new();
    if spaces.is_empty() {
        app.actor(&SpaceId::parse("discovery")?, peer, &headers)
            .await?;
    }
    let mut last_error = None;
    for meta in spaces {
        match app.actor(&meta.space_id, peer, &headers).await {
            Ok(_) => result.push(json!({
                "space_id": meta.space_id,
                "head_rev": meta.head_rev,
                "ontology_rev": meta.ontology_rev
            })),
            Err(e)
                if matches!(
                    e.code,
                    ErrorCode::Forbidden | ErrorCode::Unauthenticated | ErrorCode::TokenExpired
                ) =>
            {
                last_error = Some(e);
            }
            Err(e) => return Err(e.into()),
        }
    }
    if result.is_empty()
        && let Some(e) = last_error
    {
        return Err(e.into());
    }
    Ok(Json(json!({"spaces":result})))
}

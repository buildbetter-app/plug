use super::*;
use async_trait::async_trait;
use axum::{
    extract::Request,
    http::{Method, Uri, header},
    middleware::Next,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use plug_kernel::auth::{enforce_actor_caveats, run_authentication_chain};
use plug_model::{ActorId, BootstrapBatch, BootstrapPluginState, Digest, NodeId};
use plug_plugin_api::*;
use plug_std::auth::{ApiKeyAuthPlugin, PRESENCE_HEADER, PRESENCE_ID, PresenceAssertion};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Mutex};

const BOOTSTRAP: &str = "plug.net.bootstrap";
const KEYS: &str = "std.authentication.api_key";
const RAW_PREFIX: &str = "~raw-";
const ADMIN_PREFIX: &str = "~genesis-";

fn random<const N: usize>() -> Result<String, ApiError> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApiError::new(ErrorCode::InternalError, "OS random source unavailable"))?;
    Ok(B64.encode(bytes))
}

/// The prefix lives in the verified key record. Ordinary standard-plugin keys
/// always go through the principal decorator, including after a binding is revoked.
pub(crate) struct UnboundKeys(pub Arc<ApiKeyAuthPlugin>);
#[async_trait]
impl AuthenticationPlugin for UnboundKeys {
    fn id(&self) -> &str {
        "plug.net.unbound_key"
    }
    async fn authenticate(
        &self,
        req: &AuthenticationRequest,
    ) -> Result<AuthenticationOutcome, ApiError> {
        let Some((prefix, _)) = req.bearer_token.as_deref().and_then(|s| s.split_once('.')) else {
            return Ok(AuthenticationOutcome::Abstain);
        };
        if !prefix.starts_with(RAW_PREFIX) && !prefix.starts_with(ADMIN_PREFIX) {
            return Ok(AuthenticationOutcome::Abstain);
        }
        let mut result = self.0.authenticate(req).await?;
        if let AuthenticationOutcome::Authenticated(a) = &mut result
            && prefix.starts_with(ADMIN_PREFIX)
        {
            a.authentication_plugin = BOOTSTRAP.into();
            a.claims.insert("admin".into(), json!(true));
            a.caveats.allowed_spaces = Some(vec![req.space_id.clone()]);
        }
        Ok(result)
    }
}

pub(crate) struct HostAuthorization;
#[async_trait]
impl AuthorizationPlugin for HostAuthorization {
    fn id(&self) -> &str {
        "plug.net.host"
    }
    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        let presence = matches!(&req.action,AuthorizationAction::PluginCommand{plugin_id,command}
            if plugin_id.as_str()=="std.authentication.webauthn_presence" &&
            ((command=="issue" && req.actor.authentication_plugin=="kernel.system" && req.actor.id.as_str()=="system:presence-issuer") ||
             (command=="consume" && req.actor.authentication_plugin==PRESENCE_ID)));
        Ok(
            if req.actor.authentication_plugin == BOOTSTRAP || presence {
                AuthorizationDecision::Allow
            } else {
                AuthorizationDecision::Abstain
            },
        )
    }
}

fn key_record(
    tag: &str,
    subject: ActorId,
    caveats: TokenCaveats,
) -> Result<(String, String, Value), ApiError> {
    let prefix = format!("{tag}{}", random::<12>()?);
    let secret = random::<32>()?;
    let hash = Digest::of_bytes(secret.as_bytes()).0;
    Ok((
        format!("{prefix}.{secret}"),
        prefix.clone(),
        json!({"prefix":prefix,"hash":hash,"actor_id":subject,"caveats":caveats}),
    ))
}

impl Server {
    /// Construct an initial key as part of the kernel's genesis batch. Only the
    /// digest reaches storage. The plaintext belongs in a private operator file.
    pub fn bootstrap_key(space: &SpaceId) -> Result<(String, BootstrapBatch), ApiError> {
        let (token, prefix, record) = key_record(
            ADMIN_PREFIX,
            ActorId::system("bootstrap-admin"),
            TokenCaveats {
                allowed_spaces: Some(vec![space.clone()]),
                ..Default::default()
            },
        )?;
        Ok((
            token,
            BootstrapBatch {
                plugin_state: vec![BootstrapPluginState {
                    plugin_id: KEYS.into(),
                    key: prefix.into_bytes(),
                    value: record.to_string().into_bytes(),
                    expires_at_ms: None,
                }],
                ..Default::default()
            },
        ))
    }
    pub fn bootstrap_actor() -> ActorContext {
        let mut actor = ActorContext::system("bootstrap-admin");
        actor.authentication_plugin = BOOTSTRAP.into();
        actor.claims.insert("admin".into(), json!(true));
        actor
    }

    pub(super) async fn mint(
        &self,
        admin: &ActorContext,
        space: &SpaceId,
        subject: ActorId,
        caveats: TokenCaveats,
        node: Option<NodeId>,
    ) -> Result<Value, ApiError> {
        let subject = ActorId::new(subject.0)?;
        let (token, prefix) = if let Some(node) = node {
            let token = self
                .bundle
                .api_key_auth
                .mint(&self.kernel, admin, space, subject.clone(), caveats)
                .await?;
            let prefix = token
                .split_once('.')
                .expect("standard key format")
                .0
                .to_owned();
            if let Err(err) = self
                .bundle
                .principals
                .bind_credential(
                    &self.kernel,
                    admin,
                    space,
                    "builtin.api_key",
                    &subject,
                    node,
                )
                .await
            {
                self.bundle
                    .api_key_auth
                    .revoke(&self.kernel, admin, space, &prefix)
                    .await?;
                return Err(err);
            }
            (token, prefix)
        } else {
            let (token, prefix, record) = key_record(RAW_PREFIX, subject, caveats)?;
            self.kernel
                .invoke_plugin_command(
                    admin,
                    space,
                    PluginCommand {
                        plugin_id: KEYS.into(),
                        name: "install_key".into(),
                        params: record,
                    },
                    None,
                    false,
                )
                .await?;
            (token, prefix)
        };
        Ok(json!({"token":token,"prefix":prefix}))
    }
}

pub(super) fn one<'a>(headers: &'a HeaderMap, key: &str) -> Result<Option<&'a str>, ApiError> {
    let mut values = headers.get_all(key).iter();
    let value = values
        .next()
        .map(|s| s.to_str().map_err(|_| invalid("invalid header value")))
        .transpose()?;
    if values.next().is_some() {
        return Err(invalid(format!("duplicate {key} header")));
    }
    Ok(value)
}

pub(super) async fn same_origin_write(req: Request, next: Next) -> Response {
    if req.method() == Method::POST && req.headers().contains_key(header::ORIGIN) {
        let origin = one(req.headers(), "origin")
            .ok()
            .flatten()
            .and_then(|s| s.parse::<Uri>().ok());
        let host = one(req.headers(), "host").ok().flatten();
        if !origin.is_some_and(|u| {
            matches!(u.scheme_str(), Some("http" | "https"))
                && u.path() == "/"
                && u.query().is_none()
                && u.authority()
                    .is_some_and(|a| host.is_some_and(|h| a.as_str().eq_ignore_ascii_case(h)))
        }) {
            if req.uri().path().ends_with("/rpc") {
                return rpc::error_response(StatusCode::FORBIDDEN, Value::Null, denied());
            }
            return HttpError(denied()).into_response();
        }
    }
    next.run(req).await
}

fn base_request(space: &SpaceId, peer: SocketAddr) -> AuthenticationRequest {
    AuthenticationRequest {
        space_id: space.clone(),
        transport: TransportKind::Http,
        bearer_token: None,
        headers: BTreeMap::new(),
        remote_addr: Some(peer.to_string()),
        client_cert_subject: None,
    }
}

fn cookie(headers: &HeaderMap) -> Result<Option<&str>, ApiError> {
    let mut found = None;
    for raw in headers.get_all(header::COOKIE) {
        for pair in raw.to_str().map_err(|_| unauth())?.split(';') {
            if let Some(("plug_session", v)) = pair.trim().split_once('=')
                && found.replace(v).is_some()
            {
                return Err(unauth());
            }
        }
    }
    Ok(found)
}

pub(super) fn has_session(headers: &HeaderMap) -> bool {
    cookie(headers).is_ok_and(|v| v.is_some())
}
pub(super) fn assertion(headers: &HeaderMap) -> Result<Option<PresenceAssertion>, ApiError> {
    let Some(raw) = one(headers, PRESENCE_HEADER)? else {
        return Ok(None);
    };
    if raw.len() > 65536 {
        return Err(unauth());
    }
    if raw.trim_start().starts_with('{') {
        serde_json::from_str(raw).map(Some).map_err(|_| unauth())
    } else {
        serde_json::from_slice(&B64.decode(raw).map_err(|_| unauth())?)
            .map(Some)
            .map_err(|_| unauth())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) enum Login {
    Token(String),
    Passkey {
        subject: ActorId,
        principal: ActorId,
        expires: i64,
    },
}

// Only used inside a request-specific decorator, after signature verification.
// Never registered as an externally callable authentication provider.
struct VerifiedPasskey(ActorContext);
#[async_trait]
impl AuthenticationPlugin for VerifiedPasskey {
    fn id(&self) -> &str {
        PRESENCE_ID
    }
    async fn authenticate(
        &self,
        _: &AuthenticationRequest,
    ) -> Result<AuthenticationOutcome, ApiError> {
        Ok(AuthenticationOutcome::Authenticated(self.0.clone()))
    }
}

#[derive(Serialize, Deserialize)]
struct Ticket {
    nonce: String,
    space: SpaceId,
    expires: i64,
}
#[derive(Clone, Serialize, Deserialize)]
struct Session {
    space: SpaceId,
    login: Login,
    actor: ActorId,
    expires: i64,
}
pub(super) struct Sessions {
    key: hmac::Key,
    active: Mutex<HashMap<String, Session>>,
    store: Option<SessionStore>,
}
#[derive(Serialize, Deserialize)]
struct StoredSessions {
    key: String,
    active: HashMap<String, Session>,
}

struct SessionStore {
    path: PathBuf,
    encoded_key: String,
    // Hold a stable inode across atomic replacements of the data file.
    _lock: std::fs::File,
}

fn store_error() -> ApiError {
    ApiError::new(
        ErrorCode::InternalError,
        "cannot access private session store",
    )
}

impl SessionStore {
    fn parent(&self) -> &std::path::Path {
        self.path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."))
    }

    fn write(&self, active: &HashMap<String, Session>) -> Result<(), ApiError> {
        #[derive(Serialize)]
        struct Snapshot<'a> {
            key: &'a str,
            active: &'a HashMap<String, Session>,
        }
        let file = tempfile::NamedTempFile::new_in(self.parent()).map_err(|_| store_error())?;
        serde_json::to_writer(
            file.as_file(),
            &Snapshot {
                key: &self.encoded_key,
                active,
            },
        )
        .map_err(|_| store_error())?;
        file.as_file().sync_all().map_err(|_| store_error())?;
        file.persist(&self.path).map_err(|_| store_error())?;
        Ok(())
    }

    fn sync_directory(&self) -> Result<(), ApiError> {
        std::fs::File::open(self.parent())
            .and_then(|d| d.sync_all())
            .map_err(|_| store_error())
    }
}

impl Sessions {
    pub fn new(path: Option<PathBuf>) -> Result<Self, ApiError> {
        use std::fs::{File, OpenOptions};
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut active = HashMap::new();
        let key;
        let mut store = None;
        if let Some(path) = path {
            let mut lock_name = path.as_os_str().to_owned();
            lock_name.push(".lock");
            let lock = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(lock_name)
                .map_err(|_| store_error())?;
            lock.try_lock().map_err(|_| store_error())?;
            let mut changed = true;
            match File::open(&path) {
                Ok(file) => {
                    let meta = file.metadata().map_err(|_| store_error())?;
                    if !meta.is_file() || meta.permissions().mode() & 0o777 != 0o600 {
                        return Err(store_error());
                    }
                    let snapshot: StoredSessions =
                        serde_json::from_reader(file).map_err(|_| store_error())?;
                    if B64
                        .decode(&snapshot.key)
                        .map_or(true, |bytes| bytes.len() != 32)
                    {
                        return Err(store_error());
                    }
                    key = snapshot.key;
                    active = snapshot.active;
                    let count = active.len();
                    let now = SystemClock.now_ms();
                    active.retain(|_, s| s.expires > now);
                    changed = count != active.len();
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    key = random::<32>()?;
                }
                Err(_) => return Err(store_error()),
            }
            let file = SessionStore {
                path,
                encoded_key: key.clone(),
                _lock: lock,
            };
            if changed {
                file.write(&active)?;
                file.sync_directory()?;
            }
            store = Some(file);
        } else {
            key = random::<32>()?;
        }
        let bytes: [u8; 32] = B64
            .decode(key)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(store_error)?;
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &bytes),
            active: Mutex::new(active),
            store,
        })
    }

    fn update(&self, change: impl FnOnce(&mut HashMap<String, Session>)) -> Result<(), ApiError> {
        let mut active = self.active.lock().expect("sessions");
        if let Some(store) = &self.store {
            let mut next = active.clone();
            let now = SystemClock.now_ms();
            next.retain(|_, session| session.expires > now);
            change(&mut next);
            store.write(&next)?;
            *active = next;
            store.sync_directory()
        } else {
            let now = SystemClock.now_ms();
            active.retain(|_, session| session.expires > now);
            change(&mut active);
            Ok(())
        }
    }
    fn issue(
        &self,
        space: &SpaceId,
        actor: &ActorContext,
        login: Login,
    ) -> Result<String, ApiError> {
        let now = SystemClock.now_ms();
        let expires = actor
            .caveats
            .expires_at_ms
            .unwrap_or(i64::MAX)
            .min(now + 8 * 60 * 60 * 1000);
        let ticket = Ticket {
            nonce: random::<32>()?,
            space: space.clone(),
            expires,
        };
        let payload = B64.encode(json!(ticket).to_string());
        let tag = hmac::sign(&self.key, payload.as_bytes());
        self.update(|active| {
            active.insert(
                ticket.nonce,
                Session {
                    space: space.clone(),
                    login,
                    actor: actor.id.clone(),
                    expires,
                },
            );
        })?;
        Ok(format!("{payload}.{}", B64.encode(tag.as_ref())))
    }
    fn ticket(&self, space: &SpaceId, value: &str) -> Result<Ticket, ApiError> {
        let (payload, tag) = value.split_once('.').ok_or_else(unauth)?;
        hmac::verify(
            &self.key,
            payload.as_bytes(),
            &B64.decode(tag).map_err(|_| unauth())?,
        )
        .map_err(|_| unauth())?;
        let ticket: Ticket = serde_json::from_slice(&B64.decode(payload).map_err(|_| unauth())?)
            .map_err(|_| unauth())?;
        if &ticket.space != space || ticket.expires <= SystemClock.now_ms() {
            return Err(unauth());
        }
        Ok(ticket)
    }
}

impl Login {
    pub(super) async fn authenticate(
        &self,
        app: &Server,
        space: &SpaceId,
        peer: SocketAddr,
    ) -> Result<ActorContext, ApiError> {
        let mut req = base_request(space, peer);
        match self {
            Self::Token(token) => {
                req.bearer_token = Some(token.clone());
                let mut actor = app.kernel.authenticate(&req).await?;
                if actor.authentication_plugin == "builtin.api_key"
                    && let Some((prefix, _)) = token.split_once('.')
                {
                    actor.claims.insert(
                        "credential_ref".into(),
                        json!(Digest::of_bytes(prefix.as_bytes()).to_string()),
                    );
                }
                Ok(actor)
            }
            Self::Passkey {
                subject,
                principal,
                expires,
            } => {
                let raw = ActorContext {
                    id: subject.clone(),
                    authentication_plugin: PRESENCE_ID.into(),
                    claims: Default::default(),
                    caveats: TokenCaveats {
                        allowed_spaces: Some(vec![space.clone()]),
                        expires_at_ms: Some(*expires),
                        ..Default::default()
                    },
                };
                let chain = app
                    .bundle
                    .principal_auth_chain(vec![Arc::new(VerifiedPasskey(raw))]);
                let a = run_authentication_chain(&[chain], &req, SystemClock.now_ms()).await?;
                if &a.id != principal {
                    return Err(unauth());
                }
                Ok(a)
            }
        }
    }
}

impl Server {
    pub(super) async fn verify_presence(
        &self,
        space: &SpaceId,
        peer: SocketAddr,
        a: &PresenceAssertion,
    ) -> Result<(ActorContext, Login), ApiError> {
        let mut req = base_request(space, peer);
        req.headers
            .insert(PRESENCE_HEADER.into(), json!(a).to_string());
        let actor = self.kernel.authenticate(&req).await?;
        let subject = self
            .subjects
            .get(&(space.clone(), a.challenge.credential_id.clone()))
            .ok_or_else(unauth)?
            .clone();
        let login = Login::Passkey {
            subject,
            principal: actor.id.clone(),
            expires: a.challenge.expires_at_ms,
        };
        Ok((actor, login))
    }

    pub(super) async fn base_actor(
        &self,
        space: &SpaceId,
        peer: SocketAddr,
        h: &HeaderMap,
    ) -> Result<ActorContext, ApiError> {
        if let Some(raw) = one(h, "authorization")? {
            let (scheme, token) = raw.split_once(' ').ok_or_else(unauth)?;
            if !scheme.eq_ignore_ascii_case("bearer")
                || token.is_empty()
                || token.contains(char::is_whitespace)
            {
                return Err(unauth());
            }
            return Login::Token(token.into())
                .authenticate(self, space, peer)
                .await;
        }
        if let Some(value) = cookie(h)? {
            let t = self.sessions.ticket(space, value)?;
            let session = self
                .sessions
                .active
                .lock()
                .expect("sessions")
                .get(&t.nonce)
                .cloned()
                .ok_or_else(unauth)?;
            if session.space != *space || session.expires != t.expires {
                return Err(unauth());
            }
            let actor = session.login.authenticate(self, space, peer).await?;
            if actor.id != session.actor {
                return Err(unauth());
            }
            return Ok(actor);
        }
        let mut req = base_request(space, peer);
        if let Some(host) = one(h, "host")? {
            req.headers.insert("host".into(), host.into());
            // Non-browser clients omit Origin. The loopback verifier still
            // validates both the socket peer and the literal local authority.
            req.headers.insert(
                "origin".into(),
                one(h, "origin")?
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("http://{host}")),
            );
        }
        self.kernel.authenticate(&req).await
    }

    pub(super) async fn identity(
        &self,
        space: &SpaceId,
        peer: SocketAddr,
        h: &HeaderMap,
        proof: &PresenceAssertion,
    ) -> Result<(ActorContext, Login), ApiError> {
        let base = if h.contains_key(header::AUTHORIZATION) || cookie(h)?.is_some() {
            Some(self.base_actor(space, peer, h).await?)
        } else {
            None
        };
        let (presence, login) = self.verify_presence(space, peer, proof).await?;
        let Some(mut actor) = base else {
            return Ok((presence, login));
        };
        if actor.claims.get("principal_node_id").is_none()
            || actor.claims.get("principal_node_id") != presence.claims.get("principal_node_id")
        {
            return Err(denied());
        }
        // Preserve the original token's action, target and expiry restrictions.
        actor.authentication_plugin = presence.authentication_plugin;
        actor.caveats.allowed_spaces = Some(vec![space.clone()]);
        actor.claims.insert(
            "human_presence_capable".into(),
            presence.claims["human_presence_capable"].clone(),
        );
        actor.claims.insert(
            "presence_nonce".into(),
            presence.claims["presence_nonce"].clone(),
        );
        actor.caveats.expires_at_ms = actor
            .caveats
            .expires_at_ms
            .into_iter()
            .chain(presence.caveats.expires_at_ms)
            .min();
        enforce_actor_caveats(&actor, space, SystemClock.now_ms())?;
        Ok((actor, login))
    }

    pub(super) async fn actor(
        &self,
        space: &SpaceId,
        peer: SocketAddr,
        h: &HeaderMap,
    ) -> Result<ActorContext, ApiError> {
        if let Some(a) = assertion(h)? {
            Ok(self.identity(space, peer, h, &a).await?.0)
        } else {
            self.base_actor(space, peer, h).await
        }
    }

    pub(super) async fn who(
        &self,
        space: &SpaceId,
        actor: &ActorContext,
    ) -> Result<Value, ApiError> {
        let mut body = json!({"actor":actor});
        if let Some(id) = actor.claims.get("principal_node_id") {
            let id = serde_json::from_value(id.clone()).map_err(|_| unauth())?;
            match self.kernel.get_node(actor, space, id).await {
                Ok(n) => body["principal_node"] = json!(n),
                Err(e) if matches!(e.code, ErrorCode::NotFound | ErrorCode::Forbidden) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(body)
    }

    fn session_response(
        &self,
        space: &SpaceId,
        actor: &ActorContext,
        login: Login,
        body: Value,
    ) -> Result<Response, ApiError> {
        let value = self.sessions.issue(space, actor, login)?;
        let secure = if self.secure_cookie { "; Secure" } else { "" };
        Ok((
            [
                (
                    header::SET_COOKIE,
                    format!("plug_session={value}; HttpOnly; SameSite=Strict; Path=/{secure}"),
                ),
                (header::CACHE_CONTROL, "no-store".into()),
            ],
            Json(body),
        )
            .into_response())
    }
}

#[derive(Deserialize)]
pub(super) struct TokenBody {
    token: String,
}
pub(super) async fn login(
    State(app): State<App>,
    Path(id): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<TokenBody>,
) -> Result<Response, HttpError> {
    let s = SpaceId::parse(id)?;
    if body.token.is_empty() || body.token.contains(char::is_whitespace) {
        return Err(unauth().into());
    }
    let login = Login::Token(body.token);
    let actor = login.authenticate(&app, &s, peer).await?;
    Ok(app.session_response(&s, &actor, login, app.who(&s, &actor).await?)?)
}

pub(super) async fn logout(
    State(app): State<App>,
    Path(id): Path<String>,
    h: HeaderMap,
) -> Result<Response, HttpError> {
    let s = SpaceId::parse(id)?;
    if let Some(v) = cookie(&h)?
        && let Ok(t) = app.sessions.ticket(&s, v)
    {
        app.sessions.update(|active| {
            active.remove(&t.nonce);
        })?;
    }
    Ok((
        [(
            header::SET_COOKIE,
            "plug_session=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/",
        )],
        Json(json!({"ok":true})),
    )
        .into_response())
}

pub(super) async fn me(
    State(app): State<App>,
    Path(id): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
) -> Result<Json<Value>, HttpError> {
    let s = SpaceId::parse(id)?;
    let actor = match app.actor(&s, peer, &h).await {
        Ok(a) => a,
        Err(e) if matches!(e.code, ErrorCode::Unauthenticated | ErrorCode::TokenExpired) => {
            return Ok(Json(json!({"authenticated":false})));
        }
        Err(e) => return Err(e.into()),
    };
    if actor.authentication_plugin == "builtin.anonymous_loopback" {
        return Ok(Json(json!({"authenticated":false})));
    }
    let mut body = app.who(&s, &actor).await?;
    body["authenticated"] = json!(true);
    Ok(Json(body))
}

fn canonical_json(value: &Value) -> String {
    fn write_canonical(value: &Value, out: &mut String) {
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                out.push_str(&serde_json::to_string(value).expect("primitive JSON serializes"));
            }
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_canonical(item, out);
                }
                out.push(']');
            }
            Value::Object(map) => {
                out.push('{');
                let sorted: std::collections::BTreeMap<&String, &Value> = map.iter().collect();
                for (i, (k, v)) in sorted.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k).expect("key serializes"));
                    out.push(':');
                    write_canonical(v, out);
                }
                out.push('}');
            }
        }
    }
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

#[derive(Deserialize)]
pub(super) struct AttestTarget {
    obligation_id: NodeId,
    expected_epoch: u64,
    outcome: String,
    #[serde(default)]
    response: Option<Value>,
}
impl AttestTarget {
    pub fn digest(&self, space: &SpaceId) -> Result<Digest, ApiError> {
        if self.expected_epoch == 0 || !matches!(self.outcome.as_str(), "approve" | "veto") {
            return Err(invalid("invalid obligation attestation target"));
        }
        let payload = match &self.response {
            Some(resp) => format!(
                "plug.webauthn.obligation.attest/v1\0{space}\0{}\0{}\0{}\0{}",
                self.obligation_id,
                self.expected_epoch,
                self.outcome,
                canonical_json(resp)
            ),
            None => format!(
                "plug.webauthn.obligation.attest/v1\0{space}\0{}\0{}\0{}",
                self.obligation_id, self.expected_epoch, self.outcome
            ),
        };
        Ok(Digest::of_bytes(payload.as_bytes()))
    }
}
#[derive(Deserialize)]
pub(super) struct ChallengeBody {
    credential_id: String,
    target_digest: Option<Digest>,
    obligation_attest: Option<AttestTarget>,
}
pub(super) async fn challenge(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(body): Json<ChallengeBody>,
) -> Result<Json<Value>, HttpError> {
    let s = SpaceId::parse(id)?;
    let digest = match (body.target_digest, body.obligation_attest) {
        (Some(d), None) => d,
        (None, Some(target)) => target.digest(&s)?,
        _ => return Err(invalid("supply exactly one target_digest or obligation_attest").into()),
    };
    let c = app
        .presence
        .issue(
            &ActorContext::system("presence-issuer"),
            &s,
            &body.credential_id,
            digest,
            120_000,
        )
        .await?;
    Ok(Json(
        json!({"challenge":c,"challenge_bytes_b64u":B64.encode(c.bytes()?)}),
    ))
}

#[derive(Deserialize)]
pub(super) struct VerifyBody {
    assertion: PresenceAssertion,
    #[serde(default)]
    create_session: bool,
}
pub(super) async fn verify(
    State(app): State<App>,
    Path(id): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<VerifyBody>,
) -> Result<Response, HttpError> {
    let s = SpaceId::parse(id)?;
    let (actor, login) = app.verify_presence(&s, peer, &body.assertion).await?;
    let mut result = app.who(&s, &actor).await?;
    result["verified"] = json!(true);
    if body.create_session {
        Ok(app.session_response(&s, &actor, login, result)?)
    } else {
        Ok(Json(result).into_response())
    }
}

#[cfg(test)]
mod session_store_tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn startup_prunes_expired_sessions_and_refuses_a_second_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.json");
        let store = Sessions::new(Some(path.clone())).unwrap();
        assert!(Sessions::new(Some(path.clone())).is_err());
        drop(store);
        let mut snapshot: StoredSessions =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        snapshot.active.insert(
            "expired".into(),
            Session {
                login: Login::Token("fixture".into()),
                actor: ActorId::anonymous(),
                space: SpaceId::parse("test").unwrap(),
                expires: 0,
            },
        );
        fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
        let reopened = Sessions::new(Some(path.clone())).unwrap();
        assert!(reopened.active.lock().unwrap().is_empty());
        let pruned: StoredSessions = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert!(pruned.active.is_empty());
        assert!(pruned.key == snapshot.key);
    }

    #[test]
    fn invalid_or_public_store_fails_closed_without_rotating() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.json");
        drop(Sessions::new(Some(path.clone())).unwrap());
        let bytes = fs::read(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Sessions::new(Some(path.clone())).is_err());
        assert!(fs::read(&path).unwrap() == bytes);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, b"{").unwrap();
        assert!(Sessions::new(Some(path.clone())).is_err());
        assert!(fs::read(path).unwrap() == b"{");
    }
}

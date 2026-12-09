use super::*;
use axum::body::Bytes;
use plug_kernel::{QueryRequest, kernel::QueryCursor};
use plug_model::*;
use plug_plugin_api::{
    ActorContext, AuthorizationAction, AuthorizationResource, Clock, PluginCommand, StorageReader,
    SystemClock,
};
use plug_std::work_lease;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

fn field<T: DeserializeOwned>(p: &Value, key: &str) -> Result<T, ApiError> {
    let v = p
        .get(key)
        .ok_or_else(|| invalid(format!("missing parameter {key}")))?;
    serde_json::from_value(v.clone()).map_err(|_| invalid(format!("invalid parameter {key}")))
}
fn optional<T: DeserializeOwned>(p: &Value, key: &str) -> Result<Option<T>, ApiError> {
    match p.get(key) {
        None | Some(Value::Null) => Ok(None),
        _ => field(p, key).map(Some),
    }
}

// Cursor values are opaque to clients and round-trip through the wire.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Cursor {
    Node(NodeId),
    Index { key_tuple: Vec<u8>, node_id: NodeId },
}
impl From<Cursor> for QueryCursor {
    fn from(c: Cursor) -> Self {
        match c {
            Cursor::Node(n) => Self::Node(n),
            Cursor::Index { key_tuple, node_id } => Self::Index { key_tuple, node_id },
        }
    }
}
impl From<QueryCursor> for Cursor {
    fn from(c: QueryCursor) -> Self {
        match c {
            QueryCursor::Node(n) => Self::Node(n),
            QueryCursor::Index { key_tuple, node_id } => Self::Index { key_tuple, node_id },
        }
    }
}

pub(super) async fn handle(
    State(app): State<App>,
    Path(id): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    body: Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let parsed = body
        .map_err(|err| {
            if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::new(
                    ErrorCode::PayloadTooLarge,
                    "RPC request body exceeds the size limit",
                )
            } else {
                invalid("could not read RPC request body")
            }
        })
        .and_then(|bytes| {
            serde_json::from_slice::<Value>(&bytes).map_err(|_| invalid("invalid JSON"))
        });
    let rpc_id = parsed
        .as_ref()
        .ok()
        .and_then(|v| v.get("id"))
        .filter(|v| v.is_string() || v.is_number() || v.is_null())
        .cloned()
        .unwrap_or(Value::Null);
    let csrf = auth::one(&h, "plug-rpc").ok().flatten() == Some("1");
    let result = async {
        if !csrf {
            return Err(ApiError::new(ErrorCode::Forbidden, "Plug-RPC: 1 required"));
        }
        let request = parsed?;
        if request["jsonrpc"] != "2.0"
            || !request.is_object()
            || request
                .get("id")
                .is_some_and(|v| !(v.is_null() || v.is_number() || v.is_string()))
        {
            return Err(invalid("invalid JSON-RPC 2.0 envelope"));
        }
        let method = request["method"]
            .as_str()
            .ok_or_else(|| invalid("expected method"))?;
        let empty = json!({});
        let params = request.get("params").unwrap_or(&empty);
        if !params.is_object() {
            return Err(invalid("params must be an object"));
        }
        let hkey = auth::one(&h, "idempotency-key")?;
        let pkey: Option<String> = optional(params, "idempotency_key")?;
        if hkey.zip(pkey.as_deref()).is_some_and(|(a, b)| a != b) {
            return Err(invalid("Idempotency-Key and idempotency_key differ"));
        }
        let key = hkey
            .or(pkey.as_deref())
            .map(IdempotencyKey::parse)
            .transpose()?;
        let space = SpaceId::parse(id)?;
        let actor = if let Some(proof) = auth::assertion(&h)? {
            let (mut a, _) = app.identity(&space, peer, &h, &proof).await?;
            if method == "plugin.command"
                && params["plugin_id"] == "std.obligations"
                && params["name"] == "obligation.attest"
            {
                let target: auth::AttestTarget = field(params, "params")?;
                if proof.challenge.target_digest != target.digest(&space)?
                    || a.claims["human_presence_capable"] != true
                    || a.claims["principal_node_id"].is_null()
                {
                    return Err(denied());
                }
                a.claims
                    .insert("human_presence_verified".into(), json!(true));
            }
            a
        } else {
            app.base_actor(&space, peer, &h).await?
        };
        let value = app.dispatch(&actor, &space, method, params, key).await?;
        Ok((request.get("id").is_some(), value))
    }
    .await;
    match result {
        Ok((false, _)) => StatusCode::NO_CONTENT.into_response(),
        Ok((true, result)) => {
            Json(json!({"jsonrpc":"2.0", "id":rpc_id, "result":result})).into_response()
        }
        Err(error) => error_response(
            if csrf {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            },
            rpc_id,
            error,
        ),
    }
}

pub(super) fn error_response(status: StatusCode, id: Value, error: ApiError) -> Response {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32000, "message": error.message, "data": error },
    });
    (status, Json(body)).into_response()
}

impl Server {
    async fn check_admin(&self, actor: &ActorContext, space: &SpaceId) -> Result<(), ApiError> {
        let reader = self.kernel.storage().snapshot(space).await?;
        plug_kernel::auth::run_authorization_chain(
            &self.authorization,
            space,
            actor,
            AuthorizationAction::SpaceAdmin,
            AuthorizationResource::Space,
            reader.as_ref(),
            SystemClock.now_ms(),
            false,
        )
        .await
    }

    async fn dispatch(
        &self,
        actor: &ActorContext,
        space: &SpaceId,
        method: &str,
        params: &Value,
        key: Option<IdempotencyKey>,
    ) -> Result<Value, ApiError> {
        let kernel = &self.kernel;
        let dry = optional(params, "dry_run")?.unwrap_or(false);
        match method {
            "space.create" => {
                let dest = SpaceId::parse(
                    optional::<String>(params, "space_id")?
                        .as_deref()
                        .unwrap_or(space.as_str()),
                )?;
                if kernel.get_space_meta(space).await?.is_some() {
                    self.check_admin(actor, space).await?
                } else if actor.authentication_plugin != "builtin.anonymous_loopback" {
                    return Err(denied());
                }
                Ok(json!(
                    kernel
                        .create_space(
                            actor,
                            dest,
                            field(params, "ontology")?,
                            optional(params, "bootstrap")?
                        )
                        .await?
                ))
            }
            "space.meta" => Ok(json!(
                kernel
                    .get_space_meta(space)
                    .await?
                    .ok_or_else(|| missing("unknown space"))?
            )),
            "space.ontology" => {
                let r = kernel.storage().snapshot(space).await?;
                let version = match optional(params, "version")? {
                    Some(v) => v,
                    None => r.space_meta().await?.ontology_rev,
                };
                Ok(json!(
                    r.get_ontology(version)
                        .await?
                        .ok_or_else(|| missing("unknown ontology version"))?
                ))
            }
            "auth.whoami" => self.who(space, actor).await,
            "plugin.query" => {
                let plugin_id: String = field(params, "plugin_id")?;
                let name: String = field(params, "name")?;
                let query_params = params
                    .get("params")
                    .filter(|p| p.is_object())
                    .ok_or_else(|| invalid("plugin query params must be an object"))?;
                self.extension(&plugin_id)?
                    .query(PluginQueryContext {
                        space_id: space,
                        actor,
                        kernel,
                        name: &name,
                        params: query_params,
                    })
                    .await
            }
            "node.get" => Ok(json!(
                kernel
                    .get_node(actor, space, field(params, "node_id")?)
                    .await?
            )),
            "node.query" => {
                let page = kernel
                    .query_nodes(
                        actor,
                        space,
                        QueryRequest {
                            node_type: optional(params, "node_type")?,
                            index_name: optional(params, "index_name")?,
                            index_prefix: optional(params, "index_prefix")?.unwrap_or_default(),
                            cursor: optional::<Cursor>(params, "cursor")?.map(Into::into),
                            limit: optional(params, "limit")?.unwrap_or(100),
                            count_only: optional(params, "count_only")?.unwrap_or(false),
                        },
                    )
                    .await?;
                Ok(
                    json!({"nodes":page.nodes,"count":page.count,"next_cursor":page.next_cursor.map(Cursor::from),"scan_limit_reached":page.scan_limit_reached}),
                )
            }
            "node.actions" => Ok(
                json!({"actions":kernel.available_actions(actor,space,field(params,"node_id")?).await?}),
            ),
            "edge.list" => {
                let node_id = field(params, "node_id")?;
                let kind = optional(params, "kind")?;
                let edges = match params["direction"].as_str() {
                    Some("out") => {
                        kernel
                            .list_edges_out(actor, space, node_id, kind.as_ref())
                            .await?
                    }
                    Some("in") => {
                        kernel
                            .list_edges_in(actor, space, &Endpoint::Local(node_id), kind.as_ref())
                            .await?
                    }
                    _ => return Err(invalid("direction must be in or out")),
                };
                Ok(json!({"edges":edges}))
            }
            "edge.list_batch" => {
                let node_ids: Vec<NodeId> = field(params, "node_ids")?;
                if node_ids.len() > plug_kernel::limits::MAX_QUERY_SCAN_ROWS {
                    return Err(invalid(format!(
                        "node_ids exceeds maximum batch size of {}",
                        plug_kernel::limits::MAX_QUERY_SCAN_ROWS
                    )));
                }
                let kind = optional(params, "kind")?;
                let edges = match params["direction"].as_str() {
                    Some("out") => {
                        kernel
                            .list_edges_out_batch(actor, space, &node_ids, kind.as_ref())
                            .await?
                    }
                    Some("in") => {
                        let endpoints: Vec<Endpoint> =
                            node_ids.into_iter().map(Endpoint::Local).collect();
                        kernel
                            .list_edges_in_batch(actor, space, &endpoints, kind.as_ref())
                            .await?
                    }
                    _ => return Err(invalid("direction must be in or out")),
                };
                Ok(json!({"edges":edges}))
            }
            "tx.apply" => Ok(json!(
                kernel
                    .apply_tx(actor, space, field(params, "changeset")?, key, dry)
                    .await?
            )),
            "plugin.command" => {
                let cmd = PluginCommand {
                    plugin_id: field(params, "plugin_id")?,
                    name: field(params, "name")?,
                    params: field(params, "params")?,
                };
                if cmd.plugin_id.as_str() == "std.authentication.webauthn_presence" {
                    return Err(denied());
                }
                if cmd.plugin_id.as_str() == "std.authentication.api_key"
                    && cmd.name == "install_key"
                    && cmd.params["prefix"]
                        .as_str()
                        .is_some_and(|v| v.starts_with('~'))
                {
                    return Err(denied());
                }
                Ok(json!(
                    kernel
                        .invoke_plugin_command(actor, space, cmd, key, dry)
                        .await?
                ))
            }
            "history.list" => {
                let after = optional(params, "after_rev")?.unwrap_or(Revision::ZERO);
                let limit = optional(params, "limit")?.unwrap_or(100);
                let entries = self.history(actor, space, after, limit).await?;
                Ok(json!({"entries": entries}))
            }
            "rail.plan" => Ok(json!(
                kernel
                    .rail_plan(actor, space, field(params, "candidate_ontology")?)
                    .await?
            )),
            "rail.apply" => Ok(json!(
                kernel
                    .rail_apply(actor, space, &field(params, "plan")?, key)
                    .await?
            )),
            "crdt.snapshot" => {
                let node_id = field(params, "node_id")?;
                kernel.get_node(actor, space, node_id).await?;
                let field_name: String = field(params, "field")?;
                Ok(
                    json!({"snapshot":self.bundle.crdt.export_snapshot(space,node_id,&field_name,SystemClock.now_ms()).await?}),
                )
            }
            "lease.get" | "lease.list" | "lease.for_commit" => {
                self.leases(actor, space, method, params).await
            }
            "auth.api_key.mint" => {
                self.mint(
                    actor,
                    space,
                    field(params, "actor_id")?,
                    optional(params, "caveats")?.unwrap_or_default(),
                    optional(params, "principal_node_id")?,
                )
                .await
            }
            "auth.api_key.revoke" => {
                let prefix: String = field(params, "prefix")?;
                self.bundle
                    .api_key_auth
                    .revoke(kernel, actor, space, &prefix)
                    .await?;
                Ok(json!({"revoked":true}))
            }
            _ => Err(missing("unknown RPC method")),
        }
    }

    async fn leases(
        &self,
        actor: &ActorContext,
        space: &SpaceId,
        method: &str,
        params: &Value,
    ) -> Result<Value, ApiError> {
        let reader = self.kernel.storage().snapshot(space).await?;
        let r = reader.as_ref();
        let now = SystemClock.now_ms();
        match method {
            "lease.get" => {
                let node_id = field(params, "node_id")?;
                if !self.can_read_node(actor, space, r, node_id).await? {
                    return Err(missing("node not found"));
                }
                Ok(json!({"lease":work_lease::get_lease(r,node_id,now).await?}))
            }
            "lease.for_commit" => {
                let lease = work_lease::lease_for_commit(r, &field(params, "commit")?, now).await?;
                let visible = match lease {
                    Some(l) if self.can_read_node(actor, space, r, l.node_id).await? => Some(l),
                    _ => None,
                };
                Ok(json!({"lease":visible}))
            }
            _ => {
                let mut leases = vec![];
                for l in work_lease::list_active_leases(r, now).await? {
                    if self.can_read_node(actor, space, r, l.node_id).await? {
                        leases.push(l)
                    }
                }
                Ok(json!({"leases":leases}))
            }
        }
    }

    async fn can_read_node(
        &self,
        actor: &ActorContext,
        space: &SpaceId,
        r: &dyn StorageReader,
        node_id: NodeId,
    ) -> Result<bool, ApiError> {
        let Some(node) = r.get_node(node_id).await? else {
            return Ok(false);
        };
        self.visible(
            actor,
            space,
            r,
            AuthorizationAction::ReadNode,
            AuthorizationResource::Node(&node),
        )
        .await
    }
    async fn visible(
        &self,
        actor: &ActorContext,
        space: &SpaceId,
        r: &dyn StorageReader,
        action: AuthorizationAction,
        resource: AuthorizationResource<'_>,
    ) -> Result<bool, ApiError> {
        match plug_kernel::auth::run_authorization_chain(
            &self.authorization,
            space,
            actor,
            action,
            resource,
            r,
            SystemClock.now_ms(),
            false,
        )
        .await
        {
            Ok(()) => Ok(true),
            Err(e) if e.code == ErrorCode::Forbidden => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(super) async fn history(
        &self,
        actor: &ActorContext,
        space: &SpaceId,
        after: Revision,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, ApiError> {
        let mut entries = self.kernel.history(actor, space, after, limit).await?;
        if entries.is_empty() {
            return Ok(entries);
        }
        // The kernel checks the after-image for updates. A policy can change
        // visibility across that update, so separately guard the before-image.
        let r = self.kernel.storage().snapshot(space).await?;
        for e in &mut entries {
            for d in &mut e.node_diffs {
                if d.after.is_some()
                    && let Some(n) = &d.before
                    && !self
                        .visible(
                            actor,
                            space,
                            r.as_ref(),
                            AuthorizationAction::ReadNode,
                            AuthorizationResource::Node(n),
                        )
                        .await?
                {
                    d.before = None
                }
            }
            for d in &mut e.edge_diffs {
                if d.after.is_some()
                    && let Some(edge) = &d.before
                    && !self
                        .visible(
                            actor,
                            space,
                            r.as_ref(),
                            AuthorizationAction::ReadEdge,
                            AuthorizationResource::Edge(edge),
                        )
                        .await?
                {
                    d.before = None
                }
            }
        }
        Ok(entries)
    }
}

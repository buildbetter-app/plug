//! Transactional, per-space work leases. Claim selection and renewal run in the space sequencer.
//! The state and scope filters compare the node's `state` and `scope_id` fields.
//! `claim_next` also accepts an outgoing edge kind and/or local target, combined with those filters.
//! A non-holder can release a lease with `force: true` and the boolean `admin` claim.
//! Use [lease_for_commit] to resolve a successful `claim_next` while the lease is active.
use async_trait::async_trait;
use plug_model::{
    ActorId, ApiError, Commit, Digest, EdgeKindKey, Endpoint, ErrorCode, Node, NodeId,
    OntologyDocument, Precondition, Revision, SpaceId, TraitDef, TypeKey,
};
use plug_plugin_api::{
    ActionAvailability, ActorContext, GraphPlugin, GraphPluginManifest, MutationPhaseCtx,
    OntologyCompileView, PluginCommand, PluginCommandPlan, PluginCommandSpec, PluginIntent,
    PluginStateOp, StorageReader,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const PLUGIN_ID: &str = "std.work_lease";
pub const CLAIMABLE: &str = "std.claimable";
const PREFIX: &[u8] = b"lease/";
const PLAN_MARKER: &[u8] = b"intent";

#[derive(Default)]
pub struct WorkLeasePlugin;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkLease {
    pub node_id: NodeId,
    pub holder: ActorId,
    pub agent_label: Option<String>,
    pub worktree: Option<String>,
    pub branch: Option<String>,
    pub acquired_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Serialize, Deserialize)]
struct StoredLease {
    #[serde(flatten)]
    lease: WorkLease,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acquired_revision: Option<Revision>,
}

fn key(id: NodeId) -> Vec<u8> {
    [PREFIX, id.as_bytes()].concat()
}

fn decode(bytes: &[u8]) -> Result<StoredLease, ApiError> {
    serde_json::from_slice(bytes).map_err(|e| {
        ApiError::new(
            ErrorCode::InternalError,
            format!("invalid stored lease: {e}"),
        )
    })
}

async fn stored(
    reader: &dyn StorageReader,
    id: NodeId,
    now: i64,
) -> Result<Option<StoredLease>, ApiError> {
    reader
        .get_plugin_state(&PLUGIN_ID.into(), &key(id), now)
        .await?
        .as_deref()
        .map(decode)
        .transpose()
}

/// Returns the active lease as of the supplied clock time. Expiry is exclusive.
pub async fn get_lease(
    reader: &dyn StorageReader,
    node_id: NodeId,
    now_ms: i64,
) -> Result<Option<WorkLease>, ApiError> {
    Ok(stored(reader, node_id, now_ms).await?.map(|r| r.lease))
}

async fn active(reader: &dyn StorageReader, now: i64) -> Result<Vec<StoredLease>, ApiError> {
    let rows = reader
        .scan_plugin_state(&PLUGIN_ID.into(), PREFIX, now, i64::MAX as usize)
        .await?;
    rows.into_iter().map(|(_, bytes)| decode(&bytes)).collect()
}

pub async fn list_active_leases(
    reader: &dyn StorageReader,
    now_ms: i64,
) -> Result<Vec<WorkLease>, ApiError> {
    Ok(active(reader, now_ms)
        .await?
        .into_iter()
        .map(|r| r.lease)
        .collect())
}

/// Resolves an acquisition commit while its lease is still active (including after a heartbeat).
pub async fn lease_for_commit(
    reader: &dyn StorageReader,
    commit: &Commit,
    now_ms: i64,
) -> Result<Option<WorkLease>, ApiError> {
    if reader.space_meta().await?.incarnation != commit.incarnation {
        return Ok(None);
    }
    Ok(active(reader, now_ms)
        .await?
        .into_iter()
        .find(|r| r.acquired_revision == Some(commit.revision))
        .map(|r| r.lease))
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    default_ttl_ms: i64,
    max_ttl_ms: i64,
    claimable_states: Option<Vec<String>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_ttl_ms: 300_000,
            max_ttl_ms: 3_600_000,
            claimable_states: None,
        }
    }
}

fn config(ontology: &OntologyDocument, ty: &TypeKey) -> Result<Option<Config>, ApiError> {
    let Some(binding) = ontology.node_types.get(ty).and_then(|def| {
        def.compose
            .iter()
            .find(|t| t.trait_key.as_str() == CLAIMABLE)
    }) else {
        return Ok(None);
    };
    let cfg: Config = if binding.config.is_null() {
        Config::default()
    } else {
        serde_json::from_value(binding.config.clone())
            .map_err(|e| ApiError::new(ErrorCode::OntologyViolation, e.to_string()))?
    };
    if cfg.default_ttl_ms <= 0 || cfg.default_ttl_ms > cfg.max_ttl_ms {
        return Err(ApiError::new(
            ErrorCode::OntologyViolation,
            "default_ttl_ms must be positive and within max_ttl_ms",
        ));
    }
    Ok(Some(cfg))
}

impl Config {
    fn allows_state(&self, node: &Node) -> bool {
        self.claimable_states.as_ref().is_none_or(|states| {
            node.fields
                .get("state")
                .and_then(Value::as_str)
                .is_some_and(|s| states.iter().any(|v| v == s))
        })
    }

    fn expiry(&self, now: i64, ttl: Option<i64>) -> Result<i64, ApiError> {
        let ttl = ttl.unwrap_or(self.default_ttl_ms);
        if ttl <= 0 || ttl > self.max_ttl_ms {
            return Err(invalid("ttl_ms outside std.claimable limits"));
        }
        now.checked_add(ttl)
            .ok_or_else(|| invalid("lease expiry overflows i64"))
    }
}

#[derive(Deserialize)]
struct ClaimOptions {
    ttl_ms: Option<i64>,
    agent_label: Option<String>,
    worktree: Option<String>,
    branch: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "name", content = "params", deny_unknown_fields)]
enum Command {
    #[serde(rename = "lease.claim")]
    Claim {
        node_id: NodeId,
        #[serde(flatten)]
        options: ClaimOptions,
    },
    #[serde(rename = "lease.claim_next")]
    Next {
        node_type: Option<TypeKey>,
        state: Option<String>,
        scope_id: Option<NodeId>,
        edge_kind: Option<EdgeKindKey>,
        edge_to: Option<NodeId>,
        #[serde(flatten)]
        options: ClaimOptions,
    },
    #[serde(rename = "lease.heartbeat")]
    Heartbeat {
        node_id: NodeId,
        ttl_ms: Option<i64>,
    },
    #[serde(rename = "lease.release")]
    Release {
        node_id: NodeId,
        #[serde(default)]
        force: bool,
    },
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::InvalidRequest, message)
}

fn parse(name: &str, params: &Value) -> Result<Command, ApiError> {
    if !params.is_object() {
        return Err(invalid("command params must be an object"));
    }
    let cmd: Command = serde_json::from_value(json!({"name":name,"params":params}))
        .map_err(|e| invalid(e.to_string()))?;
    if cmd.ttl().is_some_and(|t| t <= 0) {
        return Err(invalid("ttl_ms must be positive"));
    }
    Ok(cmd)
}

impl Command {
    fn ttl(&self) -> Option<i64> {
        match self {
            Self::Claim { options, .. } | Self::Next { options, .. } => options.ttl_ms,
            Self::Heartbeat { ttl_ms, .. } => *ttl_ms,
            Self::Release { .. } => None,
        }
    }
}

async fn ontology(reader: &dyn StorageReader) -> Result<OntologyDocument, ApiError> {
    let rev = reader.space_meta().await?.ontology_rev;
    reader
        .get_ontology(rev)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::InternalError, "current ontology missing"))
}

fn target_allowed(actor: &ActorContext, id: NodeId) -> bool {
    actor
        .caveats
        .allowed_targets
        .as_ref()
        .is_none_or(|ids| ids.contains(&id))
}

async fn claimable(ctx: &MutationPhaseCtx<'_>, id: NodeId) -> Result<(Node, Config), ApiError> {
    if !target_allowed(ctx.actor, id) {
        return Err(ApiError::new(
            ErrorCode::Forbidden,
            "target outside credential caveats",
        ));
    }
    let node = ctx
        .reader
        .get_node(id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, format!("node {id} not found")))?;
    let cfg = config(ctx.ontology, &node.node_type)?.ok_or_else(|| {
        ApiError::new(
            ErrorCode::OntologyViolation,
            "node does not compose std.claimable",
        )
    })?;
    Ok((node, cfg))
}

fn save(ctx: &mut MutationPhaseCtx<'_>, row: StoredLease) -> Result<(), ApiError> {
    let bytes = serde_json::to_vec(&row)
        .map_err(|e| ApiError::new(ErrorCode::InternalError, e.to_string()))?;
    ctx.set_plugin_state(key(row.lease.node_id), bytes, Some(row.lease.expires_at_ms));
    Ok(())
}

async fn acquire(
    ctx: &mut MutationPhaseCtx<'_>,
    id: NodeId,
    cfg: Config,
    options: ClaimOptions,
) -> Result<(), ApiError> {
    let expires_at_ms = cfg.expiry(ctx.now_ms, options.ttl_ms)?;
    let acquired_revision = ctx.reader.space_meta().await?.head_rev.next();
    let lease = WorkLease {
        node_id: id,
        holder: ctx.actor.id.clone(),
        agent_label: options.agent_label,
        worktree: options.worktree,
        branch: options.branch,
        acquired_at_ms: ctx.now_ms,
        expires_at_ms,
    };
    save(
        ctx,
        StoredLease {
            lease,
            acquired_revision: Some(acquired_revision),
        },
    )
}

async fn matches_edge(
    reader: &dyn StorageReader,
    from: NodeId,
    kind: Option<&EdgeKindKey>,
    target: Option<NodeId>,
) -> Result<bool, ApiError> {
    match (kind, target) {
        (None, None) => Ok(true),
        (Some(kind), Some(id)) => Ok(reader.has_edge(from, kind, &Endpoint::Local(id)).await?),
        (Some(kind), None) => Ok(!reader.list_edges_out(from, Some(kind)).await?.is_empty()),
        (None, Some(id)) => Ok(reader
            .list_edges_out(from, None)
            .await?
            .iter()
            .any(|e| e.to == Endpoint::Local(id))),
    }
}

async fn apply(ctx: &mut MutationPhaseCtx<'_>, cmd: Command) -> Result<(), ApiError> {
    match cmd {
        Command::Claim { node_id, options } => {
            let (node, cfg) = claimable(ctx, node_id).await?;
            if !cfg.allows_state(&node) {
                return Err(ApiError::new(
                    ErrorCode::PreconditionFailed,
                    "node state is not claimable",
                ));
            }
            if get_lease(ctx.reader, node_id, ctx.now_ms).await?.is_some() {
                return Err(ApiError::new(
                    ErrorCode::AlreadyExists,
                    "node has an active lease",
                ));
            }
            acquire(ctx, node_id, cfg, options).await
        }
        Command::Next {
            node_type,
            state,
            scope_id,
            edge_kind,
            edge_to,
            options,
        } => {
            let scope = scope_id.map(|id| id.to_string());
            let mut after = None;
            const PAGE: usize = 64;
            loop {
                let rows = ctx
                    .reader
                    .scan_nodes(node_type.as_ref(), after, PAGE)
                    .await?;
                let done = rows.len() < PAGE;
                for node in rows {
                    after = Some(node.id);
                    if !target_allowed(ctx.actor, node.id)
                        || state.as_deref().is_some_and(|s| {
                            node.fields.get("state").and_then(Value::as_str) != Some(s)
                        })
                        || scope.as_deref().is_some_and(|s| {
                            node.fields.get("scope_id").and_then(Value::as_str) != Some(s)
                        })
                    {
                        continue;
                    }
                    let Some(cfg) = config(ctx.ontology, &node.node_type)? else {
                        continue;
                    };
                    if cfg.allows_state(&node)
                        && options.ttl_ms.is_none_or(|ttl| ttl <= cfg.max_ttl_ms)
                        && matches_edge(ctx.reader, node.id, edge_kind.as_ref(), edge_to).await?
                        && get_lease(ctx.reader, node.id, ctx.now_ms).await?.is_none()
                    {
                        return acquire(ctx, node.id, cfg, options).await;
                    }
                }
                if done {
                    return Err(ApiError::new(
                        ErrorCode::NotFound,
                        "no available claimable node matches the filters and TTL",
                    ));
                }
            }
        }
        Command::Heartbeat { node_id, ttl_ms } => {
            let (_, cfg) = claimable(ctx, node_id).await?;
            let mut row = stored(ctx.reader, node_id, ctx.now_ms)
                .await?
                .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "no active lease"))?;
            if row.lease.holder != ctx.actor.id {
                return Err(ApiError::new(
                    ErrorCode::Forbidden,
                    "heartbeat requires the lease holder",
                ));
            }
            row.lease.expires_at_ms = cfg.expiry(ctx.now_ms, ttl_ms)?;
            save(ctx, row)
        }
        Command::Release { node_id, force } => {
            claimable(ctx, node_id).await?;
            let lease = get_lease(ctx.reader, node_id, ctx.now_ms)
                .await?
                .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "no active lease"))?;
            if lease.holder != ctx.actor.id && !(force && is_admin(ctx.actor)) {
                return Err(ApiError::new(
                    ErrorCode::Forbidden,
                    "release requires the holder or an explicit admin force",
                ));
            }
            ctx.delete_plugin_state(key(node_id));
            Ok(())
        }
    }
}

fn is_admin(actor: &ActorContext) -> bool {
    actor.claims.get("admin").and_then(Value::as_bool) == Some(true)
}

fn command_spec(
    name: &str,
    description: &str,
    required: &[&str],
    properties: Value,
) -> PluginCommandSpec {
    PluginCommandSpec {
        name: name.into(),
        description: description.into(),
        params_schema: json!({
            "type":"object","properties":properties,"required":required,"additionalProperties":false
        }),
    }
}

#[async_trait]
impl GraphPlugin for WorkLeasePlugin {
    fn manifest(&self) -> GraphPluginManifest {
        let text = json!({"type":"string"});
        let ttl = json!({"type":"integer","minimum":1});
        let mut claim = json!({"agent_label":text,"worktree":text,"branch":text,"ttl_ms":ttl});
        let mut next = claim.clone();
        claim["node_id"] = text.clone();
        for k in ["node_type", "state", "scope_id", "edge_kind", "edge_to"] {
            next[k] = text.clone();
        }
        GraphPluginManifest {
            skills: vec![
                serde_json::from_str(include_str!("skill.json")).expect("valid built-in skill"),
            ],
            plugin_id: PLUGIN_ID.into(),
            traits: vec![TraitDef {
                key: CLAIMABLE.into(),
                owner_plugin: Some(PLUGIN_ID.into()),
                config_schema: json!({
                    "type":["object","null"],"properties":{"default_ttl_ms":ttl,"max_ttl_ms":ttl,
                    "claimable_states":{"type":"array","items":text}},"additionalProperties":false
                }),
                fields_schema: json!({"type":"object"}),
                owned_fields: vec![],
                allow_direct_write: false,
                indexes: vec![],
            }],
            default_node_types: Default::default(),
            default_edge_types: Default::default(),
            commands: vec![
                command_spec(
                    "lease.claim",
                    "Acquire a lease on a node",
                    &["node_id"],
                    claim,
                ),
                command_spec(
                    "lease.claim_next",
                    "Acquire the next available matching node",
                    &[],
                    next,
                ),
                command_spec(
                    "lease.heartbeat",
                    "Renew an active lease",
                    &["node_id"],
                    json!({"node_id":text,"ttl_ms":ttl}),
                ),
                command_spec(
                    "lease.release",
                    "Release a lease",
                    &["node_id"],
                    json!({"node_id":text,"force":{"type":"boolean"}}),
                ),
            ],
        }
    }

    fn validate_ontology(&self, ctx: &OntologyCompileView<'_>) -> Result<(), ApiError> {
        for ty in ctx.ontology.node_types.keys() {
            config(ctx.ontology, ty)?;
        }
        Ok(())
    }

    async fn handle_command(
        &self,
        _space: &SpaceId,
        actor: &ActorContext,
        cmd: &PluginCommand,
        reader: &dyn StorageReader,
        now: i64,
    ) -> Result<PluginCommandPlan, ApiError> {
        let command = parse(cmd.name.as_str(), &cmd.params)?;
        let target = match command {
            Command::Claim { node_id, .. }
            | Command::Heartbeat { node_id, .. }
            | Command::Release { node_id, .. } => Some(node_id),
            Command::Next { .. } => None,
        };
        if let Some(id) = target
            && !target_allowed(actor, id)
        {
            return Err(ApiError::new(
                ErrorCode::Forbidden,
                "target outside credential caveats",
            ));
        }
        if let Some(ttl) = command.ttl() {
            now.checked_add(ttl)
                .ok_or_else(|| invalid("lease expiry overflows i64"))?;
            let ty = match (&command, target) {
                (Command::Next { node_type, .. }, _) => node_type.clone(),
                (_, Some(id)) => reader.get_node(id).await?.map(|node| node.node_type),
                _ => None,
            };
            if let Some(ty) = ty
                && let Some(cfg) = config(&ontology(reader).await?, &ty)?
            {
                cfg.expiry(now, Some(ttl))?;
            }
        }
        let mut plan = PluginCommandPlan::default();
        // The kernel admits state-only plans, but rejects an empty changeset with only intents.
        // This private marker is consumed before any storage operations are applied.
        plan.plugin_state_ops.push(PluginStateOp::Delete {
            plugin_id: PLUGIN_ID.into(),
            key: PLAN_MARKER.to_vec(),
        });
        // Kernel idempotency hashes only the ChangeSet. A targetless precondition carries the
        // request digest without conditioning claim_next on an unlocked snapshot.
        plan.changeset.expect.push(Precondition {
            target: None,
            rev: None,
            ontology_rev: None,
            field: None,
            value_hash: Some(Digest::of_bytes(cmd.params.to_string().as_bytes())),
        });
        plan.intents.push(PluginIntent {
            plugin_id: PLUGIN_ID.into(),
            kind: cmd.name.clone(),
            target,
            payload: cmd.params.clone(),
        });
        Ok(plan)
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        for (id, previous) in ctx.before_nodes {
            if !ctx.nodes.contains_key(id) && config(ctx.ontology, &previous.node_type)?.is_some() {
                ctx.delete_plugin_state(key(*id));
            }
        }
        if !ctx.intents.is_empty() {
            // State-only commits have no node diff on which the kernel can recheck expiry.
            if ctx
                .actor
                .caveats
                .expires_at_ms
                .is_some_and(|expiry| expiry <= ctx.now_ms)
            {
                return Err(ApiError::new(
                    ErrorCode::TokenExpired,
                    "credential expired before lease commit",
                ));
            }
            ctx.plugin_state_ops.retain(|op| {
                !matches!(op, PluginStateOp::Delete { plugin_id, key }
                    if plugin_id == &ctx.plugin_id && key == PLAN_MARKER)
            });
        }
        for intent in ctx.intents {
            apply(ctx, parse(intent.kind.as_str(), &intent.payload)?).await?;
        }
        Ok(())
    }

    async fn introspect_actions(
        &self,
        _space: &SpaceId,
        actor: &ActorContext,
        node: &Node,
        reader: &dyn StorageReader,
        now: i64,
    ) -> Result<Vec<ActionAvailability>, ApiError> {
        let ontology = ontology(reader).await?;
        let Some(cfg) = config(&ontology, &node.node_type)? else {
            return Ok(vec![]);
        };
        let lease = get_lease(reader, node.id, now).await?;
        let mine = lease.as_ref().is_some_and(|l| l.holder == actor.id);
        let action = |name: &str, available: bool, reason: &str| {
            let allowed = target_allowed(actor, node.id);
            let reasons = if !allowed {
                vec!["target outside credential caveats".into()]
            } else if available {
                vec![]
            } else {
                vec![reason.into()]
            };
            ActionAvailability {
                plugin_id: PLUGIN_ID.into(),
                action: name.into(),
                available: available && allowed,
                unmet_reasons: reasons,
            }
        };
        Ok(vec![
            action(
                "lease.claim",
                lease.is_none() && cfg.allows_state(node),
                if lease.is_some() {
                    "lease is active"
                } else {
                    "state is not claimable"
                },
            ),
            action(
                "lease.heartbeat",
                mine,
                "an active lease held by the caller is required",
            ),
            action(
                "lease.release",
                mine || (lease.is_some() && is_admin(actor)),
                "requires an active lease held by the caller or admin force",
            ),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_bounds_and_offset_overflow_are_checked() {
        let cfg = Config::default();
        assert_eq!(cfg.expiry(123, None).unwrap(), 300_123);
        assert_eq!(cfg.expiry(123, Some(3_600_000)).unwrap(), 3_600_123);
        for (now, ttl) in [(0, 0), (0, -1), (0, 3_600_001), (i64::MAX, 1)] {
            assert_eq!(
                cfg.expiry(now, Some(ttl)).unwrap_err().code,
                ErrorCode::InvalidRequest
            );
        }
    }

    #[test]
    fn malformed_claim_params_are_rejected_before_planning() {
        for params in [
            json!([]),
            json!({"ttl_ms":"10"}),
            json!({"force":true}),
            json!({"scope_id":"bad/id"}),
        ] {
            assert!(parse("lease.claim_next", &params).is_err(), "{params}");
        }
    }

    #[test]
    fn bootstrap_leases_can_use_the_public_record_format() {
        let data = json!({"node_id":NodeId::new(),"holder":"worker","acquired_at_ms":0,"expires_at_ms":10});
        let stored = decode(&serde_json::to_vec(&data).unwrap()).unwrap();
        assert_eq!(stored.lease.expires_at_ms, 10);
        assert!(stored.acquired_revision.is_none());
    }
}

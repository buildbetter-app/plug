//! Graph-backed identity. Only authorized plugin commands can modify the
//! credential mapping. Node fields may influence an explicit active_when
//! predicate but never supply a credential binding.
use async_trait::async_trait;
use plug_kernel::Kernel;
use plug_model::*;
use plug_plugin_api::*;
use plug_std_auth::{PRESENCE_ID, verified_rail_actor};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};

pub const PLUGIN_ID: &str = "std.principals";
const PRINCIPAL: &str = "std.principal";

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    require_human_presence_for_rail_apply: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalConfig {
    authenticatable: bool,
    active_when: Option<String>,
    #[serde(default)]
    human_presence_capable: bool,
}

fn denied() -> ApiError {
    ApiError::new(ErrorCode::Forbidden, "principal unavailable or disabled")
}
fn invalid(e: impl std::fmt::Display) -> ApiError {
    ApiError::new(ErrorCode::OntologyViolation, e.to_string())
}
fn settings(doc: &OntologyDocument) -> Result<Settings, ApiError> {
    Ok(doc
        .plugins
        .get(&PLUGIN_ID.into())
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()
        .map_err(invalid)?
        .unwrap_or_default())
}

fn config(doc: &OntologyDocument, ty: &TypeKey) -> Result<PrincipalConfig, ApiError> {
    let usage = doc
        .node_types
        .get(ty)
        .and_then(|d| d.compose.iter().find(|u| u.trait_key.as_str() == PRINCIPAL))
        .ok_or_else(denied)?;
    serde_json::from_value(usage.config.clone()).map_err(invalid)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    inner_plugin_id: String,
    actor_id: ActorId,
    node_id: Option<NodeId>,
}

/// Tuple encoding keeps provider and subject separate even if they contain
/// punctuation. The key and the NodeId value never enter the revision log.
fn binding_key(plugin: &str, subject: &ActorId) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(&("credential", plugin, subject)).map_err(invalid)
}

async fn resolve(
    reader: &dyn StorageReader,
    plugin: &str,
    subject: &ActorId,
    now: i64,
) -> Result<NodeId, ApiError> {
    let key = binding_key(plugin, subject)?;
    let row = reader
        .get_plugin_state(&PLUGIN_ID.into(), &key, now)
        .await?
        .ok_or_else(|| {
            ApiError::new(
                ErrorCode::Unauthenticated,
                "credential has no principal binding",
            )
        })?;
    serde_json::from_slice(&row).map_err(|_| denied())
}

async fn principal(
    reader: &dyn StorageReader,
    doc: &OntologyDocument,
    actor: &ActorContext,
    id: NodeId,
    now: i64,
    evaluator: Option<&dyn ExprEvaluator>,
) -> Result<(Node, PrincipalConfig), ApiError> {
    let node = reader.get_node(id).await?.ok_or_else(denied)?;
    let cfg = config(doc, &node.node_type)?;
    if !cfg.authenticatable {
        return Err(denied());
    }
    if let Some(expr) = &cfg.active_when {
        let eval = evaluator.ok_or_else(denied)?;
        if !eval
            .eval_bool(
                expr,
                &ExprEvalCtx {
                    actor,
                    space_id: &node.space_id,
                    ontology: Some(doc),
                    reader,
                    now_ms: now,
                    vars: [("node".into(), json!(node)), ("actor".into(), json!(actor))].into(),
                },
            )
            .await
            .map_err(|_| denied())?
        {
            return Err(denied());
        }
    }
    Ok((node, cfg))
}

pub struct PrincipalAuthenticationDecorator {
    inner: Vec<Arc<dyn AuthenticationPlugin>>,
    store: Arc<dyn StorageDriver>,
    clock: Arc<dyn Clock>,
    evaluator: Option<Arc<dyn ExprEvaluator>>,
}

impl PrincipalAuthenticationDecorator {
    pub fn new(
        inner: Vec<Arc<dyn AuthenticationPlugin>>,
        store: Arc<dyn StorageDriver>,
        clock: Arc<dyn Clock>,
        evaluator: Option<Arc<dyn ExprEvaluator>>,
    ) -> Self {
        Self {
            inner,
            store,
            clock,
            evaluator,
        }
    }

    async fn decorate(
        &self,
        req: &AuthenticationRequest,
        plugin: &str,
        mut actor: ActorContext,
    ) -> Result<ActorContext, ApiError> {
        let now = self.clock.now_ms();
        plug_kernel::auth::enforce_actor_caveats(&actor, &req.space_id, now)?;
        let reader = self.store.snapshot(&req.space_id).await?;
        let id = resolve(reader.as_ref(), plugin, &actor.id, now).await?;
        let meta = reader.space_meta().await?;
        let doc = reader
            .get_ontology(meta.ontology_rev)
            .await?
            .ok_or_else(denied)?;
        let (node, cfg) = principal(
            reader.as_ref(),
            &doc,
            &actor,
            id,
            now,
            self.evaluator.as_deref(),
        )
        .await?;
        actor.id = ActorId::new(format!("node:{id}"))?;
        actor.authentication_plugin = plugin.into();
        actor.claims.insert("principal_node_id".into(), json!(id));
        actor
            .claims
            .insert("principal_type".into(), json!(node.node_type));
        actor.claims.insert(
            "human_presence_capable".into(),
            json!(cfg.human_presence_capable),
        );
        actor.claims.remove("human_presence_verified");
        if plugin != PRESENCE_ID {
            actor.claims.remove("presence_nonce");
        }
        Ok(actor)
    }
}

#[async_trait]
impl AuthenticationPlugin for PrincipalAuthenticationDecorator {
    fn id(&self) -> &str {
        PLUGIN_ID
    }
    async fn authenticate(
        &self,
        req: &AuthenticationRequest,
    ) -> Result<AuthenticationOutcome, ApiError> {
        for plugin in &self.inner {
            match plugin.authenticate(req).await? {
                AuthenticationOutcome::Abstain => continue,
                AuthenticationOutcome::Rejected(e) => {
                    return Ok(AuthenticationOutcome::Rejected(e));
                }
                AuthenticationOutcome::Authenticated(actor) => {
                    return Ok(match self.decorate(req, plugin.id(), actor).await {
                        Ok(a) => AuthenticationOutcome::Authenticated(a),
                        Err(e) => AuthenticationOutcome::Rejected(e),
                    });
                }
            }
        }
        Ok(AuthenticationOutcome::Abstain)
    }
}

pub struct PrincipalsPlugin {
    store: Arc<dyn StorageDriver>,
    evaluator: Option<Arc<dyn ExprEvaluator>>,
}

impl PrincipalsPlugin {
    pub fn new(store: Arc<dyn StorageDriver>, evaluator: Option<Arc<dyn ExprEvaluator>>) -> Self {
        Self { store, evaluator }
    }

    pub async fn bind_credential(
        &self,
        kernel: &Kernel,
        admin: &ActorContext,
        space: &SpaceId,
        plugin: &str,
        subject: &ActorId,
        node_id: NodeId,
    ) -> Result<Commit, ApiError> {
        kernel
            .invoke_plugin_command(
                admin,
                space,
                PluginCommand {
                    plugin_id: PLUGIN_ID.into(),
                    name: "bind_credential".into(),
                    params: json!({"inner_plugin_id":plugin,"actor_id":subject,"node_id":node_id}),
                },
                None,
                false,
            )
            .await
    }
    pub async fn revoke_credential(
        &self,
        kernel: &Kernel,
        admin: &ActorContext,
        space: &SpaceId,
        plugin: &str,
        subject: &ActorId,
    ) -> Result<Commit, ApiError> {
        kernel
            .invoke_plugin_command(
                admin,
                space,
                PluginCommand {
                    plugin_id: PLUGIN_ID.into(),
                    name: "revoke_credential".into(),
                    params: json!({"inner_plugin_id":plugin,"actor_id":subject}),
                },
                None,
                false,
            )
            .await
    }
}

#[async_trait]
impl GraphPlugin for PrincipalsPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        let trait_def = TraitDef {
            key: PRINCIPAL.into(),
            owner_plugin: Some(PLUGIN_ID.into()),
            config_schema: json!({"type":"object","required":["authenticatable"],"properties":{"authenticatable":{"type":"boolean"},"active_when":{"type":"string"},"human_presence_capable":{"type":"boolean"}},"additionalProperties":false}),
            fields_schema: json!({"type":"object"}),
            owned_fields: vec![],
            allow_direct_write: false,
            indexes: vec![],
        };
        let commands=[("bind_credential","Bind a verified credential to a principal",vec!["inner_plugin_id","actor_id","node_id"]),
            ("revoke_credential","Remove a credential binding",vec!["inner_plugin_id","actor_id"])].into_iter()
            .map(|(name,desc,keys)|PluginCommandSpec{name:name.into(),description:desc.into(),
                params_schema:json!({"type":"object","required":keys,"properties":keys.iter().map(|k|(*k,json!({"type":"string"}))).collect::<BTreeMap<_,_>>(),"additionalProperties":false})}).collect();
        GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: PLUGIN_ID.into(),
            traits: vec![trait_def],
            commands,
            default_node_types: Default::default(),
            default_edge_types: Default::default(),
        }
    }

    fn validate_ontology(&self, ctx: &OntologyCompileView<'_>) -> Result<(), ApiError> {
        settings(ctx.ontology)?;
        for def in ctx.ontology.node_types.values() {
            for usage in def
                .compose
                .iter()
                .filter(|u| u.trait_key.as_str() == PRINCIPAL)
            {
                let cfg: PrincipalConfig =
                    serde_json::from_value(usage.config.clone()).map_err(invalid)?;
                if let Some(expr) = cfg.active_when {
                    self.evaluator
                        .as_ref()
                        .ok_or_else(|| invalid("active_when requires an ExprEvaluator"))?
                        .validate_expr(&expr)?;
                }
            }
        }
        Ok(())
    }

    async fn handle_command(
        &self,
        _: &SpaceId,
        _: &ActorContext,
        cmd: &PluginCommand,
        reader: &dyn StorageReader,
        _: i64,
    ) -> Result<PluginCommandPlan, ApiError> {
        let binding: Binding = serde_json::from_value(cmd.params.clone())
            .map_err(|_| ApiError::new(ErrorCode::InvalidRequest, "invalid credential binding"))?;
        PluginId::parse(&binding.inner_plugin_id)?;
        ActorId::new(binding.actor_id.as_str())?;
        let key = binding_key(&binding.inner_plugin_id, &binding.actor_id)?;
        let op = match (cmd.name.as_str(), binding.node_id) {
            ("bind_credential", Some(id)) => PluginStateOp::Set {
                plugin_id: PLUGIN_ID.into(),
                key,
                value: serde_json::to_vec(&id).map_err(invalid)?,
                expires_at_ms: None,
            },
            ("revoke_credential", None) => PluginStateOp::Delete {
                plugin_id: PLUGIN_ID.into(),
                key,
            },
            _ => {
                return Err(ApiError::new(
                    ErrorCode::InvalidRequest,
                    "invalid credential command or node_id",
                ));
            }
        };
        // Bind command admission and target eligibility to the same snapshot
        // used inside the sequencer, including concurrent binding/revocation.
        let meta = reader.space_meta().await?;
        Ok(PluginCommandPlan {
            plugin_state_ops: vec![op],
            intents: vec![PluginIntent {
                plugin_id: PLUGIN_ID.into(),
                kind: cmd.name.clone(),
                target: binding.node_id,
                payload: json!(meta.head_rev),
            }],
            ..Default::default()
        })
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        for intent in ctx.intents {
            if intent.payload != json!(ctx.reader.space_meta().await?.head_rev) {
                return Err(ApiError::new(
                    ErrorCode::WriteConflict,
                    "credential state changed during command admission",
                ));
            }
            if let Some(id) = intent.target {
                let node = ctx.reader.get_node(id).await?.ok_or_else(denied)?;
                if !config(ctx.ontology, &node.node_type)?.authenticatable {
                    return Err(denied());
                }
            }
        }
        Ok(())
    }

    async fn before_rail_apply(
        &self,
        space: &SpaceId,
        actor: &ActorContext,
        candidate: &OntologyDocument,
        reader: &dyn StorageReader,
        now: i64,
    ) -> Result<(), ApiError> {
        // The hook reader exposes candidate ontology metadata. Read the active
        // version separately so disabling the gate also needs an assertion.
        let base = self.store.snapshot(space).await?;
        let meta = base.space_meta().await?;
        let staged = reader.space_meta().await?;
        if meta.incarnation != staged.incarnation
            || meta.head_rev != staged.head_rev
            || meta.ontology_rev.checked_add(1) != Some(candidate.version)
        {
            return Err(ApiError::new(ErrorCode::PlanStale, "rail base changed"));
        }
        let doc = base
            .get_ontology(meta.ontology_rev)
            .await?
            .ok_or_else(denied)?;
        if !settings(&doc)?.require_human_presence_for_rail_apply
            && !settings(candidate)?.require_human_presence_for_rail_apply
        {
            return Ok(());
        }
        let nonce = actor
            .claims
            .get("presence_nonce")
            .and_then(Value::as_str)
            .ok_or_else(denied)?;
        if actor.authentication_plugin != PRESENCE_ID {
            return Err(denied());
        }
        // Same canonical digest as Kernel::rail_plan (little-endian base
        // revision followed by serialized candidate ontology).
        let mut digest = blake3::Hasher::new();
        digest.update(&meta.ontology_rev.to_le_bytes());
        digest.update(&serde_json::to_vec(candidate).map_err(invalid)?);
        let subject = verified_rail_actor(
            reader,
            space,
            nonce,
            Digest(*digest.finalize().as_bytes()),
            meta.ontology_rev,
            now,
        )
        .await?;
        let id = resolve(reader, PRESENCE_ID, &subject, now).await?;
        if actor.id.as_str() != format!("node:{id}") {
            return Err(denied());
        }
        let (_, cfg) = principal(reader, &doc, actor, id, now, self.evaluator.as_deref()).await?;
        if !cfg.human_presence_capable {
            return Err(denied());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_key_encodes_provider_and_subject_as_separate_components() {
        let a = binding_key("external.a", &ActorId::new("b.c").unwrap()).unwrap();
        let b = binding_key("external.a.b", &ActorId::new("c").unwrap()).unwrap();
        assert_ne!(a, b);
        assert_eq!(
            serde_json::from_slice::<(String, String, String)>(&a).unwrap(),
            ("credential".into(), "external.a".into(), "b.c".into())
        );
    }
}

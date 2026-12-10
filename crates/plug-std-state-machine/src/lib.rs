//! Ontology-configured finite state machines for Plug nodes.
mod config;

use std::{collections::BTreeMap, fmt::Display, sync::Arc};

use async_trait::async_trait;
pub use config::{GuardDef, MachineDef, StateDef, TransitionDef};
use config::{Machines, Selection, machines};
use plug_model::graph::JsonMap;
use plug_model::{
    ApiError, ChangeSet, ErrorCode, Node, NodeId, NodeRef, OntologyDocument, Op, Precondition,
    Revision, SpaceId, TraitDef,
};
use plug_plugin_api::{
    ActionAvailability, ActorContext, ExprEvalCtx, ExprEvaluator, GraphPlugin, GraphPluginManifest,
    MutationPhaseCtx, OntologyCompileView, PluginCommand, PluginCommandPlan, PluginCommandSpec,
    PluginIntent, PluginStateOp, StorageReader, ValidationPhaseCtx,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const PLUGIN_ID: &str = "std.state_machine";
pub const STATEFUL: &str = "std.stateful";

#[derive(Default)]
pub struct StateMachinePlugin {
    evaluator: Option<Arc<dyn ExprEvaluator>>,
}

fn invalid_config(msg: impl Display) -> ApiError {
    ApiError::new(ErrorCode::OntologyViolation, msg.to_string())
}

fn invalid_request(msg: impl Display) -> ApiError {
    ApiError::new(ErrorCode::InvalidRequest, msg.to_string())
}

fn protected(field: &str) -> ApiError {
    ApiError::new(
        ErrorCode::OwnedFieldProtected,
        format!("field '{field}' requires a transition intent"),
    )
}

fn node_machines(doc: &OntologyDocument, node: &Node) -> Result<Machines, ApiError> {
    let def = doc
        .node_types
        .get(&node.node_type)
        .ok_or_else(|| invalid_config("unknown node type"))?;
    machines(def)
}

async fn ontology(reader: &dyn StorageReader) -> Result<(u64, OntologyDocument), ApiError> {
    let rev = reader.space_meta().await?.ontology_rev;
    reader
        .get_ontology(rev)
        .await?
        .map(|doc| (rev, doc))
        .ok_or_else(|| invalid_config("missing current ontology"))
}

// The kernel checks ownership of private ops at command entry. Phase 2 can read
// this authorization from its overlay even though it cannot see the original intent.
#[derive(Serialize, Deserialize)]
struct AuthorizedTransition {
    from_revision: Revision,
    selection: Selection,
}

impl StateMachinePlugin {
    pub fn new(evaluator: Option<Arc<dyn ExprEvaluator>>) -> Self {
        Self { evaluator }
    }

    async fn unmet(
        &self,
        transition: &TransitionDef,
        ctx: &ExprEvalCtx<'_>,
        after: &Node,
    ) -> Result<Vec<ApiError>, ApiError> {
        let mut unmet: Vec<_> = transition
            .required_fields
            .iter()
            .filter(|f| after.fields.get(*f).is_none_or(Value::is_null))
            .map(|f| invalid_config(format!("missing required field '{f}'")))
            .collect();
        for guard in &transition.guards {
            let evaluator = self
                .evaluator
                .as_deref()
                .ok_or_else(|| invalid_config("missing guard evaluator"))?;
            match evaluator.eval_bool(&guard.when, ctx).await {
                Ok(true) => {}
                Ok(false) => unmet.push(invalid_config(&guard.hint).with_hint(&guard.hint)),
                Err(err) => unmet.push(err.with_hint(&guard.hint)),
            }
        }
        Ok(unmet)
    }
}

fn guard_vars(
    before: &Node,
    after: &Node,
    name: &str,
    transition: &TransitionDef,
    reason: Option<&str>,
) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("before".into(), json!(before)),
        ("node".into(), json!(after)),
        ("machine".into(), json!(name)),
        ("action".into(), json!(transition.action)),
        ("to_state".into(), json!(transition.to)),
        ("reason".into(), json!(reason)),
    ])
}

#[derive(Deserialize)]
struct CommandParams {
    node_id: NodeId,
    #[serde(flatten)]
    selection: Selection,
    #[serde(default)]
    patch_fields: JsonMap,
}

#[async_trait]
impl GraphPlugin for StateMachinePlugin {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            skills: vec![
                serde_json::from_str(include_str!("skill.json")).expect("valid built-in skill"),
            ],
            plugin_id: PLUGIN_ID.into(),
            traits: vec![TraitDef {
                key: STATEFUL.into(),
                owner_plugin: Some(PLUGIN_ID.into()),
                config_schema: json!({"type":"object"}),
                fields_schema: json!({"type":"object"}),
                owned_fields: vec!["state".into()],
                // Explicit initial values are legal on create. Updates are policed by both hooks.
                allow_direct_write: true,
                indexes: vec![],
            }],
            commands: vec![PluginCommandSpec {
                name: "transition".into(),
                description: "Apply an outgoing transition to a stateful node.".into(),
                params_schema: json!({"type":"object","required":["node_id","action"],"properties":{
                    "node_id":{"type":"string"},"action":{"type":"string"},"machine":{"type":"string"},
                    "to_state":{"type":"string"},"reason":{"type":"string"},"patch_fields":{"type":"object"}
                }}),
            }],
            default_node_types: BTreeMap::new(),
            default_edge_types: BTreeMap::new(),
        }
    }

    fn validate_ontology(&self, ctx: &OntologyCompileView<'_>) -> Result<(), ApiError> {
        for def in ctx.ontology.node_types.values() {
            let machines = machines(def)?;
            config::validate(&machines, self.evaluator.as_deref())?;
            for usage in &def.compose {
                if let Some(other) = ctx.ontology.traits.get(&usage.trait_key) {
                    for m in machines.values() {
                        if other.owned_fields.iter().any(|f| f.as_str() == m.field) {
                            return Err(invalid_config(format!(
                                "state field '{}' owned by '{}'",
                                m.field, other.key
                            )));
                        }
                    }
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
        if cmd.name != "transition" {
            return Err(invalid_request(format!("unknown command '{}'", cmd.name)));
        }
        let p: CommandParams = CommandParams::deserialize(&cmd.params).map_err(invalid_request)?;
        let node = reader
            .get_node(p.node_id)
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "transition target not found"))?;
        let (ontology_rev, doc) = ontology(reader).await?;
        let machines = node_machines(&doc, &node)?;
        p.selection.resolve(&machines, &node)?;
        for field in p.patch_fields.keys() {
            if field == "state" || machines.values().any(|m| &m.field == field) {
                return Err(protected(field));
            }
        }
        let target = NodeRef::Id(p.node_id);
        Ok(PluginCommandPlan {
            changeset: ChangeSet {
                // Even with no patch this stages the node, its revision diff and patch authorization.
                ops: vec![Op::PatchNode {
                    target: target.clone(),
                    fields: p.patch_fields,
                }],
                expect: vec![Precondition {
                    target: Some(target),
                    rev: Some(node.rev),
                    ontology_rev: Some(ontology_rev),
                    field: None,
                    value_hash: None,
                }],
            },
            intents: vec![PluginIntent {
                plugin_id: PLUGIN_ID.into(),
                kind: "transition".into(),
                target: Some(p.node_id),
                payload: json!(p.selection),
            }],
            plugin_state_ops: vec![PluginStateOp::Set {
                plugin_id: PLUGIN_ID.into(),
                key: p.node_id.as_bytes().to_vec(),
                value: serde_json::to_vec(&AuthorizedTransition {
                    from_revision: node.rev,
                    selection: p.selection,
                })
                .map_err(invalid_config)?,
                expires_at_ms: None,
            }],
            ..Default::default()
        })
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        for node in ctx.nodes.values_mut() {
            let machines = node_machines(ctx.ontology, node)?;
            if machines.is_empty() {
                continue;
            }
            let before = ctx.before_nodes.get(&node.id);
            // Only fields explicitly configured by this type's std.stateful trait can be initialized.
            for m in machines.values() {
                match before {
                    None => {
                        let state = node
                            .fields
                            .entry(&m.field)
                            .or_insert_with(|| json!(m.initial));
                        if state.as_str() != Some(&m.initial) {
                            return Err(invalid_config(format!(
                                "field '{}' must start in '{}'",
                                m.field, m.initial
                            )));
                        }
                    }
                    Some(old) if old.fields.get(&m.field) != node.fields.get(&m.field) => {
                        return Err(protected(&m.field));
                    }
                    _ => {}
                }
            }
        }
        for intent in ctx.intents {
            if intent.kind != "transition" {
                return Err(invalid_request("unknown state machine intent"));
            }
            let id = intent
                .target
                .ok_or_else(|| invalid_request("missing transition target"))?;
            let before = ctx
                .before_nodes
                .get(&id)
                .ok_or_else(|| invalid_request("transition requires an existing node"))?;
            let selection: Selection =
                Selection::deserialize(&intent.payload).map_err(invalid_request)?;
            let machines = node_machines(ctx.ontology, before)?;
            let (_, m, t) = selection.resolve(&machines, before)?;
            let node = ctx
                .nodes
                .get_mut(&id)
                .ok_or_else(|| invalid_request("transition target was not staged"))?;
            node.fields.insert(m.field.clone(), json!(t.to));
            // Require an operation issued in this plugin's command namespace and
            // expire the record immediately after this transaction's timestamp.
            let expiry = ctx
                .plugin_state_ops
                .iter_mut()
                .find_map(|op| match op {
                    PluginStateOp::Set {
                        plugin_id,
                        key,
                        expires_at_ms,
                        ..
                    } if plugin_id == &ctx.plugin_id && key.as_slice() == id.as_bytes() => {
                        Some(expires_at_ms)
                    }
                    _ => None,
                })
                .ok_or_else(|| protected(&m.field))?;
            *expiry = ctx.now_ms.checked_add(1);
        }
        Ok(())
    }

    async fn before_commit_validate(&self, ctx: &ValidationPhaseCtx<'_>) -> Result<(), ApiError> {
        for diff in ctx.node_diffs {
            let Some(after) = &diff.after else { continue };
            let machines = node_machines(ctx.ontology, after)?;
            if machines.is_empty() {
                continue;
            }
            if !machines.values().any(|m| m.field == "state")
                && after.fields.get("state")
                    != diff.before.as_ref().and_then(|n| n.fields.get("state"))
            {
                return Err(protected("state"));
            }
            let Some(before) = &diff.before else {
                for m in machines.values() {
                    if after.fields.get(&m.field).and_then(Value::as_str) != Some(&m.initial) {
                        return Err(protected(&m.field));
                    }
                }
                continue;
            };
            let record: Option<AuthorizedTransition> = ctx
                .get_plugin_state(&after.id.as_bytes())
                .await?
                .map(|bytes| serde_json::from_slice(&bytes))
                .transpose()
                .map_err(invalid_config)?;
            let mut authorized_field = None;
            if let Some(record) = record.filter(|r| r.from_revision == before.rev) {
                let (name, m, t) = record.selection.resolve(&machines, before)?;
                if after.fields.get(&m.field).and_then(Value::as_str) != Some(&t.to) {
                    return Err(protected(&m.field));
                }
                let eval = ExprEvalCtx {
                    space_id: ctx.space_id,
                    actor: ctx.actor,
                    now_ms: ctx.now_ms,
                    ontology: Some(ctx.ontology),
                    reader: ctx.reader,
                    vars: guard_vars(before, after, name, t, record.selection.reason.as_deref()),
                };
                if let Some(err) = self.unmet(t, &eval, after).await?.into_iter().next() {
                    return Err(err);
                }
                authorized_field = Some(&m.field);
            }
            for m in machines.values() {
                if Some(&m.field) != authorized_field
                    && before.fields.get(&m.field) != after.fields.get(&m.field)
                {
                    return Err(protected(&m.field));
                }
            }
        }
        Ok(())
    }

    async fn introspect_actions(
        &self,
        space_id: &SpaceId,
        actor: &ActorContext,
        node: &Node,
        reader: &dyn StorageReader,
        now_ms: i64,
    ) -> Result<Vec<ActionAvailability>, ApiError> {
        let (_, doc) = ontology(reader).await?;
        let mut actions = Vec::new();
        for (name, m) in node_machines(&doc, node)? {
            for t in m.outgoing(node) {
                let mut after = node.clone();
                after.fields.insert(m.field.clone(), json!(t.to));
                let eval = ExprEvalCtx {
                    space_id,
                    actor,
                    now_ms,
                    ontology: Some(&doc),
                    reader,
                    vars: guard_vars(node, &after, &name, t, None),
                };
                let reasons: Vec<_> = self
                    .unmet(t, &eval, &after)
                    .await?
                    .into_iter()
                    .map(|e| e.hint.unwrap_or(e.message))
                    .collect();
                actions.push(ActionAvailability {
                    plugin_id: PLUGIN_ID.into(),
                    action: t.action.as_str().into(),
                    available: reasons.is_empty(),
                    unmet_reasons: reasons,
                });
            }
        }
        Ok(actions)
    }
}

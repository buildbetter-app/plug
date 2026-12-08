//! Epoch-scoped attestations, with quorum identities derived from each space's ontology.
//! Install [default_ontology_fragment] in the space and configure its policies under
//! `plugins["std.obligations"]["policies"]`. Each principal has one vote per obligation.
//! Re-attestation replaces that vote. Starting a new epoch clears an omitted sealed digest.
//! Identity chains must resolve to a single local root within the configured depth.
mod ontology;
mod policy;

use async_trait::async_trait;
pub use ontology::default_ontology_fragment;
use plug_model::graph::JsonMap;
use plug_model::{
    ApiError, Edge, Endpoint, EndpointInput, ErrorCode, Node, NodeId, NodeRef, Op, SpaceId,
};
use plug_plugin_api::{
    ActorContext, GraphPlugin, GraphPluginManifest, MutationPhaseCtx, OntologyCompileView,
    PluginCommand, PluginCommandPlan, PluginIntent, StorageReader, ValidationPhaseCtx,
};
pub use policy::ObligationPolicyDef;
use policy::{counted_identity, policy, presence, principal};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub const PLUGIN_ID: &str = "std.obligations";
const RECORD: &str = "_obligation";
const RECORD_TRAIT: &str = "std.obligation_record";
const REQUIRES: &str = "_requires";
const ATTESTS: &str = "_attests";

#[derive(Default)]
pub struct ObligationsPlugin;

fn installed(doc: &plug_model::OntologyDocument) -> bool {
    doc.node_types.get(&RECORD.into()).is_some_and(|ty| {
        ty.compose
            .iter()
            .any(|t| t.trait_key.as_str() == RECORD_TRAIT)
    })
}

fn invalid(msg: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::InvalidRequest, msg)
}
fn invariant(msg: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::OntologyViolation, msg)
}

async fn node_by_id(reader: &dyn StorageReader, id: NodeId) -> Result<Node, ApiError> {
    reader
        .get_node(id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, format!("node {id} not found")))
}

fn policy_key(node: &Node) -> Result<&str, ApiError> {
    if node.node_type.as_str() != RECORD {
        return Err(invariant("expected an _obligation node"));
    }
    node.fields
        .get("policy_key")
        .and_then(Value::as_str)
        .ok_or_else(|| invariant("obligation has no policy_key"))
}

fn record_target(node: &Node) -> Result<NodeId, ApiError> {
    node.fields
        .get("target_node_id")
        .and_then(Value::as_str)
        .ok_or_else(|| invariant("obligation has no target_node_id"))?
        .parse()
}

fn epoch(node: &Node) -> Result<u64, ApiError> {
    node.fields
        .get("epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| invariant("obligation has no epoch"))
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Outcome {
    Approve,
    Veto,
}

#[derive(Deserialize)]
#[serde(tag = "name", content = "params", deny_unknown_fields)]
enum Command {
    #[serde(rename = "obligation.open")]
    Open {
        target_id: NodeId,
        policy_key: String,
        sealed_digest: Option<String>,
    },
    #[serde(rename = "obligation.attest")]
    Attest {
        obligation_id: NodeId,
        expected_epoch: u64,
        outcome: Outcome,
        evidence_uri: Option<String>,
    },
    #[serde(rename = "obligation.new_epoch")]
    NewEpoch {
        obligation_id: NodeId,
        sealed_digest: Option<String>,
    },
}

#[derive(Serialize, Deserialize)]
struct Ballot {
    epoch: u64,
    outcome: Outcome,
    counted_identity: NodeId,
    human_presence_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_uri: Option<String>,
    attested_at_ms: i64,
}

impl Ballot {
    fn from_props(props: &JsonMap) -> Result<Self, ApiError> {
        serde_json::from_value(Value::Object(props.clone()))
            .map_err(|e| invariant(format!("invalid attestation: {e}")))
    }
}

#[derive(Default)]
struct Tally {
    approvals: BTreeSet<NodeId>,
    veto: bool,
}

impl Tally {
    fn count(&mut self, vote: &Ballot, epoch: u64) {
        if vote.epoch == epoch {
            match vote.outcome {
                Outcome::Approve => {
                    self.approvals.insert(vote.counted_identity);
                }
                Outcome::Veto => self.veto = true,
            }
        }
    }
    fn status(&self, p: &ObligationPolicyDef) -> &'static str {
        if self.veto && p.veto_on_any_reject {
            "vetoed"
        } else if self.approvals.len() >= p.min_approvals as usize {
            "satisfied"
        } else {
            "pending"
        }
    }
}

async fn tally(
    reader: &dyn StorageReader,
    obligation: NodeId,
    epoch: u64,
    replace: Option<(NodeId, &Ballot)>,
) -> Result<Tally, ApiError> {
    let mut result = Tally::default();
    for edge in reader
        .list_edges_in(&Endpoint::Local(obligation), Some(&ATTESTS.into()))
        .await?
    {
        if !replace.is_some_and(|(from, _)| from == edge.from) {
            result.count(&Ballot::from_props(&edge.props)?, epoch);
        }
    }
    if let Some((_, vote)) = replace {
        result.count(vote, epoch);
    }
    Ok(result)
}

/// True when at least one obligation matches and every matching record is satisfied.
pub async fn obligation_satisfied(
    reader: &dyn StorageReader,
    target_id: NodeId,
    key: &str,
) -> Result<bool, ApiError> {
    let mut found = false;
    for edge in reader
        .list_edges_out(target_id, Some(&REQUIRES.into()))
        .await?
    {
        let Endpoint::Local(id) = edge.to else {
            return Err(invariant("_requires must have a local target"));
        };
        let record = node_by_id(reader, id).await?;
        if record_target(&record)? != target_id {
            return Err(invariant(
                "_requires source differs from the recorded target",
            ));
        }
        if policy_key(&record)? == key {
            found = true;
            if record.fields.get("status").and_then(Value::as_str) != Some("satisfied") {
                return Ok(false);
            }
        }
    }
    Ok(found)
}

fn intent(cmd: &PluginCommand, target: Option<NodeId>, payload: Value) -> PluginIntent {
    PluginIntent {
        plugin_id: PLUGIN_ID.into(),
        kind: cmd.name.clone(),
        target,
        payload,
    }
}

async fn plan_attest(
    reader: &dyn StorageReader,
    actor: &ActorContext,
    obligation_id: NodeId,
    expected_epoch: u64,
    outcome: Outcome,
    evidence_uri: Option<String>,
    now: i64,
) -> Result<(Vec<Op>, Value), ApiError> {
    let record = node_by_id(reader, obligation_id).await?;
    let meta = reader.space_meta().await?;
    let ontology = reader
        .get_ontology(meta.ontology_rev)
        .await?
        .ok_or_else(|| invariant("space ontology missing"))?;
    let who = principal(actor)?;
    let vote = Ballot {
        epoch: expected_epoch,
        outcome,
        counted_identity: counted_identity(reader, &ontology, actor, &record).await?,
        human_presence_verified: presence(actor),
        evidence_uri,
        attested_at_ms: now.max(meta.last_commit_ts_ms),
    };
    let payload = serde_json::to_value(&vote).map_err(|e| invariant(e.to_string()))?;
    let mut props = payload.as_object().expect("ballot is an object").clone();
    let from = NodeRef::Id(who);
    let kind = ATTESTS.into();
    let to = EndpointInput::Local(NodeRef::Id(obligation_id));
    let upsert = if reader
        .has_edge(who, &kind, &Endpoint::Local(obligation_id))
        .await?
    {
        // PatchEdge removes a key on JSON null, so a later vote cannot inherit stale evidence.
        if vote.evidence_uri.is_none() {
            props.insert("evidence_uri".into(), Value::Null);
        }
        Op::PatchEdge {
            from,
            kind,
            to,
            props,
        }
    } else {
        Op::LinkEdge {
            from,
            kind,
            to,
            props,
        }
    };
    Ok((
        vec![
            upsert,
            Op::PatchNode {
                target: NodeRef::Id(obligation_id),
                fields: JsonMap::new(),
            },
        ],
        payload,
    ))
}

#[async_trait]
impl GraphPlugin for ObligationsPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        ontology::manifest()
    }

    fn validate_ontology(&self, ctx: &OntologyCompileView<'_>) -> Result<(), ApiError> {
        let Some(config) = ctx.ontology.plugins.get(&PLUGIN_ID.into()) else {
            return Ok(());
        };
        let Some(policies) = config.get("policies") else {
            return Ok(());
        };
        for key in policies
            .as_object()
            .ok_or_else(|| invariant("policies must be an object"))?
            .keys()
        {
            let def = policy(ctx.ontology, key)?;
            if let Some(edge) = def.dedupe_root_edge
                && !ctx.ontology.edge_types.contains_key(&edge)
            {
                return Err(invariant(format!(
                    "policy '{key}' refers to unknown dedupe edge '{edge}'"
                )));
            }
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
        if !cmd.params.is_object() {
            return Err(invalid("command params must be an object"));
        }
        let command: Command = serde_json::from_value(json!({"name":cmd.name,"params":cmd.params}))
            .map_err(|e| invalid(e.to_string()))?;
        let mut plan = PluginCommandPlan::default();
        match command {
            Command::Open {
                target_id,
                policy_key,
                sealed_digest,
            } => {
                let mut fields = JsonMap::from_iter([
                    ("policy_key".into(), json!(policy_key)),
                    ("target_node_id".into(), json!(target_id)),
                ]);
                if let Some(digest) = sealed_digest {
                    fields.insert("sealed_digest".into(), json!(digest));
                }
                plan.changeset.ops = vec![
                    Op::CreateNode {
                        temp_key: Some("$obligation".into()),
                        node_type: RECORD.into(),
                        fields,
                    },
                    Op::LinkEdge {
                        from: NodeRef::Id(target_id),
                        kind: REQUIRES.into(),
                        to: EndpointInput::Local(NodeRef::TempKey("$obligation".into())),
                        props: JsonMap::new(),
                    },
                ];
                plan.intents.push(intent(cmd, None, Value::Null));
            }
            Command::Attest {
                obligation_id,
                expected_epoch,
                outcome,
                evidence_uri,
            } => {
                if expected_epoch == 0 {
                    return Err(invalid("expected_epoch must be positive"));
                }
                let (ops, vote) = plan_attest(
                    reader,
                    actor,
                    obligation_id,
                    expected_epoch,
                    outcome,
                    evidence_uri,
                    now,
                )
                .await?;
                plan.changeset.ops = ops;
                plan.intents.push(intent(cmd, Some(obligation_id), vote));
            }
            Command::NewEpoch {
                obligation_id,
                sealed_digest,
            } => {
                plan.changeset.ops.push(Op::PatchNode {
                    target: NodeRef::Id(obligation_id),
                    fields: JsonMap::from_iter([("sealed_digest".into(), json!(sealed_digest))]),
                });
                plan.intents
                    .push(intent(cmd, Some(obligation_id), Value::Null));
            }
        }
        Ok(plan)
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        if !installed(ctx.ontology) {
            if ctx.intents.is_empty() {
                return Ok(());
            }
            return Err(invariant(
                "this space has no std.obligation_record binding on _obligation",
            ));
        }
        for (id, node) in ctx
            .nodes
            .iter()
            .filter(|(_, n)| n.node_type.as_str() == RECORD)
        {
            if let Some(old) = ctx.before_nodes.get(id) {
                let new_epoch = ctx
                    .intents
                    .iter()
                    .any(|i| i.kind == "obligation.new_epoch" && i.target == Some(*id));
                if ["policy_key", "target_node_id"]
                    .iter()
                    .any(|k| old.fields.get(*k) != node.fields.get(*k))
                    || (!new_epoch
                        && old.fields.get("sealed_digest") != node.fields.get("sealed_digest"))
                {
                    return Err(invariant(
                        "policy and target are immutable; a changed digest requires a new epoch",
                    ));
                }
            }
        }
        for intent in ctx.intents {
            if intent.kind == "obligation.open" {
                let node = ctx
                    .nodes
                    .values()
                    .find(|n| {
                        n.node_type.as_str() == RECORD && !ctx.before_nodes.contains_key(&n.id)
                    })
                    .ok_or_else(|| invariant("open requires a new obligation"))?;
                policy(ctx.ontology, policy_key(node)?)?;
                let id = node.id;
                ctx.set_owned_field(id, "epoch", json!(1))?;
                ctx.set_owned_field(id, "status", json!("pending"))?;
                continue;
            }
            let id = intent
                .target
                .ok_or_else(|| invalid("missing obligation_id"))?;
            let node = ctx
                .nodes
                .get(&id)
                .ok_or_else(|| invariant("obligation missing from batch"))?;
            let p = policy(ctx.ontology, policy_key(node)?)?;
            let current = epoch(node)?;
            match intent.kind.as_str() {
                "obligation.new_epoch" => {
                    let next = current
                        .checked_add(1)
                        .ok_or_else(|| invariant("obligation epoch overflow"))?;
                    ctx.set_owned_field(id, "epoch", json!(next))?;
                    ctx.set_owned_field(id, "status", json!("pending"))?;
                }
                "obligation.attest" => {
                    let vote: Ballot = serde_json::from_value(intent.payload.clone())
                        .map_err(|e| invariant(e.to_string()))?;
                    if current != vote.epoch {
                        return Err(ApiError::new(
                            ErrorCode::PreconditionFailed,
                            "stale obligation epoch",
                        ));
                    }
                    let result = tally(
                        ctx.reader,
                        id,
                        current,
                        Some((principal(ctx.actor)?, &vote)),
                    )
                    .await?;
                    ctx.set_owned_field(id, "status", json!(result.status(&p)))?;
                }
                _ => return Err(invalid("unknown obligation intent")),
            }
        }
        Ok(())
    }

    async fn before_commit_validate(&self, ctx: &ValidationPhaseCtx<'_>) -> Result<(), ApiError> {
        if !installed(ctx.ontology) {
            return Ok(());
        }
        let mut affected = BTreeSet::new();
        for edge in ctx.added_edges {
            match edge.kind.as_str() {
                ATTESTS => {
                    let id = local_target(edge)?;
                    let record = node_by_id(ctx.reader, id).await?;
                    let vote = Ballot::from_props(&edge.props)?;
                    // Recheck the principal, policy, root and epoch against the locked overlay.
                    // This also enforces the invariants on equivalent primitive graph writes.
                    if edge.from != principal(ctx.actor)?
                        || vote.human_presence_verified != presence(ctx.actor)
                        || vote.counted_identity
                            != counted_identity(ctx.reader, ctx.ontology, ctx.actor, &record)
                                .await?
                    {
                        return Err(ApiError::new(
                            ErrorCode::Forbidden,
                            "attestation identity or presence mismatch",
                        ));
                    }
                    if vote.epoch != epoch(&record)? || vote.attested_at_ms > ctx.now_ms {
                        return Err(ApiError::new(
                            ErrorCode::PreconditionFailed,
                            "attestation epoch or timestamp mismatch",
                        ));
                    }
                    affected.insert(id);
                }
                REQUIRES => {
                    let record = node_by_id(ctx.reader, local_target(edge)?).await?;
                    if record_target(&record)? != edge.from {
                        return Err(invariant(
                            "_requires must originate at the obligation's target",
                        ));
                    }
                }
                _ => {}
            }
        }
        for edge in ctx
            .removed_edges
            .iter()
            .filter(|e| matches!(e.kind.as_str(), REQUIRES | ATTESTS))
        {
            let id = local_target(edge)?;
            if ctx.reader.get_node(id).await?.is_some() {
                if edge.kind.as_str() == REQUIRES {
                    return Err(invariant(
                        "a live obligation must remain linked to its target",
                    ));
                }
                if ctx.reader.get_node(edge.from).await?.is_some() {
                    return Err(invariant("replace an attestation with obligation.attest"));
                }
                affected.insert(id);
            }
        }
        for id in affected {
            let record = node_by_id(ctx.reader, id).await?;
            let p = policy(ctx.ontology, policy_key(&record)?)?;
            let expected = tally(ctx.reader, id, epoch(&record)?, None)
                .await?
                .status(&p);
            if record.fields.get("status").and_then(Value::as_str) != Some(expected) {
                return Err(invariant(
                    "obligation status differs from current-epoch attestations",
                ));
            }
        }
        Ok(())
    }
}

fn local_target(edge: &Edge) -> Result<NodeId, ApiError> {
    match edge.to {
        Endpoint::Local(id) => Ok(id),
        Endpoint::External(_) => Err(invariant("obligation edges require local endpoints")),
    }
}

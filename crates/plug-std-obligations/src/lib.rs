//! Epoch-scoped attestations, with quorum identities derived from each space's ontology.
//! Install [default_ontology_fragment] in the space and configure its policies under
//! `plugins["std.obligations"]["policies"]`. Each principal has one vote per obligation.
//! Re-attestation replaces that vote. Starting a new epoch clears an omitted sealed digest.
//! Identity chains must resolve to a single local root within the configured depth.
mod dismiss;
mod ontology;
mod policy;
mod requirements;

use async_trait::async_trait;
pub use ontology::default_ontology_fragment;
use plug_model::graph::JsonMap;
use plug_model::{
    ApiError, Edge, Endpoint, EndpointInput, ErrorCode, Node, NodeId, NodeRef, Op, SpaceId,
};
use plug_plugin_api::{
    ActorContext, ExprEvaluator, GraphPlugin, GraphPluginManifest, MutationPhaseCtx,
    OntologyCompileView, PluginCommand, PluginCommandPlan, PluginIntent, StorageReader,
    ValidationPhaseCtx,
};
pub use policy::ObligationPolicyDef;
use policy::{
    compile_response_schema, counted_identity, policy, presence, principal, validate_response_value,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub const PLUGIN_ID: &str = "std.obligations";
const RECORD: &str = "_obligation";
const RECORD_TRAIT: &str = "std.obligation_record";
const REQUIRES: &str = "_requires";
const ATTESTS: &str = "_attests";

#[derive(Default)]
pub struct ObligationsPlugin {
    evaluator: Option<Arc<dyn ExprEvaluator>>,
}

/// Preserve the original unit-struct constructor for spaces without requirements.
#[allow(non_upper_case_globals)]
pub const ObligationsPlugin: ObligationsPlugin = ObligationsPlugin { evaluator: None };

impl ObligationsPlugin {
    pub fn with_evaluator(evaluator: Arc<dyn ExprEvaluator>) -> Self {
        Self {
            evaluator: Some(evaluator),
        }
    }
}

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
        prompt: Option<String>,
        response_schema: Option<Value>,
    },
    #[serde(rename = "obligation.dismiss")]
    Dismiss(dismiss::Request),
    #[serde(rename = "obligation.attest")]
    Attest {
        obligation_id: NodeId,
        expected_epoch: u64,
        outcome: Outcome,
        evidence_uri: Option<String>,
        response: Option<Value>,
        note: Option<String>,
    },
    #[serde(rename = "obligation.new_epoch")]
    NewEpoch {
        obligation_id: NodeId,
        sealed_digest: Option<String>,
        prompt: Option<String>,
        response_schema: Option<Value>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    response: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    attested_at_ms: i64,
}

impl Ballot {
    fn from_props(props: &JsonMap) -> Result<Self, ApiError> {
        serde_json::from_value(Value::Object(props.clone()))
            .map_err(|e| invariant(format!("invalid attestation: {e}")))
    }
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
                let sorted: BTreeMap<&String, &Value> = map.iter().collect();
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

#[derive(Default)]
struct Tally {
    approvals: BTreeMap<NodeId, (i64, Option<Value>)>,
    veto: bool,
}

impl Tally {
    fn count(&mut self, vote: &Ballot, epoch: u64) {
        if vote.epoch == epoch {
            match vote.outcome {
                Outcome::Approve => {
                    let entry = self
                        .approvals
                        .entry(vote.counted_identity)
                        .or_insert((i64::MIN, None));
                    if vote.attested_at_ms >= entry.0 {
                        *entry = (vote.attested_at_ms, vote.response.clone());
                    }
                }
                Outcome::Veto => self.veto = true,
            }
        }
    }
    fn resolve(&self, p: &ObligationPolicyDef) -> (&'static str, Option<Value>) {
        if self.veto && p.veto_on_any_reject {
            return ("vetoed", None);
        }
        if p.require_matching_response {
            let mut buckets: BTreeMap<String, (usize, i64, Option<Value>)> = BTreeMap::new();
            for (ts, resp) in self.approvals.values() {
                let key = resp.as_ref().map(canonical_json).unwrap_or_default();
                let entry = buckets.entry(key).or_insert((0, i64::MIN, resp.clone()));
                entry.0 += 1;
                if *ts > entry.1 {
                    entry.1 = *ts;
                }
            }
            if let Some((_, (_, _, resp))) = buckets
                .into_iter()
                .filter(|(_, (count, _, _))| *count >= p.min_approvals as usize)
                .max_by(|(ka, (ca, ta, _)), (kb, (cb, tb, _))| {
                    ca.cmp(cb).then_with(|| ta.cmp(tb)).then_with(|| ka.cmp(kb))
                })
            {
                return ("satisfied", resp);
            }
            return ("pending", None);
        }
        if self.approvals.len() >= p.min_approvals as usize {
            let resolved = self
                .approvals
                .iter()
                .filter_map(|(id, (ts, resp))| resp.as_ref().map(|r| (*ts, *id, r)))
                .max_by(|(ta, ia, _), (tb, ib, _)| ta.cmp(tb).then_with(|| ia.cmp(ib)))
                .map(|(_, _, r)| r.clone());
            ("satisfied", resolved)
        } else {
            ("pending", None)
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

/// A satisfied terminal record may cover explicitly superseded predecessors.
/// Every matching record must belong to exactly one such chain.
pub async fn obligation_satisfied(
    reader: &dyn StorageReader,
    target_id: NodeId,
    key: &str,
) -> Result<bool, ApiError> {
    gate_met(reader, target_id, key, requirements::Mode::MustBeSatisfied).await
}

async fn gate_met(
    reader: &dyn StorageReader,
    target_id: NodeId,
    key: &str,
    mode: requirements::Mode,
) -> Result<bool, ApiError> {
    let mut predecessors = BTreeMap::new();
    let mut satisfied = Vec::new();
    for edge in reader
        .list_edges_out(target_id, Some(&REQUIRES.into()))
        .await?
    {
        let n = node_by_id(reader, local_target(&edge)?).await?;
        if record_target(&n)? != target_id {
            return Err(invariant(
                "_requires source differs from the recorded target",
            ));
        }
        if policy_key(&n)? != key {
            continue;
        }
        let status = n.fields.get("status").and_then(Value::as_str);
        if matches!(mode, requirements::Mode::NoneUnanswered) {
            if !matches!(status, Some("satisfied" | "dismissed")) {
                return Ok(false);
            }
            continue;
        }
        match status {
            Some("satisfied") => satisfied.push(n.id),
            Some("dismissed")
                if n.fields.get("dismiss_reason").and_then(Value::as_str) == Some("superseded") =>
            {
                let Some(next) = n
                    .fields
                    .get("superseded_by")
                    .and_then(Value::as_str)
                    .and_then(|id| id.parse::<NodeId>().ok())
                else {
                    return Ok(false);
                };
                if predecessors.insert(next, n.id).is_some() {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    if matches!(mode, requirements::Mode::NoneUnanswered) {
        return Ok(true);
    }
    if satisfied.is_empty() {
        return Ok(false);
    }
    for mut id in satisfied {
        while let Some(previous) = predecessors.remove(&id) {
            id = previous;
        }
    }
    Ok(predecessors.is_empty())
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
    response: Option<Value>,
    note: Option<String>,
    now: i64,
) -> Result<(Vec<Op>, Value), ApiError> {
    let record = node_by_id(reader, obligation_id).await?;
    let meta = reader.space_meta().await?;
    let ontology = reader
        .get_ontology(meta.ontology_rev)
        .await?
        .ok_or_else(|| invariant("space ontology missing"))?;
    let pol = policy(&ontology, policy_key(&record)?)?;
    validate_response_value(
        &record,
        &pol,
        outcome == Outcome::Approve,
        response.as_ref(),
    )?;
    let who = principal(actor)?;
    let vote = Ballot {
        epoch: expected_epoch,
        outcome,
        counted_identity: counted_identity(reader, &ontology, actor, &record).await?,
        human_presence_verified: presence(actor),
        evidence_uri,
        response,
        note,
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
        // PatchEdge removes a key on JSON null, so a later vote cannot inherit stale fields.
        if vote.evidence_uri.is_none() {
            props.insert("evidence_uri".into(), Value::Null);
        }
        if vote.response.is_none() {
            props.insert("response".into(), Value::Null);
        }
        if vote.note.is_none() {
            props.insert("note".into(), Value::Null);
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
        requirements::validate(ctx.ontology, self.evaluator.as_deref())?;
        let Some(policies) = config.get("policies") else {
            return Ok(());
        };
        for key in policies
            .as_object()
            .ok_or_else(|| invariant("policies must be an object"))?
            .keys()
        {
            let def = policy(ctx.ontology, key)?;
            if def
                .dismiss_reasons
                .iter()
                .any(|reason| reason.trim().is_empty())
            {
                return Err(invariant("dismiss reasons must be non-blank strings"));
            }
            if let Some(edge) = &def.dedupe_root_edge
                && !ctx.ontology.edge_types.contains_key(edge)
            {
                return Err(invariant(format!(
                    "policy '{key}' refers to unknown dedupe edge '{edge}'"
                )));
            }
            if let Some(schema) = &def.response_schema {
                compile_response_schema(schema)?;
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
                prompt,
                response_schema,
            } => {
                let mut fields = JsonMap::from_iter([
                    ("policy_key".into(), json!(policy_key)),
                    ("target_node_id".into(), json!(target_id)),
                ]);
                if let Some(digest) = sealed_digest {
                    fields.insert("sealed_digest".into(), json!(digest));
                }
                if let Some(prompt) = prompt {
                    fields.insert("prompt".into(), json!(prompt));
                }
                if let Some(schema) = response_schema {
                    fields.insert("response_schema".into(), schema);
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
            Command::Dismiss(request) => dismiss::plan(request, cmd, &mut plan)?,
            Command::Attest {
                obligation_id,
                expected_epoch,
                outcome,
                evidence_uri,
                response,
                note,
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
                    response,
                    note,
                    now,
                )
                .await?;
                plan.changeset.ops = ops;
                plan.intents.push(intent(cmd, Some(obligation_id), vote));
            }
            Command::NewEpoch {
                obligation_id,
                sealed_digest,
                prompt,
                response_schema,
            } => {
                let mut fields =
                    JsonMap::from_iter([("sealed_digest".into(), json!(sealed_digest))]);
                if let Some(prompt) = prompt {
                    fields.insert("prompt".into(), json!(prompt));
                }
                if let Some(schema) = response_schema {
                    fields.insert("response_schema".into(), schema);
                }
                plan.changeset.ops.push(Op::PatchNode {
                    target: NodeRef::Id(obligation_id),
                    fields,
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
                        && ["sealed_digest", "prompt", "response_schema"]
                            .iter()
                            .any(|k| old.fields.get(*k) != node.fields.get(*k)))
                {
                    return Err(invariant(
                        "policy and target are immutable; a changed digest, prompt, or response_schema requires a new epoch",
                    ));
                }
            }
            if let Some(schema) = node.fields.get("response_schema") {
                let p = policy(ctx.ontology, policy_key(node)?)?;
                if !p.allow_custom_response_schema {
                    return Err(invariant(
                        "policy does not allow per-obligation response_schema",
                    ));
                }
                compile_response_schema(schema)?;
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
            if node.fields.get("status").and_then(Value::as_str) == Some("dismissed") {
                return Err(ApiError::new(
                    ErrorCode::PreconditionFailed,
                    "dismissed obligations are final",
                ));
            }
            if intent.kind == "obligation.dismiss" {
                dismiss::apply(ctx, id, &intent.payload).await?;
                continue;
            }
            let p = policy(ctx.ontology, policy_key(node)?)?;
            let current = epoch(node)?;
            let had_resolved = node.fields.contains_key("resolved_response");
            match intent.kind.as_str() {
                "obligation.new_epoch" => {
                    let next = current
                        .checked_add(1)
                        .ok_or_else(|| invariant("obligation epoch overflow"))?;
                    ctx.set_owned_field(id, "epoch", json!(next))?;
                    ctx.set_owned_field(id, "status", json!("pending"))?;
                    if had_resolved {
                        ctx.set_owned_field(id, "resolved_response", Value::Null)?;
                    }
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
                    let (status, resolved) = tally(
                        ctx.reader,
                        id,
                        current,
                        Some((principal(ctx.actor)?, &vote)),
                    )
                    .await?
                    .resolve(&p);
                    ctx.set_owned_field(id, "status", json!(status))?;
                    match resolved {
                        Some(val) => ctx.set_owned_field(id, "resolved_response", val)?,
                        None if had_resolved => {
                            ctx.set_owned_field(id, "resolved_response", Value::Null)?
                        }
                        None => {}
                    }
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
        // Preserve dismissal evidence while the target exists. A target deletion
        // can still cascade to its obligations under the existing ontology.
        for diff in ctx
            .node_diffs
            .iter()
            .filter(|d| d.node_type.as_str() == RECORD && d.after.is_none())
        {
            if let Some(old) = &diff.before
                && old.fields.get("status").and_then(Value::as_str) == Some("dismissed")
                && ctx.reader.get_node(record_target(old)?).await?.is_some()
            {
                return Err(invariant(
                    "a dismissed obligation must remain linked to its live target",
                ));
            }
        }
        let mut affected = BTreeSet::new();
        for edge in ctx.added_edges {
            match edge.kind.as_str() {
                ATTESTS => {
                    let id = local_target(edge)?;
                    let record = node_by_id(ctx.reader, id).await?;
                    if record.fields.get("status").and_then(Value::as_str) == Some("dismissed") {
                        return Err(ApiError::new(
                            ErrorCode::PreconditionFailed,
                            "dismissed obligations are final",
                        ));
                    }
                    let pol = policy(ctx.ontology, policy_key(&record)?)?;
                    let vote = Ballot::from_props(&edge.props)?;
                    // Recheck the principal, policy, root, epoch and response schema against the locked overlay.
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
                    validate_response_value(
                        &record,
                        &pol,
                        vote.outcome == Outcome::Approve,
                        vote.response.as_ref(),
                    )?;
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
            if let Some(record) = ctx.reader.get_node(id).await? {
                if edge.kind.as_str() == REQUIRES {
                    return Err(invariant(
                        "a live obligation must remain linked to its target",
                    ));
                }
                if ctx.reader.get_node(edge.from).await?.is_some() {
                    return Err(invariant("replace an attestation with obligation.attest"));
                }
                if record.fields.get("status").and_then(Value::as_str) == Some("dismissed") {
                    return Err(invariant(
                        "a dismissed obligation retains its historical attestations",
                    ));
                }
                affected.insert(id);
            }
        }
        for id in affected {
            let record = node_by_id(ctx.reader, id).await?;
            let p = policy(ctx.ontology, policy_key(&record)?)?;
            let (expected_status, expected_resolved) = tally(ctx.reader, id, epoch(&record)?, None)
                .await?
                .resolve(&p);
            if record.fields.get("status").and_then(Value::as_str) != Some(expected_status)
                || record.fields.get("resolved_response") != expected_resolved.as_ref()
            {
                return Err(invariant(
                    "obligation status or resolved_response differs from current-epoch attestations",
                ));
            }
        }
        requirements::check(ctx, self.evaluator.as_deref()).await
    }
}

fn local_target(edge: &Edge) -> Result<NodeId, ApiError> {
    match edge.to {
        Endpoint::Local(id) => Ok(id),
        Endpoint::External(_) => Err(invariant("obligation edges require local endpoints")),
    }
}

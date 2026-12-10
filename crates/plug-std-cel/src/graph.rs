use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

use async_trait::async_trait;
use plug_model::{
    ApiError, EdgeKindKey, Endpoint, Node, NodeId, OntologyDocument, TraitDef, TraitKey, TypeKey,
};
use plug_plugin_api::{
    ActorContext, ExprEvalCtx, ExprEvaluator, GraphPlugin, GraphPluginManifest, MutationPhaseCtx,
    OntologyCompileView, StorageReader, ValidationPhaseCtx,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::authorization::policies;
use crate::dependencies::reads;
use crate::evaluator::compile;
use crate::{CelEvaluator, PLUGIN_ID, config_field, node_value, violation};

/// Insert this definition in `ontology.traits` and compose its key on the target
/// node types. Different types may compose different sets of computed fields.
pub fn computed_trait(
    key: impl Into<TraitKey>,
    fields: impl IntoIterator<Item = impl AsRef<str>>,
) -> TraitDef {
    TraitDef {
        key: key.into(),
        owner_plugin: Some(PLUGIN_ID.into()),
        config_schema: json!({}),
        fields_schema: json!({"type": "object"}),
        owned_fields: fields.into_iter().map(|s| s.as_ref().into()).collect(),
        allow_direct_write: false,
        indexes: vec![],
    }
}

/// Opt in to rechecking nodes whose graph dependencies changed. Edge endpoints
/// and actual node diffs seed the traversal, including endpoints of deleted edges.
/// Incoming traversal reads the final overlay and never synthesizes a node write.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recheck {
    #[serde(default)]
    edge_sources: BTreeSet<EdgeKindKey>,
    #[serde(default)]
    edge_targets: BTreeSet<EdgeKindKey>,
    incoming: Option<Incoming>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Incoming {
    kind: EdgeKindKey,
    max_depth: usize,
}

impl Recheck {
    fn validate(&self, doc: &OntologyDocument) -> Result<(), ApiError> {
        for kind in self
            .edge_sources
            .iter()
            .chain(&self.edge_targets)
            .chain(self.incoming.iter().map(|i| &i.kind))
        {
            if !doc.edge_types.contains_key(kind) {
                return Err(violation(format!("unknown recheck edge '{kind}'")));
            }
        }
        if self
            .incoming
            .as_ref()
            .is_some_and(|i| !(1..=16).contains(&i.max_depth))
        {
            return Err(violation("recheck incoming max_depth must be 1..=16"));
        }
        Ok(())
    }

    async fn impacted(&self, ctx: &ValidationPhaseCtx<'_>) -> Result<BTreeSet<NodeId>, ApiError> {
        let mut seen: BTreeSet<_> = ctx.node_diffs.iter().map(|d| d.node_id).collect();
        for edge in ctx.added_edges.iter().chain(ctx.removed_edges) {
            if self.edge_sources.contains(&edge.kind) {
                seen.insert(edge.from);
            }
            if self.edge_targets.contains(&edge.kind)
                && let Endpoint::Local(id) = edge.to
            {
                seen.insert(id);
            }
        }
        if let Some(walk) = &self.incoming {
            let mut frontier: Vec<_> = seen.iter().copied().collect();
            for _ in 0..walk.max_depth {
                let mut next = Vec::new();
                for id in frontier {
                    for edge in ctx
                        .reader
                        .list_edges_in(&Endpoint::Local(id), Some(&walk.kind))
                        .await?
                    {
                        if seen.insert(edge.from) {
                            if seen.len() > 5000 {
                                return Err(violation("recheck exceeded 5000 affected nodes"));
                            }
                            next.push(edge.from);
                        }
                    }
                }
                if next.is_empty() {
                    break;
                }
                frontier = next;
            }
        }
        for diff in ctx.node_diffs {
            seen.remove(&diff.node_id);
        }
        Ok(seen)
    }
}

#[derive(Deserialize)]
struct Rule {
    id: String,
    #[serde(default)]
    node_types: Vec<TypeKey>,
    #[serde(default)]
    owns: Vec<String>,
    #[serde(default)]
    set: BTreeMap<String, String>,
    #[serde(default)]
    defaults: BTreeMap<String, Value>,
    recheck: Option<Recheck>,
    validate: Option<String>,
    hint: Option<String>,
}

impl Rule {
    fn applies(&self, ty: &TypeKey) -> bool {
        self.node_types.is_empty() || self.node_types.contains(ty)
    }

    async fn check(
        &self,
        guard: &str,
        ctx: &ValidationPhaseCtx<'_>,
        linked_in_kinds: Option<&BTreeSet<&EdgeKindKey>>,
        id: NodeId,
        before: Option<&Node>,
        node: Option<&Node>,
    ) -> Result<(), ApiError> {
        let mut bindings = eval_ctx(
            ctx.space_id,
            ctx.actor,
            ctx.now_ms,
            ctx.ontology,
            ctx.reader,
            before,
            node,
        );
        bindings.vars.insert(
            "linked_in_kinds".into(),
            linked_in_kinds.map_or_else(|| json!([]), |kinds| json!(kinds)),
        );
        let mut err = match CelEvaluator.eval_bool(guard, &bindings).await {
            Ok(true) => return Ok(()),
            Ok(false) => violation(format!(
                "before_commit guard '{}' rejected node {id}",
                self.id
            )),
            Err(e) => violation(format!(
                "before_commit guard '{}' failed: {}",
                self.id, e.message
            )),
        };
        if let Some(hint) = &self.hint {
            err = err.with_hint(hint);
        }
        Err(err)
    }
}

fn rules(doc: &OntologyDocument) -> Result<Vec<Rule>, ApiError> {
    config_field(doc, "before_commit")?
        .map(Vec::deserialize)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(violation)
}

fn topo<T: Clone + Ord + Debug>(
    dependencies: BTreeMap<T, BTreeSet<T>>,
) -> Result<Vec<T>, ApiError> {
    let mut remaining = BTreeMap::new();
    let mut consumers = BTreeMap::<T, Vec<T>>::new();
    let mut ready = BTreeSet::new();
    for (key, inputs) in dependencies {
        if inputs.is_empty() {
            ready.insert(key.clone());
        }
        remaining.insert(key.clone(), inputs.len());
        for input in inputs {
            consumers.entry(input).or_default().push(key.clone());
        }
    }
    let mut order = Vec::with_capacity(remaining.len());
    while let Some(key) = ready.pop_first() {
        if let Some(dependents) = consumers.get(&key) {
            for dependent in dependents {
                let count = remaining.get_mut(dependent).expect("known consumer");
                *count -= 1;
                if *count == 0 {
                    ready.insert(dependent.clone());
                }
            }
        }
        remaining.remove(&key);
        order.push(key);
    }
    if !remaining.is_empty() {
        return Err(violation(format!(
            "before_commit dependency cycle involving {:?}",
            remaining.keys()
        )));
    }
    Ok(order)
}

// Sort whole rules, then the assignments within each rule. Only writers that can
// execute on the same node type induce dependencies.
fn assignments<'a>(
    rules: &'a [Rule],
    ty: Option<&TypeKey>,
) -> Result<Vec<(&'a str, &'a str)>, ApiError> {
    let mut writers = BTreeMap::new();
    let mut rule_inputs = BTreeMap::new();
    for (i, rule) in rules
        .iter()
        .enumerate()
        .filter(|(_, r)| !r.set.is_empty() && ty.is_none_or(|t| r.applies(t)))
    {
        rule_inputs.insert(i, BTreeSet::new());
        writers.extend(rule.set.keys().map(|key| (key.as_str(), i)));
    }
    let fields: BTreeSet<_> = writers.keys().map(|key| key.to_string()).collect();
    let mut ordered_fields = BTreeMap::new();
    for (&i, inputs) in &mut rule_inputs {
        let mut field_inputs = BTreeMap::new();
        for (field, source) in &rules[i].set {
            let expr = compile(source)?;
            let mut local = BTreeSet::new();
            for read in reads(expr.program.expression(), &fields) {
                let (key, writer) = writers
                    .get_key_value(read.as_str())
                    .expect("computed field");
                if *writer == i {
                    local.insert(*key);
                } else {
                    inputs.insert(*writer);
                }
            }
            field_inputs.insert(field.as_str(), local);
        }
        ordered_fields.insert(i, topo(field_inputs)?);
    }
    let mut assignments = Vec::new();
    for i in topo(rule_inputs)? {
        for field in &ordered_fields[&i] {
            assignments.push((*field, rules[i].set[*field].as_str()));
        }
    }
    Ok(assignments)
}

fn check_ownership(doc: &OntologyDocument, rules: &[Rule]) -> Result<(), ApiError> {
    let mut ids = BTreeSet::new();
    let mut owners = BTreeMap::new();
    for rule in rules {
        if !ids.insert(&rule.id) {
            return Err(violation(format!(
                "duplicate before_commit id '{}'",
                rule.id
            )));
        }
        for ty in &rule.node_types {
            if !doc.node_types.contains_key(ty) {
                return Err(violation(format!(
                    "unknown node type '{ty}' in '{}'",
                    rule.id
                )));
            }
        }
        for field in &rule.owns {
            if let Some(previous) = owners.insert(field, &rule.id) {
                return Err(violation(format!(
                    "field '{field}' owned by both '{previous}' and '{}'",
                    rule.id
                )));
            }
        }
        if let Some(recheck) = &rule.recheck {
            if rule.validate.is_none() {
                return Err(violation("recheck requires a validate expression"));
            }
            recheck.validate(doc)?;
        }
        for key in rule.set.keys().chain(rule.defaults.keys()) {
            if !rule.owns.contains(key) {
                return Err(violation(format!(
                    "field '{key}' is missing from owns in '{}'",
                    rule.id
                )));
            }
        }
    }
    for (ty, def) in &doc.node_types {
        let owned: BTreeSet<_> = def
            .compose
            .iter()
            .filter_map(|u| doc.traits.get(&u.trait_key))
            .filter(|t| {
                t.owner_plugin
                    .as_ref()
                    .is_some_and(|p| p.as_str() == PLUGIN_ID)
            })
            .flat_map(|t| t.owned_fields.iter().map(|s| s.as_str()))
            .collect();
        for field in rules.iter().filter(|r| r.applies(ty)).flat_map(|r| &r.owns) {
            if !owned.contains(field.as_str()) {
                return Err(violation(format!(
                    "'{ty}' needs a composed std.cel-owned trait for field '{field}'"
                )));
            }
        }
    }
    Ok(())
}

fn eval_ctx<'a>(
    space_id: &'a plug_model::SpaceId,
    actor: &'a ActorContext,
    now_ms: i64,
    ontology: &'a OntologyDocument,
    reader: &'a dyn StorageReader,
    before: Option<&Node>,
    node: Option<&Node>,
) -> ExprEvalCtx<'a> {
    ExprEvalCtx {
        space_id,
        actor,
        now_ms,
        ontology: Some(ontology),
        reader,
        vars: BTreeMap::from([
            ("node".into(), node.map(node_value).unwrap_or(Value::Null)),
            (
                "before".into(),
                before.map(node_value).unwrap_or(Value::Null),
            ),
        ]),
    }
}

/// Runs computed assignments in phase one and predicates against final diffs in phase two.
/// Empty or omitted `node_types` applies a rule to every node type. Each
/// `set` key must be in that rule's `owns` list and in a composed trait
/// owned by this plugin. A null assignment removes the field. Computed
/// dependencies are reads from `node.fields`, including literal indexes.
/// Optional `defaults` maps owned keys to literal JSON values. Missing keys on
/// newly created nodes receive their defaults before computed expressions run.
/// Opt into graph-dependent guards with `recheck.edge_sources` and
/// `recheck.edge_targets` (lists of edge kinds). When these edges change,
/// guards also see their surviving endpoints. Optional `recheck.incoming`
/// (`kind`, `max_depth` in 1..=16) walks incoming edges from these endpoints
/// and from changed nodes in the final overlay. For unchanged nodes reached
/// this way, both bindings contain the same node and its revision stays intact.
/// Guards can inspect `linked_in_kinds`, the kinds of newly added incoming local links
/// in this commit. Patches and unchanged links are excluded.
/// A guard sees a null `before` on creation and a null `node` on deletion.
#[derive(Clone, Copy, Debug, Default)]
pub struct CelGraphPlugin;

#[async_trait]
impl GraphPlugin for CelGraphPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: PLUGIN_ID.into(),
            traits: vec![],
            default_node_types: BTreeMap::new(),
            default_edge_types: BTreeMap::new(),
            commands: vec![],
        }
    }

    fn validate_ontology(&self, ctx: &OntologyCompileView<'_>) -> Result<(), ApiError> {
        crate::placement::validate_config(ctx.ontology)?;
        let rules = rules(ctx.ontology)?;
        for rule in &rules {
            for source in rule.set.values().chain(rule.validate.iter()) {
                CelEvaluator.validate_expr(source)?;
            }
        }
        for policy in policies(ctx.ontology)?.unwrap_or_default() {
            CelEvaluator.validate_expr(&policy.when)?;
        }
        check_ownership(ctx.ontology, &rules)?;
        if ctx.ontology.node_types.is_empty() {
            assignments(&rules, None)?;
        }
        for ty in ctx.ontology.node_types.keys() {
            assignments(&rules, Some(ty))?;
        }
        Ok(())
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        let rules = rules(ctx.ontology)?;
        // Defaults initialize omitted inputs once, before computed expressions read them.
        for rule in rules.iter().filter(|r| !r.defaults.is_empty()) {
            let created: Vec<_> = ctx
                .nodes
                .values()
                .filter(|n| rule.applies(&n.node_type) && !ctx.before_nodes.contains_key(&n.id))
                .map(|n| n.id)
                .collect();
            for id in created {
                for (key, value) in &rule.defaults {
                    if !ctx.nodes[&id].fields.contains_key(key) {
                        ctx.set_owned_field(id, key, value.clone())?;
                    }
                }
            }
        }
        if rules.iter().all(|r| r.set.is_empty()) {
            return Ok(());
        }
        let mut by_type = BTreeMap::new();
        for node in ctx.nodes.values() {
            by_type
                .entry(node.node_type.clone())
                .or_insert_with(Vec::new)
                .push(node.id);
        }
        for (ty, ids) in by_type {
            let plan = assignments(&rules, Some(&ty))?;
            for id in ids {
                for &(field, source) in &plan {
                    let bindings = eval_ctx(
                        ctx.space_id,
                        ctx.actor,
                        ctx.now_ms,
                        ctx.ontology,
                        ctx.reader,
                        ctx.before_nodes.get(&id),
                        ctx.nodes.get(&id),
                    );
                    let value = CelEvaluator.eval_value(source, &bindings).await?;
                    ctx.set_owned_field(id, field, value)?;
                }
            }
        }
        Ok(())
    }

    async fn before_commit_validate(&self, ctx: &ValidationPhaseCtx<'_>) -> Result<(), ApiError> {
        crate::placement::check(ctx).await?;
        let mut linked_in_kinds: BTreeMap<NodeId, BTreeSet<&EdgeKindKey>> = BTreeMap::new();
        for diff in ctx.edge_diffs {
            if diff.before.is_none()
                && let Some(edge) = &diff.after
                && let Endpoint::Local(to) = edge.to
            {
                linked_in_kinds.entry(to).or_default().insert(&edge.kind);
            }
        }
        for rule in rules(ctx.ontology)? {
            let Some(ref guard) = rule.validate else {
                continue;
            };
            for diff in ctx.node_diffs.iter().filter(|d| rule.applies(&d.node_type)) {
                rule.check(
                    guard,
                    ctx,
                    linked_in_kinds.get(&diff.node_id),
                    diff.node_id,
                    diff.before.as_ref(),
                    diff.after.as_ref(),
                )
                .await?;
            }
            if let Some(recheck) = &rule.recheck {
                for id in recheck.impacted(ctx).await? {
                    if let Some(node) = ctx.reader.get_node(id).await?
                        && rule.applies(&node.node_type)
                    {
                        rule.check(
                            guard,
                            ctx,
                            linked_in_kinds.get(&id),
                            id,
                            Some(&node),
                            Some(&node),
                        )
                        .await?;
                    }
                }
            }
        }
        Ok(())
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

use async_trait::async_trait;
use plug_model::{ApiError, Node, OntologyDocument, TraitDef, TraitKey, TypeKey};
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

#[derive(Deserialize)]
struct Rule {
    id: String,
    #[serde(default)]
    node_types: Vec<TypeKey>,
    #[serde(default)]
    owns: Vec<String>,
    #[serde(default)]
    set: BTreeMap<String, String>,
    validate: Option<String>,
    hint: Option<String>,
}

impl Rule {
    fn applies(&self, ty: &TypeKey) -> bool {
        self.node_types.is_empty() || self.node_types.contains(ty)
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
        for key in rule.set.keys() {
            if !rule.owns.contains(key) {
                return Err(violation(format!(
                    "set field '{key}' is missing from owns in '{}'",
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
/// A guard sees a null `before` on creation and a null `node` on deletion.
#[derive(Clone, Copy, Debug, Default)]
pub struct CelGraphPlugin;

#[async_trait]
impl GraphPlugin for CelGraphPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            plugin_id: PLUGIN_ID.into(),
            traits: vec![],
            default_node_types: BTreeMap::new(),
            default_edge_types: BTreeMap::new(),
            commands: vec![],
        }
    }

    fn validate_ontology(&self, ctx: &OntologyCompileView<'_>) -> Result<(), ApiError> {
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
        for rule in rules(ctx.ontology)? {
            let Some(ref guard) = rule.validate else {
                continue;
            };
            for diff in ctx.node_diffs.iter().filter(|d| rule.applies(&d.node_type)) {
                let bindings = eval_ctx(
                    ctx.space_id,
                    ctx.actor,
                    ctx.now_ms,
                    ctx.ontology,
                    ctx.reader,
                    diff.before.as_ref(),
                    diff.after.as_ref(),
                );
                let mut err = match CelEvaluator.eval_bool(guard, &bindings).await {
                    Ok(true) => continue,
                    Ok(false) => violation(format!(
                        "before_commit guard '{}' rejected node {}",
                        rule.id, diff.node_id
                    )),
                    Err(e) => violation(format!(
                        "before_commit guard '{}' failed: {}",
                        rule.id, e.message
                    )),
                };
                if let Some(hint) = &rule.hint {
                    err = err.with_hint(hint);
                }
                return Err(err);
            }
        }
        Ok(())
    }
}

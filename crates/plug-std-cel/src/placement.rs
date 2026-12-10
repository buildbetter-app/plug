//! Placement guards check the prior parents of existing nodes whose attachment changes.
//! Edge authorization itself uses the final overlay, which includes newly added parents.
use crate::{CelEvaluator, config_field, node_value, violation};
use plug_model::{ApiError, EdgeKindKey, Endpoint, ErrorCode, NodeId, OntologyDocument, Revision};
use plug_plugin_api::{ExprEvalCtx, ExprEvaluator, ValidationPhaseCtx};
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Guard {
    edge_kinds: BTreeSet<EdgeKindKey>,
    when: String,
}

fn guards(doc: &OntologyDocument) -> Result<Vec<Guard>, ApiError> {
    config_field(doc, "placement_guards")?
        .map(Vec::deserialize)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(violation)
}

pub(crate) fn validate_config(doc: &OntologyDocument) -> Result<(), ApiError> {
    for guard in guards(doc)? {
        if guard.edge_kinds.is_empty()
            || guard
                .edge_kinds
                .iter()
                .any(|kind| !doc.edge_types.contains_key(kind))
        {
            return Err(violation("placement guard requires declared edge kinds"));
        }
        CelEvaluator.validate_expr(&guard.when)?;
    }
    Ok(())
}

// Under a fixed clock, patches can have the same creation timestamp as fresh
// links. Recover positive evidence for these keys from the committed log.
async fn committed_targets(
    ctx: &ValidationPhaseCtx<'_>,
    source: NodeId,
    keys: &BTreeSet<(EdgeKindKey, Endpoint)>,
) -> Result<BTreeSet<NodeId>, ApiError> {
    let meta = ctx.reader.space_meta().await?;
    let mut end = meta.head_rev.0;
    let floor = meta
        .history_floor
        .0
        .saturating_sub(1)
        .max(end.saturating_sub(5000));
    let mut pending = keys.clone();
    let mut targets = BTreeSet::new();
    while end > floor && !pending.is_empty() {
        let start = end.saturating_sub(32).max(floor);
        let page = ctx
            .reader
            .scan_revisions(Revision(start), (end - start) as usize)
            .await?;
        if page.is_empty() {
            break;
        }
        for entry in page.iter().rev() {
            // Only an uninterrupted history proves that a later unlink did not occur.
            if entry.rev.0 != end || entry.redacted {
                return Ok(targets);
            }
            end -= 1;
            for diff in &entry.edge_diffs {
                let Some(edge) = diff.after.as_ref().or(diff.before.as_ref()) else {
                    continue;
                };
                if edge.from == source
                    && pending.remove(&(edge.kind.clone(), edge.to.clone()))
                    && diff.after.is_some()
                    && let Endpoint::Local(id) = edge.to
                {
                    targets.insert(id);
                }
            }
            if entry
                .node_diffs
                .iter()
                .any(|d| d.before.is_none() && d.after.as_ref().is_some_and(|n| n.id == source))
            {
                return Ok(targets);
            }
        }
    }
    Ok(targets)
}

pub(crate) async fn check(ctx: &ValidationPhaseCtx<'_>) -> Result<(), ApiError> {
    if ctx.added_edges.is_empty() {
        return Ok(());
    }
    for guard in guards(ctx.ontology)? {
        let mut changes = BTreeMap::<NodeId, BTreeSet<_>>::new();
        for e in ctx
            .added_edges
            .iter()
            .filter(|e| guard.edge_kinds.contains(&e.kind))
        {
            changes
                .entry(e.from)
                .or_default()
                .insert((e.kind.clone(), e.to.clone()));
        }
        for (source, changed) in changes {
            if ctx
                .node_diffs
                .iter()
                .any(|d| d.node_id == source && d.before.is_none())
            {
                continue;
            }
            let node = ctx
                .reader
                .get_node(source)
                .await?
                .ok_or_else(|| violation("placement source missing"))?;
            let mut previous = BTreeSet::new();
            let mut ambiguous = BTreeSet::new();
            for e in ctx
                .reader
                .list_edges_out(source, None)
                .await?
                .iter()
                .chain(ctx.removed_edges.iter().filter(|e| e.from == source))
            {
                if !guard.edge_kinds.contains(&e.kind) {
                    continue;
                }
                let key = (e.kind.clone(), e.to.clone());
                if !changed.contains(&key) || e.created_at_ms < ctx.now_ms {
                    if let Endpoint::Local(id) = e.to {
                        previous.insert(id);
                    }
                } else {
                    ambiguous.insert(key);
                }
            }
            let mut bindings = ExprEvalCtx {
                actor: ctx.actor,
                space_id: ctx.space_id,
                now_ms: ctx.now_ms,
                reader: ctx.reader,
                ontology: Some(ctx.ontology),
                vars: BTreeMap::from([
                    ("node".into(), node_value(&node)),
                    ("previous_parents".into(), json!(previous)),
                ]),
            };
            if CelEvaluator.eval_bool(&guard.when, &bindings).await? {
                continue;
            }
            // Only ambiguous writes that actually need the old relation pay for history.
            if !ambiguous.is_empty() {
                previous.extend(committed_targets(ctx, source, &ambiguous).await?);
                bindings
                    .vars
                    .insert("previous_parents".into(), json!(previous));
                if CelEvaluator.eval_bool(&guard.when, &bindings).await? {
                    continue;
                }
            }
            return Err(ApiError::new(
                ErrorCode::Forbidden,
                "placement guard rejected source's previous parents",
            ));
        }
    }
    Ok(())
}

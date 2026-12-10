use super::*;
use plug_model::Revision;

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum Request {
    Batch { items: Vec<Item> },
    Single(Item),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Item {
    obligation_id: NodeId,
    expected_epoch: u64,
    reason: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    note: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    superseded_by: Option<NodeId>,
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

pub(super) fn plan(
    request: Request,
    cmd: &PluginCommand,
    plan: &mut PluginCommandPlan,
) -> Result<(), ApiError> {
    let items = match request {
        Request::Batch { items } => items,
        Request::Single(item) => vec![item],
    };
    if !(1..=50).contains(&items.len()) {
        return Err(invalid("dismiss requires 1..=50 items"));
    }
    let ids: BTreeSet<_> = items.iter().map(|i| i.obligation_id).collect();
    if ids.len() != items.len() {
        return Err(invalid("duplicate obligation_id in dismiss batch"));
    }
    let mut replacements = BTreeSet::new();
    for item in items {
        let id = item.obligation_id;
        if item.expected_epoch == 0 || item.reason.is_empty() {
            return Err(invalid("dismiss requires a positive epoch and a reason"));
        }
        if (item.reason == "superseded") != item.superseded_by.is_some() {
            return Err(invalid(
                "supply superseded_by exactly when the reason is superseded",
            ));
        }
        if let Some(next) = item.superseded_by
            && (ids.contains(&next) || !replacements.insert(next))
        {
            return Err(invalid(
                "each replacement must be distinct and remain pending after dismissal",
            ));
        }
        plan.changeset.ops.push(Op::PatchNode {
            target: NodeRef::Id(id),
            fields: JsonMap::new(),
        });
        plan.intents.push(intent(cmd, Some(id), json!(item)));
    }
    Ok(())
}

// Creation timestamps can tie under a fixed or coarse clock. The _requires edge
// revision normally identifies the opening commit. Verify that evidence because
// later edge property writes can also advance its revision.
async fn opened_later(
    reader: &dyn StorageReader,
    old: &Node,
    replacement: &Node,
    siblings: &[Edge],
) -> Result<bool, ApiError> {
    if replacement.created_at_ms != old.created_at_ms {
        return Ok(replacement.created_at_ms > old.created_at_ms);
    }
    let edge_rev = |id| {
        siblings
            .iter()
            .find(|e| e.to == Endpoint::Local(id))
            .map(|e| e.rev)
    };
    let (Some(old_edge), Some(next_edge)) = (edge_rev(old.id), edge_rev(replacement.id)) else {
        return Ok(false);
    };
    let Some(new_rev) = opening_rev(reader, replacement, next_edge).await? else {
        return Ok(false);
    };
    if old_edge.min(old.rev) < new_rev {
        return Ok(true);
    }
    Ok(opening_rev(reader, old, old_edge)
        .await?
        .is_some_and(|r| r < new_rev))
}

async fn opening_rev(
    reader: &dyn StorageReader,
    node: &Node,
    edge_rev: Revision,
) -> Result<Option<Revision>, ApiError> {
    let mut end = edge_rev.min(node.rev).0;
    let floor = end.saturating_sub(256);
    while end > floor {
        let start = floor.max(end.saturating_sub(16));
        let entries = reader
            .scan_revisions(Revision(start), (end - start) as usize)
            .await?;
        if entries.is_empty() {
            break;
        }
        for entry in entries.iter().rev() {
            if entry.rev.0 != end || entry.redacted || entry.timestamp_ms < node.created_at_ms {
                return Ok(None);
            }
            if entry
                .node_diffs
                .iter()
                .any(|d| d.node_id == node.id && d.before.is_none() && d.after.is_some())
            {
                return Ok(Some(entry.rev));
            }
            end -= 1;
        }
    }
    Ok(None)
}

pub(super) async fn apply(
    ctx: &mut MutationPhaseCtx<'_>,
    id: NodeId,
    payload: &Value,
) -> Result<(), ApiError> {
    let item: Item = serde_json::from_value(payload.clone()).map_err(|e| invalid(e.to_string()))?;
    let record = ctx
        .before_nodes
        .get(&id)
        .ok_or_else(|| invariant("dismiss requires an existing obligation"))?;
    let key = policy_key(record)?;
    let pol = policy(ctx.ontology, key)?;
    if pol.require_human_presence {
        return Err(ApiError::new(
            ErrorCode::PreconditionFailed,
            "dismiss is unavailable on presence-gated policies",
        ));
    }
    if epoch(record)? != item.expected_epoch
        || record.fields.get("status") != Some(&json!("pending"))
    {
        return Err(ApiError::new(
            ErrorCode::PreconditionFailed,
            "dismiss requires a pending obligation at the expected epoch",
        ));
    }
    if [
        "dismiss_reason",
        "dismiss_note",
        "dismissed_by",
        "dismissed_at_ms",
        "superseded_by",
    ]
    .iter()
    .any(|field| record.fields.contains_key(*field))
    {
        return Err(invariant(
            "pending obligation already contains closure data",
        ));
    }
    if !pol.dismiss_reasons.contains(&item.reason) {
        return Err(invalid("dismiss reason is not configured for this policy"));
    }
    policy::eligible_identity(
        ctx.reader,
        ctx.ontology,
        ctx.actor,
        &pol,
        record_target(record)?,
    )
    .await?;
    if let Some(next) = item.superseded_by {
        let target = record_target(record)?;
        let replacement = node_by_id(ctx.reader, next).await?;
        if next == id
            || policy_key(&replacement)? != key
            || record_target(&replacement)? != target
            || replacement.fields.get("status") != Some(&json!("pending"))
        {
            return Err(invalid(
                "replacement must be a distinct pending obligation for the same target and policy",
            ));
        }
        let siblings = ctx
            .reader
            .list_edges_out(target, Some(&REQUIRES.into()))
            .await?;
        if !siblings.iter().any(|e| e.to == Endpoint::Local(next))
            || !opened_later(ctx.reader, record, &replacement, &siblings).await?
        {
            return Err(invalid(
                "replacement must be linked and provably newer than the dismissed obligation",
            ));
        }
        for e in siblings {
            let sibling = node_by_id(ctx.reader, local_target(&e)?).await?;
            if sibling.fields.get("superseded_by") == Some(&json!(next)) {
                return Err(invalid("replacement already supersedes another obligation"));
            }
        }
        ctx.set_owned_field(id, "superseded_by", json!(next))?;
    }
    ctx.set_owned_field(id, "status", json!("dismissed"))?;
    ctx.set_owned_field(id, "dismiss_reason", json!(item.reason))?;
    ctx.set_owned_field(id, "dismissed_by", json!(ctx.actor.id))?;
    ctx.set_owned_field(id, "dismissed_at_ms", json!(ctx.now_ms))?;
    if let Some(note) = item.note {
        ctx.set_owned_field(id, "dismiss_note", json!(note))?;
    }
    Ok(())
}

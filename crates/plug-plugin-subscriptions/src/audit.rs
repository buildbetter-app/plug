use super::*;
use plug_net::PluginQueryContext;
use routing::{Spec, destinations};

fn parameter(p: &Value, key: &str) -> Result<Option<NodeId>, ApiError> {
    p.get(key)
        .map(|v| serde_json::from_value(v.clone()).map_err(|_| invalid("invalid local node ID")))
        .transpose()
}
pub(crate) fn rules(cfg: &Settings, state: &State, permitted: impl Fn(NodeId) -> bool) -> Value {
    let mut rows: Vec<_> = cfg
        .implied
        .iter()
        .map(|i| {
            let mut row = json!(i);
            row["source"] = json!("implied");
            row["paused"] = json!(false);
            row
        })
        .collect();
    rows.extend(
        state
            .subscriptions
            .values()
            .filter(|d| permitted(d.def.subscriber_id))
            .map(|d| {
                let mut row = json!(d.def);
                row["source"] = json!("runtime");
                row
            }),
    );
    json!({"rules":rows})
}
pub(crate) async fn explain(
    plugin: &SubscriptionsPlugin,
    c: &PluginQueryContext<'_>,
    view: &dyn StorageReader,
    cfg: &Settings,
    state: &State,
    all: bool,
    now: i64,
) -> Result<Value, ApiError> {
    let target = parameter(c.params, "target_id")?.ok_or_else(|| invalid("target_id required"))?;
    let node = view
        .get_node(target)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "target unavailable"))?;
    let raw = c.kernel.storage().snapshot(c.space_id).await?;
    let doc = ontology(raw.as_ref()).await?;
    let ids = identity::identities(raw.as_ref(), &doc, c.space_id, now).await?;
    let specs = cfg.implied.iter().map(Spec::Implied).chain(
        state
            .subscriptions
            .values()
            .filter(|d| all || Some(d.def.subscriber_id) == principal(c.actor))
            .map(Spec::Explicit),
    );
    // Explain the target's most recent visible change. Keep actor, changed fields
    // and before-images identical to those used by the worker.
    let entries = view
        .scan_revisions(Revision(node.rev.0.saturating_sub(1)), 1)
        .await?;
    let entry = entries.first().filter(|e| e.rev == node.rev && !e.redacted);
    let mut rows = Vec::new();
    for spec in specs {
        let rule = spec.rule();
        let mut recipients = BTreeMap::new();
        let mut matched = false;
        if let Some(entry) = entry {
            for event in evaluate::events(view, entry)
                .await?
                .into_iter()
                .filter(|e| e.node.id == target)
            {
                let Some(routes) =
                    destinations(view, c.actor, cfg, spec, entry, &event, now).await?
                else {
                    continue;
                };
                matched = true;
                for (id, dest) in routes {
                    if !rule.include_own && entry.actor_id.as_str() == format!("node:{id}") {
                        continue;
                    }
                    let active = ids
                        .iter()
                        .any(|i| i.id == id && i.narrowed(spec.ceiling()).is_some());
                    let mut authorized = false;
                    for ident in ids.iter().filter(|i| i.id == id) {
                        let Some(a) = ident.narrowed(spec.ceiling()) else {
                            continue;
                        };
                        if plug_kernel::auth::enforce_actor_caveats(&a, c.space_id, now).is_err() {
                            continue;
                        }
                        let r = c.kernel.authorized_snapshot(&a, c.space_id).await?;
                        let history = r.scan_revisions(Revision(entry.rev.0 - 1), 1).await?;
                        if let Some(e) = history
                            .first()
                            .filter(|e| e.rev == entry.rev && !e.redacted)
                        {
                            for candidate in evaluate::events(&r, e)
                                .await?
                                .into_iter()
                                .filter(|v| v.node.id == target && v.name == event.name)
                            {
                                if destinations(&r, &a, cfg, spec, e, &candidate, now)
                                    .await?
                                    .is_some_and(|routes| routes.contains_key(&id))
                                {
                                    authorized = true;
                                    break;
                                }
                            }
                        }
                        if authorized {
                            break;
                        }
                    }
                    let bound = if let Some(sink) = plugin.sinks.get(&rule.sink) {
                        sink.binding(view, id).await.ok().flatten()
                    } else {
                        None
                    };
                    recipients.insert(id,json!({"principal_id":id,"anchor":dest.anchor,"reply":dest.reply,"active_credential":active,"bound":bound,"authorized":authorized}));
                }
            }
        }
        let paused = spec.explicit().is_some_and(|d| d.def.paused);
        rows.push(json!({"subscription_id":rule.id,"label":rule.label,"matched":matched,"paused":paused,"recipients":recipients.into_values().collect::<Vec<_>>()}));
    }
    Ok(json!({"target_id":target,"event_rev":entry.map(|e|e.rev),"rules":rows}))
}

struct Row<'a> {
    batch: Option<&'a Batch>,
    receipt: Option<&'a Receipt>,
    status: &'a str,
    at: i64,
}

struct GraphReply {
    author: ActorId,
    rev: Revision,
    parents: Vec<Edge>,
}

async fn thread_replies(
    view: &dyn StorageReader,
    thread: NodeId,
) -> Result<Vec<GraphReply>, ApiError> {
    let mut replies = Vec::new();
    let meta = view.space_meta().await?;
    for member in view
        .list_edges_in(&Endpoint::Local(thread), Some(&"in_thread".into()))
        .await?
    {
        let Some(comment) = view.get_node(member.from).await? else {
            continue;
        };
        if comment.node_type.as_str() != "comment" {
            continue;
        }
        // A regular thread command creates the comment and membership in one commit.
        // For a later relink or edit, find the original visible create in history.
        let upper = member.rev.min(comment.rev);
        if upper <= meta.history_floor {
            continue;
        }
        let created = |entry: &CommittedEntry| {
            !entry.redacted
                && entry.actor_id == comment.created_by
                && entry.timestamp_ms == comment.created_at_ms
                && entry
                    .node_diffs
                    .iter()
                    .any(|d| d.node_id == comment.id && d.before.is_none() && d.after.is_some())
                && entry.edge_diffs.iter().any(|d| {
                    d.before.is_none()
                        && d.after.as_ref().is_some_and(|e| {
                            e.from == comment.id
                                && e.kind.as_str() == "in_thread"
                                && e.to == Endpoint::Local(thread)
                        })
                })
        };
        let candidate = view.scan_revisions(Revision(upper.0 - 1), 1).await?;
        let mut rev = candidate
            .iter()
            .find(|e| e.rev == upper && created(e))
            .map(|e| e.rev);
        if rev.is_none()
            && member.rev.0 > 0
            && (comment.created_at_ms != comment.updated_at_ms
                || member.created_at_ms == comment.created_at_ms && member.rev != comment.rev)
        {
            let mut cursor = meta.history_floor;
            while cursor < upper && rev.is_none() {
                let page = view
                    .scan_revisions(cursor, (upper.0 - cursor.0).min(128) as usize)
                    .await?;
                let Some(last) = page.last() else { break };
                cursor = last.rev;
                rev = page.iter().find(|e| created(e)).map(|e| e.rev);
            }
        }
        if let Some(rev) = rev {
            replies.push(GraphReply {
                author: comment.created_by,
                rev,
                parents: view
                    .list_edges_out(comment.id, Some(&"replies_to".into()))
                    .await?,
            });
        }
    }
    replies.sort_by_key(|reply| reply.rev);
    Ok(replies)
}
fn public_status(status: &str) -> &str {
    match status {
        "delivered" | "queued_in_sink" => "queued_in_sink",
        "acked" => "acked",
        "failed" => "failed",
        "skipped" | "sink_unavailable" | "unroutable" => "unroutable",
        "suppressed" | "breaker" | "rate_limited" => "suppressed",
        _ => "waiting",
    }
}
pub(crate) async fn deliveries(
    c: &PluginQueryContext<'_>,
    view: &dyn StorageReader,
    state: &State,
    all: bool,
    limit: usize,
    now: i64,
) -> Result<Value, ApiError> {
    let node = parameter(c.params, "node_id")?;
    let thread = parameter(c.params, "thread_id")?;
    let recipient = parameter(c.params, "subscriber_id")?;
    let mut replies = BTreeMap::new();
    let mut folded = BTreeMap::new();
    for b in state.batches.values().filter(|b| b.expires > now) {
        folded.insert(
            &b.request.delivery_id,
            Row {
                batch: Some(b),
                receipt: None,
                status: "waiting",
                at: b.first,
            },
        );
    }
    for receipt in &state.receipts {
        let row = folded.entry(&receipt.delivery_id).or_insert(Row {
            batch: None,
            receipt: None,
            status: "waiting",
            at: receipt.at,
        });
        // An acknowledgement can race a provider result. It always wins.
        if row.status != "acked" {
            row.status = &receipt.status;
            row.receipt = Some(receipt);
        }
        row.at = row.at.max(receipt.at);
    }
    let mut folded: Vec<_> = folded.into_iter().collect();
    folded.sort_by(|(a, x), (b, y)| y.at.cmp(&x.at).then_with(|| b.cmp(a)));
    let mut rows = vec![];
    for (id, row) in folded {
        let rec = row.receipt;
        let batch = row.batch;
        let subscriber = batch
            .map(|b| b.subscriber)
            .or_else(|| rec.map(|r| r.subscriber_id))
            .unwrap();
        let n = batch
            .map(|b| &b.request)
            .or_else(|| rec.and_then(|r| r.request.as_ref()));
        let rule = n
            .map(|n| n.subscription_id.as_str())
            .or_else(|| rec.map(|r| r.subscription_id.as_str()))
            .unwrap();
        let tid = batch
            .and_then(|b| b.thread_id)
            .or_else(|| rec.and_then(|r| r.thread_id));
        let authored = batch.is_some_and(|b| b.authors.contains(c.actor.id.as_str()))
            || rec.is_some_and(|r| r.authors.contains(c.actor.id.as_str()))
            || n.and_then(|n| n.trigger_actor.as_deref()) == Some(c.actor.id.as_str());
        if !(all || authored || principal(c.actor) == Some(subscriber))
            || recipient.is_some_and(|i| i != subscriber)
            || c.params
                .get("subscription_id")
                .is_some_and(|s| s.as_str() != Some(rule))
            || thread.is_some_and(|t| Some(t) != tid)
            || c.params
                .get("delivery_id")
                .is_some_and(|s| s.as_str() != Some(id.as_str()))
        {
            continue;
        }
        if node.is_some_and(|id| {
            !n.is_some_and(|n| {
                n.node_ids.contains(&id)
                    || n.anchor == Some(id)
                    || n.reply.as_ref().is_some_and(|v| v.node_id == id)
            })
        }) {
            continue;
        }
        let mut visible = view.get_node(subscriber).await?.is_some();
        if let Some(n) = n {
            for id in n
                .node_ids
                .iter()
                .copied()
                .chain(n.anchor)
                .chain(tid)
                .chain(n.reply.as_ref().map(|r| r.node_id))
            {
                if view.get_node(id).await?.is_none() {
                    let history = view
                        .scan_revisions(Revision(n.event_rev.saturating_sub(1)), 1)
                        .await?;
                    visible &= history.first().is_some_and(|e| {
                        e.rev.0 == n.event_rev
                            && !e.redacted
                            && e.node_diffs
                                .iter()
                                .any(|d| d.node_id == id && d.after.is_none() && d.before.is_some())
                    });
                }
            }
        }
        if !visible {
            continue;
        }
        let responded_rev = if let (Some(t), Some(n)) = (tid, n)
            && n.event_rev > 0
        {
            if let std::collections::btree_map::Entry::Vacant(slot) = replies.entry(t) {
                slot.insert(thread_replies(view, t).await?);
            }
            let author = format!("node:{subscriber}");
            replies[&t]
                .iter()
                .find(|r| {
                    r.rev.0 > n.event_rev
                        && r.author.as_str() == author
                        && (r.parents.is_empty()
                            || r.parents.iter().any(
                                |e| matches!(e.to,Endpoint::Local(id) if n.node_ids.contains(&id)),
                            ))
                })
                .map(|r| r.rev)
        } else {
            None
        };
        let status = if responded_rev.is_some() {
            "responded"
        } else {
            public_status(row.status)
        };
        rows.push(json!({
            "delivery_id": id, "subscription_id": rule, "subscriber_id": subscriber,
            "rule_label": n.map(|n|&n.rule_label),
            "node_ids": n.map(|n|&n.node_ids).cloned().unwrap_or_default(),
            "anchor": n.and_then(|n|n.anchor), "reply": n.and_then(|n|n.reply.as_ref()), "thread_id": tid,
            "sink": batch.map(|b|&b.sink).or_else(||rec.map(|r|&r.sink)),
            "trigger_actor": n.and_then(|n|n.trigger_actor.as_ref()), "event_rev": n.map(|n|n.event_rev),
            "at": row.at, "status": status, "reason": rec.and_then(|r|r.reason.as_deref()).unwrap_or(row.status),
            "responded_rev": responded_rev
        }));
        if rows.len() == limit {
            break;
        }
    }
    Ok(json!({"deliveries":rows}))
}

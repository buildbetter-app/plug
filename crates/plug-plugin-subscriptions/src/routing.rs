use super::*;
use evaluate::Event;

#[derive(Clone, Copy)]
pub(crate) enum Spec<'a> {
    Explicit(&'a Explicit),
    Implied(&'a Implied),
}
impl<'a> Spec<'a> {
    pub fn rule(self) -> &'a Rule {
        match self {
            Self::Explicit(d) => &d.def.rule,
            Self::Implied(i) => &i.rule,
        }
    }
    pub fn explicit(self) -> Option<&'a Explicit> {
        match self {
            Self::Explicit(d) => Some(d),
            _ => None,
        }
    }
    pub fn ceiling(self) -> Option<&'a Explicit> {
        self.explicit().filter(|d| d.def.rule.route.is_none())
    }
}
#[derive(Clone)]
pub(crate) struct Destination {
    pub anchor: Option<NodeId>,
    pub reply: Option<ReplyTarget>,
    pub thread: Option<NodeId>,
    pub chat: bool,
}

// Walk only local edges in the supplied view. On deletion/unlink, the authorized
// commit contains the before-images of edges no longer in the current snapshot.
async fn neighbors(
    r: &dyn StorageReader,
    entry: &CommittedEntry,
    id: NodeId,
    kinds: &[String],
    before: bool,
) -> Result<BTreeSet<NodeId>, ApiError> {
    let mut ids = BTreeSet::new();
    for kind in kinds {
        let key = kind.as_str().into();
        for edge in r.list_edges_out(id, Some(&key)).await? {
            if before
                && entry.edge_diffs.iter().any(|d| {
                    d.before.is_none()
                        && d.after
                            .as_ref()
                            .is_some_and(|e| e.from == id && e.kind == key && e.to == edge.to)
                })
            {
                continue;
            }
            if let Endpoint::Local(to) = edge.to {
                ids.insert(to);
            }
        }
        if before {
            for edge in entry
                .edge_diffs
                .iter()
                .filter(|d| d.after.is_none())
                .filter_map(|d| d.before.as_ref())
            {
                if edge.from == id
                    && edge.kind == key
                    && let Endpoint::Local(to) = edge.to
                {
                    ids.insert(to);
                }
            }
        }
    }
    Ok(ids)
}
async fn walk(
    r: &dyn StorageReader,
    entry: &CommittedEntry,
    node: NodeId,
    route: &Route,
    before: bool,
) -> Result<BTreeMap<NodeId, NodeId>, ApiError> {
    let mut seen = BTreeSet::from([node]);
    let mut layer = BTreeSet::from([node]);
    let mut found = BTreeMap::new();
    let mut matched_levels = 0;
    for depth in 0..=16 {
        if depth > 0 || route.from == Start::Node {
            let mut any = false;
            for anchor in &layer {
                for id in neighbors(r, entry, *anchor, &route.recipient_edges, before).await? {
                    found.entry(id).or_insert(*anchor);
                    if found.len() > 1024 {
                        return Ok(BTreeMap::new());
                    }
                    any = true;
                }
            }
            if any {
                matched_levels += 1;
                if matched_levels >= route.levels.unwrap_or(1) {
                    break;
                }
            }
        }
        let mut next = BTreeSet::new();
        for id in layer {
            for to in neighbors(r, entry, id, &route.along, before).await? {
                if seen.insert(to) {
                    next.insert(to);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        if seen.len() > 1024 {
            return Ok(BTreeMap::new());
        }
        layer = next;
    }
    Ok(found)
}
async fn in_scope(
    r: &dyn StorageReader,
    entry: &CommittedEntry,
    event: &Event,
    edges: &[String],
    anchor: NodeId,
) -> Result<bool, ApiError> {
    let mut seen = BTreeSet::new();
    let mut layer = BTreeSet::from([event.node.id]);
    for _ in 0..=16 {
        if layer.contains(&anchor) {
            return Ok(true);
        }
        seen.extend(&layer);
        if seen.len() > 1024 {
            break;
        }
        let mut next = BTreeSet::new();
        for id in layer {
            next.extend(
                neighbors(
                    r,
                    entry,
                    id,
                    edges,
                    matches!(event.name, "delete_node" | "unlink_edge"),
                )
                .await?
                .difference(&seen),
            )
        }
        if next.is_empty() {
            break;
        }
        layer = next;
    }
    Ok(false)
}

pub(crate) async fn destinations(
    r: &dyn StorageReader,
    a: &ActorContext,
    cfg: &Settings,
    spec: Spec<'_>,
    entry: &CommittedEntry,
    event: &Event,
    now: i64,
) -> Result<Option<BTreeMap<NodeId, Destination>>, ApiError> {
    let rule = spec.rule();
    if !event.matches(&rule.watch) {
        return Ok(None);
    }
    let explicit = spec.explicit();
    let fixed = explicit.and_then(|d| d.def.anchor_id);
    let thread = if event.node.node_type.as_str() == "comment" {
        // The edge, rather than a user-supplied field, authenticates membership.
        neighbors(
            r,
            entry,
            event.node.id,
            &["in_thread".into()],
            matches!(event.name, "delete_node" | "unlink_edge"),
        )
        .await?
        .into_iter()
        .next()
    } else if event.node.node_type.as_str() == "thread" {
        Some(event.node.id)
    } else {
        None
    };
    let chat = event.node.node_type.as_str() == "comment"
        && (rule
            .reply
            .as_ref()
            .is_some_and(|v| v.target == ReplyKind::Thread)
            || (rule.reply.is_none() && rule.watch.node_types.as_slice() == ["comment"]));
    let anchor_var = if let Some(anchor) = fixed {
        let Some(n) = r.get_node(anchor).await? else {
            return Ok(None);
        };
        if !in_scope(r, entry, event, &cfg.anchor_edges, anchor).await? {
            return Ok(None);
        }
        node_value(&n)
    } else if let Some(t) = thread {
        r.get_node(t)
            .await?
            .and_then(|n| n.fields.get("anchor").cloned())
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let when = match spec {
        Spec::Explicit(d) => &d.def.expr,
        Spec::Implied(i) => &i.when,
    };
    let vars = event.vars(entry, anchor_var);
    if evaluate::eval(r, a, &event.node.space_id, now, when, vars.clone())
        .await
        .ok()
        != Some(Value::Bool(true))
    {
        return Ok(None);
    }
    let mut targets = BTreeMap::new();
    if let Some(route) = &rule.route {
        targets.extend(
            walk(
                r,
                entry,
                event.node.id,
                route,
                matches!(event.name, "delete_node" | "unlink_edge"),
            )
            .await?
            .into_iter()
            .map(|(id, anchor)| (id, Some(anchor))),
        );
    } else {
        match spec {
            Spec::Explicit(d) => {
                targets.insert(d.def.subscriber_id, fixed);
            }
            Spec::Implied(i) => {
                if let Some(expr) = &i.recipients_expr
                    && let Ok(ids) = evaluate::eval(r, a, &event.node.space_id, now, expr, vars)
                        .await
                        .and_then(|v| evaluate::recipients(&v))
                {
                    targets.extend(ids.into_iter().map(|id| (id, fixed)))
                }
            }
        }
    }
    if chat && let Some(to) = event.node.fields.get("addressed_to") {
        let Ok(ids) = serde_json::from_value::<Vec<NodeId>>(to.clone()) else {
            return Ok(None);
        };
        if ids.len() > 16 {
            return Ok(None);
        }
        let anchor = targets.values().flatten().copied().next().or(fixed);
        // Personal watches may narrow to their owner, never widen their audience.
        let owner = spec.ceiling().map(|d| d.def.subscriber_id);
        targets = ids
            .into_iter()
            .filter(|id| owner.is_none_or(|o| o == *id))
            .map(|id| (id, anchor))
            .collect();
    }
    let mut result = BTreeMap::new();
    for (id, anchor) in targets {
        if r.get_node(id).await?.is_none() {
            continue;
        }
        let reply = match rule.reply.as_ref().map(|v| v.target) {
            Some(ReplyKind::Thread) => thread.map(|id| ReplyTarget::new(id, "thread")),
            Some(ReplyKind::Node) => Some(ReplyTarget::new(event.node.id, "node")),
            Some(ReplyKind::Anchor) => anchor.map(|id| ReplyTarget::new(id, "anchor")),
            None if chat => thread.map(|id| ReplyTarget::new(id, "thread")),
            None => None,
        };
        result.insert(
            id,
            Destination {
                anchor,
                reply,
                thread,
                chat,
            },
        );
    }
    Ok(Some(result))
}
pub(crate) fn instruction(rule: &Rule, n: &Notification) -> String {
    rule.instruction
        .as_deref()
        .unwrap_or("Read with plug subscription inbox")
        .replace(
            "{anchor}",
            n.anchor.as_ref().map(NodeId::as_str).unwrap_or(""),
        )
        .replace(
            "{reply}",
            n.reply.as_ref().map(|v| v.node_id.as_str()).unwrap_or(""),
        )
        .replace("{space_id}", n.space_id.as_str())
        .replace("{subscription_id}", &n.subscription_id)
        .replace("{delivery_id}", &n.delivery_id)
}

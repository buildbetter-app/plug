use super::*;
// Graph helpers may run an authorization policy which itself calls CEL. Bound
// outer, subscriber-authored evaluations so nested policies always have capacity.
static OUTER: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
pub type Vars = BTreeMap<String, Value>;
pub struct Event {
    pub name: &'static str,
    pub node: Node,
    pub before: Value,
    pub edge: Value,
    pub changed: Vec<String>,
}
impl Event {
    pub fn vars(&self, entry: &CommittedEntry, anchor: Value) -> Vars {
        let commit = json!({
            "rev":entry.rev,
            "actor_id":entry.actor_id,
            "principal_id":entry.actor_id.as_str().strip_prefix("node:"),
            "timestamp_ms":entry.timestamp_ms,
        });
        [
            ("event".into(), json!(self.name)),
            ("node".into(), node_value(&self.node)),
            ("before".into(), self.before.clone()),
            (
                "creator_principal_id".into(),
                json!(self.node.created_by.as_str().strip_prefix("node:")),
            ),
            ("edge".into(), self.edge.clone()),
            ("changed_fields".into(), json!(self.changed)),
            ("commit".into(), commit),
            ("anchor".into(), anchor),
        ]
        .into()
    }
    pub fn matches(&self, w: &Watch) -> bool {
        (w.events.is_empty() || w.events.iter().any(|s| s == self.name))
            && (w.node_types.is_empty()
                || w.node_types
                    .iter()
                    .any(|s| s == self.node.node_type.as_str()))
            && (w.edge_kinds.is_empty()
                || self
                    .edge
                    .get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| w.edge_kinds.iter().any(|s| s == k)))
    }
}
pub async fn events(r: &dyn StorageReader, entry: &CommittedEntry) -> Result<Vec<Event>, ApiError> {
    let mut out = Vec::new();
    for d in &entry.node_diffs {
        let Some(n) = d.after.as_ref().or(d.before.as_ref()) else {
            continue;
        };
        if d.after.is_some() && r.get_node(n.id).await?.is_none() {
            continue;
        }
        let fields: BTreeSet<_> = d
            .before
            .iter()
            .chain(&d.after)
            .flat_map(|n| n.fields.keys())
            .collect();
        let changed = fields
            .into_iter()
            .filter(|k| {
                d.before.as_ref().and_then(|n| n.fields.get(*k))
                    != d.after.as_ref().and_then(|n| n.fields.get(*k))
            })
            .cloned()
            .collect();
        out.push(Event {
            name: match (&d.before, &d.after) {
                (_, None) => "delete_node",
                (None, _) if n.created_at_ms == entry.timestamp_ms => "create_node",
                _ => "patch_node",
            },
            node: n.clone(),
            before: d.before.as_ref().map(node_value).unwrap_or(Value::Null),
            edge: Value::Null,
            changed,
        });
    }
    for d in &entry.edge_diffs {
        let Some(e) = d.after.as_ref().or(d.before.as_ref()) else {
            continue;
        };
        let endpoint = |id| {
            entry
                .node_diffs
                .iter()
                .find(|d| d.node_id == id && d.after.is_none())
                .and_then(|d| d.before.clone())
        };
        let Some(n) = r.get_node(e.from).await?.or_else(|| endpoint(e.from)) else {
            continue;
        };
        if let Endpoint::Local(id) = e.to
            && r.get_node(id).await?.is_none()
            && endpoint(id).is_none()
        {
            continue;
        }
        let keys: BTreeSet<_> = d
            .before
            .iter()
            .chain(&d.after)
            .flat_map(|e| e.props.keys())
            .collect();
        let changed = keys
            .into_iter()
            .filter(|k| {
                d.before.as_ref().and_then(|e| e.props.get(*k))
                    != d.after.as_ref().and_then(|e| e.props.get(*k))
            })
            .cloned()
            .collect();
        out.push(Event {
            name: match (&d.before, &d.after) {
                (_, None) => "unlink_edge",
                (None, _) if e.created_at_ms == entry.timestamp_ms => "link_edge",
                _ => "patch_edge",
            },
            node: n,
            before: json!(d.before),
            edge: json!(e),
            changed,
        });
    }
    Ok(out)
}
pub async fn eval(
    r: &dyn StorageReader,
    a: &ActorContext,
    s: &SpaceId,
    now: i64,
    expr: &str,
    vars: Vars,
) -> Result<Value, ApiError> {
    let _permit = OUTER.acquire().await.expect("permanent semaphore");
    CelEvaluator
        .eval_value(
            expr,
            &ExprEvalCtx {
                reader: r,
                actor: a,
                space_id: s,
                now_ms: now,
                ontology: None,
                vars,
            },
        )
        .await
}
pub fn recipients(v: &Value) -> Result<BTreeSet<NodeId>, ApiError> {
    if v.is_null() {
        return Ok(Default::default());
    }
    if let Some(ids) = v.as_array() {
        return ids
            .iter()
            .map(|id| {
                serde_json::from_value(id.clone())
                    .map_err(|_| invalid("recipient must be a node ID"))
            })
            .collect();
    }
    Ok([serde_json::from_value(v.clone())
        .map_err(|_| invalid("invalid recipient expression result"))?]
    .into())
}

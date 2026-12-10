use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use cel::extractors::Arguments;
use cel::{Context, ExecutionError, FunctionContext, Value};
use plug_model::{ApiError, Edge, EdgeKindKey, Endpoint, NodeId};
use plug_plugin_api::StorageReader;
use tokio::sync::{mpsc, oneshot};

use crate::evaluator::from_json;
use crate::{node_value, violation};

pub(crate) const HELPERS: [&str; 11] = [
    "has_edge",
    "edge_exists",
    "edge_count",
    "reachable",
    "reachable_any",
    "ancestors",
    "root_along",
    "node_get",
    "open_incoming_edges",
    "obligation_satisfied",
    "obligation_response",
];
const MAX_DEPTH: i64 = 16;
const MAX_VISITED: usize = 5_000;

pub(crate) struct Request {
    name: &'static str,
    args: Arc<Vec<Value>>,
    reply: oneshot::Sender<Result<Value, ApiError>>,
}

impl Request {
    pub async fn answer(self, reader: &dyn StorageReader) {
        let result = evaluate(self.name, &self.args, reader).await;
        let _ = self.reply.send(result);
    }
}

pub(crate) fn register(
    context: &mut Context<'_, '_>,
    requests: mpsc::Sender<Request>,
) -> Result<(), ApiError> {
    for name in HELPERS {
        let tx = requests.clone();
        context
            .add_function(
                name,
                move |ctx: &FunctionContext,
                      Arguments(args): Arguments|
                      -> Result<Value, ExecutionError> {
                    if ctx.this.is_some() {
                        return Err(ctx.error("expected a global graph helper"));
                    }
                    let (reply, result) = oneshot::channel();
                    tx.blocking_send(Request { name, args, reply })
                        .map_err(|_| ctx.error("reader closed"))?;
                    result
                        .blocking_recv()
                        .map_err(|_| ctx.error("reader closed"))?
                        .map_err(|e| ctx.error(e.message))
                },
            )
            .map_err(violation)?;
    }
    Ok(())
}

fn depth(value: i64) -> Result<i64, ApiError> {
    if value < 0 {
        Err(violation("max_depth must be non-negative"))
    } else {
        Ok(value.min(MAX_DEPTH))
    }
}

fn check_size(count: usize) -> Result<(), ApiError> {
    if count > MAX_VISITED {
        return Err(violation(format!(
            "graph lookup exceeded {MAX_VISITED} entries"
        )));
    }
    Ok(())
}

async fn outgoing(
    reader: &dyn StorageReader,
    node: NodeId,
    kind: &EdgeKindKey,
) -> Result<Vec<Edge>, ApiError> {
    let edges = reader.list_edges_out(node, Some(kind)).await?;
    check_size(edges.len())?;
    Ok(edges)
}

fn edge_kinds(values: &[Value]) -> Result<Vec<EdgeKindKey>, ApiError> {
    check_size(values.len())?;
    let mut kinds = Vec::new();
    let mut seen = HashSet::new();
    for value in values {
        let Value::String(key) = value else {
            return Err(violation("edge kinds must be a list of strings"));
        };
        let kind = EdgeKindKey::parse(key.as_str())?;
        if seen.insert(kind.clone()) {
            kinds.push(kind);
        }
    }
    Ok(kinds)
}

// The start is first. Discovery order is breadth first, then requested kind,
// then node ID within each adjacency list. A target enables early termination.
async fn traverse(
    reader: &dyn StorageReader,
    start: NodeId,
    kinds: &[EdgeKindKey],
    target: Option<NodeId>,
    limit: i64,
) -> Result<Vec<NodeId>, ApiError> {
    let mut seen = HashSet::from([start]);
    let mut order = vec![start];
    let mut queue = VecDeque::from([(start, 0)]);
    if target == Some(start) {
        return Ok(order);
    }
    while let Some((node, distance)) = queue.pop_front() {
        if distance == limit {
            continue;
        }
        for kind in kinds {
            let mut children: Vec<_> = outgoing(reader, node, kind)
                .await?
                .into_iter()
                .filter_map(|edge| match edge.to {
                    Endpoint::Local(id) => Some(id),
                    _ => None,
                })
                .collect();
            children.sort_unstable();
            for next in children {
                if seen.insert(next) {
                    check_size(seen.len())?;
                    order.push(next);
                    if target == Some(next) {
                        return Ok(order);
                    }
                    queue.push_back((next, distance + 1));
                }
            }
        }
    }
    Ok(order)
}

// A root is only established by reaching a node without a local parent.
// Cycles, multiple parents and an exhausted depth bound cannot certify a root.
async fn root_along(
    reader: &dyn StorageReader,
    mut node: NodeId,
    kind: EdgeKindKey,
    limit: i64,
) -> Result<NodeId, ApiError> {
    let mut seen = HashSet::new();
    for _ in 0..=limit {
        if !seen.insert(node) {
            return Err(violation("root_along encountered a cycle"));
        }
        let mut parents =
            outgoing(reader, node, &kind)
                .await?
                .into_iter()
                .filter_map(|e| match e.to {
                    Endpoint::Local(id) => Some(id),
                    Endpoint::External(_) => None,
                });
        let Some(parent) = parents.next() else {
            return Ok(node);
        };
        if parents.next().is_some() {
            return Err(violation("root_along encountered multiple parents"));
        }
        node = parent;
    }
    Err(violation("root_along exceeded max_depth"))
}

async fn evaluate(
    name: &str,
    args: &[Value],
    reader: &dyn StorageReader,
) -> Result<Value, ApiError> {
    use Value::{Int, List, String as Str};
    match (name, args) {
        ("has_edge" | "edge_exists", [Str(from), Str(kind), Str(to)]) => Ok(reader
            .has_edge(
                from.parse()?,
                &EdgeKindKey::parse(kind.as_str())?,
                &Endpoint::Local(to.parse()?),
            )
            .await?
            .into()),
        ("edge_count", [Str(node), Str(dir), Str(kind)]) => {
            let node = node.parse()?;
            let kind = EdgeKindKey::parse(kind.as_str())?;
            let edges = match dir.as_str() {
                "in" => {
                    reader
                        .list_edges_in(&Endpoint::Local(node), Some(&kind))
                        .await?
                }
                "out" => reader.list_edges_out(node, Some(&kind)).await?,
                _ => return Err(violation("edge_count direction must be 'in' or 'out'")),
            };
            check_size(edges.len())?;
            Ok((edges.len() as i64).into())
        }
        ("reachable", [Str(start), Str(kind), Str(target), Int(limit)]) => {
            let target = target.parse()?;
            Ok((traverse(
                reader,
                start.parse()?,
                &[EdgeKindKey::parse(kind.as_str())?],
                Some(target),
                depth(*limit)?,
            )
            .await?
            .last()
                == Some(&target))
            .into())
        }
        ("reachable_any", [Str(start), List(kinds), Str(target), Int(limit)]) => {
            let target = target.parse()?;
            Ok((traverse(
                reader,
                start.parse()?,
                &edge_kinds(kinds)?,
                Some(target),
                depth(*limit)?,
            )
            .await?
            .last()
                == Some(&target))
            .into())
        }
        ("ancestors", [Str(start), List(kinds), Int(limit)]) => {
            let ids = traverse(
                reader,
                start.parse()?,
                &edge_kinds(kinds)?,
                None,
                depth(*limit)?,
            )
            .await?;
            Ok(Value::List(Arc::new(
                ids.into_iter()
                    .skip(1)
                    .map(|id| id.to_string().into())
                    .collect(),
            )))
        }
        ("root_along", [Str(start), Str(kind), Int(limit)]) => Ok(root_along(
            reader,
            start.parse()?,
            EdgeKindKey::parse(kind.as_str())?,
            depth(*limit)?,
        )
        .await?
        .to_string()
        .into()),
        ("node_get", [Str(node)]) => Ok(reader
            .get_node(node.parse()?)
            .await?
            .map(|n| from_json(&node_value(&n)))
            .unwrap_or(Value::Null)),
        ("open_incoming_edges", [Str(node), Str(kind), List(states)]) => {
            let terminal = states
                .iter()
                .map(|s| match s {
                    Str(s) => Ok(s.as_str()),
                    _ => Err(violation("terminal_states must be a list of strings")),
                })
                .collect::<Result<HashSet<_>, _>>()?;
            let edges = reader
                .list_edges_in(
                    &Endpoint::Local(node.parse()?),
                    Some(&EdgeKindKey::parse(kind.as_str())?),
                )
                .await?;
            check_size(edges.len())?;
            let mut count = 0_i64;
            for edge in edges {
                let source = reader
                    .get_node(edge.from)
                    .await?
                    .ok_or_else(|| violation("incoming edge source missing"))?;
                let state = source.fields.get("state").and_then(|v| v.as_str());
                if !state.is_some_and(|s| terminal.contains(s)) {
                    count += 1;
                }
            }
            Ok(count.into())
        }
        ("obligation_satisfied", [Str(target), Str(policy_key)]) => {
            let target_id: NodeId = target.parse()?;
            let requires_kind = EdgeKindKey::from("_requires");
            let edges = outgoing(reader, target_id, &requires_kind).await?;
            let mut found = false;
            for edge in edges {
                let Endpoint::Local(ob_id) = edge.to else {
                    return Err(violation("_requires must have a local target"));
                };
                let record = reader
                    .get_node(ob_id)
                    .await?
                    .ok_or_else(|| violation("obligation node missing"))?;
                if record.node_type.as_str() != "_obligation" {
                    return Err(violation("expected an _obligation node"));
                }
                let recorded_target = record
                    .fields
                    .get("target_node_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| violation("obligation has no target_node_id"))?
                    .parse::<NodeId>()?;
                if recorded_target != target_id {
                    return Err(violation("_requires source differs from recorded target"));
                }
                let record_policy = record
                    .fields
                    .get("policy_key")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| violation("obligation has no policy_key"))?;
                if record_policy == policy_key.as_str() {
                    found = true;
                    if record.fields.get("status").and_then(|v| v.as_str()) != Some("satisfied") {
                        return Ok(false.into());
                    }
                }
            }
            Ok(found.into())
        }
        ("obligation_response", [Str(target), Str(policy_key)]) => {
            let target_id: NodeId = target.parse()?;
            let requires_kind = EdgeKindKey::from("_requires");
            let edges = outgoing(reader, target_id, &requires_kind).await?;
            let mut latest: Option<(i64, serde_json::Value)> = None;
            for edge in edges {
                let Endpoint::Local(ob_id) = edge.to else {
                    return Err(violation("_requires must have a local target"));
                };
                let record = reader
                    .get_node(ob_id)
                    .await?
                    .ok_or_else(|| violation("obligation node missing"))?;
                if record.node_type.as_str() != "_obligation" {
                    return Err(violation("expected an _obligation node"));
                }
                let recorded_target = record
                    .fields
                    .get("target_node_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| violation("obligation has no target_node_id"))?
                    .parse::<NodeId>()?;
                if recorded_target != target_id {
                    return Err(violation("_requires source differs from recorded target"));
                }
                let record_policy = record
                    .fields
                    .get("policy_key")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| violation("obligation has no policy_key"))?;
                if record_policy == policy_key.as_str()
                    && record.fields.get("status").and_then(|v| v.as_str()) == Some("satisfied")
                    && let Some(resp) = record.fields.get("resolved_response")
                    && !resp.is_null()
                    && latest
                        .as_ref()
                        .is_none_or(|(ts, _)| record.updated_at_ms >= *ts)
                {
                    latest = Some((record.updated_at_ms, resp.clone()));
                }
            }
            match latest {
                Some((_, val)) => Ok(from_json(&val)),
                None => Ok(Value::Null),
            }
        }
        _ => Err(violation(format!("invalid arguments to {name}"))),
    }
}

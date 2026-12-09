use std::collections::{HashMap, HashSet};

use plug_cli::{ClientError, PlugClient, client::NodeQuery};
use plug_model::{ErrorCode, NodeId, TupleValue, encode_tuple};
use serde_json::{Value, json};

use crate::Result;

pub fn compact(mut v: Value) -> Value {
    v.as_object_mut()
        .expect("object literal")
        .retain(|_, value| !value.is_null());
    v
}
pub fn array<'a>(v: &'a Value, key: &str) -> Result<&'a Vec<Value>> {
    v[key]
        .as_array()
        .ok_or_else(|| format!("expected an array in response field '{key}'").into())
}
pub fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .ok_or_else(|| format!("expected a string in response field '{key}'").into())
}

pub async fn nodes(client: &PlugClient, ty: &str) -> Result<Vec<Value>> {
    let mut rows = vec![];
    let mut cursor = None;
    let mut seen = HashSet::new();
    loop {
        let page = client
            .node_query(NodeQuery {
                node_type: Some(ty),
                cursor: cursor.as_ref(),
                limit: Some(100),
                ..Default::default()
            })
            .await?;
        rows.extend(array(&page, "nodes")?.iter().cloned());
        let next = &page["next_cursor"];
        if next.is_null() {
            return Ok(rows);
        }
        if !seen.insert(next.to_string()) {
            return Err("node.query returned a repeated cursor".into());
        }
        cursor = Some(next.clone());
    }
}

fn looks_like_ulid(s: &str) -> bool {
    s.len() == 26
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'Z') && !matches!(b, b'I' | b'L' | b'O' | b'U'))
}

pub async fn get(client: &PlugClient, ty: &str, value: &str) -> Result<Value> {
    if let Ok(id) = value.parse::<NodeId>() {
        match client.node_get(&id.to_string()).await {
            Ok(node) => {
                if node["node_type"] != ty {
                    return Err(format!("{id} is not a {ty}").into());
                }
                return Ok(node);
            }
            Err(ClientError::Api(api)) if api.code == ErrorCode::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    let ontology = client.space_ontology(None).await?;
    let indexes = ontology["node_types"][ty]["indexes"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let prefix = encode_tuple(&[TupleValue::Str(value)])?;
    for idx in indexes {
        if idx["unique"].as_bool() != Some(true) {
            continue;
        }
        let Some(keys) = idx["keys"].as_array() else {
            continue;
        };
        if keys.len() != 1 {
            continue;
        }
        let Some(field) = keys[0].as_str().and_then(|k| k.strip_prefix("fields.")) else {
            continue;
        };
        let Some(index_name) = idx["name"].as_str() else {
            continue;
        };
        let response = client
            .node_query(NodeQuery {
                node_type: Some(ty),
                index_name: Some(index_name),
                index_prefix: Some(&prefix),
                limit: Some(1),
                ..Default::default()
            })
            .await?;
        if let Some(found) = array(&response, "nodes")?
            .iter()
            .find(|n| n["fields"][field] == value)
            .cloned()
        {
            return Ok(found);
        }
    }
    Err(format!("no {ty} matching '{value}'").into())
}

pub async fn project_id(client: &PlugClient, value: &str) -> Result<String> {
    if looks_like_ulid(value) {
        return Ok(value.to_string());
    }
    Ok(string(&get(client, "project", value).await?, "id")?.into())
}

pub fn edge_op(op: &str, from: &str, kind: &str, to: &str) -> Value {
    json!({"op":op,"from":from,"kind":kind,"to":{"kind":"local","value":to}})
}

pub async fn create(
    client: &PlugClient,
    ty: &str,
    fields: Value,
    links: &[(&str, Option<String>)],
    dry: bool,
) -> Result<Value> {
    let mut ops =
        vec![json!({"op":"create_node","temp_key":"$new","node_type":ty,"fields":compact(fields)})];
    for (kind, target) in links {
        if let Some(to) = target {
            ops.push(edge_op("link_edge", "$new", kind, to));
        }
    }
    Ok(client.tx_apply(json!({"ops":ops}), dry).await?)
}

async fn incoming(client: &PlugClient, target: &str, kind: &str) -> Result<HashSet<String>> {
    let response = client.edge_list(target, "in", Some(kind)).await?;
    array(&response, "edges")?
        .iter()
        .map(|e| Ok(string(e, "from")?.to_owned()))
        .collect()
}

pub async fn members(
    client: &PlugClient,
    rows: Vec<Value>,
    project: Option<String>,
    milestone: Option<String>,
) -> Result<Vec<Value>> {
    let mut selected = rows;
    if let Some(p) = project {
        let project = project_id(client, &p).await?;
        let ids = incoming(client, &project, "in_project").await?;
        selected.retain(|n| n["id"].as_str().is_some_and(|id| ids.contains(id)));
    }
    if let Some(m) = milestone {
        let ids = incoming(client, &m, "in_milestone").await?;
        selected.retain(|n| n["id"].as_str().is_some_and(|id| ids.contains(id)));
    }
    Ok(selected)
}

pub async fn ready(
    client: &PlugClient,
    project: Option<String>,
    limit: Option<usize>,
) -> Result<Value> {
    if limit == Some(0) {
        return Ok(json!([]));
    }
    let tasks = nodes(client, "task").await?;
    let states: HashMap<String, String> = tasks
        .iter()
        .map(|n| {
            Ok((
                string(n, "id")?.into(),
                string(&n["fields"], "state")?.into(),
            ))
        })
        .collect::<Result<_>>()?;
    let leases = client.lease_list().await?;
    let leased = array(&leases, "leases")?
        .iter()
        .map(|l| string(l, "node_id"))
        .collect::<Result<HashSet<_>>>()?;
    let open = tasks
        .into_iter()
        .filter(|n| n["fields"]["state"] == "open")
        .collect();
    let mut rows = members(client, open, project, None).await?;
    rows.sort_by_key(|n| n["fields"]["priority"].as_u64().unwrap_or(4));
    let mut result = vec![];
    for node in rows {
        let id = string(&node, "id")?;
        if leased.contains(id) {
            continue;
        }
        let blockers = incoming(client, id, "blocks").await?;
        if blockers.iter().all(|id| {
            matches!(
                states.get(id).map(String::as_str),
                Some("done" | "cancelled")
            )
        }) {
            result.push(node);
            if limit == Some(result.len()) {
                break;
            }
        }
    }
    Ok(json!(result))
}

pub async fn threads(client: &PlugClient, target: &str) -> Result<Value> {
    let edges = client.edge_list(target, "in", Some("discusses")).await?;
    let mut threads = vec![];
    for edge in array(&edges, "edges")? {
        threads.push(client.node_get(string(edge, "from")?).await?);
    }
    Ok(json!(threads))
}

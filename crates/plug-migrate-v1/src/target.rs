use crate::{ARCHIVE_KIND, MappingOptions, mapper::Key};
use anyhow::{Context, Result, ensure};
use plug_model::{Digest, Endpoint, Node, NodeId};
use plug_plugin_api::StorageReader;
use serde_json::Value;
use std::collections::BTreeMap;

/// One repeatable-read target snapshot. All parity joins use this revision.
pub(crate) struct Graph {
    pub nodes: BTreeMap<NodeId, Node>,
    pub keys: BTreeMap<Key, Vec<NodeId>>,
    pub outgoing: BTreeMap<(NodeId, String), Vec<Endpoint>>,
    incoming: BTreeMap<(NodeId, String), Vec<NodeId>>,
}

pub(crate) fn options_uri(summary: &str) -> String {
    format!(
        "urn:plug:migrate-v1:{}",
        Digest::of_bytes(summary.as_bytes()).to_hex()
    )
}

pub(crate) fn options(n: &Node) -> Result<MappingOptions> {
    let summary = n
        .fields
        .get("summary")
        .and_then(Value::as_str)
        .context("archive has no mapping options")?;
    ensure!(
        n.fields
            .get("uri")
            .is_some_and(|uri| uri == &options_uri(summary)),
        "mapping options digest mismatch"
    );
    Ok(serde_json::from_str(summary)?)
}

impl Graph {
    pub async fn read(reader: &dyn StorageReader) -> Result<Self> {
        let mut g = Self {
            nodes: BTreeMap::new(),
            keys: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
        };
        let mut after = None;
        loop {
            let page = reader.scan_nodes(None, after, 512).await?;
            if page.is_empty() {
                break;
            }
            for n in page {
                after = Some(n.id);
                let ty = n.node_type.as_str();
                if matches!(ty, "task" | "project" | "human" | "milestone") {
                    let mut key = Key::new(ty, "");
                    if let Some(k) = n.fields.get(key.field()).and_then(|v| v.as_str()) {
                        key.id = k.into();
                        g.keys.entry(key).or_default().push(n.id);
                    }
                }
                for e in reader.list_edges_out(n.id, None).await? {
                    if let Endpoint::Local(to) = &e.to {
                        g.incoming
                            .entry((*to, e.kind.to_string()))
                            .or_default()
                            .push(n.id);
                    }
                    g.outgoing
                        .entry((n.id, e.kind.to_string()))
                        .or_default()
                        .push(e.to);
                }
                g.nodes.insert(n.id, n);
            }
        }
        Ok(g)
    }
    pub fn archive(&self) -> Result<Option<&Node>> {
        let mut found = self.nodes.values().filter(|n| {
            n.node_type.as_str() == "artifact"
                && n.fields.get("kind").and_then(Value::as_str) == Some(ARCHIVE_KIND)
        });
        let n = found.next();
        ensure!(found.next().is_none(), "duplicate migration archive");
        Ok(n)
    }
    pub fn unique(&self, k: &Key) -> Result<Option<&Node>> {
        let Some(ids) = self.keys.get(k) else {
            return Ok(None);
        };
        ensure!(ids.len() == 1, "ambiguous {} key {}", k.ty, k.id);
        Ok(self.nodes.get(&ids[0]))
    }
    pub fn targets(&self, id: NodeId, kind: &str) -> &[Endpoint] {
        self.outgoing
            .get(&(id, kind.into()))
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
    pub fn has(&self, from: NodeId, kind: &str, to: NodeId) -> bool {
        self.targets(from, kind).contains(&Endpoint::Local(to))
    }
    pub fn thread(&self, target: NodeId) -> Result<Option<NodeId>> {
        let mut threads = self
            .incoming
            .get(&(target, "discusses".into()))
            .into_iter()
            .flatten()
            .filter(|id| {
                self.nodes.get(id).is_some_and(|n| {
                    n.node_type.as_str() == "thread"
                        && n.fields
                            .get("anchor")
                            .and_then(|a| a.get("import"))
                            .is_some_and(|v| v == "plug-v1")
                })
            });
        let t = threads.next().copied();
        ensure!(threads.next().is_none(), "duplicate v1 thread on {target}");
        Ok(t)
    }
    pub fn bodies(&self, thread: NodeId) -> Result<Vec<&str>> {
        let mut comments = vec![];
        for id in self
            .incoming
            .get(&(thread, "in_thread".into()))
            .into_iter()
            .flatten()
        {
            let n = self.nodes.get(id).context("dangling comment")?;
            ensure!(
                n.node_type.as_str() == "comment"
                    && n.fields
                        .get("thread_id")
                        .is_some_and(|v| v == &thread.to_string()),
                "comment thread mismatch"
            );
            comments.push(n);
        }
        comments.sort_by_key(|n| (n.created_at_ms, n.rev, n.id));
        comments
            .into_iter()
            .map(|n| {
                n.fields
                    .get("body")
                    .and_then(Value::as_str)
                    .context("comment body missing")
            })
            .collect()
    }
    pub fn obligation(&self, target: NodeId, policy: &str) -> bool {
        let id = target.to_string();
        self.targets(target, "_requires").iter().any(|endpoint| {
            let Endpoint::Local(obligation_id) = endpoint else {
                return false;
            };
            self.nodes.get(obligation_id).is_some_and(|n| {
                n.node_type.as_str() == "_obligation"
                    && n.fields.get("target_node_id").and_then(Value::as_str) == Some(&id)
                    && n.fields.get("policy_key").and_then(Value::as_str) == Some(policy)
            })
        })
    }
}

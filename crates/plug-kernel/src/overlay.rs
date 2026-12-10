use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use plug_model::{
    CommittedEntry, Digest, Edge, EdgeKindKey, Endpoint, Node, NodeId, OntologyDocument, PluginId,
    Revision, SpaceMeta, TypeKey,
};
use plug_plugin_api::{IdempotencyRecord, StorageError, StorageReader};

/// In-memory copy-on-write overlay over any `StorageReader` snapshot.
/// Powers both uncommitted write staging inside the Commit Sequencer and lock-free `rail.plan`.
pub struct OverlayReader<'a> {
    base: &'a dyn StorageReader,
    pub put_nodes: BTreeMap<NodeId, Node>,
    pub delete_nodes: BTreeSet<NodeId>,
    pub put_edges: BTreeMap<(NodeId, EdgeKindKey, Endpoint), Edge>,
    pub delete_edges: BTreeSet<(NodeId, EdgeKindKey, Endpoint)>,
    pub put_plugin_state: BTreeMap<(PluginId, Vec<u8>), (Vec<u8>, Option<i64>)>,
    pub delete_plugin_state: BTreeSet<(PluginId, Vec<u8>)>,
    pub ontology_override: Option<(u64, OntologyDocument)>,
}

impl<'a> OverlayReader<'a> {
    pub fn new(base: &'a dyn StorageReader) -> Self {
        Self {
            base,
            put_nodes: BTreeMap::new(),
            delete_nodes: BTreeSet::new(),
            put_edges: BTreeMap::new(),
            delete_edges: BTreeSet::new(),
            put_plugin_state: BTreeMap::new(),
            delete_plugin_state: BTreeSet::new(),
            ontology_override: None,
        }
    }

    pub fn stage_put_node(&mut self, node: Node) {
        self.delete_nodes.remove(&node.id);
        self.put_nodes.insert(node.id, node);
    }

    pub fn stage_delete_node(&mut self, id: NodeId) {
        self.put_nodes.remove(&id);
        self.delete_nodes.insert(id);
    }

    pub fn stage_put_edge(&mut self, edge: Edge) {
        let key = (edge.from, edge.kind.clone(), edge.to.clone());
        self.delete_edges.remove(&key);
        self.put_edges.insert(key, edge);
    }

    pub fn stage_delete_edge(&mut self, from: NodeId, kind: EdgeKindKey, to: Endpoint) {
        let key = (from, kind, to);
        self.put_edges.remove(&key);
        self.delete_edges.insert(key);
    }
}

#[async_trait]
impl<'a> StorageReader for OverlayReader<'a> {
    async fn space_meta(&self) -> Result<SpaceMeta, StorageError> {
        let mut meta = self.base.space_meta().await?;
        if let Some((ver, _)) = &self.ontology_override {
            meta.ontology_rev = *ver;
        }
        Ok(meta)
    }

    async fn get_ontology(&self, version: u64) -> Result<Option<OntologyDocument>, StorageError> {
        if let Some((ver, doc)) = &self.ontology_override
            && *ver == version
        {
            return Ok(Some(doc.clone()));
        }
        self.base.get_ontology(version).await
    }

    async fn get_node(&self, id: NodeId) -> Result<Option<Node>, StorageError> {
        if self.delete_nodes.contains(&id) {
            return Ok(None);
        }
        if let Some(n) = self.put_nodes.get(&id) {
            return Ok(Some(n.clone()));
        }
        self.base.get_node(id).await
    }

    async fn scan_nodes(
        &self,
        node_type: Option<&TypeKey>,
        after: Option<NodeId>,
        limit: usize,
    ) -> Result<Vec<Node>, StorageError> {
        let mut merged: BTreeMap<NodeId, Node> = BTreeMap::new();
        for n in self
            .base
            .scan_nodes(node_type, after, limit.saturating_add(self.delete_nodes.len()))
            .await?
        {
            if !self.delete_nodes.contains(&n.id) {
                merged.insert(n.id, n);
            }
        }
        for (id, n) in &self.put_nodes {
            if let Some(after_id) = after
                && *id <= after_id
            {
                continue;
            }
            if let Some(nt) = node_type
                && &n.node_type != nt
            {
                continue;
            }
            merged.insert(*id, n.clone());
        }
        Ok(merged.into_values().take(limit).collect())
    }

    async fn scan_index(
        &self,
        index_name: &str,
        prefix: &[u8],
        after: Option<(&[u8], NodeId)>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, NodeId)>, StorageError> {
        let base_rows = self.base.scan_index(index_name, prefix, after, limit).await?;
        Ok(base_rows
            .into_iter()
            .filter(|(_, nid)| !self.delete_nodes.contains(nid))
            .collect())
    }

    async fn get_unique_index(
        &self,
        index_name: &str,
        key_tuple: &[u8],
    ) -> Result<Option<NodeId>, StorageError> {
        let base = self.base.get_unique_index(index_name, key_tuple).await?;
        Ok(base.filter(|nid| !self.delete_nodes.contains(nid)))
    }

    async fn get_edge(
        &self,
        from: NodeId,
        kind: &EdgeKindKey,
        to: &Endpoint,
    ) -> Result<Option<Edge>, StorageError> {
        let key = (from, kind.clone(), to.clone());
        if self.delete_edges.contains(&key) {
            return Ok(None);
        }
        if let Some(e) = self.put_edges.get(&key) {
            return Ok(Some(e.clone()));
        }
        self.base.get_edge(from, kind, to).await
    }

    async fn list_edges_out(
        &self,
        from: NodeId,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        let mut merged: BTreeMap<(NodeId, EdgeKindKey, Endpoint), Edge> = BTreeMap::new();
        for e in self.base.list_edges_out(from, kind).await? {
            let k = (e.from, e.kind.clone(), e.to.clone());
            if !self.delete_edges.contains(&k) {
                merged.insert(k, e);
            }
        }
        for (k, e) in &self.put_edges {
            if e.from == from && kind.is_none_or(|kd| &e.kind == kd) {
                merged.insert(k.clone(), e.clone());
            }
        }
        Ok(merged.into_values().collect())
    }

    async fn list_edges_in(
        &self,
        to: &Endpoint,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        let mut merged: BTreeMap<(NodeId, EdgeKindKey, Endpoint), Edge> = BTreeMap::new();
        for e in self.base.list_edges_in(to, kind).await? {
            let k = (e.from, e.kind.clone(), e.to.clone());
            if !self.delete_edges.contains(&k) {
                merged.insert(k, e);
            }
        }
        for (k, e) in &self.put_edges {
            if &e.to == to && kind.is_none_or(|kd| &e.kind == kd) {
                merged.insert(k.clone(), e.clone());
            }
        }
        Ok(merged.into_values().collect())
    }

    async fn get_plugin_state(
        &self,
        plugin_id: &PluginId,
        key: &[u8],
        now_ms: i64,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let k = (plugin_id.clone(), key.to_vec());
        if self.delete_plugin_state.contains(&k) {
            return Ok(None);
        }
        if let Some((v, exp)) = self.put_plugin_state.get(&k) {
            if exp.is_none_or(|e| e > now_ms) {
                return Ok(Some(v.clone()));
            }
            return Ok(None);
        }
        self.base.get_plugin_state(plugin_id, key, now_ms).await
    }

    async fn scan_plugin_state(
        &self,
        plugin_id: &PluginId,
        prefix: &[u8],
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
        let mut merged: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for (k, v) in self
            .base
            .scan_plugin_state(plugin_id, prefix, now_ms, limit)
            .await?
        {
            if !self.delete_plugin_state.contains(&(plugin_id.clone(), k.clone())) {
                merged.insert(k, v);
            }
        }
        for ((pid, k), (v, exp)) in &self.put_plugin_state {
            if pid == plugin_id
                && k.starts_with(prefix)
                && exp.is_none_or(|e| e > now_ms)
            {
                merged.insert(k.clone(), v.clone());
            }
        }
        Ok(merged.into_iter().take(limit).collect())
    }

    async fn has_blob(&self, digest: Digest) -> Result<bool, StorageError> {
        self.base.has_blob(digest).await
    }

    async fn get_idempotency(
        &self,
        key_hash: Digest,
        now_ms: i64,
    ) -> Result<Option<IdempotencyRecord>, StorageError> {
        self.base.get_idempotency(key_hash, now_ms).await
    }

    async fn scan_revisions(
        &self,
        after_rev: Revision,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        self.base.scan_revisions(after_rev, limit).await
    }

    async fn scan_revisions_desc(
        &self,
        before_rev: Option<Revision>,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        self.base.scan_revisions_desc(before_rev, limit).await
    }
}

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use bytes::Bytes;
use compact_str::CompactString;
use plug_model::{
    CommittedEntry, Digest, Edge, EdgeKindKey, Endpoint, Epoch, Node, NodeId, OntologyDocument,
    PluginId, Revision, SpaceId, SpaceMeta, TypeKey,
};
use plug_plugin_api::{
    CommitBatch, IdempotencyRecord, PluginStateOp, StorageDriver, StorageError, StorageReader,
};

#[derive(Clone, Debug)]
struct BlobRecord {
    bytes: Bytes,
    created_at_ms: i64,
    pinned: bool,
}

#[derive(Clone, Debug)]
struct PluginStateValue {
    value: Vec<u8>,
    expires_at_ms: Option<i64>,
}

#[derive(Clone, Debug)]
struct SpaceState {
    meta: SpaceMeta,
    ontologies: BTreeMap<u64, OntologyDocument>,
    nodes: BTreeMap<NodeId, Node>,
    edges: BTreeMap<(NodeId, EdgeKindKey, Endpoint), Edge>,
    /// `(index_name, key_tuple, node_id) -> unique`
    indexes: BTreeMap<(CompactString, Vec<u8>, NodeId), bool>,
    /// `(index_name, key_tuple) -> node_id` for unique indexes
    unique_indexes: BTreeMap<(CompactString, Vec<u8>), NodeId>,
    revisions: BTreeMap<Revision, Arc<CommittedEntry>>,
    idempotency: HashMap<Digest, IdempotencyRecord>,
    blobs: HashMap<Digest, BlobRecord>,
    plugin_state: BTreeMap<(PluginId, Vec<u8>), PluginStateValue>,
}

/// Thread-safe, lock-free MVCC snapshot `StorageDriver` backed by in-memory structures.
#[derive(Clone, Default)]
pub struct InMemoryStorageDriver {
    spaces: Arc<RwLock<HashMap<SpaceId, Arc<SpaceState>>>>,
}

impl InMemoryStorageDriver {
    pub fn new() -> Self {
        Self::default()
    }
}

struct InMemoryReader {
    snapshot: Arc<SpaceState>,
}

#[async_trait]
impl StorageReader for InMemoryReader {
    async fn space_meta(&self) -> Result<SpaceMeta, StorageError> {
        Ok(self.snapshot.meta.clone())
    }

    async fn get_ontology(&self, version: u64) -> Result<Option<OntologyDocument>, StorageError> {
        Ok(self.snapshot.ontologies.get(&version).cloned())
    }

    async fn get_node(&self, id: NodeId) -> Result<Option<Node>, StorageError> {
        Ok(self.snapshot.nodes.get(&id).cloned())
    }

    async fn scan_nodes(
        &self,
        node_type: Option<&TypeKey>,
        after: Option<NodeId>,
        limit: usize,
    ) -> Result<Vec<Node>, StorageError> {
        let mut out = Vec::new();
        for (id, node) in &self.snapshot.nodes {
            if let Some(after_id) = after
                && *id <= after_id
            {
                continue;
            }
            if let Some(nt) = node_type
                && &node.node_type != nt
            {
                continue;
            }
            out.push(node.clone());
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    async fn scan_index(
        &self,
        index_name: &str,
        prefix: &[u8],
        after: Option<(&[u8], NodeId)>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, NodeId)>, StorageError> {
        let mut out = Vec::new();
        for (name, tuple, node_id) in self.snapshot.indexes.keys() {
            if name.as_str() != index_name {
                continue;
            }
            if !tuple.starts_with(prefix) {
                continue;
            }
            if let Some((after_tuple, after_id)) = after {
                if tuple.as_slice() < after_tuple
                    || (tuple.as_slice() == after_tuple && *node_id <= after_id)
                {
                    continue;
                }
            }
            out.push((tuple.clone(), *node_id));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    async fn get_unique_index(
        &self,
        index_name: &str,
        key_tuple: &[u8],
    ) -> Result<Option<NodeId>, StorageError> {
        Ok(self
            .snapshot
            .unique_indexes
            .get(&(CompactString::from(index_name), key_tuple.to_vec()))
            .copied())
    }

    async fn get_edge(
        &self,
        from: NodeId,
        kind: &EdgeKindKey,
        to: &Endpoint,
    ) -> Result<Option<Edge>, StorageError> {
        Ok(self
            .snapshot
            .edges
            .get(&(from, kind.clone(), to.clone()))
            .cloned())
    }

    async fn list_edges_out(
        &self,
        from: NodeId,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        Ok(self
            .snapshot
            .edges
            .values()
            .filter(|e| e.from == from && kind.is_none_or(|k| &e.kind == k))
            .cloned()
            .collect())
    }

    async fn list_edges_in(
        &self,
        to: &Endpoint,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        Ok(self
            .snapshot
            .edges
            .values()
            .filter(|e| &e.to == to && kind.is_none_or(|k| &e.kind == k))
            .cloned()
            .collect())
    }

    async fn get_plugin_state(
        &self,
        plugin_id: &PluginId,
        key: &[u8],
        now_ms: i64,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self
            .snapshot
            .plugin_state
            .get(&(plugin_id.clone(), key.to_vec()))
            .filter(|v| v.expires_at_ms.is_none_or(|exp| exp > now_ms))
            .map(|v| v.value.clone()))
    }

    async fn scan_plugin_state(
        &self,
        plugin_id: &PluginId,
        prefix: &[u8],
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
        let mut out = Vec::new();
        for ((pid, key), val) in &self.snapshot.plugin_state {
            if pid != plugin_id || !key.starts_with(prefix) {
                continue;
            }
            if val.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
                continue;
            }
            out.push((key.clone(), val.value.clone()));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    async fn has_blob(&self, digest: Digest) -> Result<bool, StorageError> {
        Ok(self.snapshot.blobs.contains_key(&digest))
    }

    async fn get_idempotency(
        &self,
        key_hash: Digest,
        now_ms: i64,
    ) -> Result<Option<IdempotencyRecord>, StorageError> {
        Ok(self
            .snapshot
            .idempotency
            .get(&key_hash)
            .filter(|rec| rec.expires_at_ms > now_ms)
            .cloned())
    }

    async fn scan_revisions(
        &self,
        after_rev: Revision,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        Ok(self
            .snapshot
            .revisions
            .range((
                std::ops::Bound::Excluded(after_rev),
                std::ops::Bound::Unbounded,
            ))
            .take(limit)
            .map(|(_, entry)| entry.as_ref().clone())
            .collect())
    }

    async fn scan_revisions_desc(
        &self,
        before_rev: Option<Revision>,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        use std::ops::Bound::{Excluded, Unbounded};
        let upper = before_rev.map_or(Unbounded, Excluded);
        Ok(self
            .snapshot
            .revisions
            .range((Unbounded, upper))
            .rev()
            .take(limit)
            .map(|(_, entry)| entry.as_ref().clone())
            .collect())
    }
}

#[async_trait]
impl StorageDriver for InMemoryStorageDriver {
    async fn init_space(
        &self,
        space: &SpaceMeta,
        ontology: &OntologyDocument,
        _ontology_digest: Digest,
    ) -> Result<(), StorageError> {
        let mut guard = self.spaces.write().expect("lock poisoned");
        if guard.contains_key(&space.space_id) {
            return Err(StorageError::AlreadyExists(format!(
                "space '{}' already exists",
                space.space_id
            )));
        }
        let mut ontologies = BTreeMap::new();
        ontologies.insert(space.ontology_rev, ontology.clone());
        guard.insert(
            space.space_id.clone(),
            Arc::new(SpaceState {
                meta: space.clone(),
                ontologies,
                nodes: BTreeMap::new(),
                edges: BTreeMap::new(),
                indexes: BTreeMap::new(),
                unique_indexes: BTreeMap::new(),
                revisions: BTreeMap::new(),
                idempotency: HashMap::new(),
                blobs: HashMap::new(),
                plugin_state: BTreeMap::new(),
            }),
        );
        Ok(())
    }

    async fn get_space_meta(&self, space_id: &SpaceId) -> Result<Option<SpaceMeta>, StorageError> {
        let guard = self.spaces.read().expect("lock poisoned");
        Ok(guard.get(space_id).map(|s| s.meta.clone()))
    }

    async fn list_spaces(&self) -> Result<Vec<SpaceMeta>, StorageError> {
        let guard = self.spaces.read().expect("lock poisoned");
        let mut out: Vec<SpaceMeta> = guard.values().map(|s| s.meta.clone()).collect();
        out.sort_by(|a, b| a.space_id.cmp(&b.space_id));
        Ok(out)
    }

    async fn acquire_writer_epoch(
        &self,
        space_id: &SpaceId,
        holder_id: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<Epoch, StorageError> {
        let mut guard = self.spaces.write().expect("lock poisoned");
        let state = guard
            .get_mut(space_id)
            .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;
        let state = Arc::make_mut(state);
        let next_epoch = Epoch(state.meta.writer_epoch.0 + 1);
        state.meta.writer_epoch = next_epoch;
        state.meta.writer_holder = Some(CompactString::from(holder_id));
        state.meta.lease_expires_at_ms = now_ms + ttl_ms;
        Ok(next_epoch)
    }

    async fn snapshot(&self, space_id: &SpaceId) -> Result<Box<dyn StorageReader>, StorageError> {
        let guard = self.spaces.read().expect("lock poisoned");
        let state = guard
            .get(space_id)
            .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;
        Ok(Box::new(InMemoryReader {
            snapshot: state.clone(),
        }))
    }

    async fn commit(
        &self,
        space_id: &SpaceId,
        epoch: Epoch,
        batch: CommitBatch,
    ) -> Result<Revision, StorageError> {
        let mut guard = self.spaces.write().expect("lock poisoned");
        let state = guard
            .get_mut(space_id)
            .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;

        if state.meta.writer_epoch != epoch {
            return Err(StorageError::Fenced {
                expected: epoch.0,
                actual: state.meta.writer_epoch.0,
            });
        }
        if state.meta.head_rev != batch.expected_head_rev {
            return Err(StorageError::Conflict(format!(
                "head_rev mismatch: expected {}, actual {}",
                batch.expected_head_rev, state.meta.head_rev
            )));
        }
        if state.meta.ontology_rev != batch.expected_ontology_rev {
            return Err(StorageError::Conflict(format!(
                "ontology_rev mismatch: expected {}, actual {}",
                batch.expected_ontology_rev, state.meta.ontology_rev
            )));
        }

        // Work on a cloned copy so any unique-index error rolls back atomically.
        let mut next = state.as_ref().clone();

        for node_id in &batch.delete_nodes {
            next.nodes.remove(node_id);
        }
        for node in &batch.put_nodes {
            next.nodes.insert(node.id, node.clone());
        }

        for (from, kind, to) in &batch.delete_edges {
            next.edges.remove(&(*from, kind.clone(), to.clone()));
        }
        for edge in &batch.put_edges {
            next.edges
                .insert((edge.from, edge.kind.clone(), edge.to.clone()), edge.clone());
        }

        if !batch.delete_indexes_for_nodes.is_empty() {
            let to_remove: Vec<_> = next
                .indexes
                .keys()
                .filter(|(_, _, nid)| batch.delete_indexes_for_nodes.contains(nid))
                .cloned()
                .collect();
            for key in to_remove {
                let was_unique = next.indexes.remove(&key).unwrap_or(false);
                if was_unique {
                    next.unique_indexes.remove(&(key.0, key.1));
                }
            }
        }

        for entry in &batch.put_indexes {
            if entry.unique {
                let uk = (entry.index_name.clone(), entry.key_tuple.clone());
                if let Some(&existing_node) = next.unique_indexes.get(&uk)
                    && existing_node != entry.node_id
                {
                    return Err(StorageError::UniqueIndexViolation {
                        index_name: entry.index_name.to_string(),
                    });
                }
                next.unique_indexes.insert(uk, entry.node_id);
            }
            next.indexes.insert(
                (
                    entry.index_name.clone(),
                    entry.key_tuple.clone(),
                    entry.node_id,
                ),
                entry.unique,
            );
        }

        for op in &batch.plugin_state_ops {
            match op {
                PluginStateOp::Set {
                    plugin_id,
                    key,
                    value,
                    expires_at_ms,
                } => {
                    next.plugin_state.insert(
                        (plugin_id.clone(), key.clone()),
                        PluginStateValue {
                            value: value.clone(),
                            expires_at_ms: *expires_at_ms,
                        },
                    );
                }
                PluginStateOp::Delete { plugin_id, key } => {
                    next.plugin_state.remove(&(plugin_id.clone(), key.clone()));
                }
            }
        }

        for digest in &batch.pin_blobs {
            let blob = next.blobs.get_mut(digest).ok_or_else(|| {
                StorageError::NotFound(format!("blob {digest} not found in space '{space_id}'"))
            })?;
            blob.pinned = true;
        }

        if let Some((version, doc, _digest)) = &batch.new_ontology {
            next.ontologies.insert(*version, doc.clone());
            next.meta.ontology_rev = *version;
        }

        let new_rev = batch.expected_head_rev.next();
        next.meta.head_rev = new_rev;
        next.meta.last_commit_ts_ms = batch.commit_ts_ms.max(next.meta.last_commit_ts_ms);
        next.revisions.insert(new_rev, Arc::new(batch.entry));

        if let Some(idem) = batch.idempotency {
            next.idempotency.insert(idem.key_hash, idem);
        }

        *state = Arc::new(next);
        Ok(new_rev)
    }

    async fn redact_revision(
        &self,
        space_id: &SpaceId,
        epoch: Epoch,
        rev: Revision,
    ) -> Result<(), StorageError> {
        let mut guard = self.spaces.write().expect("lock poisoned");
        let state = guard
            .get_mut(space_id)
            .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;
        if state.meta.writer_epoch != epoch {
            return Err(StorageError::Fenced {
                expected: epoch.0,
                actual: state.meta.writer_epoch.0,
            });
        }
        let entry = Arc::make_mut(state)
            .revisions
            .get_mut(&rev)
            .ok_or_else(|| StorageError::NotFound(format!("revision {rev} not found")))?;
        let entry = Arc::make_mut(entry);
        entry.redacted = true;
        entry.node_diffs.clear();
        entry.edge_diffs.clear();
        Ok(())
    }

    async fn put_blob(
        &self,
        space_id: &SpaceId,
        digest: Digest,
        bytes: Bytes,
        created_at_ms: i64,
    ) -> Result<(), StorageError> {
        let mut guard = self.spaces.write().expect("lock poisoned");
        let state = guard
            .get_mut(space_id)
            .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;
        Arc::make_mut(state)
            .blobs
            .entry(digest)
            .or_insert(BlobRecord {
                bytes,
                created_at_ms,
                pinned: false,
            });
        Ok(())
    }

    async fn get_blob(
        &self,
        space_id: &SpaceId,
        digest: Digest,
    ) -> Result<Option<Bytes>, StorageError> {
        let guard = self.spaces.read().expect("lock poisoned");
        let state = guard
            .get(space_id)
            .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;
        Ok(state.blobs.get(&digest).map(|b| b.bytes.clone()))
    }

    async fn sweep_unpinned_blobs(
        &self,
        space_id: &SpaceId,
        older_than_ms: i64,
    ) -> Result<u64, StorageError> {
        let mut guard = self.spaces.write().expect("lock poisoned");
        let state = guard
            .get_mut(space_id)
            .ok_or_else(|| StorageError::NotFound(format!("space '{space_id}' not found")))?;
        let state = Arc::make_mut(state);
        let before = state.blobs.len();
        state
            .blobs
            .retain(|_, b| b.pinned || b.created_at_ms >= older_than_ms);
        Ok((before - state.blobs.len()) as u64)
    }
}

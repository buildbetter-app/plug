use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use compact_str::CompactString;
use plug_model::{
    ApiError, Commit, CommittedEntry, Digest, Edge, EdgeKindKey, Endpoint, Epoch, ErrorCode, Node,
    NodeId, OntologyDocument, PluginId, Revision, SpaceId, SpaceMeta, TypeKey,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    pub index_name: CompactString,
    pub key_tuple: Vec<u8>,
    pub node_id: NodeId,
    pub unique: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginStateOp {
    Set {
        plugin_id: PluginId,
        key: Vec<u8>,
        value: Vec<u8>,
        expires_at_ms: Option<i64>,
    },
    Delete {
        plugin_id: PluginId,
        key: Vec<u8>,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub key_hash: Digest,
    pub params_hash: Digest,
    pub commit: Commit,
    pub expires_at_ms: i64,
}

/// Atomic multi-record write batch committed in a single database transaction.
#[derive(Clone, Debug)]
pub struct CommitBatch {
    pub expected_head_rev: Revision,
    pub expected_ontology_rev: u64,
    pub commit_ts_ms: i64,
    pub new_ontology: Option<(u64, OntologyDocument, Digest)>,
    pub put_nodes: Vec<Node>,
    pub delete_nodes: Vec<NodeId>,
    pub put_edges: Vec<Edge>,
    pub delete_edges: Vec<(NodeId, EdgeKindKey, Endpoint)>,
    pub delete_indexes_for_nodes: Vec<NodeId>,
    pub put_indexes: Vec<IndexEntry>,
    pub plugin_state_ops: Vec<PluginStateOp>,
    pub pin_blobs: Vec<Digest>,
    pub entry: CommittedEntry,
    pub idempotency: Option<IdempotencyRecord>,
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("writer epoch fenced: expected {expected}, actual {actual}")]
    Fenced { expected: u64, actual: u64 },
    #[error("write conflict: {0}")]
    Conflict(String),
    #[error("unique index violation on '{index_name}'")]
    UniqueIndexViolation { index_name: String },
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("storage backend error: {0}")]
    Backend(String),
}

impl From<StorageError> for ApiError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::Fenced { expected, actual } => ApiError::new(
                ErrorCode::Fenced,
                format!("stale writer epoch (expected {expected}, actual {actual})"),
            ),
            StorageError::Conflict(msg) => ApiError::new(ErrorCode::WriteConflict, msg),
            StorageError::UniqueIndexViolation { index_name } => ApiError::new(
                ErrorCode::OntologyViolation,
                format!("unique index violation on '{index_name}'"),
            ),
            StorageError::NotFound(msg) => ApiError::new(ErrorCode::NotFound, msg),
            StorageError::AlreadyExists(msg) => ApiError::new(ErrorCode::AlreadyExists, msg),
            StorageError::Backend(msg) => ApiError::new(ErrorCode::InternalError, msg),
        }
    }
}

#[async_trait]
pub trait StorageReader: Send + Sync {
    async fn space_meta(&self) -> Result<SpaceMeta, StorageError>;
    async fn get_ontology(&self, version: u64) -> Result<Option<OntologyDocument>, StorageError>;

    async fn get_ontology_arc(
        &self,
        version: u64,
    ) -> Result<Option<Arc<OntologyDocument>>, StorageError> {
        Ok(self.get_ontology(version).await?.map(Arc::new))
    }

    async fn get_node(&self, id: NodeId) -> Result<Option<Node>, StorageError>;
    async fn scan_nodes(
        &self,
        node_type: Option<&TypeKey>,
        after: Option<NodeId>,
        limit: usize,
    ) -> Result<Vec<Node>, StorageError>;

    async fn scan_index(
        &self,
        index_name: &str,
        prefix: &[u8],
        after: Option<(&[u8], NodeId)>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, NodeId)>, StorageError>;

    async fn get_unique_index(
        &self,
        index_name: &str,
        key_tuple: &[u8],
    ) -> Result<Option<NodeId>, StorageError>;

    async fn get_edge(
        &self,
        from: NodeId,
        kind: &EdgeKindKey,
        to: &Endpoint,
    ) -> Result<Option<Edge>, StorageError>;

    async fn list_edges_out(
        &self,
        from: NodeId,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError>;

    async fn list_edges_in(
        &self,
        to: &Endpoint,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError>;

    async fn list_edges_out_batch(
        &self,
        from_ids: &[NodeId],
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        let mut out = Vec::new();
        for &from in from_ids {
            out.extend(self.list_edges_out(from, kind).await?);
        }
        Ok(out)
    }

    async fn list_edges_in_batch(
        &self,
        to_endpoints: &[Endpoint],
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        let mut out = Vec::new();
        for to in to_endpoints {
            out.extend(self.list_edges_in(to, kind).await?);
        }
        Ok(out)
    }

    async fn has_edge(
        &self,
        from: NodeId,
        kind: &EdgeKindKey,
        to: &Endpoint,
    ) -> Result<bool, StorageError> {
        Ok(self.get_edge(from, kind, to).await?.is_some())
    }

    async fn get_plugin_state(
        &self,
        plugin_id: &PluginId,
        key: &[u8],
        now_ms: i64,
    ) -> Result<Option<Vec<u8>>, StorageError>;

    async fn scan_plugin_state(
        &self,
        plugin_id: &PluginId,
        prefix: &[u8],
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError>;

    async fn has_blob(&self, digest: Digest) -> Result<bool, StorageError>;

    async fn get_idempotency(
        &self,
        key_hash: Digest,
        now_ms: i64,
    ) -> Result<Option<IdempotencyRecord>, StorageError>;

    async fn scan_revisions(
        &self,
        after_rev: Revision,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError>;

    /// Newest first, strictly below `before_rev` (or from the snapshot head).
    /// The default adapts readers of the gapless forward journal. Storage drivers
    /// override it with a reverse primary-key seek.
    async fn scan_revisions_desc(
        &self,
        before_rev: Option<Revision>,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        let head = self.space_meta().await?.head_rev.0;
        let last = before_rev.map_or(head, |r| head.min(r.0.saturating_sub(1)));
        let after = Revision(last.saturating_sub(limit as u64));
        let mut rows = self
            .scan_revisions(after, (last - after.0) as usize)
            .await?;
        rows.retain(|entry| entry.rev.0 <= last);
        rows.reverse();
        Ok(rows)
    }
}

#[async_trait]
pub trait StorageDriver: Send + Sync {
    async fn init_space(
        &self,
        space: &SpaceMeta,
        ontology: &OntologyDocument,
        ontology_digest: Digest,
    ) -> Result<(), StorageError>;

    async fn get_space_meta(&self, space_id: &SpaceId) -> Result<Option<SpaceMeta>, StorageError>;
    async fn list_spaces(&self) -> Result<Vec<SpaceMeta>, StorageError>;

    async fn acquire_writer_epoch(
        &self,
        space_id: &SpaceId,
        holder_id: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<Epoch, StorageError>;

    async fn snapshot(&self, space_id: &SpaceId) -> Result<Box<dyn StorageReader>, StorageError>;

    async fn commit(
        &self,
        space_id: &SpaceId,
        epoch: Epoch,
        batch: CommitBatch,
    ) -> Result<Revision, StorageError>;

    async fn redact_revision(
        &self,
        space_id: &SpaceId,
        epoch: Epoch,
        rev: Revision,
    ) -> Result<(), StorageError>;

    async fn put_blob(
        &self,
        space_id: &SpaceId,
        digest: Digest,
        bytes: Bytes,
        created_at_ms: i64,
    ) -> Result<(), StorageError>;

    async fn get_blob(
        &self,
        space_id: &SpaceId,
        digest: Digest,
    ) -> Result<Option<Bytes>, StorageError>;

    async fn sweep_unpinned_blobs(
        &self,
        space_id: &SpaceId,
        older_than_ms: i64,
    ) -> Result<u64, StorageError>;
}

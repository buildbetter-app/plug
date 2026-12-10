//! An actor's read view. Policy evaluation uses the underlying snapshot, so a
//! policy's own graph lookups do not recursively invoke authorization.
use crate::auth::run_authorization_chain;
use async_trait::async_trait;
use plug_model::*;
use plug_plugin_api::*;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

pub struct AuthorizedReader {
    pub(crate) inner: Box<dyn StorageReader>,
    pub(crate) meta: SpaceMeta,
    pub(crate) actor: ActorContext,
    pub(crate) policies: Vec<Arc<dyn AuthorizationPlugin>>,
    pub(crate) clock: Arc<dyn Clock>,
}

/// Provenance stays inside the kernel. It distinguishes a missing before image
/// from a denied one even when successive commits share the same timestamp.
pub(crate) struct VisibleRevision {
    pub entry: CommittedEntry,
    pub hidden_node_befores: HashSet<usize>,
    pub hidden_edge_befores: HashSet<usize>,
}

#[derive(Clone, Copy)]
struct ImageAccess {
    before: bool,
    after: bool,
}

impl AuthorizedReader {
    // Non-MVCC drivers can advance underneath a reader. Never return a result
    // computed across revisions, even on those drivers.
    async fn checked<T>(&self, value: T) -> Result<T, StorageError> {
        let m = self.inner.space_meta().await?;
        if (m.incarnation, m.head_rev) != (self.meta.incarnation, self.meta.head_rev) {
            return Err(StorageError::Conflict("authorized snapshot changed".into()));
        }
        Ok(value)
    }

    async fn permits(
        &self,
        action: AuthorizationAction,
        resource: AuthorizationResource<'_>,
    ) -> Result<bool, StorageError> {
        match run_authorization_chain(
            &self.policies,
            &self.meta.space_id,
            &self.actor,
            action,
            resource,
            self.inner.as_ref(),
            self.clock.now_ms(),
            false,
        )
        .await
        {
            Ok(()) => Ok(true),
            Err(e) if matches!(e.code, ErrorCode::Forbidden | ErrorCode::TokenExpired) => Ok(false),
            Err(_) => Err(StorageError::Backend(
                "read authorization unavailable".into(),
            )),
        }
    }
    async fn node_visible(&self, n: &Node) -> Result<bool, StorageError> {
        self.permits(
            AuthorizationAction::ReadNode,
            AuthorizationResource::Node(n),
        )
        .await
    }
    async fn edge_visible(&self, e: &Edge) -> Result<bool, StorageError> {
        Ok(self
            .permits(
                AuthorizationAction::ReadEdge,
                AuthorizationResource::Edge(e),
            )
            .await?
            && self.get_node(e.from).await?.is_some()
            && match e.to {
                Endpoint::Local(id) => self.get_node(id).await?.is_some(),
                Endpoint::External(_) => true,
            })
    }
    async fn historical_edge_visible(
        &self,
        edge: &Edge,
        images: &HashMap<NodeId, ImageAccess>,
        before: bool,
    ) -> Result<bool, StorageError> {
        if !self
            .permits(
                AuthorizationAction::ReadEdge,
                AuthorizationResource::Edge(edge),
            )
            .await?
        {
            return Ok(false);
        }
        let to = match edge.to {
            Endpoint::Local(id) => Some(id),
            Endpoint::External(_) => None,
        };
        for id in std::iter::once(edge.from).chain(to) {
            let visible = match images.get(&id) {
                Some(access) => {
                    if before {
                        access.before
                    } else {
                        access.after
                    }
                }
                None => self.get_node(id).await?.is_some(),
            };
            if !visible {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn authorize_revision(
        &self,
        mut entry: CommittedEntry,
    ) -> Result<Option<VisibleRevision>, StorageError> {
        let had_diffs = !entry.node_diffs.is_empty() || !entry.edge_diffs.is_empty();
        let mut images = HashMap::new();
        let mut hidden_node_befores = HashSet::new();
        let mut hidden_edge_befores = HashSet::new();
        for mut diff in std::mem::take(&mut entry.node_diffs) {
            // A currently private node must also stay private in older commits.
            // For a deleted node the remaining evidence is its historical image.
            let current = self.inner.get_node(diff.node_id).await?;
            let current_visible = match &current {
                Some(current) => self.node_visible(current).await?,
                None => true,
            };
            let before = match &diff.before {
                Some(n) if current_visible => self.node_visible(n).await?,
                _ => false,
            };
            let after = match &diff.after {
                Some(n) if current_visible => self.node_visible(n).await?,
                _ => false,
            };
            // For a missing current endpoint only its same-entry deletion
            // can establish visibility of an incident historical edge.
            images.insert(
                diff.node_id,
                ImageAccess {
                    before: before && (current.is_some() || diff.after.is_none()),
                    after: after && current.is_some(),
                },
            );
            let visible = if diff.after.is_some() { after } else { before };
            if !visible {
                continue;
            }
            if !before && diff.before.take().is_some() {
                hidden_node_befores.insert(entry.node_diffs.len());
            }
            entry.node_diffs.push(diff);
        }

        for mut diff in std::mem::take(&mut entry.edge_diffs) {
            let Some(key) = diff.after.as_ref().or(diff.before.as_ref()) else {
                continue;
            };
            if let Some(current) = self.inner.get_edge(key.from, &key.kind, &key.to).await?
                && !self
                    .permits(
                        AuthorizationAction::ReadEdge,
                        AuthorizationResource::Edge(&current),
                    )
                    .await?
            {
                continue;
            }
            if let Some(after) = &diff.after
                && !self.historical_edge_visible(after, &images, false).await?
            {
                continue;
            }
            if let Some(before) = &diff.before
                && !self.historical_edge_visible(before, &images, true).await?
            {
                if diff.after.is_none() {
                    continue;
                }
                diff.before = None;
                hidden_edge_befores.insert(entry.edge_diffs.len());
            }
            entry.edge_diffs.push(diff);
        }
        if had_diffs && entry.node_diffs.is_empty() && entry.edge_diffs.is_empty() {
            return Ok(None);
        }
        Ok(Some(VisibleRevision {
            entry,
            hidden_node_befores,
            hidden_edge_befores,
        }))
    }

    /// Gapless cursor positions for event-stream consumers. A fully hidden
    /// commit carries only its revision; no actor, clock or ontology metadata.
    pub async fn replay_positions(
        &self,
        after: Revision,
        limit: usize,
    ) -> Result<Vec<(Revision, Option<CommittedEntry>)>, StorageError> {
        let rows = self.inner.scan_revisions(after, limit).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push((
                row.rev,
                self.authorize_revision(row).await?.map(|v| v.entry),
            ));
        }
        self.checked(out).await
    }

    /// Keep each examined position for feed pagination, including hidden commits.
    /// Only the authorized payload is available to the projector.
    pub(crate) async fn history_window(
        &self,
        before: Option<Revision>,
        limit: usize,
    ) -> Result<Vec<(Revision, Option<VisibleRevision>)>, StorageError> {
        let rows = self.inner.scan_revisions_desc(before, limit).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push((row.rev, self.authorize_revision(row).await?));
        }
        self.checked(out).await
    }

    async fn edges(&self, edges: Vec<Edge>) -> Result<Vec<Edge>, StorageError> {
        let mut visible = Vec::new();
        for e in edges {
            if self.edge_visible(&e).await? {
                visible.push(e);
            }
        }
        self.checked(visible).await
    }
}

#[async_trait]
impl StorageReader for AuthorizedReader {
    async fn space_meta(&self) -> Result<SpaceMeta, StorageError> {
        self.checked(self.meta.clone()).await
    }
    async fn get_ontology(&self, version: u64) -> Result<Option<OntologyDocument>, StorageError> {
        self.checked(self.inner.get_ontology(version).await?).await
    }
    async fn get_node(&self, id: NodeId) -> Result<Option<Node>, StorageError> {
        let n = self.inner.get_node(id).await?;
        if let Some(n) = &n
            && !self.node_visible(n).await?
        {
            return self.checked(None).await;
        }
        self.checked(n).await
    }
    async fn scan_nodes(
        &self,
        ty: Option<&TypeKey>,
        mut after: Option<NodeId>,
        limit: usize,
    ) -> Result<Vec<Node>, StorageError> {
        let mut out = Vec::new();
        while out.len() < limit {
            let rows = self
                .inner
                .scan_nodes(ty, after, (limit - out.len()).min(256))
                .await?;
            if rows.is_empty() {
                break;
            }
            after = rows.last().map(|n| n.id);
            for n in rows {
                if self.node_visible(&n).await? {
                    out.push(n);
                }
            }
        }
        self.checked(out).await
    }
    async fn scan_index(
        &self,
        name: &str,
        prefix: &[u8],
        after: Option<(&[u8], NodeId)>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, NodeId)>, StorageError> {
        let mut cursor = after.map(|(k, n)| (k.to_vec(), n));
        let mut out = Vec::new();
        while out.len() < limit {
            let rows = self
                .inner
                .scan_index(
                    name,
                    prefix,
                    cursor.as_ref().map(|(k, n)| (k.as_slice(), *n)),
                    (limit - out.len()).min(256),
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            cursor = rows.last().cloned();
            for row in rows {
                if self.get_node(row.1).await?.is_some() {
                    out.push(row);
                }
            }
        }
        self.checked(out).await
    }
    async fn get_unique_index(
        &self,
        name: &str,
        key: &[u8],
    ) -> Result<Option<NodeId>, StorageError> {
        let Some(id) = self.inner.get_unique_index(name, key).await? else {
            return self.checked(None).await;
        };
        Ok(self.get_node(id).await?.map(|n| n.id))
    }
    async fn get_edge(
        &self,
        from: NodeId,
        kind: &EdgeKindKey,
        to: &Endpoint,
    ) -> Result<Option<Edge>, StorageError> {
        let e = self.inner.get_edge(from, kind, to).await?;
        if let Some(e) = &e
            && !self.edge_visible(e).await?
        {
            return self.checked(None).await;
        }
        self.checked(e).await
    }
    async fn list_edges_out(
        &self,
        from: NodeId,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        self.edges(self.inner.list_edges_out(from, kind).await?)
            .await
    }
    async fn list_edges_in(
        &self,
        to: &Endpoint,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        self.edges(self.inner.list_edges_in(to, kind).await?).await
    }
    // No public read permission exists for private plugin and idempotency records.
    async fn get_plugin_state(
        &self,
        _: &PluginId,
        _: &[u8],
        _: i64,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(None)
    }
    async fn scan_plugin_state(
        &self,
        _: &PluginId,
        _: &[u8],
        _: i64,
        _: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
        Ok(vec![])
    }
    async fn get_idempotency(
        &self,
        _: Digest,
        _: i64,
    ) -> Result<Option<IdempotencyRecord>, StorageError> {
        Ok(None)
    }
    async fn has_blob(&self, d: Digest) -> Result<bool, StorageError> {
        self.checked(
            self.permits(
                AuthorizationAction::ReadBlob,
                AuthorizationResource::Blob(d),
            )
            .await?
                && self.inner.has_blob(d).await?,
        )
        .await
    }
    async fn scan_revisions(
        &self,
        mut after: Revision,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        let mut out = Vec::new();
        while out.len() < limit {
            let rows = self
                .replay_positions(after, (limit - out.len()).min(64))
                .await?;
            let Some((last, _)) = rows.last() else { break };
            after = *last;
            out.extend(rows.into_iter().filter_map(|(_, row)| row));
            if after >= self.meta.head_rev {
                break;
            }
        }
        self.checked(out).await
    }

    async fn scan_revisions_desc(
        &self,
        mut before_rev: Option<Revision>,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        let mut out = Vec::new();
        while out.len() < limit {
            let rows = self
                .history_window(before_rev, (limit - out.len()).min(64))
                .await?;
            let Some((last, _)) = rows.last() else { break };
            before_rev = Some(*last);
            out.extend(
                rows.into_iter()
                    .filter_map(|(_, visible)| visible.map(|v| v.entry)),
            );
        }
        self.checked(out).await
    }
}

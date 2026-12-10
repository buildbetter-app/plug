//! An actor's read view. Policy evaluation uses the underlying snapshot, so a
//! policy's own graph lookups do not recursively invoke authorization.
use crate::auth::run_authorization_chain;
use async_trait::async_trait;
use plug_model::*;
use plug_plugin_api::*;
use std::sync::Arc;

pub struct AuthorizedReader {
    pub(crate) inner: Box<dyn StorageReader>,
    pub(crate) meta: SpaceMeta,
    pub(crate) actor: ActorContext,
    pub(crate) policies: Vec<Arc<dyn AuthorizationPlugin>>,
    pub(crate) clock: Arc<dyn Clock>,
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
        nodes: &[NodeDiff],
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
        let mut ids = vec![edge.from];
        if let Endpoint::Local(to) = edge.to {
            ids.push(to);
        }
        for id in ids {
            if let Some(current) = self.inner.get_node(id).await? {
                if !self.node_visible(&current).await? {
                    return Ok(false);
                }
            } else if !nodes
                .iter()
                .any(|d| d.node_id == id && d.after.is_none() && d.before.is_some())
            {
                return Ok(false);
            }
        }
        Ok(true)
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
        after: Revision,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        let mut rows = self.inner.scan_revisions(after, limit).await?;
        for entry in &mut rows {
            let mut nodes = Vec::new();
            for mut d in std::mem::take(&mut entry.node_diffs) {
                let Some(sample) = d.after.as_ref().or(d.before.as_ref()) else {
                    continue;
                };
                if !self.node_visible(sample).await? {
                    continue;
                }
                if d.after.is_some()
                    && let Some(b) = &d.before
                    && !self.node_visible(b).await?
                {
                    d.before = None;
                }
                nodes.push(d);
            }
            entry.node_diffs = nodes;
            let mut edges = Vec::new();
            for mut d in std::mem::take(&mut entry.edge_diffs) {
                let Some(sample) = d.after.as_ref().or(d.before.as_ref()) else {
                    continue;
                };
                if !self
                    .historical_edge_visible(sample, &entry.node_diffs)
                    .await?
                {
                    continue;
                }
                if d.after.is_some()
                    && let Some(b) = &d.before
                    && !self.historical_edge_visible(b, &entry.node_diffs).await?
                {
                    d.before = None;
                }
                edges.push(d);
            }
            entry.edge_diffs = edges;
        }
        self.checked(rows).await
    }
}

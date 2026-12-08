use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use plug_std_cel::CelEvaluator;
use tokio::sync::{Barrier, Notify};

use super::*;

// This snapshot needs a second task on the same runtime to release a node read.
// A synchronous wait on the runtime thread would prevent it from making progress.
struct GatedReader<'a> {
    snapshot: &'a dyn StorageReader,
    gate: Arc<Barrier>,
    entered: Arc<Notify>,
}

#[async_trait]
impl StorageReader for GatedReader<'_> {
    async fn get_node(&self, id: NodeId) -> Result<Option<Node>, StorageError> {
        self.entered.notify_one();
        self.gate.wait().await;
        self.snapshot.get_node(id).await
    }
    async fn space_meta(&self) -> Result<SpaceMeta, StorageError> {
        self.snapshot.space_meta().await
    }
    async fn get_ontology(&self, v: u64) -> Result<Option<OntologyDocument>, StorageError> {
        self.snapshot.get_ontology(v).await
    }
    async fn scan_nodes(
        &self,
        t: Option<&TypeKey>,
        after: Option<NodeId>,
        limit: usize,
    ) -> Result<Vec<Node>, StorageError> {
        self.snapshot.scan_nodes(t, after, limit).await
    }
    async fn scan_index(
        &self,
        name: &str,
        prefix: &[u8],
        after: Option<(&[u8], NodeId)>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, NodeId)>, StorageError> {
        self.snapshot.scan_index(name, prefix, after, limit).await
    }
    async fn get_unique_index(
        &self,
        name: &str,
        key: &[u8],
    ) -> Result<Option<NodeId>, StorageError> {
        self.snapshot.get_unique_index(name, key).await
    }
    async fn get_edge(
        &self,
        from: NodeId,
        kind: &EdgeKindKey,
        to: &Endpoint,
    ) -> Result<Option<Edge>, StorageError> {
        self.snapshot.get_edge(from, kind, to).await
    }
    async fn list_edges_out(
        &self,
        from: NodeId,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        self.snapshot.list_edges_out(from, kind).await
    }
    async fn list_edges_in(
        &self,
        to: &Endpoint,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, StorageError> {
        self.snapshot.list_edges_in(to, kind).await
    }
    async fn get_plugin_state(
        &self,
        plugin: &PluginId,
        key: &[u8],
        now: i64,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.snapshot.get_plugin_state(plugin, key, now).await
    }
    async fn scan_plugin_state(
        &self,
        plugin: &PluginId,
        prefix: &[u8],
        now: i64,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
        self.snapshot
            .scan_plugin_state(plugin, prefix, now, limit)
            .await
    }
    async fn has_blob(&self, digest: Digest) -> Result<bool, StorageError> {
        self.snapshot.has_blob(digest).await
    }
    async fn get_idempotency(
        &self,
        key: Digest,
        now: i64,
    ) -> Result<Option<IdempotencyRecord>, StorageError> {
        self.snapshot.get_idempotency(key, now).await
    }
    async fn scan_revisions(
        &self,
        after: Revision,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, StorageError> {
        self.snapshot.scan_revisions(after, limit).await
    }
}

#[tokio::test]
async fn storage_future_can_depend_on_a_task_scheduled_on_the_callers_thread() {
    let kernel = initialized(ontology(json!({}))).await;
    let snapshot = kernel.storage().snapshot(&space()).await.unwrap();
    let gate = Arc::new(Barrier::new(2));
    let entered = Arc::new(Notify::new());
    let reader = GatedReader {
        snapshot: snapshot.as_ref(),
        gate: gate.clone(),
        entered: entered.clone(),
    };
    let ctx = ExprEvalCtx {
        actor: &admin(),
        now_ms: 0,
        space_id: &space(),
        reader: &reader,
        ontology: None,
        vars: BTreeMap::from([("id".into(), json!(NodeId::new()))]),
    };
    let release = tokio::spawn(async move {
        entered.notified().await;
        gate.wait().await;
    });
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        CelEvaluator.eval_bool("node_get(id) == null", &ctx),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(result);
    release.await.unwrap();
}

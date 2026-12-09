use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use compact_str::CompactString;
use plug_model::{
    extract_index_tuple, ActorId, ApiError, BootstrapBatch, ChangeSet, Commit, CommittedEntry,
    Digest, Edge, EdgeDiff, EdgeKindKey, Endpoint, EndpointInput, Epoch, ErrorCode, IdempotencyKey,
    Incarnation, Node, NodeDiff, NodeId, NodeRef, OnDeletePolicy, OntologyDocument, Op, OpResult,
    Precondition, RailPlanResult, Revision, SpaceId, SpaceMeta, TypeKey,
};
use plug_plugin_api::{
    ActionAvailability, ActorContext, AuthenticationPlugin, AuthenticationRequest,
    AuthorizationAction, AuthorizationPlugin, AuthorizationResource, Clock, CommitBatch,
    GraphPlugin, HookPlugin, IdempotencyRecord, IndexEntry, MutationPhaseCtx, NodeIdAllocationCtx,
    NodeMutationDiff, PluginCommand, PluginIntent, PluginStateOp, QueryPredicate, StorageDriver,
    StorageReader, SystemClock, ValidationPhaseCtx,
};
use tokio::sync::Mutex as AsyncMutex;

use crate::auth::{run_authentication_chain, run_authorization_chain};
use crate::compiler::CompiledOntology;
use crate::limits::*;
use crate::overlay::OverlayReader;

#[derive(Clone, Debug)]
pub struct KernelConfig {
    pub holder_id: CompactString,
    pub writer_lease_ttl_ms: i64,
    /// When true (default), unauthorized `get_node` returns `NotFound` to avoid existence oracles.
    pub hide_unauthorized_reads: bool,
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            holder_id: CompactString::from(format!("kernel-{}", ulid::Ulid::new())),
            writer_lease_ttl_ms: DEFAULT_WRITER_LEASE_TTL_MS,
            hide_unauthorized_reads: true,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct QueryRequest {
    pub node_type: Option<TypeKey>,
    pub index_name: Option<CompactString>,
    pub index_prefix: Vec<u8>,
    pub cursor: Option<QueryCursor>,
    pub limit: usize,
    pub count_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryCursor {
    Node(NodeId),
    Index { key_tuple: Vec<u8>, node_id: NodeId },
}

#[derive(Clone, Debug)]
pub struct QueryResponse {
    pub nodes: Vec<Node>,
    pub count: usize,
    pub next_cursor: Option<QueryCursor>,
    pub scan_limit_reached: bool,
}

struct SpaceSequencer {
    epoch: Option<Epoch>,
    compiled: Option<(u64, Arc<CompiledOntology>)>,
}

pub struct Kernel {
    config: KernelConfig,
    storage: Arc<dyn StorageDriver>,
    clock: Arc<dyn Clock>,
    authentication_plugins: Vec<Arc<dyn AuthenticationPlugin>>,
    authorization_plugins: Vec<Arc<dyn AuthorizationPlugin>>,
    graph_plugins: Vec<Arc<dyn GraphPlugin>>,
    hook_plugins: Vec<Arc<dyn HookPlugin>>,
    sequencers: Mutex<HashMap<SpaceId, Arc<AsyncMutex<SpaceSequencer>>>>,
}

impl Kernel {
    pub fn new(
        storage: Arc<dyn StorageDriver>,
        authentication_plugins: Vec<Arc<dyn AuthenticationPlugin>>,
        authorization_plugins: Vec<Arc<dyn AuthorizationPlugin>>,
        graph_plugins: Vec<Arc<dyn GraphPlugin>>,
        hook_plugins: Vec<Arc<dyn HookPlugin>>,
    ) -> Self {
        Self::with_clock_and_config(
            storage,
            Arc::new(SystemClock),
            KernelConfig::default(),
            authentication_plugins,
            authorization_plugins,
            graph_plugins,
            hook_plugins,
        )
    }

    pub fn with_clock_and_config(
        storage: Arc<dyn StorageDriver>,
        clock: Arc<dyn Clock>,
        config: KernelConfig,
        authentication_plugins: Vec<Arc<dyn AuthenticationPlugin>>,
        authorization_plugins: Vec<Arc<dyn AuthorizationPlugin>>,
        graph_plugins: Vec<Arc<dyn GraphPlugin>>,
        hook_plugins: Vec<Arc<dyn HookPlugin>>,
    ) -> Self {
        Self {
            config,
            storage,
            clock,
            authentication_plugins,
            authorization_plugins,
            graph_plugins,
            hook_plugins,
            sequencers: Mutex::new(HashMap::new()),
        }
    }

    pub fn storage(&self) -> &Arc<dyn StorageDriver> {
        &self.storage
    }

    fn sequencer_for(&self, space_id: &SpaceId) -> Arc<AsyncMutex<SpaceSequencer>> {
        let mut guard = self.sequencers.lock().expect("sequencers lock poisoned");
        guard
            .entry(space_id.clone())
            .or_insert_with(|| {
                Arc::new(AsyncMutex::new(SpaceSequencer {
                    epoch: None,
                    compiled: None,
                }))
            })
            .clone()
    }

    pub async fn authenticate(&self, req: &AuthenticationRequest) -> Result<ActorContext, ApiError> {
        run_authentication_chain(&self.authentication_plugins, req, self.clock.now_ms()).await
    }

    pub async fn list_spaces(&self) -> Result<Vec<SpaceMeta>, ApiError> {
        self.storage.list_spaces().await.map_err(Into::into)
    }

    pub async fn get_space_meta(&self, space_id: &SpaceId) -> Result<Option<SpaceMeta>, ApiError> {
        self.storage.get_space_meta(space_id).await.map_err(Into::into)
    }

    /// Creates an isolated Space with an initial compiled OntologyDocument and optional
    /// atomic `bootstrap` batch committed at `rev = 1` as `system:bootstrap`.
    pub async fn create_space(
        &self,
        actor: &ActorContext,
        space_id: SpaceId,
        ontology: OntologyDocument,
        bootstrap: Option<BootstrapBatch>,
    ) -> Result<SpaceMeta, ApiError> {
        let compiled = Arc::new(CompiledOntology::compile(
            &space_id,
            &ontology,
            &self.graph_plugins,
        )?);

        // Authorize server-level SpaceAdmin (using an empty virtual reader for the new Space).
        let now_ms = self.clock.now_ms();
        let meta = SpaceMeta {
            space_id: space_id.clone(),
            incarnation: Incarnation::new(),
            head_rev: Revision::ZERO,
            history_floor: Revision::ZERO,
            ontology_rev: ontology.version,
            last_commit_ts_ms: now_ms,
            writer_epoch: Epoch(0),
            writer_holder: None,
            lease_expires_at_ms: 0,
        };

        let temp_store = crate::memory_store::InMemoryStorageDriver::new();
        let ont_bytes = serde_json::to_vec(&ontology)
            .map_err(|e| ApiError::new(ErrorCode::InternalError, e.to_string()))?;
        let ont_digest = Digest::of_bytes(&ont_bytes);
        temp_store.init_space(&meta, &ontology, ont_digest).await?;
        let temp_reader = temp_store.snapshot(&space_id).await?;

        run_authorization_chain(
            &self.authorization_plugins,
            &space_id,
            actor,
            AuthorizationAction::SpaceAdmin,
            AuthorizationResource::Space,
            temp_reader.as_ref(),
            now_ms,
            false,
        )
        .await?;

        self.storage
            .init_space(&meta, &ontology, ont_digest)
            .await?;

        // Cache compiled ontology & acquire epoch if bootstrapping.
        let seq_arc = self.sequencer_for(&space_id);
        let mut seq = seq_arc.lock().await;
        seq.compiled = Some((ontology.version, compiled));

        if let Some(boot) = bootstrap {
            let epoch = self.ensure_epoch(&space_id, &mut seq, now_ms).await?;
            let bootstrap_actor = ActorContext::system("bootstrap");
            let state_ops: Vec<PluginStateOp> = boot
                .plugin_state
                .into_iter()
                .map(|p| PluginStateOp::Set {
                    plugin_id: p.plugin_id,
                    key: p.key,
                    value: p.value,
                    expires_at_ms: p.expires_at_ms,
                })
                .collect();

            self.commit_inside_sequencer(
                &space_id,
                &mut seq,
                epoch,
                &bootstrap_actor,
                boot.changeset,
                state_ops,
                Vec::new(),
                Vec::new(),
                None,
                None,
                "bootstrap",
                false,
                true, // bypass per-node authorization during atomic genesis bootstrap
            )
            .await?;
        }

        drop(seq);
        self.storage
            .get_space_meta(&space_id)
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, format!("space '{space_id}' not found")))
    }

    pub async fn get_node(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        node_id: NodeId,
    ) -> Result<Node, ApiError> {
        let reader = self.storage.snapshot(space_id).await?;
        let node = reader.get_node(node_id).await?.ok_or_else(|| {
            ApiError::new(ErrorCode::NotFound, format!("node {node_id} not found"))
        })?;
        let auth = run_authorization_chain(
            &self.authorization_plugins,
            space_id,
            actor,
            AuthorizationAction::ReadNode,
            AuthorizationResource::Node(&node),
            reader.as_ref(),
            self.clock.now_ms(),
            false,
        )
        .await;
        if let Err(err) = auth {
            if self.config.hide_unauthorized_reads && err.code == ErrorCode::Forbidden {
                return Err(ApiError::new(
                    ErrorCode::NotFound,
                    format!("node {node_id} not found"),
                ));
            }
            return Err(err);
        }
        Ok(node)
    }

    pub async fn list_edges_out(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        from: NodeId,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, ApiError> {
        let reader = self.storage.snapshot(space_id).await?;
        let edges = reader.list_edges_out(from, kind).await?;
        let now_ms = self.clock.now_ms();
        let mut allowed = Vec::with_capacity(edges.len());
        for edge in edges {
            if run_authorization_chain(
                &self.authorization_plugins,
                space_id,
                actor,
                AuthorizationAction::ReadEdge,
                AuthorizationResource::Edge(&edge),
                reader.as_ref(),
                now_ms,
                false,
            )
            .await
            .is_ok()
            {
                allowed.push(edge);
            }
        }
        Ok(allowed)
    }

    pub async fn list_edges_in(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        to: &Endpoint,
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, ApiError> {
        let reader = self.storage.snapshot(space_id).await?;
        let edges = reader.list_edges_in(to, kind).await?;
        let now_ms = self.clock.now_ms();
        let mut allowed = Vec::with_capacity(edges.len());
        for edge in edges {
            if run_authorization_chain(
                &self.authorization_plugins,
                space_id,
                actor,
                AuthorizationAction::ReadEdge,
                AuthorizationResource::Edge(&edge),
                reader.as_ref(),
                now_ms,
                false,
            )
            .await
            .is_ok()
            {
                allowed.push(edge);
            }
        }
        Ok(allowed)
    }

    pub async fn list_edges_out_batch(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        from_ids: &[NodeId],
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, ApiError> {
        if from_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut seen = BTreeSet::new();
        let deduped: Vec<NodeId> = from_ids
            .iter()
            .copied()
            .filter(|id| seen.insert(*id))
            .collect();
        let reader = self.storage.snapshot(space_id).await?;
        let edges = reader.list_edges_out_batch(&deduped, kind).await?;
        let now_ms = self.clock.now_ms();
        let mut allowed = Vec::with_capacity(edges.len());
        for edge in edges {
            if run_authorization_chain(
                &self.authorization_plugins,
                space_id,
                actor,
                AuthorizationAction::ReadEdge,
                AuthorizationResource::Edge(&edge),
                reader.as_ref(),
                now_ms,
                false,
            )
            .await
            .is_ok()
            {
                allowed.push(edge);
            }
        }
        Ok(allowed)
    }

    pub async fn list_edges_in_batch(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        to_endpoints: &[Endpoint],
        kind: Option<&EdgeKindKey>,
    ) -> Result<Vec<Edge>, ApiError> {
        if to_endpoints.is_empty() {
            return Ok(Vec::new());
        }
        let mut seen = BTreeSet::new();
        let deduped: Vec<Endpoint> = to_endpoints
            .iter()
            .filter(|ep| seen.insert((*ep).clone()))
            .cloned()
            .collect();
        let reader = self.storage.snapshot(space_id).await?;
        let edges = reader.list_edges_in_batch(&deduped, kind).await?;
        let now_ms = self.clock.now_ms();
        let mut allowed = Vec::with_capacity(edges.len());
        for edge in edges {
            if run_authorization_chain(
                &self.authorization_plugins,
                space_id,
                actor,
                AuthorizationAction::ReadEdge,
                AuthorizationResource::Edge(&edge),
                reader.as_ref(),
                now_ms,
                false,
            )
            .await
            .is_ok()
            {
                allowed.push(edge);
            }
        }
        Ok(allowed)
    }

    /// Bounded, authorization-filtered query with index support and `MAX_QUERY_SCAN_ROWS` yield.
    pub async fn query_nodes(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        mut req: QueryRequest,
    ) -> Result<QueryResponse, ApiError> {
        let limit = if req.limit == 0 { 100 } else { req.limit.min(MAX_QUERY_SCAN_ROWS) };
        let reader = self.storage.snapshot(space_id).await?;
        let now_ms = self.clock.now_ms();

        // Apply optional AuthorizationPlugin pushdown when caller did not narrow further.
        for plugin in &self.authorization_plugins {
            if let Some(pred) = plugin.query_filter_pushdown(actor) {
                match pred {
                    QueryPredicate::NodeTypes(types) if req.node_type.is_none() && types.len() == 1 => {
                        req.node_type = Some(types[0].clone());
                    }
                    QueryPredicate::IndexPrefix { index_name, prefix }
                        if req.index_name.is_none() =>
                    {
                        req.index_name = Some(index_name);
                        req.index_prefix = prefix;
                    }
                    _ => {}
                }
            }
        }

        let mut results = Vec::new();
        let mut count = 0usize;
        let mut scanned = 0usize;
        let mut next_cursor = None;
        let mut scan_limit_reached = false;

        if let Some(index_name) = &req.index_name {
            let after_tuple_ref = match &req.cursor {
                Some(QueryCursor::Index { key_tuple, node_id }) => {
                    Some((key_tuple.as_slice(), *node_id))
                }
                _ => None,
            };
            let rows = reader
                .scan_index(index_name, &req.index_prefix, after_tuple_ref, MAX_QUERY_SCAN_ROWS + 1)
                .await?;
            let has_more_in_db = rows.len() > MAX_QUERY_SCAN_ROWS;
            for (tuple, node_id) in rows.into_iter().take(MAX_QUERY_SCAN_ROWS) {
                scanned += 1;
                if let Some(node) = reader.get_node(node_id).await? {
                    if let Some(nt) = &req.node_type
                        && &node.node_type != nt
                    {
                        next_cursor = Some(QueryCursor::Index {
                            key_tuple: tuple,
                            node_id,
                        });
                        continue;
                    }
                    let ok = run_authorization_chain(
                        &self.authorization_plugins,
                        space_id,
                        actor,
                        AuthorizationAction::ReadNode,
                        AuthorizationResource::Node(&node),
                        reader.as_ref(),
                        now_ms,
                        false,
                    )
                    .await
                    .is_ok();
                    if ok {
                        count += 1;
                        if !req.count_only {
                            results.push(node);
                        }
                        if count >= limit {
                            next_cursor = Some(QueryCursor::Index {
                                key_tuple: tuple,
                                node_id,
                            });
                            break;
                        }
                    }
                }
                next_cursor = Some(QueryCursor::Index {
                    key_tuple: tuple,
                    node_id,
                });
            }
            if count < limit && has_more_in_db && scanned >= MAX_QUERY_SCAN_ROWS {
                scan_limit_reached = true;
            } else if count < limit && !has_more_in_db {
                next_cursor = None;
            }
        } else {
            let after_id = match req.cursor {
                Some(QueryCursor::Node(id)) => Some(id),
                _ => None,
            };
            let rows = reader
                .scan_nodes(req.node_type.as_ref(), after_id, MAX_QUERY_SCAN_ROWS + 1)
                .await?;
            let has_more_in_db = rows.len() > MAX_QUERY_SCAN_ROWS;
            for node in rows.into_iter().take(MAX_QUERY_SCAN_ROWS) {
                scanned += 1;
                let id = node.id;
                let ok = run_authorization_chain(
                    &self.authorization_plugins,
                    space_id,
                    actor,
                    AuthorizationAction::ReadNode,
                    AuthorizationResource::Node(&node),
                    reader.as_ref(),
                    now_ms,
                    false,
                )
                .await
                .is_ok();
                if ok {
                    count += 1;
                    if !req.count_only {
                        results.push(node);
                    }
                    if count >= limit {
                        next_cursor = Some(QueryCursor::Node(id));
                        break;
                    }
                }
                next_cursor = Some(QueryCursor::Node(id));
            }
            if count < limit && has_more_in_db && scanned >= MAX_QUERY_SCAN_ROWS {
                scan_limit_reached = true;
            } else if count < limit && !has_more_in_db {
                next_cursor = None;
            }
        }

        Ok(QueryResponse {
            nodes: results,
            count,
            next_cursor,
            scan_limit_reached,
        })
    }

    pub async fn available_actions(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        node_id: NodeId,
    ) -> Result<Vec<ActionAvailability>, ApiError> {
        let node = self.get_node(actor, space_id, node_id).await?;
        let reader = self.storage.snapshot(space_id).await?;
        let now_ms = self.clock.now_ms();
        let mut out = Vec::new();
        for plugin in &self.graph_plugins {
            let items = plugin
                .introspect_actions(space_id, actor, &node, reader.as_ref(), now_ms)
                .await?;
            out.extend(items);
        }
        Ok(out)
    }

    pub async fn history(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        after_rev: Revision,
        limit: usize,
    ) -> Result<Vec<CommittedEntry>, ApiError> {
        let reader = self.storage.snapshot(space_id).await?;
        let entries = reader
            .scan_revisions(after_rev, limit.clamp(1, MAX_QUERY_SCAN_ROWS))
            .await?;
        let now_ms = self.clock.now_ms();
        let mut filtered = Vec::with_capacity(entries.len());
        for mut entry in entries {
            if entry.redacted {
                filtered.push(entry);
                continue;
            }
            let mut visible_nodes = Vec::new();
            for diff in entry.node_diffs {
                let sample = diff.after.as_ref().or(diff.before.as_ref());
                if let Some(n) = sample
                    && run_authorization_chain(
                        &self.authorization_plugins,
                        space_id,
                        actor,
                        AuthorizationAction::ReadNode,
                        AuthorizationResource::Node(n),
                        reader.as_ref(),
                        now_ms,
                        false,
                    )
                    .await
                    .is_ok()
                {
                    visible_nodes.push(diff);
                }
            }
            let mut visible_edges = Vec::new();
            for diff in entry.edge_diffs {
                let sample = diff.after.as_ref().or(diff.before.as_ref());
                if let Some(e) = sample
                    && run_authorization_chain(
                        &self.authorization_plugins,
                        space_id,
                        actor,
                        AuthorizationAction::ReadEdge,
                        AuthorizationResource::Edge(e),
                        reader.as_ref(),
                        now_ms,
                        false,
                    )
                    .await
                    .is_ok()
                {
                    visible_edges.push(diff);
                }
            }
            entry.node_diffs = visible_nodes;
            entry.edge_diffs = visible_edges;
            filtered.push(entry);
        }
        Ok(filtered)
    }

    pub async fn put_blob(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        bytes: Bytes,
    ) -> Result<Digest, ApiError> {
        let digest = Digest::of_bytes(&bytes);
        let reader = self.storage.snapshot(space_id).await?;
        run_authorization_chain(
            &self.authorization_plugins,
            space_id,
            actor,
            AuthorizationAction::CreateNode,
            AuthorizationResource::Blob(digest),
            reader.as_ref(),
            self.clock.now_ms(),
            false,
        )
        .await?;
        drop(reader);
        self.storage
            .put_blob(space_id, digest, bytes, self.clock.now_ms())
            .await?;
        Ok(digest)
    }

    pub async fn get_blob(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        digest: Digest,
    ) -> Result<Bytes, ApiError> {
        let reader = self.storage.snapshot(space_id).await?;
        run_authorization_chain(
            &self.authorization_plugins,
            space_id,
            actor,
            AuthorizationAction::ReadBlob,
            AuthorizationResource::Blob(digest),
            reader.as_ref(),
            self.clock.now_ms(),
            false,
        )
        .await?;
        drop(reader);
        self.storage
            .get_blob(space_id, digest)
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::BlobNotFound, format!("blob {digest} not found")))
    }

    pub async fn sweep_unpinned_blobs(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        older_than_ms: i64,
    ) -> Result<u64, ApiError> {
        let reader = self.storage.snapshot(space_id).await?;
        run_authorization_chain(
            &self.authorization_plugins,
            space_id,
            actor,
            AuthorizationAction::SpaceAdmin,
            AuthorizationResource::Space,
            reader.as_ref(),
            self.clock.now_ms(),
            false,
        )
        .await?;
        drop(reader);
        self.storage
            .sweep_unpinned_blobs(space_id, older_than_ms)
            .await
            .map_err(Into::into)
    }

    pub async fn apply_tx(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        changeset: ChangeSet,
        idempotency_key: Option<IdempotencyKey>,
        dry_run: bool,
    ) -> Result<Commit, ApiError> {
        // Run out-of-process Tier 2 AuthorizationPlugin checks outside the sequencer lock if present.
        self.precheck_external_authorization(actor, space_id, &changeset)
            .await?;

        let seq_arc = self.sequencer_for(space_id);
        let mut seq = seq_arc.lock().await;
        let now_ms = self.clock.now_ms();
        let epoch = self.ensure_epoch(space_id, &mut seq, now_ms).await?;

        self.commit_inside_sequencer(
            space_id,
            &mut seq,
            epoch,
            actor,
            changeset,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            idempotency_key,
            None,
            "apply_tx",
            dry_run,
            false,
        )
        .await
    }

    pub async fn invoke_plugin_command(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        cmd: PluginCommand,
        idempotency_key: Option<IdempotencyKey>,
        dry_run: bool,
    ) -> Result<Commit, ApiError> {
        let plugin = self
            .graph_plugins
            .iter()
            .find(|p| p.manifest().plugin_id == cmd.plugin_id)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("graph plugin '{}' not registered", cmd.plugin_id),
                )
            })?
            .clone();

        let reader = self.storage.snapshot(space_id).await?;
        let now_ms = self.clock.now_ms();
        run_authorization_chain(
            &self.authorization_plugins,
            space_id,
            actor,
            AuthorizationAction::PluginCommand {
                plugin_id: cmd.plugin_id.clone(),
                command: cmd.name.clone(),
            },
            AuthorizationResource::CommandPayload(&cmd.params),
            reader.as_ref(),
            now_ms,
            false,
        )
        .await?;

        let method_tag = format!("command:{}.{}", cmd.plugin_id, cmd.name);
        let cmd_params_hash = if idempotency_key.is_some() {
            let cmd_bytes = serde_json::to_vec(&cmd)
                .map_err(|e| ApiError::new(ErrorCode::InternalError, e.to_string()))?;
            Some(Digest::of_bytes(&cmd_bytes))
        } else {
            None
        };

        // Pre-lowering request-level idempotency replay check on the same snapshot passed to
        // `handle_command`: ensures retries of time- or state-dependent commands (e.g.
        // template.apply, obligation.attest, work_lease.claim, crdt.apply_update) replay the
        // original commit instead of failing or hashing a newly lowered ChangeSet.
        if let (Some(key), Some(params_hash)) = (&idempotency_key, cmd_params_hash) {
            let key_hash = hash_idempotency_key(&actor.id, &method_tag, key);
            if let Some(existing) = reader.get_idempotency(key_hash, now_ms).await? {
                if existing.params_hash != params_hash {
                    return Err(ApiError::new(
                        ErrorCode::IdempotencyKeyReused,
                        "idempotency_key already used with different request payload",
                    ));
                }
                let mut replayed = existing.commit;
                replayed.replayed = true;
                return Ok(replayed);
            }
        }

        let plan = plugin
            .handle_command(space_id, actor, &cmd, reader.as_ref(), now_ms)
            .await?;
        drop(reader);

        // Enforce plugin-private plugin_state namespace!
        for op in &plan.plugin_state_ops {
            let pid = match op {
                PluginStateOp::Set { plugin_id, .. } | PluginStateOp::Delete { plugin_id, .. } => {
                    plugin_id
                }
            };
            if pid != &cmd.plugin_id {
                return Err(ApiError::new(
                    ErrorCode::Forbidden,
                    format!(
                        "plugin '{}' cannot write plugin_state owned by '{}'",
                        cmd.plugin_id, pid
                    ),
                ));
            }
        }

        self.precheck_external_authorization(actor, space_id, &plan.changeset)
            .await?;

        let seq_arc = self.sequencer_for(space_id);
        let mut seq = seq_arc.lock().await;
        let epoch = self.ensure_epoch(space_id, &mut seq, self.clock.now_ms()).await?;

        self.commit_inside_sequencer(
            space_id,
            &mut seq,
            epoch,
            actor,
            plan.changeset,
            plan.plugin_state_ops,
            plan.pin_blobs,
            plan.intents,
            idempotency_key,
            cmd_params_hash,
            &method_tag,
            dry_run,
            false,
        )
        .await
    }

    /// Lock-free ontology dry run with schema/edge re-validation and non-lockout proof.
    pub async fn rail_plan(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        mut candidate: OntologyDocument,
    ) -> Result<RailPlanResult, ApiError> {
        let reader = self.storage.snapshot(space_id).await?;
        let meta = reader.space_meta().await?;
        let now_ms = self.clock.now_ms();

        run_authorization_chain(
            &self.authorization_plugins,
            space_id,
            actor,
            AuthorizationAction::RailPlan,
            AuthorizationResource::Space,
            reader.as_ref(),
            now_ms,
            false,
        )
        .await?;

        candidate.version = meta.ontology_rev + 1;
        let compiled = CompiledOntology::compile(space_id, &candidate, &self.graph_plugins)?;

        let mut overlay = OverlayReader::new(reader.as_ref());
        overlay.ontology_override = Some((candidate.version, candidate.clone()));

        // Re-validate all existing nodes (bounded by MAX_INLINE_BACKFILL_NODES) & edges.
        let mut affected_nodes = 0usize;
        let mut affected_edges = 0usize;
        let mut after: Option<NodeId> = None;

        loop {
            let batch = reader.scan_nodes(None, after, 500).await?;
            if batch.is_empty() {
                break;
            }
            for node in &batch {
                affected_nodes += 1;
                if affected_nodes > MAX_INLINE_BACKFILL_NODES {
                    return Err(ApiError::new(
                        ErrorCode::MigrationTooLarge,
                        format!(
                            "inline ontology validation/backfill exceeds {MAX_INLINE_BACKFILL_NODES} nodes"
                        ),
                    ));
                }
                validate_node_against_compiled(node, &compiled)?;
                let edges_out = reader.list_edges_out(node.id, None).await?;
                for edge in &edges_out {
                    affected_edges += 1;
                    validate_edge_against_compiled(edge, &compiled, &overlay).await?;
                }
                after = Some(node.id);
            }
            if batch.len() < 500 {
                break;
            }
        }

        // Non-lockout proof: verify ratifying actor retains rail_plan and rail_apply under candidate ontology.
        for action in [AuthorizationAction::RailPlan, AuthorizationAction::RailApply] {
            if let Err(err) = run_authorization_chain(
                &self.authorization_plugins,
                space_id,
                actor,
                action,
                AuthorizationResource::Space,
                &overlay,
                now_ms,
                false,
            )
            .await
            {
                return Err(ApiError::new(
                    ErrorCode::LockoutRefused,
                    format!("candidate ontology would lock out ratifying actor: {}", err.message),
                ));
            }
        }

        let plan_digest = compute_plan_digest(&candidate, meta.ontology_rev)?;

        Ok(RailPlanResult {
            plan_digest,
            plan_rev: meta.head_rev,
            base_ontology_rev: meta.ontology_rev,
            candidate_ontology: candidate,
            affected_nodes,
            affected_edges,
            warnings: Vec::new(),
            valid: true,
        })
    }

    /// Atomic ontology cutover using `expected_ontology_rev` + `(plan_rev, head_rev]` delta re-validation.
    pub async fn rail_apply(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        plan: &RailPlanResult,
        idempotency_key: Option<IdempotencyKey>,
    ) -> Result<Commit, ApiError> {
        let expected_digest =
            compute_plan_digest(&plan.candidate_ontology, plan.base_ontology_rev)?;
        if expected_digest != plan.plan_digest {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "plan_digest does not match candidate_ontology",
            ));
        }

        let seq_arc = self.sequencer_for(space_id);
        let mut seq = seq_arc.lock().await;
        let now_ms = self.clock.now_ms();
        let epoch = self.ensure_epoch(space_id, &mut seq, now_ms).await?;

        let reader = self.storage.snapshot(space_id).await?;
        let meta = reader.space_meta().await?;

        // Idempotency check
        let idem_record = if let Some(ref key) = idempotency_key {
            let key_hash = hash_idempotency_key(&actor.id, "rail_apply", key);
            let params_hash = plan.plan_digest;
            if let Some(existing) = reader.get_idempotency(key_hash, now_ms).await? {
                if existing.params_hash != params_hash {
                    return Err(ApiError::new(
                        ErrorCode::IdempotencyKeyReused,
                        "idempotency key reused with different rail_apply plan",
                    ));
                }
                let mut replayed = existing.commit;
                replayed.replayed = true;
                return Ok(replayed);
            }
            Some((key_hash, params_hash))
        } else {
            None
        };

        if meta.ontology_rev != plan.base_ontology_rev {
            return Err(ApiError::new(
                ErrorCode::PlanStale,
                format!(
                    "ontology_rev advanced from {} to {}; re-run rail.plan",
                    plan.base_ontology_rev, meta.ontology_rev
                ),
            ));
        }

        run_authorization_chain(
            &self.authorization_plugins,
            space_id,
            actor,
            AuthorizationAction::RailApply,
            AuthorizationResource::Space,
            reader.as_ref(),
            now_ms,
            false,
        )
        .await?;

        let compiled = Arc::new(CompiledOntology::compile(
            space_id,
            &plan.candidate_ontology,
            &self.graph_plugins,
        )?);

        // Delta re-validation over revisions (plan.plan_rev, head_rev] so live traffic doesn't starve rail.apply.
        let delta_revs = reader
            .scan_revisions(plan.plan_rev, MAX_RAIL_DELTA_RECORDS + 1)
            .await?;
        let mut delta_touched_nodes: BTreeSet<NodeId> = BTreeSet::new();
        for rev_entry in &delta_revs {
            for nd in &rev_entry.node_diffs {
                delta_touched_nodes.insert(nd.node_id);
            }
            for ed in &rev_entry.edge_diffs {
                if let Some(edge) = ed.after.as_ref().or(ed.before.as_ref()) {
                    delta_touched_nodes.insert(edge.from);
                    if let Endpoint::Local(to_id) = edge.to {
                        delta_touched_nodes.insert(to_id);
                    }
                }
            }
        }
        if delta_touched_nodes.len() > MAX_RAIL_DELTA_RECORDS {
            return Err(ApiError::new(
                ErrorCode::PlanStale,
                format!(
                    "more than {MAX_RAIL_DELTA_RECORDS} nodes changed since rail.plan; re-run rail.plan"
                ),
            ));
        }

        let mut overlay = OverlayReader::new(reader.as_ref());
        overlay.ontology_override = Some((
            plan.candidate_ontology.version,
            plan.candidate_ontology.clone(),
        ));

        for node_id in &delta_touched_nodes {
            if let Some(node) = reader.get_node(*node_id).await? {
                validate_node_against_compiled(&node, &compiled).map_err(|e| {
                    ApiError::new(
                        ErrorCode::PlanStale,
                        format!("delta node {node_id} violates candidate ontology: {}", e.message),
                    )
                })?;
                for edge in reader.list_edges_out(*node_id, None).await? {
                    validate_edge_against_compiled(&edge, &compiled, &overlay)
                        .await
                        .map_err(|e| {
                            ApiError::new(
                                ErrorCode::PlanStale,
                                format!("delta edge on {node_id} violates candidate ontology: {}", e.message),
                            )
                        })?;
                }
            }
        }

        // Run plugin rail-apply gates (e.g. human-presence proof).
        for plugin in &self.graph_plugins {
            plugin
                .before_rail_apply(
                    space_id,
                    actor,
                    &plan.candidate_ontology,
                    &overlay,
                    now_ms,
                )
                .await?;
        }

        // Rebuild all node_indexes atomically for the new ontology (bounded by MAX_INLINE_BACKFILL_NODES).
        let mut delete_indexes_for_nodes = Vec::new();
        let mut put_indexes = Vec::new();
        let mut after: Option<NodeId> = None;
        let mut count = 0usize;
        loop {
            let batch = reader.scan_nodes(None, after, 500).await?;
            if batch.is_empty() {
                break;
            }
            for node in &batch {
                count += 1;
                if count > MAX_INLINE_BACKFILL_NODES {
                    return Err(ApiError::new(
                        ErrorCode::MigrationTooLarge,
                        format!("inline index backfill exceeds {MAX_INLINE_BACKFILL_NODES} nodes"),
                    ));
                }
                delete_indexes_for_nodes.push(node.id);
                if let Some(ctype) = compiled.node_types.get(&node.node_type) {
                    for idx in &ctype.indexes {
                        if let Some(key_tuple) = extract_index_tuple(node, idx)? {
                            put_indexes.push(IndexEntry {
                                index_name: idx.name.clone(),
                                key_tuple,
                                node_id: node.id,
                                unique: idx.unique,
                            });
                        }
                    }
                }
                after = Some(node.id);
            }
            if batch.len() < 500 {
                break;
            }
        }

        let commit_ts_ms = now_ms.max(meta.last_commit_ts_ms);
        let new_rev = meta.head_rev.next();
        let entry = CommittedEntry {
            rev: new_rev,
            actor_id: actor.id.clone(),
            timestamp_ms: commit_ts_ms,
            ontology_rev: plan.candidate_ontology.version,
            node_diffs: Vec::new(),
            edge_diffs: Vec::new(),
            redacted: false,
        };
        let commit = Commit {
            revision: new_rev,
            incarnation: meta.incarnation,
            results: Vec::new(),
            warnings: Vec::new(),
            replayed: false,
        };
        let ont_bytes = serde_json::to_vec(&plan.candidate_ontology)
            .map_err(|e| ApiError::new(ErrorCode::InternalError, e.to_string()))?;
        let ont_digest = Digest::of_bytes(&ont_bytes);

        drop(overlay);
        drop(reader);

        let batch = CommitBatch {
            expected_head_rev: meta.head_rev,
            expected_ontology_rev: meta.ontology_rev,
            commit_ts_ms,
            new_ontology: Some((
                plan.candidate_ontology.version,
                plan.candidate_ontology.clone(),
                ont_digest,
            )),
            put_nodes: Vec::new(),
            delete_nodes: Vec::new(),
            put_edges: Vec::new(),
            delete_edges: Vec::new(),
            delete_indexes_for_nodes,
            put_indexes,
            plugin_state_ops: Vec::new(),
            pin_blobs: Vec::new(),
            entry: entry.clone(),
            idempotency: idem_record.map(|(key_hash, params_hash)| IdempotencyRecord {
                key_hash,
                params_hash,
                commit: commit.clone(),
                expires_at_ms: commit_ts_ms + IDEMPOTENCY_TTL_MS,
            }),
        };

        self.storage.commit(space_id, epoch, batch).await?;
        seq.compiled = Some((plan.candidate_ontology.version, compiled));

        drop(seq);
        self.fire_after_commit_hooks(space_id, &entry).await;
        Ok(commit)
    }

    pub async fn redact_revision(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        rev: Revision,
    ) -> Result<(), ApiError> {
        let reader = self.storage.snapshot(space_id).await?;
        run_authorization_chain(
            &self.authorization_plugins,
            space_id,
            actor,
            AuthorizationAction::HistoryRedact,
            AuthorizationResource::Space,
            reader.as_ref(),
            self.clock.now_ms(),
            false,
        )
        .await?;
        drop(reader);

        let seq_arc = self.sequencer_for(space_id);
        let mut seq = seq_arc.lock().await;
        let epoch = self.ensure_epoch(space_id, &mut seq, self.clock.now_ms()).await?;
        self.storage
            .redact_revision(space_id, epoch, rev)
            .await
            .map_err(Into::into)
    }

    async fn ensure_epoch(
        &self,
        space_id: &SpaceId,
        seq: &mut SpaceSequencer,
        now_ms: i64,
    ) -> Result<Epoch, ApiError> {
        if let Some(ep) = seq.epoch {
            return Ok(ep);
        }
        let ep = self
            .storage
            .acquire_writer_epoch(
                space_id,
                &self.config.holder_id,
                now_ms,
                self.config.writer_lease_ttl_ms,
            )
            .await?;
        seq.epoch = Some(ep);
        Ok(ep)
    }

    async fn load_compiled(
        &self,
        space_id: &SpaceId,
        seq: &mut SpaceSequencer,
        reader: &dyn StorageReader,
        ontology_rev: u64,
    ) -> Result<Arc<CompiledOntology>, ApiError> {
        if let Some((ver, ref c)) = seq.compiled
            && ver == ontology_rev
        {
            return Ok(c.clone());
        }
        let doc = reader
            .get_ontology(ontology_rev)
            .await?
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::InternalError,
                    format!("ontology version {ontology_rev} missing for space '{space_id}'"),
                )
            })?;
        let compiled = Arc::new(CompiledOntology::compile(space_id, &doc, &self.graph_plugins)?);
        seq.compiled = Some((ontology_rev, compiled.clone()));
        Ok(compiled)
    }

    async fn precheck_external_authorization(
        &self,
        actor: &ActorContext,
        space_id: &SpaceId,
        changeset: &ChangeSet,
    ) -> Result<(), ApiError> {
        let has_external = self
            .authorization_plugins
            .iter()
            .any(|p| !p.is_in_process_safe());
        if !has_external {
            return Ok(());
        }
        let reader = self.storage.snapshot(space_id).await?;
        let now_ms = self.clock.now_ms();
        for op in &changeset.ops {
            let action = match op {
                Op::CreateNode { .. } => AuthorizationAction::CreateNode,
                Op::PatchNode { fields, .. } => AuthorizationAction::PatchNode {
                    changed_fields: fields.keys().map(|k| CompactString::from(k.as_str())).collect(),
                },
                Op::DeleteNode { .. } => AuthorizationAction::DeleteNode,
                Op::LinkEdge { .. } => AuthorizationAction::LinkEdge,
                Op::PatchEdge { .. } => AuthorizationAction::PatchEdge,
                Op::UnlinkEdge { .. } => AuthorizationAction::UnlinkEdge,
            };
            run_authorization_chain(
                &self.authorization_plugins,
                space_id,
                actor,
                action,
                AuthorizationResource::Space,
                reader.as_ref(),
                now_ms,
                false,
            )
            .await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_inside_sequencer(
        &self,
        space_id: &SpaceId,
        seq: &mut SpaceSequencer,
        epoch: Epoch,
        actor: &ActorContext,
        changeset: ChangeSet,
        mut plugin_state_ops: Vec<PluginStateOp>,
        mut pin_blobs: Vec<Digest>,
        intents: Vec<PluginIntent>,
        idempotency_key: Option<IdempotencyKey>,
        params_hash_override: Option<Digest>,
        method_tag: &str,
        dry_run: bool,
        bypass_authorization: bool,
    ) -> Result<Commit, ApiError> {
        if changeset.ops.is_empty() && plugin_state_ops.is_empty() {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "ChangeSet must contain at least one operation",
            ));
        }
        if changeset.ops.len() > MAX_CHANGESET_OPS {
            return Err(ApiError::new(
                ErrorCode::PayloadTooLarge,
                format!("ChangeSet exceeds maximum of {MAX_CHANGESET_OPS} ops"),
            ));
        }

        let reader = self.storage.snapshot(space_id).await?;
        let meta = reader.space_meta().await?;
        let now_ms = self.clock.now_ms();
        let commit_ts_ms = now_ms.max(meta.last_commit_ts_ms);
        let next_rev = meta.head_rev.next();

        // G4: Idempotency check
        let idem_record = if let Some(ref key) = idempotency_key {
            let key_hash = hash_idempotency_key(&actor.id, method_tag, key);
            let params_hash = match params_hash_override {
                Some(h) => h,
                None => {
                    let params_bytes = serde_json::to_vec(&changeset)
                        .map_err(|e| ApiError::new(ErrorCode::InternalError, e.to_string()))?;
                    Digest::of_bytes(&params_bytes)
                }
            };
            if let Some(existing) = reader.get_idempotency(key_hash, now_ms).await? {
                if existing.params_hash != params_hash {
                    return Err(ApiError::new(
                        ErrorCode::IdempotencyKeyReused,
                        "idempotency_key already used with different request payload",
                    ));
                }
                let mut replayed = existing.commit;
                replayed.replayed = true;
                return Ok(replayed);
            }
            Some((key_hash, params_hash))
        } else {
            None
        };

        let compiled = self
            .load_compiled(space_id, seq, reader.as_ref(), meta.ontology_rev)
            .await?;

        let mut overlay = OverlayReader::new(reader.as_ref());

        // Check preconditions before staging ops.
        for pre in &changeset.expect {
            check_precondition(pre, &meta, reader.as_ref()).await?;
        }

        let mut temp_map: HashMap<CompactString, NodeId> = HashMap::new();
        let mut created_in_tx: BTreeSet<NodeId> = BTreeSet::new();
        let mut linked_in_tx: BTreeSet<(NodeId, EdgeKindKey, Endpoint)> = BTreeSet::new();
        let mut before_nodes: BTreeMap<NodeId, Node> = BTreeMap::new();
        let mut direct_touched_fields: BTreeMap<NodeId, BTreeSet<CompactString>> = BTreeMap::new();
        let mut before_edges: BTreeMap<(NodeId, EdgeKindKey, Endpoint), Edge> = BTreeMap::new();
        let mut op_results: Vec<OpResult> = Vec::with_capacity(changeset.ops.len());
        let mut total_effective_ops = changeset.ops.len();

        // Stage all primitive ChangeSet ops into OverlayReader.
        for op in &changeset.ops {
            match op {
                Op::CreateNode {
                    temp_key,
                    node_type,
                    fields,
                } => {
                    let ctype = compiled.node_types.get(node_type).ok_or_else(|| {
                        ApiError::new(
                            ErrorCode::OntologyViolation,
                            format!("unknown node_type '{node_type}'"),
                        )
                    })?;

                    check_owned_fields_direct_write(ctype, fields)?;

                    let mut allocated_id = None;
                    for plugin in &self.graph_plugins {
                        let pid = plugin.manifest().plugin_id;
                        let mut alloc_ctx = NodeIdAllocationCtx {
                            space_id,
                            actor,
                            now_ms: commit_ts_ms,
                            ontology: &compiled.doc,
                            reader: &overlay,
                            plugin_id: pid,
                            node_type,
                            fields,
                            plugin_state_ops: &mut plugin_state_ops,
                        };
                        if let Some(candidate) = plugin.allocate_node_id(&mut alloc_ctx).await? {
                            if overlay.get_node(candidate).await?.is_some() {
                                return Err(ApiError::new(
                                    ErrorCode::AlreadyExists,
                                    format!("allocated node_id '{candidate}' already exists"),
                                ));
                            }
                            allocated_id = Some(candidate);
                            break;
                        }
                    }
                    let id = allocated_id.unwrap_or_else(NodeId::new);
                    if let Some(tk) = temp_key {
                        if !tk.starts_with('$') {
                            return Err(ApiError::new(
                                ErrorCode::InvalidRequest,
                                format!("temp_key '{tk}' must start with '$'"),
                            ));
                        }
                        if temp_map.insert(tk.clone(), id).is_some() {
                            return Err(ApiError::new(
                                ErrorCode::InvalidRequest,
                                format!("duplicate temp_key '{tk}' in ChangeSet"),
                            ));
                        }
                    }

                    let node = Node {
                        id,
                        space_id: space_id.clone(),
                        node_type: node_type.clone(),
                        fields: fields.clone(),
                        rev: next_rev,
                        created_at_ms: commit_ts_ms,
                        updated_at_ms: commit_ts_ms,
                        created_by: actor.id.clone(),
                    };
                    created_in_tx.insert(id);
                    direct_touched_fields
                        .entry(id)
                        .or_default()
                        .extend(fields.keys().map(|k| CompactString::from(k.as_str())));
                    overlay.stage_put_node(node);
                    op_results.push(OpResult {
                        node_id: Some(id),
                        temp_key: temp_key.clone(),
                        rev: next_rev,
                        node: None, // filled after Phase 1 mutations
                    });
                }
                Op::PatchNode { target, fields } => {
                    let id = resolve_node_ref(target, &temp_map)?;
                    let mut current = overlay.get_node(id).await?.ok_or_else(|| {
                        ApiError::new(ErrorCode::NotFound, format!("node {id} not found"))
                    })?;
                    if !created_in_tx.contains(&id) {
                        before_nodes
                            .entry(id)
                            .or_insert_with(|| current.clone());
                    }

                    let ctype = compiled.node_types.get(&current.node_type).ok_or_else(|| {
                        ApiError::new(
                            ErrorCode::OntologyViolation,
                            format!("unknown node_type '{}'", current.node_type),
                        )
                    })?;

                    check_owned_fields_direct_write(ctype, fields)?;

                    // Top-level key replacement; JSON null removes the key.
                    for (k, v) in fields {
                        direct_touched_fields
                            .entry(id)
                            .or_default()
                            .insert(CompactString::from(k.as_str()));
                        if v.is_null() {
                            current.fields.remove(k);
                        } else {
                            current.fields.insert(k.clone(), v.clone());
                        }
                    }
                    current.rev = next_rev;
                    current.updated_at_ms = commit_ts_ms;
                    overlay.stage_put_node(current);
                    op_results.push(OpResult {
                        node_id: Some(id),
                        temp_key: None,
                        rev: next_rev,
                        node: None,
                    });
                }
                Op::DeleteNode { target } => {
                    let root_id = resolve_node_ref(target, &temp_map)?;
                    stage_delete_with_cascade(
                        root_id,
                        &compiled,
                        &mut overlay,
                        &created_in_tx,
                        &linked_in_tx,
                        &mut before_nodes,
                        &mut before_edges,
                        &mut total_effective_ops,
                    )
                    .await?;
                    op_results.push(OpResult {
                        node_id: Some(root_id),
                        temp_key: None,
                        rev: next_rev,
                        node: None,
                    });
                }
                Op::LinkEdge {
                    from,
                    kind,
                    to,
                    props,
                } => {
                    let from_id = resolve_node_ref(from, &temp_map)?;
                    let to_ep = resolve_endpoint_input(to, &temp_map)?;
                    if overlay.get_edge(from_id, kind, &to_ep).await?.is_some() {
                        return Err(ApiError::new(
                            ErrorCode::EdgeAlreadyExists,
                            format!("edge ({from_id}, {kind}, {to_ep:?}) already exists"),
                        )
                        .with_hint("Use PatchEdge to update properties on an existing edge."));
                    }
                    let key = (from_id, kind.clone(), to_ep.clone());
                    if !before_edges.contains_key(&key) {
                        linked_in_tx.insert(key);
                    }
                    let edge = Edge {
                        space_id: space_id.clone(),
                        from: from_id,
                        kind: kind.clone(),
                        to: to_ep,
                        props: props.clone(),
                        rev: next_rev,
                        created_at_ms: commit_ts_ms,
                    };
                    overlay.stage_put_edge(edge);
                    op_results.push(OpResult {
                        node_id: Some(from_id),
                        temp_key: None,
                        rev: next_rev,
                        node: None,
                    });
                }
                Op::PatchEdge {
                    from,
                    kind,
                    to,
                    props,
                } => {
                    let from_id = resolve_node_ref(from, &temp_map)?;
                    let to_ep = resolve_endpoint_input(to, &temp_map)?;
                    let mut edge = overlay
                        .get_edge(from_id, kind, &to_ep)
                        .await?
                        .ok_or_else(|| {
                            ApiError::new(
                                ErrorCode::NotFound,
                                format!("edge ({from_id}, {kind}, {to_ep:?}) not found"),
                            )
                        })?;
                    let key = (from_id, kind.clone(), to_ep.clone());
                    if !linked_in_tx.contains(&key) {
                        before_edges.entry(key).or_insert_with(|| edge.clone());
                    }
                    for (k, v) in props {
                        if v.is_null() {
                            edge.props.remove(k);
                        } else {
                            edge.props.insert(k.clone(), v.clone());
                        }
                    }
                    edge.rev = next_rev;
                    overlay.stage_put_edge(edge);
                    op_results.push(OpResult {
                        node_id: Some(from_id),
                        temp_key: None,
                        rev: next_rev,
                        node: None,
                    });
                }
                Op::UnlinkEdge { from, kind, to } => {
                    let from_id = resolve_node_ref(from, &temp_map)?;
                    let to_ep = resolve_endpoint_input(to, &temp_map)?;
                    let existing = overlay
                        .get_edge(from_id, kind, &to_ep)
                        .await?
                        .ok_or_else(|| {
                            ApiError::new(
                                ErrorCode::NotFound,
                                format!("edge ({from_id}, {kind}, {to_ep:?}) not found"),
                            )
                        })?;
                    let key = (from_id, kind.clone(), to_ep.clone());
                    if !linked_in_tx.contains(&key) {
                        before_edges.entry(key).or_insert(existing);
                    }
                    overlay.stage_delete_edge(from_id, kind.clone(), to_ep);
                    op_results.push(OpResult {
                        node_id: Some(from_id),
                        temp_key: None,
                        rev: next_rev,
                        node: None,
                    });
                }
            }
        }

        // Phase 1: Deterministic `before_commit_mutate` in declared GraphPlugin order.
        for plugin in &self.graph_plugins {
            let pid = plugin.manifest().plugin_id;
            let mut owned_by_node: BTreeMap<NodeId, Vec<CompactString>> = BTreeMap::new();
            for (nid, node) in &overlay.put_nodes {
                if let Some(ctype) = compiled.node_types.get(&node.node_type) {
                    let fields: Vec<CompactString> = ctype
                        .owned_fields
                        .iter()
                        .filter(|(_, spec)| spec.owner_plugin.as_ref() == Some(&pid))
                        .map(|(k, _)| k.clone())
                        .collect();
                    if !fields.is_empty() {
                        owned_by_node.insert(*nid, fields);
                    }
                }
            }
            let plugin_intents: Vec<PluginIntent> = intents
                .iter()
                .filter(|i| i.plugin_id == pid)
                .cloned()
                .collect();

            let mut staged_nodes = std::mem::take(&mut overlay.put_nodes);
            let mut ctx = MutationPhaseCtx {
                space_id,
                actor,
                now_ms: commit_ts_ms,
                ontology: &compiled.doc,
                reader: reader.as_ref(),
                plugin_id: pid,
                owned_fields_by_node: owned_by_node,
                nodes: &mut staged_nodes,
                before_nodes: &before_nodes,
                intents: &plugin_intents,
                plugin_state_ops: &mut plugin_state_ops,
                pin_blobs: &mut pin_blobs,
            };
            let res = plugin.before_commit_mutate(&mut ctx).await;
            overlay.put_nodes = staged_nodes;
            res?;
        }

        // Apply staged plugin_state_ops into overlay so Phase 2 validators see them.
        for op in &plugin_state_ops {
            match op {
                PluginStateOp::Set {
                    plugin_id,
                    key,
                    value,
                    expires_at_ms,
                } => {
                    overlay
                        .delete_plugin_state
                        .remove(&(plugin_id.clone(), key.clone()));
                    overlay.put_plugin_state.insert(
                        (plugin_id.clone(), key.clone()),
                        (value.clone(), *expires_at_ms),
                    );
                }
                PluginStateOp::Delete { plugin_id, key } => {
                    overlay
                        .put_plugin_state
                        .remove(&(plugin_id.clone(), key.clone()));
                    overlay
                        .delete_plugin_state
                        .insert((plugin_id.clone(), key.clone()));
                }
            }
        }

        // Step 2: Schema, size ceiling, structural edge invariants, and order-preserving index extraction.
        let mut put_indexes: Vec<IndexEntry> = Vec::new();
        let mut delete_indexes_for_nodes: Vec<NodeId> = Vec::new();

        for node in overlay.put_nodes.values() {
            let encoded_len = serde_json::to_vec(&node.fields)
                .map_err(|e| ApiError::new(ErrorCode::InternalError, e.to_string()))?
                .len();
            if encoded_len > MAX_NODE_BYTES {
                return Err(ApiError::new(
                    ErrorCode::PayloadTooLarge,
                    format!("node {} exceeds {MAX_NODE_BYTES} bytes", node.id),
                ));
            }
            validate_node_against_compiled(node, &compiled)?;
            delete_indexes_for_nodes.push(node.id);
            let ctype = &compiled.node_types[&node.node_type];
            for idx in &ctype.indexes {
                if let Some(key_tuple) = extract_index_tuple(node, idx)? {
                    put_indexes.push(IndexEntry {
                        index_name: idx.name.clone(),
                        key_tuple,
                        node_id: node.id,
                        unique: idx.unique,
                    });
                }
            }
        }
        for deleted_id in &overlay.delete_nodes {
            delete_indexes_for_nodes.push(*deleted_id);
        }

        // Pre-commit unique index verification (enforces uniqueness even on `dry_run = true`,
        // while still allowing atomic unique-key swaps across nodes in `delete_indexes_for_nodes`).
        let cleared_index_nodes: BTreeSet<NodeId> =
            delete_indexes_for_nodes.iter().copied().collect();
        let mut staged_unique: BTreeMap<(CompactString, Vec<u8>), NodeId> = BTreeMap::new();
        for idx in &put_indexes {
            if !idx.unique {
                continue;
            }
            let key = (idx.index_name.clone(), idx.key_tuple.clone());
            if let Some(&other) = staged_unique.get(&key)
                && other != idx.node_id
            {
                return Err(ApiError::new(
                    ErrorCode::OntologyViolation,
                    format!("unique index violation on '{}'", idx.index_name),
                ));
            }
            if let Some(existing_owner) = reader
                .get_unique_index(idx.index_name.as_str(), &idx.key_tuple)
                .await?
                && !cleared_index_nodes.contains(&existing_owner)
                && existing_owner != idx.node_id
            {
                return Err(ApiError::new(
                    ErrorCode::OntologyViolation,
                    format!("unique index violation on '{}'", idx.index_name),
                ));
            }
            staged_unique.insert(key, idx.node_id);
        }

        for edge in overlay.put_edges.values() {
            validate_edge_against_compiled(edge, &compiled, &overlay).await?;
            let cedge = &compiled.edge_types[&edge.kind];
            if let Some(max_out) = cedge.def.max_out {
                let count = overlay.list_edges_out(edge.from, Some(&edge.kind)).await?.len();
                if count > max_out as usize {
                    return Err(ApiError::new(
                        ErrorCode::EdgeConstraintViolation,
                        format!(
                            "edge '{}' from {} exceeds max_out={} (actual={})",
                            edge.kind, edge.from, max_out, count
                        ),
                    ));
                }
            }
            if let Some(max_in) = cedge.def.max_in {
                let count = overlay.list_edges_in(&edge.to, Some(&edge.kind)).await?.len();
                if count > max_in as usize {
                    return Err(ApiError::new(
                        ErrorCode::EdgeConstraintViolation,
                        format!(
                            "edge '{}' to {:?} exceeds max_in={} (actual={})",
                            edge.kind, edge.to, max_in, count
                        ),
                    ));
                }
            }
            if cedge.def.acyclic
                && let Endpoint::Local(to_id) = edge.to
            {
                check_acyclic(edge.from, to_id, &edge.kind, &overlay).await?;
            }
        }

        // Build final diffs for Phase 2 validation, Authorization re-check, and Revision log.
        let mut node_diffs: Vec<NodeMutationDiff> = Vec::new();
        let mut rev_node_diffs: Vec<NodeDiff> = Vec::new();

        for (id, node) in &overlay.put_nodes {
            let before = before_nodes.get(id).cloned();
            node_diffs.push(NodeMutationDiff {
                node_id: *id,
                node_type: node.node_type.clone(),
                before: before.clone(),
                after: Some(node.clone()),
            });
            rev_node_diffs.push(NodeDiff {
                node_id: *id,
                before,
                after: Some(node.clone()),
            });
        }
        for id in &overlay.delete_nodes {
            if let Some(before) = before_nodes.get(id).cloned() {
                node_diffs.push(NodeMutationDiff {
                    node_id: *id,
                    node_type: before.node_type.clone(),
                    before: Some(before.clone()),
                    after: None,
                });
                rev_node_diffs.push(NodeDiff {
                    node_id: *id,
                    before: Some(before),
                    after: None,
                });
            }
        }

        let added_edges: Vec<Edge> = overlay.put_edges.values().cloned().collect();
        let mut removed_edges: Vec<Edge> = Vec::new();
        let mut rev_edge_diffs: Vec<EdgeDiff> = Vec::new();
        for (k, edge) in &overlay.put_edges {
            rev_edge_diffs.push(EdgeDiff {
                before: before_edges.get(k).cloned(),
                after: Some(edge.clone()),
            });
        }
        for k in &overlay.delete_edges {
            if let Some(before) = before_edges.get(k).cloned() {
                removed_edges.push(before.clone());
                rev_edge_diffs.push(EdgeDiff {
                    before: Some(before),
                    after: None,
                });
            }
        }

        // Phase 2: Deterministic `before_commit_validate` on final diffs.
        for plugin in &self.graph_plugins {
            let ctx = ValidationPhaseCtx {
                space_id,
                actor,
                now_ms: commit_ts_ms,
                ontology: &compiled.doc,
                reader: &overlay,
                plugin_id: plugin.manifest().plugin_id,
                node_diffs: &node_diffs,
                added_edges: &added_edges,
                removed_edges: &removed_edges,
            };
            plugin.before_commit_validate(&ctx).await?;
        }

        // Step 4: In-Tx Authorization Re-check across all affected & cascaded records.
        if !bypass_authorization {
            for diff in &node_diffs {
                let action = match (&diff.before, &diff.after) {
                    (None, Some(_)) => AuthorizationAction::CreateNode,
                    (Some(b), Some(a)) => {
                        let mut changed: BTreeSet<CompactString> = direct_touched_fields
                            .get(&diff.node_id)
                            .cloned()
                            .unwrap_or_default();
                        for (k, v) in &a.fields {
                            if b.fields.get(k) != Some(v) {
                                changed.insert(CompactString::from(k.as_str()));
                            }
                        }
                        for k in b.fields.keys() {
                            if !a.fields.contains_key(k) {
                                changed.insert(CompactString::from(k.as_str()));
                            }
                        }
                        AuthorizationAction::PatchNode {
                            changed_fields: changed.into_iter().collect(),
                        }
                    }
                    (Some(_), None) => AuthorizationAction::DeleteNode,
                    (None, None) => continue,
                };
                run_authorization_chain(
                    &self.authorization_plugins,
                    space_id,
                    actor,
                    action,
                    AuthorizationResource::NodeMutation {
                        before: diff.before.as_ref(),
                        after: diff.after.as_ref(),
                    },
                    &overlay,
                    commit_ts_ms,
                    true,
                )
                .await?;
            }

            for (k, edge) in &overlay.put_edges {
                let action = if before_edges.contains_key(k) {
                    AuthorizationAction::PatchEdge
                } else {
                    AuthorizationAction::LinkEdge
                };
                run_authorization_chain(
                    &self.authorization_plugins,
                    space_id,
                    actor,
                    action,
                    AuthorizationResource::Edge(edge),
                    &overlay,
                    commit_ts_ms,
                    true,
                )
                .await?;
            }
            for edge in &removed_edges {
                run_authorization_chain(
                    &self.authorization_plugins,
                    space_id,
                    actor,
                    AuthorizationAction::UnlinkEdge,
                    AuthorizationResource::Edge(edge),
                    &overlay,
                    commit_ts_ms,
                    true,
                )
                .await?;
            }
        }

        // Populate final node payloads on OpResult.
        for res in &mut op_results {
            if let Some(nid) = res.node_id {
                res.node = overlay.put_nodes.get(&nid).cloned();
            }
        }

        let commit = Commit {
            revision: next_rev,
            incarnation: meta.incarnation,
            results: op_results,
            warnings: Vec::new(),
            replayed: false,
        };

        if dry_run {
            return Ok(commit);
        }

        let entry = CommittedEntry {
            rev: next_rev,
            actor_id: actor.id.clone(),
            timestamp_ms: commit_ts_ms,
            ontology_rev: meta.ontology_rev,
            node_diffs: rev_node_diffs,
            edge_diffs: rev_edge_diffs,
            redacted: false,
        };

        let put_nodes: Vec<Node> = overlay.put_nodes.into_values().collect();
        let delete_nodes: Vec<NodeId> = overlay.delete_nodes.into_iter().collect();
        let put_edges: Vec<Edge> = overlay.put_edges.into_values().collect();
        let delete_edges: Vec<(NodeId, EdgeKindKey, Endpoint)> =
            overlay.delete_edges.into_iter().collect();
        drop(reader);

        let batch = CommitBatch {
            expected_head_rev: meta.head_rev,
            expected_ontology_rev: meta.ontology_rev,
            commit_ts_ms,
            new_ontology: None,
            put_nodes,
            delete_nodes,
            put_edges,
            delete_edges,
            delete_indexes_for_nodes,
            put_indexes,
            plugin_state_ops,
            pin_blobs,
            entry: entry.clone(),
            idempotency: idem_record.map(|(key_hash, params_hash)| IdempotencyRecord {
                key_hash,
                params_hash,
                commit: commit.clone(),
                expires_at_ms: commit_ts_ms + IDEMPOTENCY_TTL_MS,
            }),
        };

        let committed_rev = self.storage.commit(space_id, epoch, batch).await?;
        debug_assert_eq!(committed_rev, next_rev);

        self.fire_after_commit_hooks(space_id, &entry).await;
        Ok(commit)
    }

    async fn fire_after_commit_hooks(&self, space_id: &SpaceId, entry: &CommittedEntry) {
        for hook in &self.hook_plugins {
            let _ = hook.on_after_commit(space_id, entry).await;
        }
    }
}

fn check_owned_fields_direct_write(
    ctype: &crate::compiler::CompiledNodeType,
    fields: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), ApiError> {
    for k in fields.keys() {
        if let Some(spec) = ctype.owned_fields.get(k.as_str())
            && !spec.allow_direct_write
        {
            return Err(ApiError::new(
                ErrorCode::OwnedFieldProtected,
                format!(
                    "field '{k}' on node_type '{}' is owned by trait '{}' and cannot be written directly via ApplyTx",
                    ctype.key, spec.trait_key
                ),
            )
            .with_hint("Use the owning GraphPlugin's command instead of mutating this field directly."));
        }
    }
    Ok(())
}

fn resolve_node_ref(
    node_ref: &NodeRef,
    temp_map: &HashMap<CompactString, NodeId>,
) -> Result<NodeId, ApiError> {
    match node_ref {
        NodeRef::Id(id) => Ok(*id),
        NodeRef::TempKey(k) => temp_map.get(k).copied().ok_or_else(|| {
            ApiError::new(
                ErrorCode::InvalidRequest,
                format!("unknown temp_key '{k}' in ChangeSet"),
            )
        }),
    }
}

fn resolve_endpoint_input(
    input: &EndpointInput,
    temp_map: &HashMap<CompactString, NodeId>,
) -> Result<Endpoint, ApiError> {
    match input {
        EndpointInput::Local(nr) => Ok(Endpoint::Local(resolve_node_ref(nr, temp_map)?)),
        EndpointInput::External(s) => Ok(Endpoint::External(s.clone())),
    }
}

async fn check_precondition(
    pre: &Precondition,
    meta: &SpaceMeta,
    reader: &dyn StorageReader,
) -> Result<(), ApiError> {
    if let Some(expected_ont) = pre.ontology_rev
        && meta.ontology_rev != expected_ont
    {
        return Err(ApiError::new(
            ErrorCode::PreconditionFailed,
            format!(
                "ontology_rev precondition failed: expected {}, actual {}",
                expected_ont, meta.ontology_rev
            ),
        ));
    }
    match &pre.target {
        Some(NodeRef::TempKey(k)) => {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("precondition target cannot be a temp_key ('{k}')"),
            ));
        }
        Some(NodeRef::Id(id)) => {
            let node = reader.get_node(*id).await?.ok_or_else(|| {
                ApiError::new(
                    ErrorCode::PreconditionFailed,
                    format!("precondition target node {id} not found"),
                )
            })?;
            if let Some(expected_rev) = pre.rev
                && node.rev != expected_rev
            {
                return Err(ApiError::new(
                    ErrorCode::PreconditionFailed,
                    format!(
                        "node {id} rev precondition failed: expected {}, actual {}",
                        expected_rev, node.rev
                    ),
                ));
            }
            if let (Some(field), Some(expected_hash)) = (&pre.field, &pre.value_hash) {
                let val = node.fields.get(field.as_str()).unwrap_or(&serde_json::Value::Null);
                let bytes = serde_json::to_vec(val)
                    .map_err(|e| ApiError::new(ErrorCode::InternalError, e.to_string()))?;
                let actual_hash = Digest::of_bytes(&bytes);
                if &actual_hash != expected_hash {
                    return Err(ApiError::new(
                        ErrorCode::PreconditionFailed,
                        format!("field '{field}' value_hash precondition failed on node {id}"),
                    ));
                }
            }
        }
        None => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn stage_delete_with_cascade(
    root_id: NodeId,
    compiled: &CompiledOntology,
    overlay: &mut OverlayReader<'_>,
    created_in_tx: &BTreeSet<NodeId>,
    linked_in_tx: &BTreeSet<(NodeId, EdgeKindKey, Endpoint)>,
    before_nodes: &mut BTreeMap<NodeId, Node>,
    before_edges: &mut BTreeMap<(NodeId, EdgeKindKey, Endpoint), Edge>,
    total_ops: &mut usize,
) -> Result<(), ApiError> {
    let mut queue: VecDeque<(NodeId, usize)> = VecDeque::new();
    queue.push_back((root_id, 0));

    while let Some((node_id, depth)) = queue.pop_front() {
        if depth > MAX_CASCADE_DEPTH {
            return Err(ApiError::new(
                ErrorCode::ClosureTooLarge,
                format!("delete cascade exceeded max depth of {MAX_CASCADE_DEPTH}"),
            ));
        }
        if overlay.delete_nodes.contains(&node_id) {
            continue;
        }
        let node = match overlay.get_node(node_id).await? {
            Some(n) => n,
            None if depth == 0 => {
                return Err(ApiError::new(
                    ErrorCode::NotFound,
                    format!("node {node_id} not found"),
                ));
            }
            None => continue,
        };
        if !created_in_tx.contains(&node_id) {
            before_nodes.entry(node_id).or_insert(node);
        }
        overlay.stage_delete_node(node_id);

        if depth > 0 {
            *total_ops += 1;
            if *total_ops > MAX_CHANGESET_OPS {
                return Err(ApiError::new(
                    ErrorCode::PayloadTooLarge,
                    format!("cascaded delete exceeded {MAX_CHANGESET_OPS} ops"),
                ));
            }
        }

        // Outgoing edges from `node_id` -> obey `on_delete_from`.
        let out_edges = overlay.list_edges_out(node_id, None).await?;
        for edge in out_edges {
            let policy = compiled
                .edge_types
                .get(&edge.kind)
                .map(|c| c.def.on_delete_from)
                .unwrap_or(OnDeletePolicy::Detach);
            let ekey = (edge.from, edge.kind.clone(), edge.to.clone());
            match policy {
                OnDeletePolicy::Restrict => {
                    return Err(ApiError::new(
                        ErrorCode::EdgeConstraintViolation,
                        format!(
                            "cannot delete node {node_id}: outgoing edge '{}' has on_delete_from=restrict",
                            edge.kind
                        ),
                    ));
                }
                OnDeletePolicy::Detach => {
                    if !linked_in_tx.contains(&ekey) {
                        before_edges.entry(ekey).or_insert_with(|| edge.clone());
                    }
                    overlay.stage_delete_edge(edge.from, edge.kind, edge.to);
                }
                OnDeletePolicy::Cascade => {
                    if !linked_in_tx.contains(&ekey) {
                        before_edges.entry(ekey).or_insert_with(|| edge.clone());
                    }
                    let target = edge.to.clone();
                    overlay.stage_delete_edge(edge.from, edge.kind, edge.to);
                    if let Endpoint::Local(tid) = target
                        && !overlay.delete_nodes.contains(&tid)
                    {
                        queue.push_back((tid, depth + 1));
                    }
                }
            }
        }

        // Incoming edges to `Endpoint::Local(node_id)` -> obey `on_delete_to`.
        let in_edges = overlay.list_edges_in(&Endpoint::Local(node_id), None).await?;
        for edge in in_edges {
            let policy = compiled
                .edge_types
                .get(&edge.kind)
                .map(|c| c.def.on_delete_to)
                .unwrap_or(OnDeletePolicy::Detach);
            let ekey = (edge.from, edge.kind.clone(), edge.to.clone());
            match policy {
                OnDeletePolicy::Restrict => {
                    return Err(ApiError::new(
                        ErrorCode::EdgeConstraintViolation,
                        format!(
                            "cannot delete node {node_id}: incoming edge '{}' has on_delete_to=restrict",
                            edge.kind
                        ),
                    ));
                }
                OnDeletePolicy::Detach => {
                    if !linked_in_tx.contains(&ekey) {
                        before_edges.entry(ekey).or_insert_with(|| edge.clone());
                    }
                    overlay.stage_delete_edge(edge.from, edge.kind, edge.to);
                }
                OnDeletePolicy::Cascade => {
                    if !linked_in_tx.contains(&ekey) {
                        before_edges.entry(ekey).or_insert_with(|| edge.clone());
                    }
                    let src = edge.from;
                    overlay.stage_delete_edge(edge.from, edge.kind, edge.to);
                    if !overlay.delete_nodes.contains(&src) {
                        queue.push_back((src, depth + 1));
                    }
                }
            }
        }
    }

    Ok(())
}

fn validate_node_against_compiled(
    node: &Node,
    compiled: &CompiledOntology,
) -> Result<(), ApiError> {
    let ctype = compiled.node_types.get(&node.node_type).ok_or_else(|| {
        ApiError::new(
            ErrorCode::OntologyViolation,
            format!("unknown node_type '{}'", node.node_type),
        )
    })?;
    let val = serde_json::Value::Object(node.fields.clone());
    if let Err(err) = ctype.fields_validator.validate(&val) {
        return Err(ApiError::new(
            ErrorCode::OntologyViolation,
            format!(
                "node {} ('{}') failed fields_schema validation: {err}",
                node.id, node.node_type
            ),
        ));
    }
    Ok(())
}

async fn validate_edge_against_compiled(
    edge: &Edge,
    compiled: &CompiledOntology,
    reader: &dyn StorageReader,
) -> Result<(), ApiError> {
    let cedge = compiled.edge_types.get(&edge.kind).ok_or_else(|| {
        ApiError::new(
            ErrorCode::OntologyViolation,
            format!("unknown edge kind '{}'", edge.kind),
        )
    })?;

    let from_node = reader.get_node(edge.from).await?.ok_or_else(|| {
        ApiError::new(
            ErrorCode::EdgeConstraintViolation,
            format!("edge source node {} does not exist", edge.from),
        )
    })?;
    if !compiled.node_matches_from(cedge, &from_node.node_type) {
        return Err(ApiError::new(
            ErrorCode::EdgeConstraintViolation,
            format!(
                "edge '{}' does not allow source node_type '{}'",
                edge.kind, from_node.node_type
            ),
        ));
    }

    match &edge.to {
        Endpoint::Local(to_id) => {
            let to_node = reader.get_node(*to_id).await?.ok_or_else(|| {
                ApiError::new(
                    ErrorCode::EdgeConstraintViolation,
                    format!("edge target node {to_id} does not exist"),
                )
            })?;
            if !compiled.node_matches_to(cedge, &to_node.node_type) {
                return Err(ApiError::new(
                    ErrorCode::EdgeConstraintViolation,
                    format!(
                        "edge '{}' does not allow target node_type '{}'",
                        edge.kind, to_node.node_type
                    ),
                ));
            }
        }
        Endpoint::External(ext) => {
            if !cedge.def.allow_external {
                return Err(ApiError::new(
                    ErrorCode::EdgeConstraintViolation,
                    format!("edge '{}' does not allow External endpoints", edge.kind),
                ));
            }
            if let Some(ref re) = cedge.external_regex
                && !re.is_match(ext.as_str())
            {
                return Err(ApiError::new(
                    ErrorCode::EdgeConstraintViolation,
                    format!(
                        "external endpoint '{}' does not match external_pattern on edge '{}'",
                        ext, edge.kind
                    ),
                ));
            }
        }
    }

    let props_val = serde_json::Value::Object(edge.props.clone());
    if let Err(err) = cedge.props_validator.validate(&props_val) {
        return Err(ApiError::new(
            ErrorCode::OntologyViolation,
            format!("edge '{}' failed props_schema validation: {err}", edge.kind),
        ));
    }

    Ok(())
}

async fn check_acyclic(
    from: NodeId,
    to: NodeId,
    kind: &EdgeKindKey,
    reader: &dyn StorageReader,
) -> Result<(), ApiError> {
    if from == to {
        return Err(ApiError::new(
            ErrorCode::CycleDetected,
            format!("self-loop detected on acyclic edge '{kind}' for node {from}"),
        ));
    }
    let mut visited: BTreeSet<NodeId> = BTreeSet::new();
    let mut queue: VecDeque<NodeId> = VecDeque::new();
    visited.insert(to);
    queue.push_back(to);

    while let Some(curr) = queue.pop_front() {
        for edge in reader.list_edges_out(curr, Some(kind)).await? {
            if let Endpoint::Local(next) = edge.to {
                if next == from {
                    return Err(ApiError::new(
                        ErrorCode::CycleDetected,
                        format!("cycle detected adding acyclic edge ({from}, '{kind}', {to})"),
                    ));
                }
                if visited.insert(next) {
                    if visited.len() > MAX_ACYCLIC_VISIT {
                        return Err(ApiError::new(
                            ErrorCode::ClosureTooLarge,
                            format!(
                                "acyclic check for edge '{kind}' exceeded {MAX_ACYCLIC_VISIT} visited nodes"
                            ),
                        ));
                    }
                    queue.push_back(next);
                }
            }
        }
    }
    Ok(())
}

fn hash_idempotency_key(actor: &ActorId, method: &str, key: &IdempotencyKey) -> Digest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(actor.as_str().as_bytes());
    hasher.update(&[0]);
    hasher.update(method.as_bytes());
    hasher.update(&[0]);
    hasher.update(key.as_str().as_bytes());
    Digest(*hasher.finalize().as_bytes())
}

fn compute_plan_digest(candidate: &OntologyDocument, base_rev: u64) -> Result<Digest, ApiError> {
    let bytes = serde_json::to_vec(candidate)
        .map_err(|e| ApiError::new(ErrorCode::InternalError, e.to_string()))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&base_rev.to_le_bytes());
    hasher.update(&bytes);
    Ok(Digest(*hasher.finalize().as_bytes()))
}

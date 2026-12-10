use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use plug_kernel::{AllowAllAuthorization, Kernel, KernelConfig, QueryRequest};
use plug_model::{
    ApiError, ChangeSet, CommittedEntry, Digest, EdgeKindKey, EdgeTypeDef, Endpoint, EndpointInput,
    Epoch, ErrorCode, IdempotencyKey, IndexDef, NodeId, NodeRef, NodeTypeDef, OnDeletePolicy,
    OntologyDocument, Op, PluginId, Revision, SpaceId, TraitDef, TraitKey, TraitUse, TypeKey,
};
use plug_plugin_api::{
    ActorContext, GraphPlugin, GraphPluginManifest, HookPlugin, MutationPhaseCtx, PluginCommand,
    PluginCommandPlan, PluginIntent, SimClock, StorageDriver,
};
use plug_store_sqlite::SqliteStorageDriver;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::Connection;

struct CountingHook {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl HookPlugin for CountingHook {
    fn id(&self) -> &str {
        "counting-hook"
    }

    async fn on_after_commit(
        &self,
        _space_id: &SpaceId,
        _entry: &CommittedEntry,
    ) -> Result<(), ApiError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct FailoverTestPlugin;

#[async_trait]
impl GraphPlugin for FailoverTestPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: PluginId::from("test.failover"),
            traits: vec![TraitDef {
                key: TraitKey::from("test.tracked"),
                owner_plugin: Some(PluginId::from("test.failover")),
                config_schema: serde_json::json!({ "type": "object" }),
                fields_schema: serde_json::json!({
                    "type": "object",
                    "properties": { "tag": { "type": "string" } }
                }),
                owned_fields: vec!["tag".into()],
                allow_direct_write: false,
                indexes: vec![],
            }],
            default_node_types: BTreeMap::new(),
            default_edge_types: BTreeMap::new(),
            commands: vec![],
        }
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        let new_nodes: Vec<NodeId> = ctx
            .nodes
            .keys()
            .filter(|id| !ctx.before_nodes.contains_key(id))
            .copied()
            .collect();
        for id in new_nodes {
            if ctx.owned_fields_by_node.contains_key(&id) {
                ctx.set_owned_field(id, "tag", serde_json::json!("init"))?;
            }
        }
        for intent in ctx.intents {
            if intent.kind.as_str() == "retag"
                && let Some(target) = intent.target
            {
                let tag = intent.payload["tag"].as_str().unwrap_or("tagged");
                ctx.set_owned_field(target, "tag", serde_json::json!(tag))?;
                ctx.set_plugin_state(
                    format!("tag:{target}").into_bytes(),
                    tag.as_bytes().to_vec(),
                    None,
                );
                if let Some(hex) = intent.payload.get("pin_blob").and_then(|v| v.as_str()) {
                    ctx.pin_blob(Digest::from_hex(hex)?);
                }
            }
        }
        Ok(())
    }

    async fn handle_command(
        &self,
        _space_id: &SpaceId,
        _actor: &ActorContext,
        cmd: &PluginCommand,
        _reader: &dyn plug_plugin_api::StorageReader,
        _now_ms: i64,
    ) -> Result<PluginCommandPlan, ApiError> {
        let target: NodeId = cmd.params["node_id"].as_str().unwrap().parse()?;
        Ok(PluginCommandPlan {
            changeset: ChangeSet {
                ops: vec![Op::PatchNode {
                    target: NodeRef::Id(target),
                    fields: serde_json::Map::new(),
                }],
                expect: vec![],
            },
            plugin_state_ops: vec![],
            pin_blobs: vec![],
            intents: vec![PluginIntent {
                plugin_id: PluginId::from("test.failover"),
                kind: "retag".into(),
                target: Some(target),
                payload: cmd.params.clone(),
            }],
        })
    }
}

fn failover_ontology() -> OntologyDocument {
    let mut doc = OntologyDocument::empty();
    doc.node_types.insert(
        TypeKey::from("record"),
        NodeTypeDef {
            display_name: "Record".into(),
            compose: vec![TraitUse {
                trait_key: TraitKey::from("test.tracked"),
                config: serde_json::json!({}),
            }],
            fields_schema: serde_json::json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "minLength": 1 },
                    "seq": { "type": "integer" },
                    "slug": { "type": "string" },
                    "tag": { "type": "string" }
                }
            }),
            indexes: vec![
                IndexDef {
                    name: "by_seq".into(),
                    keys: vec!["fields.seq".into(), "$created_at_ms".into()],
                    unique: false,
                    sparse: true,
                },
                IndexDef {
                    name: "by_slug".into(),
                    keys: vec!["fields.slug".into()],
                    unique: true,
                    sparse: true,
                },
            ],
        },
    );
    doc.edge_types.insert(
        EdgeKindKey::from("links"),
        EdgeTypeDef {
            from_types: vec![TypeKey::from("record")],
            to_types: vec![TypeKey::from("record")],
            acyclic: true,
            on_delete_from: OnDeletePolicy::Detach,
            on_delete_to: OnDeletePolicy::Detach,
            ..Default::default()
        },
    );
    doc
}

fn make_kernel(
    driver: Arc<SqliteStorageDriver>,
    clock: Arc<SimClock>,
    holder: &str,
    hooks: Vec<Arc<dyn HookPlugin>>,
) -> Kernel {
    Kernel::with_clock_and_config(
        driver,
        clock,
        KernelConfig {
            holder_id: holder.into(),
            ..Default::default()
        },
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![Arc::new(FailoverTestPlugin)],
        hooks,
    )
}

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("plug-{prefix}-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn create_record_cs(name: &str, seq: i64, slug: Option<&str>) -> ChangeSet {
    let mut fields = serde_json::json!({ "name": name, "seq": seq })
        .as_object()
        .unwrap()
        .clone();
    if let Some(s) = slug {
        fields.insert("slug".into(), serde_json::json!(s));
    }
    ChangeSet {
        ops: vec![Op::CreateNode {
            temp_key: Some("$rec".into()),
            node_type: TypeKey::from("record"),
            fields,
        }],
        expect: vec![],
    }
}

// ============================================================================
// 1. TRUE WAL SNAPSHOT ISOLATION (G2) UNDER CONCURRENT WRITES
// ============================================================================

#[tokio::test]
async fn sqlite_wal_snapshot_isolation_sees_consistent_point_in_time_under_concurrent_writes() {
    let dir = temp_dir("wal-snap");
    let db_path = dir.join("plug.db");
    let driver = Arc::new(SqliteStorageDriver::open_path(&db_path).await.unwrap());
    let clock = Arc::new(SimClock::new(10_000));
    let kernel = make_kernel(driver.clone(), clock.clone(), "writer-1", vec![]);
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("wal-snap-iso").unwrap();

    kernel
        .create_space(&actor, space.clone(), failover_ontology(), None)
        .await
        .unwrap();

    let c1 = kernel
        .apply_tx(&actor, &space, create_record_cs("v1", 1, Some("a")), None, false)
        .await
        .unwrap();
    let id1 = c1.results[0].node_id.unwrap();

    // Pin a WAL snapshot at rev 1.
    let snap_rev1 = driver.snapshot(&space).await.unwrap();
    assert_eq!(snap_rev1.space_meta().await.unwrap().head_rev, Revision(1));

    // Advance the DB to rev 2 while snap_rev1 is still open.
    clock.advance_ms(100);
    let c2 = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::PatchNode {
                        target: NodeRef::Id(id1),
                        fields: serde_json::json!({ "name": "v2", "seq": 99 })
                            .as_object()
                            .unwrap()
                            .clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$b".into()),
                        node_type: TypeKey::from("record"),
                        fields: serde_json::json!({ "name": "second", "seq": 2 })
                            .as_object()
                            .unwrap()
                            .clone(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::Id(id1),
                        kind: EdgeKindKey::from("links"),
                        to: EndpointInput::Local(NodeRef::TempKey("$b".into())),
                        props: serde_json::Map::new(),
                    },
                ],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    let id2 = c2.results[1].node_id.unwrap();

    // Pinned snapshot MUST still see rev 1 cleanly with zero torn reads!
    assert_eq!(snap_rev1.space_meta().await.unwrap().head_rev, Revision(1));
    assert_eq!(
        snap_rev1.get_node(id1).await.unwrap().unwrap().fields["name"],
        "v1"
    );
    assert!(snap_rev1.get_node(id2).await.unwrap().is_none());
    assert!(snap_rev1.list_edges_out(id1, None).await.unwrap().is_empty());

    // A new snapshot sees rev 2 completely.
    let snap_rev2 = driver.snapshot(&space).await.unwrap();
    assert_eq!(snap_rev2.space_meta().await.unwrap().head_rev, Revision(2));
    assert_eq!(
        snap_rev2.get_node(id1).await.unwrap().unwrap().fields["name"],
        "v2"
    );
    assert!(snap_rev2.get_node(id2).await.unwrap().is_some());
    assert_eq!(snap_rev2.list_edges_out(id1, None).await.unwrap().len(), 1);

    drop(snap_rev1);
    drop(snap_rev2);
    driver.integrity_check().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// 2. UNCHECKPOINTED WAL + MISSING -SHM + TORN TRAILING WAL FRAME RECOVERY
// ============================================================================

#[tokio::test]
async fn sqlite_wal_recovers_uncheckpointed_wal_without_shm_and_ignores_torn_trailing_frame() {
    let live_dir = temp_dir("wal-crash-live");
    let crash_dir = temp_dir("wal-crash-copy");
    let live_db = live_dir.join("plug.db");

    let driver = Arc::new(SqliteStorageDriver::open_path(&live_db).await.unwrap());
    // Disable autocheckpoint so ALL committed frames remain strictly inside plug.db-wal!
    driver.set_wal_autocheckpoint(0).await.unwrap();

    let clock = Arc::new(SimClock::new(50_000));
    let kernel = make_kernel(driver.clone(), clock.clone(), "live-writer", vec![]);
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("wal-crash-space").unwrap();

    kernel
        .create_space(&actor, space.clone(), failover_ontology(), None)
        .await
        .unwrap();

    // Commit nodes, edges, pinned blob, plugin_state, idempotency key, and rail_apply (ontology v2).
    let blob_bytes = Bytes::from_static(b"durable-wal-blob-payload");
    let blob_digest = kernel.put_blob(&actor, &space, blob_bytes.clone()).await.unwrap();

    let idem_key = IdempotencyKey::parse("crash-idem-0001").unwrap();
    let idem_cs = create_record_cs("first", 10, Some("first-slug"));
    let c1 = kernel
        .apply_tx(&actor, &space, idem_cs.clone(), Some(idem_key.clone()), false)
        .await
        .unwrap();
    let id1 = c1.results[0].node_id.unwrap();

    let c2 = kernel
        .apply_tx(&actor, &space, create_record_cs("second", 20, Some("second-slug")), None, false)
        .await
        .unwrap();
    let id2 = c2.results[0].node_id.unwrap();

    // Link edge + invoke plugin command (writes owned field, plugin_state, and pins blob).
    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::LinkEdge {
                    from: NodeRef::Id(id1),
                    kind: EdgeKindKey::from("links"),
                    to: EndpointInput::Local(NodeRef::Id(id2)),
                    props: serde_json::json!({ "w": 7 }).as_object().unwrap().clone(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();

    kernel
        .invoke_plugin_command(
            &actor,
            &space,
            PluginCommand {
                plugin_id: PluginId::from("test.failover"),
                name: "retag".into(),
                params: serde_json::json!({
                    "node_id": id1.to_string(),
                    "tag": "checkpointed-in-wal",
                    "pin_blob": blob_digest.to_hex()
                }),
            },
            None,
            false,
        )
        .await
        .unwrap();

    // Upgrade ontology via rail_plan + rail_apply -> rev 5, ontology_rev 2.
    let mut ont_v2 = failover_ontology();
    ont_v2
        .node_types
        .get_mut(&TypeKey::from("record"))
        .unwrap()
        .indexes
        .push(IndexDef {
            name: "by_name".into(),
            keys: vec!["fields.name".into()],
            unique: false,
            sparse: true,
        });
    let plan = kernel.rail_plan(&actor, &space, ont_v2).await.unwrap();
    let c5 = kernel.rail_apply(&actor, &space, &plan, None).await.unwrap();
    assert_eq!(c5.revision, Revision(5));

    // Confirm frames are genuinely sitting uncheckpointed in `plug.db-wal`.
    let wal_path = PathBuf::from(format!("{}-wal", live_db.display()));
    let wal_meta = std::fs::metadata(&wal_path).expect("plug.db-wal must exist");
    assert!(wal_meta.len() > 0, "WAL file must be non-empty before crash copy");

    // Simulate abrupt power-cut snapshot BEFORE closing or checkpointing `driver`:
    // Copy ONLY `plug.db` and `plug.db-wal` (omit `plug.db-shm`), then append torn garbage bytes
    // simulating an interrupted mid-frame write.
    let crash_db = crash_dir.join("plug.db");
    let crash_wal = PathBuf::from(format!("{}-wal", crash_db.display()));
    std::fs::copy(&live_db, &crash_db).unwrap();
    std::fs::copy(&wal_path, &crash_wal).unwrap();
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&crash_wal)
            .unwrap();
        // Partial/corrupt WAL frame (incomplete frame + invalid checksum).
        f.write_all(&[0xDEu8; 296]).unwrap();
        f.sync_all().unwrap();
    }

    // Reopen a brand-new driver + Kernel on the crashed copy.
    let recovered_driver = Arc::new(SqliteStorageDriver::open_path(&crash_db).await.unwrap());
    recovered_driver.integrity_check().await.unwrap();
    let recovered_clock = Arc::new(SimClock::new(60_000));
    let recovered = make_kernel(recovered_driver.clone(), recovered_clock, "recovered-primary", vec![]);

    let meta = recovered.get_space_meta(&space).await.unwrap().unwrap();
    assert_eq!(meta.head_rev, Revision(5));
    assert_eq!(meta.ontology_rev, 2);

    // Every node, edge, owned field, plugin_state, blob, and v2 index survived!
    let n1 = recovered.get_node(&actor, &space, id1).await.unwrap();
    assert_eq!(n1.fields["tag"], "checkpointed-in-wal");
    let edges = recovered.list_edges_out(&actor, &space, id1, None).await.unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].to, Endpoint::Local(id2));
    assert_eq!(recovered.get_blob(&actor, &space, blob_digest).await.unwrap(), blob_bytes);

    let snap = recovered_driver.snapshot(&space).await.unwrap();
    assert_eq!(
        snap.get_plugin_state(
            &PluginId::from("test.failover"),
            format!("tag:{id1}").as_bytes(),
            60_000
        )
        .await
        .unwrap(),
        Some(b"checkpointed-in-wal".to_vec())
    );
    drop(snap);

    let by_name = recovered
        .query_nodes(
            &actor,
            &space,
            QueryRequest {
                index_name: Some("by_name".into()),
                limit: 10,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let names: Vec<&str> = by_name
        .nodes
        .iter()
        .map(|n| n.fields["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["first", "second"]);

    // Retrying pre-crash idempotent write against recovered Kernel replays rev 1!
    let replay = recovered
        .apply_tx(&actor, &space, idem_cs, Some(idem_key), false)
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.revision, Revision(1));

    // New writes advance seamlessly from rev 5 -> rev 6.
    let c6 = recovered
        .apply_tx(&actor, &space, create_record_cs("post-crash", 30, None), None, false)
        .await
        .unwrap();
    assert_eq!(c6.revision, Revision(6));

    recovered_driver.integrity_check().await.unwrap();
    let _ = std::fs::remove_dir_all(&live_dir);
    let _ = std::fs::remove_dir_all(&crash_dir);
}

// ============================================================================
// 3. REAL OS SUBPROCESS `SIGKILL` (kill -9) MID-TRANSACTION CRASH RECOVERY
// ============================================================================

#[test]
fn crash_helper_child_process() {
    let Ok(db_path_str) = std::env::var("PLUG_CRASH_HELPER_DB") else {
        return;
    };
    let space_str = std::env::var("PLUG_CRASH_HELPER_SPACE").unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let db_path = Path::new(&db_path_str);
        let driver = Arc::new(SqliteStorageDriver::open_path(db_path).await.unwrap());
        driver.set_wal_autocheckpoint(0).await.unwrap();
        let clock = Arc::new(SimClock::new(100_000));
        let kernel = make_kernel(driver.clone(), clock.clone(), "doomed-process", vec![]);
        let actor = ActorContext::anonymous();
        let space = SpaceId::parse(&space_str).unwrap();

        kernel
            .create_space(&actor, space.clone(), failover_ontology(), None)
            .await
            .unwrap();

        let blob = kernel
            .put_blob(&actor, &space, Bytes::from_static(b"sigkill-survivor-blob"))
            .await
            .unwrap();

        for i in 1..=15i64 {
            clock.advance_ms(10);
            let idem = if i == 15 {
                Some(IdempotencyKey::parse("sigkill-idem-15").unwrap())
            } else {
                None
            };
            let c = kernel
                .apply_tx(
                    &actor,
                    &space,
                    create_record_cs(&format!("item-{i:02}"), i, Some(&format!("slug-{i:02}"))),
                    idem,
                    false,
                )
                .await
                .unwrap();
            assert_eq!(c.revision, Revision(i as u64));
        }

        // Open a separate raw SQLite connection and leave a dirty UNCOMMITTED write tx open
        // right when SIGKILL hits!
        let mut raw_conn = sqlx::SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(db_path)
                .busy_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap();
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut raw_conn)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO nodes (space_id, id, node_type, fields_json, rev, created_at_ms, updated_at_ms, created_by) \
             VALUES (?1, '01ZZZZZZZZZZZZZZZZZZZZZZZZ', 'record', '{\"name\":\"dirty-uncommitted\"}', 999, 1, 1, 'dirty')",
        )
        .bind(&space_str)
        .execute(&mut raw_conn)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO revisions (space_id, rev, entry_json, redacted) VALUES (?1, 999, '{}', 0)",
        )
        .bind(&space_str)
        .execute(&mut raw_conn)
        .await
        .unwrap();

        println!("BLOB_DIGEST={}", blob.to_hex());
        println!("READY_FOR_SIGKILL");
        let _ = std::io::stdout().flush();

        // Hold the dirty uncommitted tx & uncheckpointed WAL open until parent sends SIGKILL.
        std::thread::sleep(Duration::from_secs(60));
    });
}

#[tokio::test]
async fn sqlite_wal_recovers_cleanly_after_real_sigkill_with_open_uncommitted_tx() {
    let dir = temp_dir("wal-sigkill");
    let db_path = dir.join("plug.db");
    let space_str = "sigkill-space";
    let exe = std::env::current_exe().unwrap();

    let mut child = Command::new(exe)
        .arg("--exact")
        .arg("crash_helper_child_process")
        .arg("--nocapture")
        .env("PLUG_CRASH_HELPER_DB", &db_path)
        .env("PLUG_CRASH_HELPER_SPACE", space_str)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn crash helper subprocess");

    let stdout = child.stdout.take().unwrap();
    let reader = BufReader::new(stdout);
    let mut blob_hex: Option<String> = None;
    let mut ready = false;
    for line in reader.lines() {
        let line = line.unwrap();
        if let Some(h) = line.strip_prefix("BLOB_DIGEST=") {
            blob_hex = Some(h.trim().to_string());
        }
        if line.trim() == "READY_FOR_SIGKILL" {
            ready = true;
            break;
        }
    }
    assert!(ready, "helper process did not reach READY_FOR_SIGKILL");

    // Abrupt OS SIGKILL — no Drop, no sqlite3_close, no checkpoint!
    child.kill().expect("SIGKILL failed");
    let status = child.wait().expect("wait failed");
    assert!(!status.success(), "child should have terminated abnormally via SIGKILL");

    // Reopen fresh driver + Kernel on the SIGKILLed DB.
    let driver = Arc::new(SqliteStorageDriver::open_path(&db_path).await.unwrap());
    driver.integrity_check().await.unwrap();
    let clock = Arc::new(SimClock::new(200_000));
    let kernel = make_kernel(driver.clone(), clock, "post-sigkill-primary", vec![]);
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse(space_str).unwrap();

    let meta = kernel.get_space_meta(&space).await.unwrap().unwrap();
    assert_eq!(meta.head_rev, Revision(15));
    assert_eq!(meta.writer_epoch, Epoch(1));

    // All 15 committed revisions survived gaplessly; bogus uncommitted rev 999 is GONE!
    let hist = kernel.history(&actor, &space, Revision::ZERO, 100).await.unwrap();
    assert_eq!(hist.len(), 15);
    for (idx, entry) in hist.iter().enumerate() {
        assert_eq!(entry.rev, Revision((idx + 1) as u64));
    }

    let queried = kernel
        .query_nodes(
            &actor,
            &space,
            QueryRequest {
                index_name: Some("by_seq".into()),
                limit: 100,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(queried.nodes.len(), 15);
    assert!(
        queried
            .nodes
            .iter()
            .all(|n| n.fields["name"].as_str() != Some("dirty-uncommitted"))
    );

    // Blob uploaded before SIGKILL survived.
    let blob_digest = Digest::from_hex(&blob_hex.unwrap()).unwrap();
    assert_eq!(
        kernel.get_blob(&actor, &space, blob_digest).await.unwrap(),
        Bytes::from_static(b"sigkill-survivor-blob")
    );

    // Pre-SIGKILL idempotency key replays cleanly without duplicating item-15!
    let replay = kernel
        .apply_tx(
            &actor,
            &space,
            create_record_cs("item-15", 15, Some("slug-15")),
            Some(IdempotencyKey::parse("sigkill-idem-15").unwrap()),
            false,
        )
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.revision, Revision(15));

    // New primary acquires epoch 2 and commits rev 16.
    let c16 = kernel
        .apply_tx(&actor, &space, create_record_cs("item-16", 16, Some("slug-16")), None, false)
        .await
        .unwrap();
    assert_eq!(c16.revision, Revision(16));
    assert_eq!(
        kernel.get_space_meta(&space).await.unwrap().unwrap().writer_epoch,
        Epoch(2)
    );

    driver.integrity_check().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// 4. STALE-WRITER FENCING ACROSS ALL 4 WRITE SURFACES + HOOK NON-FIRING
// ============================================================================

#[tokio::test]
async fn stale_writer_is_fenced_on_every_mutation_surface_and_never_fires_hooks() {
    let dir = temp_dir("wal-fence-all");
    let db_path = dir.join("plug.db");

    // Two completely independent pools pointing at the same SQLite WAL DB (simulating 2 hosts).
    let driver_a = Arc::new(SqliteStorageDriver::open_path(&db_path).await.unwrap());
    let driver_b = Arc::new(SqliteStorageDriver::open_path(&db_path).await.unwrap());

    let hooks_a = Arc::new(AtomicUsize::new(0));
    let hooks_b = Arc::new(AtomicUsize::new(0));

    let clock = Arc::new(SimClock::new(10_000));
    let kernel_a = make_kernel(
        driver_a.clone(),
        clock.clone(),
        "primary-a",
        vec![Arc::new(CountingHook {
            calls: hooks_a.clone(),
        })],
    );
    let kernel_b = make_kernel(
        driver_b.clone(),
        clock.clone(),
        "standby-b",
        vec![Arc::new(CountingHook {
            calls: hooks_b.clone(),
        })],
    );

    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("fence-all-space").unwrap();

    kernel_a
        .create_space(&actor, space.clone(), failover_ontology(), None)
        .await
        .unwrap();

    // Primary A writes rev 1 (with idempotency key) and rev 2, and prepares a rail_plan.
    let idem_key = IdempotencyKey::parse("failover-idem-01").unwrap();
    let idem_cs = create_record_cs("a-first", 1, Some("a-first"));
    let c1 = kernel_a
        .apply_tx(&actor, &space, idem_cs.clone(), Some(idem_key.clone()), false)
        .await
        .unwrap();
    let id1 = c1.results[0].node_id.unwrap();
    assert_eq!(c1.revision, Revision(1));
    assert_eq!(hooks_a.load(Ordering::SeqCst), 1);

    let mut ont_v2 = failover_ontology();
    ont_v2
        .node_types
        .get_mut(&TypeKey::from("record"))
        .unwrap()
        .indexes
        .push(IndexDef {
            name: "by_tag".into(),
            keys: vec!["fields.tag".into()],
            unique: false,
            sparse: true,
        });
    let plan_from_a = kernel_a.rail_plan(&actor, &space, ont_v2).await.unwrap();

    // FAILOVER: Standby B starts writing -> bumps writer_epoch from 1 -> 2!
    clock.advance_ms(500);
    let b1 = kernel_b
        .apply_tx(&actor, &space, create_record_cs("b-takeover", 2, Some("b-takeover")), None, false)
        .await
        .unwrap();
    assert_eq!(b1.revision, Revision(2));
    assert_eq!(hooks_b.load(Ordering::SeqCst), 1);

    let meta = kernel_b.get_space_meta(&space).await.unwrap().unwrap();
    assert_eq!(meta.writer_epoch, Epoch(2));
    assert_eq!(meta.writer_holder.as_deref(), Some("standby-b"));

    // Now Primary A (stale epoch 1) MUST be fenced on EVERY write surface!
    // 1. apply_tx
    let err_tx = kernel_a
        .apply_tx(&actor, &space, create_record_cs("zombie-tx", 99, Some("zombie")), None, false)
        .await
        .unwrap_err();
    assert_eq!(err_tx.code, ErrorCode::Fenced);

    // 2. invoke_plugin_command
    let err_cmd = kernel_a
        .invoke_plugin_command(
            &actor,
            &space,
            PluginCommand {
                plugin_id: PluginId::from("test.failover"),
                name: "retag".into(),
                params: serde_json::json!({ "node_id": id1.to_string(), "tag": "zombie-tag" }),
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(err_cmd.code, ErrorCode::Fenced);

    // 3. rail_apply
    let err_rail = kernel_a
        .rail_apply(&actor, &space, &plan_from_a, None)
        .await
        .unwrap_err();
    assert_eq!(err_rail.code, ErrorCode::Fenced);

    // 4. redact_revision
    let err_redact = kernel_a
        .redact_revision(&actor, &space, Revision(1))
        .await
        .unwrap_err();
    assert_eq!(err_redact.code, ErrorCode::Fenced);

    // Repeated retries by Primary A stay fenced (it NEVER silently steals epoch 3!).
    let err_retry = kernel_a
        .apply_tx(&actor, &space, create_record_cs("zombie-retry", 100, None), None, false)
        .await
        .unwrap_err();
    assert_eq!(err_retry.code, ErrorCode::Fenced);

    // Primary A's after_commit hook MUST NOT have fired for any fenced write!
    assert_eq!(hooks_a.load(Ordering::SeqCst), 1);

    // Primary A can still perform read-only operations and observes B's committed write!
    let b_node_id = b1.results[0].node_id.unwrap();
    assert_eq!(
        kernel_a.get_node(&actor, &space, b_node_id).await.unwrap().fields["name"],
        "b-takeover"
    );

    // Standby B replays Primary A's pre-failover idempotency key cleanly...
    let replayed = kernel_b
        .apply_tx(&actor, &space, idem_cs, Some(idem_key.clone()), false)
        .await
        .unwrap();
    assert!(replayed.replayed);
    assert_eq!(replayed.revision, Revision(1));

    // ...and rejects reusing that key with a different payload!
    let reused = kernel_b
        .apply_tx(
            &actor,
            &space,
            create_record_cs("different", 5, None),
            Some(idem_key),
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(reused.code, ErrorCode::IdempotencyKeyReused);

    // Standby B can apply the plan originally computed by Primary A (delta re-validation passes!).
    let applied = kernel_b
        .rail_apply(&actor, &space, &plan_from_a, None)
        .await
        .unwrap();
    assert_eq!(applied.revision, Revision(3));

    // Zero zombie artifacts leaked into DB.
    let all = kernel_b
        .query_nodes(&actor, &space, QueryRequest { limit: 100, ..Default::default() })
        .await
        .unwrap();
    assert_eq!(all.nodes.len(), 2);
    assert_eq!(
        kernel_b.get_node(&actor, &space, id1).await.unwrap().fields["tag"],
        "init"
    );

    driver_b.integrity_check().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// 5. MULTI-GENERATION CHAOTIC FAILOVER STORM SIMULATION
// ============================================================================

#[tokio::test]
async fn chaotic_multi_generation_failover_storm_preserves_gapless_revisions_and_zero_split_brain() {
    let dir = temp_dir("wal-failover-storm");
    let db_path = dir.join("plug.db");
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("storm-space").unwrap();

    // Bootstrap Space with generation 0.
    let init_driver = Arc::new(SqliteStorageDriver::open_path(&db_path).await.unwrap());
    let init_clock = Arc::new(SimClock::new(1_000));
    let init_kernel = Arc::new(make_kernel(init_driver, init_clock, "gen-0", vec![]));
    init_kernel
        .create_space(&actor, space.clone(), failover_ontology(), None)
        .await
        .unwrap();

    // Keep all previous generations alive as zombie writers while new generations take over!
    let mut kernels: Vec<Arc<Kernel>> = vec![init_kernel];
    let mut all_committed_revs: Vec<u64> = Vec::new();
    let mut all_committed_nodes: BTreeMap<NodeId, String> = BTreeMap::new();
    let mut fenced_labels: BTreeSet<String> = BTreeSet::new();
    let mut total_fenced_errors = 0usize;

    for epoch_gen in 0..5usize {
        if epoch_gen > 0 {
            let drv = Arc::new(SqliteStorageDriver::open_path(&db_path).await.unwrap());
            let clk = Arc::new(SimClock::new(1_000 + (epoch_gen as i64) * 1_000));
            let k = Arc::new(make_kernel(drv, clk, &format!("gen-{epoch_gen}"), vec![]));
            kernels.push(k);
        }

        // First force the newest generation to establish leadership (acquire epoch = epoch_gen + 1),
        // then fire a concurrent storm from ALL generations (newest + all older zombies)!
        let leader = kernels.last().unwrap().clone();
        let lead_label = format!("leader-g{epoch_gen}");
        let lead_commit = leader
            .apply_tx(
                &actor,
                &space,
                create_record_cs(&lead_label, (epoch_gen as i64) * 100, None),
                None,
                false,
            )
            .await
            .expect("new generation leader must acquire epoch and commit");
        all_committed_revs.push(lead_commit.revision.0);
        all_committed_nodes.insert(lead_commit.results[0].node_id.unwrap(), lead_label);

        let mut handles = Vec::new();
        for (k_idx, k) in kernels.iter().enumerate() {
            for op_idx in 0..6usize {
                let k = k.clone();
                let a = actor.clone();
                let s = space.clone();
                let is_zombie = k_idx < epoch_gen;
                let label = format!("g{epoch_gen}-k{k_idx}-op{op_idx}");
                let seq_num = (epoch_gen as i64) * 100 + (k_idx as i64) * 10 + (op_idx as i64) + 1;
                handles.push(tokio::spawn(async move {
                    let res = k
                        .apply_tx(&a, &s, create_record_cs(&label, seq_num, None), None, false)
                        .await;
                    (is_zombie, label, res)
                }));
            }
        }

        for h in handles {
            let (is_zombie, label, res) = h.await.unwrap();
            match res {
                Ok(c) => {
                    assert!(
                        !is_zombie,
                        "SPLIT BRAIN: zombie generation committed '{label}' at rev {}!",
                        c.revision
                    );
                    all_committed_revs.push(c.revision.0);
                    all_committed_nodes.insert(c.results[0].node_id.unwrap(), label);
                }
                Err(err) => {
                    assert!(
                        is_zombie,
                        "active leader failed unexpectedly on '{label}': {err}"
                    );
                    assert_eq!(
                        err.code,
                        ErrorCode::Fenced,
                        "zombie should fail with Fenced, got: {err}"
                    );
                    total_fenced_errors += 1;
                    fenced_labels.insert(label);
                }
            }
        }
    }

    // Drop all storm kernels and reopen completely fresh from disk!
    drop(kernels);
    let verify_driver = Arc::new(SqliteStorageDriver::open_path(&db_path).await.unwrap());
    verify_driver.integrity_check().await.unwrap();
    let verify_kernel = make_kernel(
        verify_driver.clone(),
        Arc::new(SimClock::new(99_999)),
        "verifier",
        vec![],
    );

    // 1. Every zombie attempt was fenced (0+6+12+18+24 = 60 zombie writes).
    assert_eq!(total_fenced_errors, 60);

    // 2. Every committed revision across all 5 generations is strictly gapless 1..=35 (5 * (1 + 6)).
    all_committed_revs.sort_unstable();
    let expected_total = 5u64 * 7;
    assert_eq!(all_committed_revs, (1..=expected_total).collect::<Vec<u64>>());

    let meta = verify_kernel.get_space_meta(&space).await.unwrap().unwrap();
    assert_eq!(meta.head_rev, Revision(expected_total));
    assert_eq!(meta.writer_epoch, Epoch(5));

    // 3. Reopened DB contains EVERY acknowledged node and ZERO fenced zombie nodes!
    let persisted = verify_kernel
        .query_nodes(
            &actor,
            &space,
            QueryRequest {
                index_name: Some("by_seq".into()),
                limit: 500,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(persisted.nodes.len(), all_committed_nodes.len());

    let mut prev_seq = i64::MIN;
    for node in &persisted.nodes {
        let label = node.fields["name"].as_str().unwrap();
        assert_eq!(all_committed_nodes.get(&node.id).map(String::as_str), Some(label));
        assert!(
            !fenced_labels.contains(label),
            "fenced zombie node '{label}' leaked into persisted DB!"
        );
        let seq = node.fields["seq"].as_i64().unwrap();
        assert!(seq >= prev_seq, "index sort order corrupted after failover storm");
        prev_seq = seq;
    }

    // 4. Revision log is gapless and timestamps are monotonic.
    let hist = verify_kernel
        .history(&actor, &space, Revision::ZERO, 500)
        .await
        .unwrap();
    assert_eq!(hist.len() as u64, expected_total);
    let mut prev_ts = i64::MIN;
    for (idx, entry) in hist.iter().enumerate() {
        assert_eq!(entry.rev, Revision((idx + 1) as u64));
        assert!(
            entry.timestamp_ms >= prev_ts,
            "non-monotonic timestamp across failover at rev {}",
            entry.rev
        );
        prev_ts = entry.timestamp_ms;
    }

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// 6. SIMULTANEOUS COLD-START FAILOVER RACE (8 INDEPENDENT KERNELS RACING)
// ============================================================================

#[tokio::test]
async fn concurrent_cold_start_failover_race_never_corrupts_or_drops_acknowledged_commits() {
    let dir = temp_dir("wal-cold-race");
    let db_path = dir.join("plug.db");
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("cold-race-space").unwrap();

    // Initialize DB & Space.
    {
        let init_drv = Arc::new(SqliteStorageDriver::open_path(&db_path).await.unwrap());
        let init_k = make_kernel(init_drv, Arc::new(SimClock::new(1_000)), "bootstrap", vec![]);
        init_k
            .create_space(&actor, space.clone(), failover_ontology(), None)
            .await
            .unwrap();
    }

    // Spawn 8 independent SQLite pools + Kernels simultaneously racing to take over and write!
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for worker_id in 0..8usize {
        let p = db_path.clone();
        let a = actor.clone();
        let s = space.clone();
        let b = barrier.clone();
        handles.push(tokio::spawn(async move {
            let drv = Arc::new(SqliteStorageDriver::open_path(&p).await.unwrap());
            let clk = Arc::new(SimClock::new(5_000 + (worker_id as i64) * 10));
            let k = make_kernel(drv, clk, &format!("racer-{worker_id}"), vec![]);
            b.wait().await;
            let mut local_ok = Vec::new();
            let mut saw_fenced = false;
            for step in 0..4usize {
                let label = format!("racer-{worker_id}-s{step}");
                match k
                    .apply_tx(
                        &a,
                        &s,
                        create_record_cs(&label, (worker_id * 10 + step) as i64, None),
                        None,
                        false,
                    )
                    .await
                {
                    Ok(c) => {
                        assert!(
                            !saw_fenced,
                            "worker {worker_id} committed after already being fenced!"
                        );
                        local_ok.push((c.revision.0, c.results[0].node_id.unwrap(), label));
                    }
                    Err(err) => {
                        assert_eq!(
                            err.code,
                            ErrorCode::Fenced,
                            "unexpected non-Fenced error during cold failover race: {err}"
                        );
                        saw_fenced = true;
                    }
                }
            }
            local_ok
        }));
    }

    let mut acked: Vec<(u64, NodeId, String)> = Vec::new();
    for h in handles {
        acked.extend(h.await.unwrap());
    }

    // At least the final winning epoch must have committed all 4 of its ops.
    assert!(acked.len() >= 4, "expected at least 4 committed ops, got {}", acked.len());

    acked.sort_by_key(|(rev, _, _)| *rev);
    let revs: Vec<u64> = acked.iter().map(|(r, _, _)| *r).collect();
    assert_eq!(revs, (1..=acked.len() as u64).collect::<Vec<u64>>());

    // Reopen fresh from disk and verify 100% parity with acknowledged commits.
    let verify_drv = Arc::new(SqliteStorageDriver::open_path(&db_path).await.unwrap());
    verify_drv.integrity_check().await.unwrap();
    let verify_k = make_kernel(verify_drv, Arc::new(SimClock::new(50_000)), "verifier", vec![]);

    let meta = verify_k.get_space_meta(&space).await.unwrap().unwrap();
    assert_eq!(meta.head_rev, Revision(acked.len() as u64));
    assert_eq!(meta.writer_epoch, Epoch(8));

    let persisted = verify_k
        .query_nodes(&actor, &space, QueryRequest { limit: 200, ..Default::default() })
        .await
        .unwrap();
    assert_eq!(persisted.nodes.len(), acked.len());
    for (_, nid, label) in &acked {
        let node = verify_k.get_node(&actor, &space, *nid).await.unwrap();
        assert_eq!(node.fields["name"].as_str(), Some(label.as_str()));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

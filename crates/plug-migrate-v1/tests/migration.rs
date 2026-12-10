use plug_kernel::Kernel;
use plug_migrate_v1::{
    MappingOptions, default_ontology, kernel,
    mapper::{Hierarchy, plan},
    migrate,
    v1_source::Snapshot,
    verify::verify_parity,
};
use plug_model::SpaceId;
use plug_store_sqlite::SqliteStorageDriver;
use serde_json::{Value, json};
use std::{
    path::Path,
    process::{Command, Output},
    sync::Arc,
};
use tempfile::tempdir;

const FIXTURE: &str = include_str!("fixtures/multi.json");
fn fixture() -> Snapshot {
    Snapshot::parse(serde_json::from_str(FIXTURE).unwrap()).unwrap()
}
fn options() -> MappingOptions {
    MappingOptions {
        hierarchy: Hierarchy::from([("proj-eks-upgrade-*".into(), "proj-infrastructure".into())]),
        create_obligations: true,
    }
}
async fn open(path: &Path) -> Kernel {
    kernel(Arc::new(
        SqliteStorageDriver::open_path(path).await.unwrap(),
    ))
}
fn space() -> SpaceId {
    SpaceId::parse("test-migration").unwrap()
}
fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_plug-migrate-v1"))
        .args(args)
        .output()
        .unwrap()
}
fn success(out: Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn mapping_covers_types_states_hierarchy_cycle_and_source_only_fields() {
    let raw = fixture();
    let o = options();
    let p = plan(&raw, &o.hierarchy, true).unwrap();
    assert_eq!(
        (
            p.target_types["project"],
            p.target_types["milestone"],
            p.target_types["task"]
        ),
        (2, 4, 9)
    );
    assert_eq!(
        (
            p.edge_counts["blocks"],
            p.edge_counts["in_milestone"],
            p.edge_counts["parent_project"],
            p.edge_counts["human_manager"]
        ),
        (2, 1, 1, 2)
    );
    assert_eq!(p.cycle_breaks[0].from.id, "c");
    assert_eq!(p.cycle_breaks[0].to.id, "a");
    assert!(p.warnings.iter().any(|w| w.contains("cross-project")));
    assert!(p.unmapped_fields.contains_key("item.x_new"));
    assert!(p.unmapped_fields.contains_key("item.assignee"));
    assert_eq!(p.comment_count, 3);
    assert_eq!(p.obligation_count, 2);
    let record = |id: &str| p.nodes.iter().find(|n| n.key.id == id).unwrap();
    for (id, state, kind) in [
        ("a", "open", "task"),
        ("b", "in_progress", "task"),
        ("c", "blocked", "bug"),
        ("d", "deferred", "decision"),
        ("e", "deferred", "task"),
        ("f", "done", "spike"),
        ("g", "cancelled", "task"),
        ("h", "in_progress", "task"),
        ("gate", "open", "decision"),
    ] {
        assert_eq!(record(id).fields["kind"], kind);
        assert_eq!(record(id).fields["state"], state);
    }
    for (id, state) in [
        ("m1", "completed"),
        ("m2", "active"),
        ("m3", "cancelled"),
        ("m4", "planned"),
    ] {
        assert_eq!(record(id).fields["state"], state);
    }
    assert_eq!(record("a").fields["priority"], 0);
    assert_eq!(record("h").fields["priority"], 4);
    assert_eq!(
        record("h").fields["labels"],
        json!(["existing", "molecule", "epic"])
    );
    assert_eq!(record("a").fields["description"], "Δ\ntext");
    assert!(record("a").comments[0].starts_with("early"));
    assert!(record("a").comments[1].ends_with("v1 #1\n\nagain"));
    assert_eq!(
        record("gate").obligation.as_deref(),
        Some("prod_release_go")
    );
    assert_eq!(record("d").obligation.as_deref(), Some("human_decision"));
    let flat = plan(&raw, &Hierarchy::new(), false).unwrap();
    assert_eq!(flat.obligation_count, 0);
    assert!(!flat.edge_counts.contains_key("parent_project"));
}

#[test]
fn ambiguous_inputs_fail_before_any_target_is_opened() {
    let mut doc = fixture().json().clone();
    let dup = doc["items"][0].clone();
    doc["items"].as_array_mut().unwrap().push(dup);
    assert!(
        plan(&Snapshot::parse(doc).unwrap(), &Hierarchy::new(), false)
            .unwrap_err()
            .to_string()
            .contains("duplicate")
    );
    let circular = Hierarchy::from([
        ("proj-infrastructure".into(), "proj-eks-upgrade-a".into()),
        ("proj-eks-upgrade-a".into(), "proj-infrastructure".into()),
    ]);
    assert!(
        plan(&fixture(), &circular, false)
            .unwrap_err()
            .to_string()
            .contains("cycle")
    );
}

#[test]
fn dry_run_can_freeze_without_creating_sqlite_and_cli_replays() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("source.json");
    let target = temp.path().join("new.db");
    let frozen = temp.path().join("frozen.json");
    std::fs::write(&source, FIXTURE).unwrap();
    let args = [
        "--input-json",
        source.to_str().unwrap(),
        "--target-sqlite",
        target.to_str().unwrap(),
        "--project-hierarchy",
        r#"{"proj-eks-upgrade-*":"proj-infrastructure"}"#,
        "--create-obligations",
    ];
    let mut dry = args.to_vec();
    dry.extend(["--dry-run", "--export-snapshot", frozen.to_str().unwrap()]);
    let p = success(cli(&dry));
    assert!(!target.exists());
    assert_eq!(Snapshot::read(&frozen).unwrap().json(), fixture().json());
    assert!(!cli(&dry).status.success());
    assert!(!target.exists());
    let first = success(cli(&args));
    assert_eq!(first["plan"], p);
    assert_eq!(first["parity"]["ok"], true);
    let repeat = success(cli(&args));
    assert_eq!(first, repeat);
    assert_eq!(std::fs::read_to_string(source).unwrap(), FIXTURE);
}

#[tokio::test]
async fn sqlite_roundtrip_archives_exact_source_and_survives_expired_replay_cache() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("wal.sqlite");
    let source = fixture();
    let id = space();
    let options = options();
    let doc = default_ontology();
    let k = open(&path).await;
    let report = migrate(&source, &k, &id, &doc, &options).await.unwrap();
    assert!(report.ok, "{:?}", report.mismatches);
    let head = k.get_space_meta(&id).await.unwrap().unwrap().head_rev;
    drop(k);
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>("PRAGMA journal_mode")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "wal"
    );
    let bytes:Vec<u8>=sqlx::query_scalar("SELECT b.bytes FROM blobs b JOIN nodes n ON lower(hex(b.digest))=json_extract(n.fields_json,'$.blob_digest') WHERE n.node_type='artifact' AND b.pinned=1").fetch_one(&pool).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        *source.json()
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM nodes WHERE node_type='_obligation'")
            .fetch_one(&pool)
            .await
            .unwrap(),
        2
    );
    sqlx::query("DELETE FROM idempotency_keys")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let k = open(&path).await;
    assert!(migrate(&source, &k, &id, &doc, &options).await.unwrap().ok);
    assert_eq!(k.get_space_meta(&id).await.unwrap().unwrap().head_rev, head);
    let changed = MappingOptions::default();
    assert!(
        migrate(&source, &k, &id, &doc, &changed)
            .await
            .unwrap_err()
            .to_string()
            .contains("bound")
    );
    assert_eq!(k.get_space_meta(&id).await.unwrap().unwrap().head_rev, head);
    assert!(verify_parity(&source, &k, &id).await.unwrap().ok);
}

#[tokio::test]
async fn parity_detects_count_preserving_corruption_missing_unique_index_and_bad_membership() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("tampered.sqlite");
    let source = fixture();
    let id = space();
    let k = open(&path).await;
    assert!(
        migrate(&source, &k, &id, &default_ontology(), &options())
            .await
            .unwrap()
            .ok
    );
    // Simulate on-disk damage in a disposable fixture, including violations
    // that the kernel would reject in a normal application transaction.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    sqlx::raw_sql(r#"
      DELETE FROM edges WHERE kind='in_project' AND from_id=(SELECT id FROM nodes WHERE json_extract(fields_json,'$.legacy_id')='b');
      UPDATE edges SET to_id=(SELECT id FROM nodes WHERE json_extract(fields_json,'$.legacy_id')='m2') WHERE kind='in_milestone';
      UPDATE edges SET to_id=(SELECT id FROM nodes WHERE json_extract(fields_json,'$.legacy_id')='h') WHERE kind='blocks' AND from_id=(SELECT id FROM nodes WHERE json_extract(fields_json,'$.legacy_id')='a');
      UPDATE nodes SET fields_json=json_set(fields_json,'$.body','edited') WHERE node_type='comment';
      DELETE FROM node_indexes WHERE index_name='task_by_legacy_id';
    "#).execute(&pool).await.unwrap();
    let r = verify_parity(&source, &k, &id).await.unwrap();
    assert!(!r.ok);
    assert_eq!(r.checks["orphan_tasks"].actual, 1);
    assert_eq!(r.checks["cross_project_milestones"].actual, 1);
    assert_eq!(r.checks["unique_legacy_ids"].actual, 0);
    assert!(r.checks["blocks"].ok && r.checks["comment"].ok);
    assert!(r.mismatches.iter().any(|s| s.contains("missing blocks")));
    assert!(r.mismatches.iter().any(|s| s.contains("comment order")));
}

#[test]
fn source_files_are_read_only_even_when_target_aliases_input() {
    let temp = tempdir().unwrap();
    let input = temp.path().join("v1.json");
    let target = temp.path().join("alias");
    std::fs::write(&input, FIXTURE).unwrap();
    std::fs::hard_link(&input, &target).unwrap();
    let out = cli(&[
        "--input-json",
        input.to_str().unwrap(),
        "--target-sqlite",
        target.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert_eq!(std::fs::read_to_string(input).unwrap(), FIXTURE);
}

#[tokio::test]
async fn restart_resumes_partial_thread_after_transaction_failure() {
    let tmp = tempdir().unwrap();
    let path = tmp.path().join("interrupted.sqlite");
    let k = open(&path).await;
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    sqlx::raw_sql("CREATE TRIGGER interrupt_reply BEFORE INSERT ON nodes WHEN NEW.node_type='comment' AND json_extract(NEW.fields_json,'$.body') LIKE 'late%' BEGIN SELECT RAISE(ABORT,'fixture interruption'); END;").execute(&pool).await.unwrap();
    let source = fixture();
    let id = space();
    let doc = default_ontology();
    let err = migrate(&source, &k, &id, &doc, &options())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("fixture interruption"), "{err:#}");
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM nodes WHERE node_type='comment'")
            .fetch_one(&pool)
            .await
            .unwrap(),
        1
    );
    sqlx::raw_sql("DROP TRIGGER interrupt_reply; DELETE FROM idempotency_keys;")
        .execute(&pool)
        .await
        .unwrap();
    drop(k);
    pool.close().await;
    let r = migrate(&source, &open(&path).await, &id, &doc, &options())
        .await
        .unwrap();
    assert!(r.ok, "{:?}", r.mismatches);
    assert_eq!(r.checks["comment"].actual, 3);
}

#[test]
fn gate_by_title_and_approval_flag_preserve_optional_behavior() {
    let mut raw = fixture().json().clone();
    raw["items"][4]["title"] = json!("GATE [handoff]");
    raw["items"][7]["metadata"] = json!({});
    raw["items"][7]["requires_human_approval"] = json!(true);
    let s = Snapshot::parse(raw).unwrap();
    let p = plan(&s, &Hierarchy::new(), true).unwrap();
    for id in ["a", "d"] {
        assert_eq!(
            p.nodes
                .iter()
                .find(|r| r.key.id == id)
                .unwrap()
                .obligation
                .as_deref(),
            Some("human_decision")
        );
    }
    assert_eq!(
        plan(&s, &Hierarchy::new(), false).unwrap().obligation_count,
        0
    );
}

#[test]
fn supplied_ontology_state_actions_and_file_bytes_survive_cli_import() {
    let temp = tempdir().unwrap();
    let ontology = temp.path().join("custom.json");
    let mut doc = serde_json::to_value(default_ontology()).unwrap();
    let usages = doc["node_types"]["task"]["compose"].as_array_mut().unwrap();
    let stateful = usages
        .iter_mut()
        .find(|v| v["trait"] == "std.stateful")
        .unwrap();
    stateful["config"]["transitions"][0]["action"] = json!("custom_start");
    std::fs::write(&ontology, serde_json::to_vec(&doc).unwrap()).unwrap();
    let source = temp.path().join("fraction.json");
    let target = temp.path().join("target.db");
    let frozen = temp.path().join("copy.json");
    let raw = r#"{ "items":[{"id":"x","project_scope":"p","type":"task","status":"closed","title":"t","metadata":{"decimal":1.12345678901234567890123456789}}],"projects":["p"] }"#;
    std::fs::write(&source, raw).unwrap();
    let args = [
        "--input-json",
        source.to_str().unwrap(),
        "--ontology",
        ontology.to_str().unwrap(),
        "--target-sqlite",
        target.to_str().unwrap(),
    ];
    let mut apply = args.to_vec();
    apply.extend(["--export-snapshot", frozen.to_str().unwrap()]);
    assert_eq!(success(cli(&apply))["parity"]["ok"], true);
    assert_eq!(std::fs::read_to_string(&frozen).unwrap(), raw);
    let db = std::fs::read(&target).unwrap();
    let mut dry = args.to_vec();
    dry.push("--dry-run");
    let p = success(cli(&dry));
    assert_eq!(
        p["snapshot_digest"],
        plug_model::Digest::of_bytes(raw.as_bytes()).to_hex()
    );
    assert_eq!(std::fs::read(&target).unwrap(), db);
}

#[tokio::test]
async fn closed_decision_replays_without_fabricating_approval_and_restores_v6() {
    let mut raw = fixture().json().clone();
    let decision = raw["items"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|i| i["id"] == "d")
        .unwrap();
    decision["status"] = json!("closed");
    let source = Snapshot::parse(raw).unwrap();
    let tmp = tempdir().unwrap();
    let k = open(&tmp.path().join("legacy.sqlite")).await;
    let id = space();
    let doc = default_ontology();
    for _ in 0..2 {
        let report = migrate(&source, &k, &id, &doc, &options()).await.unwrap();
        assert!(report.ok, "{:?}", report.mismatches);
        let reader = k.storage().snapshot(&id).await.unwrap();
        let rev = reader.space_meta().await.unwrap().ontology_rev;
        assert_eq!(reader.get_ontology(rev).await.unwrap().unwrap(), doc);
        let tasks = reader
            .scan_nodes(Some(&"task".into()), None, 128)
            .await
            .unwrap();
        let decision = tasks
            .iter()
            .find(|n| n.fields.get("legacy_id") == Some(&json!("d")))
            .unwrap();
        assert_eq!(decision.fields["state"], "done");
        let gates = reader
            .list_edges_out(decision.id, Some(&"_requires".into()))
            .await
            .unwrap();
        for gate in gates {
            let plug_model::Endpoint::Local(to) = gate.to else {
                panic!("expected local target")
            };
            assert_eq!(
                reader.get_node(to).await.unwrap().unwrap().fields["status"],
                "pending"
            );
        }
    }
}

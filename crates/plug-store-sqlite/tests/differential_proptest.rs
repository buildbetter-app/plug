use std::sync::Arc;

use plug_kernel::{AllowAllAuthorization, InMemoryStorageDriver, Kernel, KernelConfig, QueryRequest};
use plug_model::{
    ChangeSet, EdgeKindKey, EdgeTypeDef, EndpointInput, IndexDef, NodeId, NodeRef, NodeTypeDef,
    OnDeletePolicy, OntologyDocument, Op, SpaceId, TypeKey,
};
use plug_plugin_api::{ActorContext, SimClock, StorageDriver};
use plug_store_sqlite::SqliteStorageDriver;
use proptest::prelude::*;

fn diff_ontology() -> OntologyDocument {
    let mut doc = OntologyDocument::empty();
    doc.node_types.insert(
        TypeKey::from("node"),
        NodeTypeDef {
            display_name: "Node".into(),
            compose: vec![],
            fields_schema: serde_json::json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "minLength": 1 },
                    "score": { "type": "integer" },
                    "uniq": { "type": "string" }
                }
            }),
            indexes: vec![
                IndexDef {
                    name: "by_score".into(),
                    keys: vec!["fields.score".into(), "$created_at_ms".into()],
                    unique: false,
                    sparse: true,
                },
                IndexDef {
                    name: "by_uniq".into(),
                    keys: vec!["fields.uniq".into()],
                    unique: true,
                    sparse: true,
                },
            ],
        },
    );
    doc.edge_types.insert(
        EdgeKindKey::from("blocks"),
        EdgeTypeDef {
            from_types: vec![TypeKey::from("node")],
            to_types: vec![TypeKey::from("node")],
            acyclic: true,
            on_delete_from: OnDeletePolicy::Detach,
            on_delete_to: OnDeletePolicy::Restrict,
            ..Default::default()
        },
    );
    doc.edge_types.insert(
        EdgeKindKey::from("parent_of"),
        EdgeTypeDef {
            from_types: vec![TypeKey::from("node")],
            to_types: vec![TypeKey::from("node")],
            on_delete_from: OnDeletePolicy::Cascade,
            on_delete_to: OnDeletePolicy::Detach,
            ..Default::default()
        },
    );
    doc
}

#[derive(Clone, Debug)]
enum DiffStep {
    Create { name: String, score: i64, uniq: Option<u8> },
    Patch { idx: usize, score: i64, uniq: Option<u8> },
    Delete { idx: usize },
    LinkBlocks { a: usize, b: usize },
    LinkParent { a: usize, b: usize },
    UnlinkBlocks { a: usize, b: usize },
}

fn diff_step_strategy() -> impl Strategy<Value = DiffStep> {
    prop_oneof![
        4 => ("[a-z]{1,6}", -100i64..100i64, proptest::option::of(0u8..6u8))
            .prop_map(|(name, score, uniq)| DiffStep::Create { name, score, uniq }),
        3 => (0usize..10, -100i64..100i64, proptest::option::of(0u8..6u8))
            .prop_map(|(idx, score, uniq)| DiffStep::Patch { idx, score, uniq }),
        2 => (0usize..10).prop_map(|idx| DiffStep::Delete { idx }),
        3 => (0usize..10, 0usize..10).prop_map(|(a, b)| DiffStep::LinkBlocks { a, b }),
        2 => (0usize..10, 0usize..10).prop_map(|(a, b)| DiffStep::LinkParent { a, b }),
        2 => (0usize..10, 0usize..10).prop_map(|(a, b)| DiffStep::UnlinkBlocks { a, b }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Differential property test: InMemory and SQLite WAL must return identical accept/error codes,
    /// identical live node counts/fields, identical index scan ordering, and identical head_rev
    /// on every random sequence of operations!
    #[test]
    fn in_memory_and_sqlite_wal_are_observationally_identical(
        steps in prop::collection::vec(diff_step_strategy(), 1..30)
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let dir = std::env::temp_dir().join(format!("plug-diff-{}", ulid::Ulid::new()));
            std::fs::create_dir_all(&dir).unwrap();

            let mem_store: Arc<dyn StorageDriver> = Arc::new(InMemoryStorageDriver::new());
            let sql_store: Arc<dyn StorageDriver> =
                Arc::new(SqliteStorageDriver::open_path(dir.join("plug.db")).await.unwrap());

            let mem_clock = Arc::new(SimClock::new(1_000));
            let sql_clock = Arc::new(SimClock::new(1_000));

            let k_mem = Kernel::with_clock_and_config(
                mem_store,
                mem_clock.clone(),
                KernelConfig::default(),
                vec![],
                vec![Arc::new(AllowAllAuthorization)],
                vec![],
                vec![],
            );
            let k_sql = Kernel::with_clock_and_config(
                sql_store,
                sql_clock.clone(),
                KernelConfig::default(),
                vec![],
                vec![Arc::new(AllowAllAuthorization)],
                vec![],
                vec![],
            );

            let actor = ActorContext::anonymous();
            let space = SpaceId::parse("diff-space").unwrap();
            k_mem.create_space(&actor, space.clone(), diff_ontology(), None).await.unwrap();
            k_sql.create_space(&actor, space.clone(), diff_ontology(), None).await.unwrap();

            let mut mem_ids: Vec<NodeId> = Vec::new();
            let mut sql_ids: Vec<NodeId> = Vec::new();

            for step in steps {
                mem_clock.advance_ms(5);
                sql_clock.advance_ms(5);

                let build_cs = |ids: &[NodeId], step: &DiffStep| -> Option<ChangeSet> {
                    match step {
                        DiffStep::Create { name, score, uniq } => {
                            let mut f = serde_json::json!({ "name": name, "score": score })
                                .as_object()
                                .unwrap()
                                .clone();
                            if let Some(u) = uniq {
                                f.insert("uniq".into(), serde_json::json!(format!("u{u}")));
                            }
                            Some(ChangeSet {
                                ops: vec![Op::CreateNode {
                                    temp_key: None,
                                    node_type: TypeKey::from("node"),
                                    fields: f,
                                }],
                                expect: vec![],
                            })
                        }
                        DiffStep::Patch { idx, score, uniq } => {
                            if ids.is_empty() { return None; }
                            let id = ids[idx % ids.len()];
                            let mut f = serde_json::json!({ "score": score })
                                .as_object()
                                .unwrap()
                                .clone();
                            match uniq {
                                Some(u) => { f.insert("uniq".into(), serde_json::json!(format!("u{u}"))); }
                                None => { f.insert("uniq".into(), serde_json::Value::Null); }
                            }
                            Some(ChangeSet {
                                ops: vec![Op::PatchNode { target: NodeRef::Id(id), fields: f }],
                                expect: vec![],
                            })
                        }
                        DiffStep::Delete { idx } => {
                            if ids.is_empty() { return None; }
                            let id = ids[idx % ids.len()];
                            Some(ChangeSet {
                                ops: vec![Op::DeleteNode { target: NodeRef::Id(id) }],
                                expect: vec![],
                            })
                        }
                        DiffStep::LinkBlocks { a, b } => {
                            if ids.is_empty() { return None; }
                            Some(ChangeSet {
                                ops: vec![Op::LinkEdge {
                                    from: NodeRef::Id(ids[a % ids.len()]),
                                    kind: EdgeKindKey::from("blocks"),
                                    to: EndpointInput::Local(NodeRef::Id(ids[b % ids.len()])),
                                    props: serde_json::Map::new(),
                                }],
                                expect: vec![],
                            })
                        }
                        DiffStep::LinkParent { a, b } => {
                            if ids.is_empty() { return None; }
                            Some(ChangeSet {
                                ops: vec![Op::LinkEdge {
                                    from: NodeRef::Id(ids[a % ids.len()]),
                                    kind: EdgeKindKey::from("parent_of"),
                                    to: EndpointInput::Local(NodeRef::Id(ids[b % ids.len()])),
                                    props: serde_json::Map::new(),
                                }],
                                expect: vec![],
                            })
                        }
                        DiffStep::UnlinkBlocks { a, b } => {
                            if ids.is_empty() { return None; }
                            Some(ChangeSet {
                                ops: vec![Op::UnlinkEdge {
                                    from: NodeRef::Id(ids[a % ids.len()]),
                                    kind: EdgeKindKey::from("blocks"),
                                    to: EndpointInput::Local(NodeRef::Id(ids[b % ids.len()])),
                                }],
                                expect: vec![],
                            })
                        }
                    }
                };

                let Some(cs_mem) = build_cs(&mem_ids, &step) else { continue; };
                let cs_sql = build_cs(&sql_ids, &step).unwrap();

                let r_mem = k_mem.apply_tx(&actor, &space, cs_mem, None, false).await;
                let r_sql = k_sql.apply_tx(&actor, &space, cs_sql, None, false).await;

                match (r_mem, r_sql) {
                    (Ok(cm), Ok(cs)) => {
                        assert_eq!(cm.revision, cs.revision);
                        if let (Some(nm), Some(ns)) = (
                            cm.results.first().and_then(|r| r.node.as_ref()),
                            cs.results.first().and_then(|r| r.node.as_ref()),
                        ) {
                            assert_eq!(nm.fields, ns.fields);
                            if !mem_ids.contains(&nm.id) {
                                mem_ids.push(nm.id);
                                sql_ids.push(ns.id);
                            }
                        }
                    }
                    (Err(em), Err(es)) => {
                        assert_eq!(em.code, es.code, "diverged error code on {step:?}: mem={em}, sql={es}");
                    }
                    (m, s) => {
                        panic!("diverged outcome on {step:?}: mem={m:?}, sql={s:?}");
                    }
                }
            }

            // Compare final ordered `by_score` index query results!
            let q_mem = k_mem
                .query_nodes(&actor, &space, QueryRequest { index_name: Some("by_score".into()), limit: 500, ..Default::default() })
                .await
                .unwrap();
            let q_sql = k_sql
                .query_nodes(&actor, &space, QueryRequest { index_name: Some("by_score".into()), limit: 500, ..Default::default() })
                .await
                .unwrap();

            let mem_scores: Vec<(i64, String)> = q_mem
                .nodes
                .iter()
                .map(|n| (n.fields["score"].as_i64().unwrap(), n.fields["name"].as_str().unwrap().to_string()))
                .collect();
            let sql_scores: Vec<(i64, String)> = q_sql
                .nodes
                .iter()
                .map(|n| (n.fields["score"].as_i64().unwrap(), n.fields["name"].as_str().unwrap().to_string()))
                .collect();
            assert_eq!(mem_scores, sql_scores);

            assert_eq!(
                k_mem.get_space_meta(&space).await.unwrap().unwrap().head_rev,
                k_sql.get_space_meta(&space).await.unwrap().unwrap().head_rev
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }
}

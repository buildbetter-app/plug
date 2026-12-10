use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use plug_model::{
    encode_tuple, ChangeSet, Digest, EdgeKindKey, EdgeTypeDef, Endpoint, EndpointInput, ErrorCode,
    IdempotencyKey, IndexDef, NodeId, NodeRef, NodeTypeDef, OnDeletePolicy, OntologyDocument, Op,
    PluginId, Revision, SpaceId, TraitDef, TraitKey, TraitUse, TupleValue, TypeKey,
};
use plug_plugin_api::{
    ActorContext, Clock, GraphPlugin, GraphPluginManifest, MutationPhaseCtx, PluginCommand,
    PluginCommandPlan, PluginIntent, SimClock, StorageDriver, StorageError, ValidationPhaseCtx,
};

use crate::auth::AllowAllAuthorization;
use crate::kernel::{Kernel, KernelConfig, QueryRequest};

/// Full StorageDriver + Kernel conformance suite runnable against InMemory, SQLite, and PostgreSQL.
pub async fn run_storage_conformance_suite(storage: Arc<dyn StorageDriver>) {
    test_multi_space_isolation_and_blobs(storage.clone()).await;
    test_g1_g5_fencing_and_idempotency(storage.clone()).await;
    test_directional_on_delete_and_acyclic(storage.clone()).await;
    test_order_preserving_indexes_and_uniqueness(storage.clone()).await;
    test_owned_fields_two_phase_plugin_and_private_state(storage.clone()).await;
    test_rail_plan_and_apply_with_delta_revalidation(storage.clone()).await;
    test_history_redaction_preserves_gapless_revisions(storage.clone()).await;
    test_sparse_activity_pagination(storage).await;
}

fn demo_ontology() -> OntologyDocument {
    let mut doc = OntologyDocument::empty();

    doc.traits.insert(
        TraitKey::from("commentable"),
        TraitDef {
            key: TraitKey::from("commentable"),
            owner_plugin: None,
            config_schema: serde_json::json!({ "type": "object" }),
            fields_schema: serde_json::json!({ "type": "object" }),
            owned_fields: vec![],
            allow_direct_write: false,
            indexes: vec![],
        },
    );

    doc.node_types.insert(
        TypeKey::from("item"),
        NodeTypeDef {
            display_name: "Item".into(),
            compose: vec![TraitUse {
                trait_key: TraitKey::from("commentable"),
                config: serde_json::json!({}),
            }],
            fields_schema: serde_json::json!({
                "type": "object",
                "required": ["title"],
                "properties": {
                    "title": { "type": "string", "minLength": 1 },
                    "priority": { "type": "integer" },
                    "slug": { "type": "string" }
                },
                "additionalProperties": false
            }),
            indexes: vec![
                IndexDef {
                    name: "by_priority".into(),
                    keys: vec!["fields.priority".into(), "$created_at_ms".into()],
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

    doc.node_types.insert(
        TypeKey::from("thread"),
        NodeTypeDef {
            display_name: "Thread".into(),
            compose: vec![],
            fields_schema: serde_json::json!({ "type": "object" }),
            indexes: vec![],
        },
    );

    doc.node_types.insert(
        TypeKey::from("comment"),
        NodeTypeDef {
            display_name: "Comment".into(),
            compose: vec![],
            fields_schema: serde_json::json!({
                "type": "object",
                "required": ["thread_id", "body"],
                "properties": {
                    "thread_id": { "type": "string" },
                    "body": { "type": "string" }
                }
            }),
            indexes: vec![IndexDef {
                name: "by_thread_time".into(),
                keys: vec!["fields.thread_id".into(), "$created_at_ms".into()],
                unique: false,
                sparse: true,
            }],
        },
    );

    doc.edge_types.insert(
        EdgeKindKey::from("blocks"),
        EdgeTypeDef {
            from_types: vec![TypeKey::from("item")],
            to_types: vec![TypeKey::from("item")],
            allow_external: true,
            external_pattern: Some("^https://github\\.com/".into()),
            acyclic: true,
            on_delete_from: OnDeletePolicy::Detach,
            on_delete_to: OnDeletePolicy::Restrict,
            ..Default::default()
        },
    );

    doc.edge_types.insert(
        EdgeKindKey::from("discusses"),
        EdgeTypeDef {
            from_types: vec![TypeKey::from("thread")],
            to_traits: vec![TraitKey::from("commentable")],
            max_out: Some(1),
            on_delete_from: OnDeletePolicy::Detach,
            on_delete_to: OnDeletePolicy::Cascade,
            ..Default::default()
        },
    );

    doc.edge_types.insert(
        EdgeKindKey::from("in_thread"),
        EdgeTypeDef {
            from_types: vec![TypeKey::from("comment")],
            to_types: vec![TypeKey::from("thread")],
            max_out: Some(1),
            on_delete_from: OnDeletePolicy::Detach,
            on_delete_to: OnDeletePolicy::Cascade,
            ..Default::default()
        },
    );

    doc
}

async fn test_multi_space_isolation_and_blobs(storage: Arc<dyn StorageDriver>) {
    let clock = Arc::new(SimClock::new(1_000));
    let kernel = Kernel::with_clock_and_config(
        storage.clone(),
        clock.clone(),
        KernelConfig::default(),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let s1 = SpaceId::parse("space-alpha").unwrap();
    let s2 = SpaceId::parse("space-beta").unwrap();

    kernel
        .create_space(&actor, s1.clone(), demo_ontology(), None)
        .await
        .unwrap();
    kernel
        .create_space(&actor, s2.clone(), demo_ontology(), None)
        .await
        .unwrap();

    // Blob uploaded to space-alpha is invisible to space-beta (no cross-Space oracle).
    let digest = kernel
        .put_blob(&actor, &s1, Bytes::from_static(b"secret-alpha"))
        .await
        .unwrap();
    assert_eq!(
        kernel.get_blob(&actor, &s1, digest).await.unwrap(),
        Bytes::from_static(b"secret-alpha")
    );
    let err = kernel.get_blob(&actor, &s2, digest).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::BlobNotFound);

    // Unpinned blob GC sweeps old unpinned blobs.
    clock.advance_ms(10_000);
    let swept = kernel
        .sweep_unpinned_blobs(&actor, &s1, clock.now_ms() - 5_000)
        .await
        .unwrap();
    assert_eq!(swept, 1);
    assert_eq!(
        kernel.get_blob(&actor, &s1, digest).await.unwrap_err().code,
        ErrorCode::BlobNotFound
    );
}

async fn test_g1_g5_fencing_and_idempotency(storage: Arc<dyn StorageDriver>) {
    let clock = Arc::new(SimClock::new(5_000));
    let kernel = Kernel::with_clock_and_config(
        storage.clone(),
        clock.clone(),
        KernelConfig::default(),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("space-g1g5").unwrap();
    kernel
        .create_space(&actor, space.clone(), demo_ontology(), None)
        .await
        .unwrap();

    let cs = ChangeSet {
        ops: vec![Op::CreateNode {
            temp_key: Some("$a".into()),
            node_type: TypeKey::from("item"),
            fields: serde_json::json!({ "title": "First" }).as_object().unwrap().clone(),
        }],
        expect: vec![],
    };
    let key = IdempotencyKey::parse("idem-key-0001").unwrap();
    let c1 = kernel
        .apply_tx(&actor, &space, cs.clone(), Some(key.clone()), false)
        .await
        .unwrap();
    assert_eq!(c1.revision, Revision(1));
    assert!(!c1.replayed);

    // Replay returns cached commit without advancing revision.
    let c2 = kernel
        .apply_tx(&actor, &space, cs, Some(key.clone()), false)
        .await
        .unwrap();
    assert_eq!(c2.revision, Revision(1));
    assert!(c2.replayed);

    // Reusing same key with different payload fails with IdempotencyKeyReused.
    let diff_cs = ChangeSet {
        ops: vec![Op::CreateNode {
            temp_key: None,
            node_type: TypeKey::from("item"),
            fields: serde_json::json!({ "title": "Different" }).as_object().unwrap().clone(),
        }],
        expect: vec![],
    };
    let err = kernel
        .apply_tx(&actor, &space, diff_cs.clone(), Some(key), false)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::IdempotencyKeyReused);

    // G5 Fencing: another writer acquires a newer epoch -> stale kernel gets ErrorCode::Fenced.
    let _new_epoch = storage
        .acquire_writer_epoch(&space, "other-host", 6_000, 30_000)
        .await
        .unwrap();
    let fenced_err = kernel
        .apply_tx(&actor, &space, diff_cs, None, false)
        .await
        .unwrap_err();
    assert_eq!(fenced_err.code, ErrorCode::Fenced);
}

async fn test_directional_on_delete_and_acyclic(storage: Arc<dyn StorageDriver>) {
    let clock = Arc::new(SimClock::new(10_000));
    let kernel = Kernel::with_clock_and_config(
        storage,
        clock.clone(),
        KernelConfig::default(),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("space-edges").unwrap();
    kernel
        .create_space(&actor, space.clone(), demo_ontology(), None)
        .await
        .unwrap();

    // Create item + thread + 2 comments atomically.
    let c1 = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: Some("$item".into()),
                        node_type: TypeKey::from("item"),
                        fields: serde_json::json!({ "title": "Ship core" }).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$thread".into()),
                        node_type: TypeKey::from("thread"),
                        fields: serde_json::Map::new(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$thread".into()),
                        kind: EdgeKindKey::from("discusses"),
                        to: EndpointInput::Local(NodeRef::TempKey("$item".into())),
                        props: serde_json::Map::new(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$c1".into()),
                        node_type: TypeKey::from("comment"),
                        fields: serde_json::json!({ "thread_id": "t1", "body": "hello" })
                            .as_object()
                            .unwrap()
                            .clone(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$c1".into()),
                        kind: EdgeKindKey::from("in_thread"),
                        to: EndpointInput::Local(NodeRef::TempKey("$thread".into())),
                        props: serde_json::Map::new(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$c2".into()),
                        node_type: TypeKey::from("comment"),
                        fields: serde_json::json!({ "thread_id": "t1", "body": "world" })
                            .as_object()
                            .unwrap()
                            .clone(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$c2".into()),
                        kind: EdgeKindKey::from("in_thread"),
                        to: EndpointInput::Local(NodeRef::TempKey("$thread".into())),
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

    let item_id = c1.results[0].node_id.unwrap();
    let thread_id = c1.results[1].node_id.unwrap();
    let c1_id = c1.results[3].node_id.unwrap();
    let c2_id = c1.results[5].node_id.unwrap();

    // Deleting comment c1 (on_delete_from=detach) MUST NOT delete the thread!
    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::DeleteNode {
                    target: NodeRef::Id(c1_id),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    assert!(kernel.get_node(&actor, &space, thread_id).await.is_ok());

    // Deleting item cascades to thread -> cascades to c2 (on_delete_to=cascade).
    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::DeleteNode {
                    target: NodeRef::Id(item_id),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        kernel.get_node(&actor, &space, thread_id).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    assert_eq!(
        kernel.get_node(&actor, &space, c2_id).await.unwrap_err().code,
        ErrorCode::NotFound
    );

    // Acyclic & External pattern & PatchEdge tests.
    let c2 = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: Some("$a".into()),
                        node_type: TypeKey::from("item"),
                        fields: serde_json::json!({ "title": "A" }).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$b".into()),
                        node_type: TypeKey::from("item"),
                        fields: serde_json::json!({ "title": "B" }).as_object().unwrap().clone(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$a".into()),
                        kind: EdgeKindKey::from("blocks"),
                        to: EndpointInput::Local(NodeRef::TempKey("$b".into())),
                        props: serde_json::json!({ "note": "v1" }).as_object().unwrap().clone(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$a".into()),
                        kind: EdgeKindKey::from("blocks"),
                        to: EndpointInput::External("https://github.com/org/repo/pull/1".into()),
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
    let a = c2.results[0].node_id.unwrap();
    let b = c2.results[1].node_id.unwrap();

    // Closing cycle b -> a fails with CycleDetected.
    let cyc = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::LinkEdge {
                    from: NodeRef::Id(b),
                    kind: EdgeKindKey::from("blocks"),
                    to: EndpointInput::Local(NodeRef::Id(a)),
                    props: serde_json::Map::new(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(cyc.code, ErrorCode::CycleDetected);

    // Duplicate LinkEdge fails with EdgeAlreadyExists; PatchEdge updates props preserving created_at_ms.
    let dup = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::LinkEdge {
                    from: NodeRef::Id(a),
                    kind: EdgeKindKey::from("blocks"),
                    to: EndpointInput::Local(NodeRef::Id(b)),
                    props: serde_json::Map::new(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(dup.code, ErrorCode::EdgeAlreadyExists);

    clock.advance_ms(500);
    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::PatchEdge {
                    from: NodeRef::Id(a),
                    kind: EdgeKindKey::from("blocks"),
                    to: EndpointInput::Local(NodeRef::Id(b)),
                    props: serde_json::json!({ "note": "v2" }).as_object().unwrap().clone(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    let edges = kernel
        .list_edges_out(&actor, &space, a, Some(&EdgeKindKey::from("blocks")))
        .await
        .unwrap();
    let local_edge = edges.iter().find(|e| e.to == Endpoint::Local(b)).unwrap();
    assert_eq!(local_edge.props["note"], "v2");
    assert_eq!(local_edge.created_at_ms, 10_000);

    // Deleting b fails with EdgeConstraintViolation (on_delete_to=restrict).
    let restricted = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::DeleteNode {
                    target: NodeRef::Id(b),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(restricted.code, ErrorCode::EdgeConstraintViolation);

    // Bad external_pattern rejected.
    let bad_ext = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::LinkEdge {
                    from: NodeRef::Id(a),
                    kind: EdgeKindKey::from("blocks"),
                    to: EndpointInput::External("https://evil.example/1".into()),
                    props: serde_json::Map::new(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(bad_ext.code, ErrorCode::EdgeConstraintViolation);
}

async fn test_order_preserving_indexes_and_uniqueness(storage: Arc<dyn StorageDriver>) {
    let clock = Arc::new(SimClock::new(20_000));
    let kernel = Kernel::with_clock_and_config(
        storage,
        clock.clone(),
        KernelConfig::default(),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("space-idx").unwrap();
    kernel
        .create_space(&actor, space.clone(), demo_ontology(), None)
        .await
        .unwrap();

    for (title, prio, slug) in [
        ("High", 100, Some("high")),
        ("Neg", -5, Some("neg")),
        ("Mid", 20, None),
        ("Low", -100, None),
    ] {
        clock.advance_ms(10);
        let mut fields = serde_json::json!({ "title": title, "priority": prio })
            .as_object()
            .unwrap()
            .clone();
        if let Some(s) = slug {
            fields.insert("slug".into(), serde_json::json!(s));
        }
        kernel
            .apply_tx(
                &actor,
                &space,
                ChangeSet {
                    ops: vec![Op::CreateNode {
                        temp_key: None,
                        node_type: TypeKey::from("item"),
                        fields,
                    }],
                    expect: vec![],
                },
                None,
                false,
            )
            .await
            .unwrap();
    }

    // Order-preserving binary tuple ensures -100 < -5 < 20 < 100 across all drivers!
    let res = kernel
        .query_nodes(
            &actor,
            &space,
            QueryRequest {
                index_name: Some("by_priority".into()),
                limit: 10,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let priorities: Vec<i64> = res
        .nodes
        .iter()
        .map(|n| n.fields["priority"].as_i64().unwrap())
        .collect();
    assert_eq!(priorities, vec![-100, -5, 20, 100]);

    // Prefix scan for exact priority == 20.
    let prefix = encode_tuple(&[TupleValue::Int(20)]).unwrap();
    let exact = kernel
        .query_nodes(
            &actor,
            &space,
            QueryRequest {
                index_name: Some("by_priority".into()),
                index_prefix: prefix,
                limit: 10,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(exact.nodes.len(), 1);
    assert_eq!(exact.nodes[0].fields["title"], "Mid");

    // Unique index violation on duplicate slug ("high"), while sparse nodes without slug succeeded!
    let dup = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("item"),
                    fields: serde_json::json!({ "title": "Dup", "slug": "high" })
                        .as_object()
                        .unwrap()
                        .clone(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(dup.code, ErrorCode::OntologyViolation);
}

struct MiniStatePlugin;

#[async_trait::async_trait]
impl GraphPlugin for MiniStatePlugin {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: PluginId::from("test.state"),
            traits: vec![TraitDef {
                key: TraitKey::from("test.stateful"),
                owner_plugin: Some(PluginId::from("test.state")),
                config_schema: serde_json::json!({ "type": "object" }),
                fields_schema: serde_json::json!({
                    "type": "object",
                    "properties": { "state": { "type": "string" } }
                }),
                owned_fields: vec!["state".into()],
                allow_direct_write: false,
                indexes: vec![],
            }],
            default_node_types: BTreeMap::new(),
            default_edge_types: BTreeMap::new(),
            commands: vec![],
        }
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), plug_model::ApiError> {
        let new_nodes: Vec<NodeId> = ctx
            .nodes
            .keys()
            .filter(|id| !ctx.before_nodes.contains_key(id))
            .copied()
            .collect();
        for id in new_nodes {
            if ctx.owned_fields_by_node.contains_key(&id) {
                ctx.set_owned_field(id, "state", serde_json::json!("open"))?;
            }
        }
        for intent in ctx.intents {
            if intent.kind.as_str() == "set_state"
                && let Some(target) = intent.target
            {
                ctx.set_owned_field(target, "state", intent.payload["to"].clone())?;
                ctx.set_plugin_state(b"last_transition".to_vec(), b"closed".to_vec(), None);
            }
        }
        Ok(())
    }

    async fn before_commit_validate(&self, ctx: &ValidationPhaseCtx<'_>) -> Result<(), plug_model::ApiError> {
        // Verify plugin can read its own staged plugin_state in Phase 2.
        let _ = ctx.get_plugin_state(b"last_transition").await?;
        Ok(())
    }

    async fn handle_command(
        &self,
        _space_id: &SpaceId,
        _actor: &ActorContext,
        cmd: &PluginCommand,
        _reader: &dyn plug_plugin_api::StorageReader,
        _now_ms: i64,
    ) -> Result<PluginCommandPlan, plug_model::ApiError> {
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
                plugin_id: PluginId::from("test.state"),
                kind: "set_state".into(),
                target: Some(target),
                payload: serde_json::json!({ "to": cmd.params["to"] }),
            }],
        })
    }
}

async fn test_owned_fields_two_phase_plugin_and_private_state(storage: Arc<dyn StorageDriver>) {
    let clock = Arc::new(SimClock::new(30_000));
    let kernel = Kernel::with_clock_and_config(
        storage.clone(),
        clock,
        KernelConfig::default(),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![Arc::new(MiniStatePlugin)],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("space-plugin").unwrap();

    let mut doc = OntologyDocument::empty();
    doc.node_types.insert(
        TypeKey::from("ticket"),
        NodeTypeDef {
            display_name: "Ticket".into(),
            compose: vec![TraitUse {
                trait_key: TraitKey::from("test.stateful"),
                config: serde_json::json!({}),
            }],
            fields_schema: serde_json::json!({ "type": "object" }),
            indexes: vec![],
        },
    );
    kernel.create_space(&actor, space.clone(), doc, None).await.unwrap();

    // Direct write to owned field `state` MUST fail with OwnedFieldProtected.
    let err = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("ticket"),
                    fields: serde_json::json!({ "state": "hacked" }).as_object().unwrap().clone(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::OwnedFieldProtected);

    // Creating without `state` lets Phase 1 initialize it to "open".
    let c = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("ticket"),
                    fields: serde_json::Map::new(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    let tid = c.results[0].node_id.unwrap();
    assert_eq!(c.results[0].node.as_ref().unwrap().fields["state"], "open");

    // Transition via plugin command succeeds and writes plugin_state privately (not in revisions).
    let c2 = kernel
        .invoke_plugin_command(
            &actor,
            &space,
            PluginCommand {
                plugin_id: PluginId::from("test.state"),
                name: "transition".into(),
                params: serde_json::json!({ "node_id": tid.to_string(), "to": "closed" }),
            },
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(c2.results[0].node.as_ref().unwrap().fields["state"], "closed");

    let reader = storage.snapshot(&space).await.unwrap();
    assert_eq!(
        reader
            .get_plugin_state(&PluginId::from("test.state"), b"last_transition", 30_000)
            .await
            .unwrap(),
        Some(b"closed".to_vec())
    );
    // Different plugin namespace sees None.
    assert_eq!(
        reader
            .get_plugin_state(&PluginId::from("other.plugin"), b"last_transition", 30_000)
            .await
            .unwrap(),
        None
    );
}

async fn test_rail_plan_and_apply_with_delta_revalidation(storage: Arc<dyn StorageDriver>) {
    let clock = Arc::new(SimClock::new(40_000));
    let kernel = Kernel::with_clock_and_config(
        storage,
        clock,
        KernelConfig::default(),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("space-rail").unwrap();
    kernel
        .create_space(&actor, space.clone(), demo_ontology(), None)
        .await
        .unwrap();

    // Create an item before rail.plan.
    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("item"),
                    fields: serde_json::json!({ "title": "v1 item", "priority": 1 })
                        .as_object()
                        .unwrap()
                        .clone(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();

    // Candidate ontology adds a new secondary index on `title`.
    let mut candidate = demo_ontology();
    candidate
        .node_types
        .get_mut(&TypeKey::from("item"))
        .unwrap()
        .indexes
        .push(IndexDef {
            name: "by_title".into(),
            keys: vec!["fields.title".into()],
            unique: false,
            sparse: true,
        });

    let plan = kernel
        .rail_plan(&actor, &space, candidate)
        .await
        .unwrap();
    assert!(plan.valid);
    assert_eq!(plan.affected_nodes, 1);

    // Concurrent live write happens between rail.plan and rail.apply (head_rev advances!).
    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("item"),
                    fields: serde_json::json!({ "title": "concurrent item", "priority": 2 })
                        .as_object()
                        .unwrap()
                        .clone(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();

    // rail.apply STILL succeeds because ontology_rev matched and delta node passed re-validation!
    let applied = kernel.rail_apply(&actor, &space, &plan, None).await.unwrap();
    assert_eq!(applied.revision, Revision(3));

    // New `by_title` index is backfilled and queryable immediately.
    let res = kernel
        .query_nodes(
            &actor,
            &space,
            QueryRequest {
                index_name: Some("by_title".into()),
                limit: 10,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let titles: Vec<&str> = res
        .nodes
        .iter()
        .map(|n| n.fields["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles, vec!["concurrent item", "v1 item"]);
}

async fn test_sparse_activity_pagination(storage: Arc<dyn StorageDriver>) {
    use crate::HistoryQuery;
    use plug_model::CommittedEntry;
    use plug_plugin_api::CommitBatch;

    let kernel = Kernel::new(
        storage.clone(),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("space-sparse-journal").unwrap();
    kernel
        .create_space(&actor, space.clone(), demo_ontology(), None)
        .await
        .unwrap();

    // Journal entries of private plugin checkpoints carry no public graph diffs.
    // Bracket 512 checkpoints with visible writes so the first page is completely
    // sparse and stops just before the oldest visible revision.
    let make_nodes = |count, field: &str| ChangeSet {
        ops: (0..count)
            .map(|_| Op::CreateNode {
                temp_key: None,
                node_type: "thread".into(),
                fields: serde_json::json!({"payload":field})
                    .as_object()
                    .unwrap()
                    .clone(),
            })
            .collect(),
        expect: vec![],
    };
    let first = kernel
        .apply_tx(&actor, &space, make_nodes(1, "first"), None, false)
        .await
        .unwrap();
    assert_eq!(first.revision, Revision(1));
    let meta = storage.get_space_meta(&space).await.unwrap().unwrap();
    let mut head = first.revision;
    for _ in 0..512 {
        let entry = CommittedEntry {
            rev: head.next(),
            actor_id: actor.id.clone(),
            timestamp_ms: meta.last_commit_ts_ms,
            ontology_rev: meta.ontology_rev,
            node_diffs: vec![],
            edge_diffs: vec![],
            redacted: false,
        };
        head = storage
            .commit(
                &space,
                meta.writer_epoch,
                CommitBatch {
                    expected_head_rev: head,
                    expected_ontology_rev: meta.ontology_rev,
                    commit_ts_ms: meta.last_commit_ts_ms,
                    new_ontology: None,
                    put_nodes: vec![],
                    delete_nodes: vec![],
                    put_edges: vec![],
                    delete_edges: vec![],
                    delete_indexes_for_nodes: vec![],
                    put_indexes: vec![],
                    plugin_state_ops: vec![],
                    pin_blobs: vec![],
                    entry,
                    idempotency: None,
                },
            )
            .await
            .unwrap();
    }
    let bulk = kernel
        .apply_tx(
            &actor,
            &space,
            make_nodes(201, &"x".repeat(4_600)),
            None,
            false,
        )
        .await
        .unwrap();
    let first_page = kernel
        .query_history(
            &actor,
            &space,
            HistoryQuery {
                limit: 1,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(first_page.entries.len(), 1);
    assert_eq!(first_page.entries[0].rev, bulk.revision);
    assert_eq!(first_page.entries[0].changes_truncated, 1);
    assert_eq!(first_page.entries[0].changes.len(), 200);
    assert!(serde_json::to_vec(&first_page).unwrap().len() <= 256 * 1024);
    assert_eq!(first_page.next_before_rev, Some(bulk.revision));
    let empty = kernel
        .query_history(
            &actor,
            &space,
            HistoryQuery {
                before_rev: first_page.next_before_rev,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(empty.entries.is_empty() && empty.scan_limit_reached);
    assert_eq!(empty.next_before_rev, Some(Revision(2)));
    let last = kernel
        .query_history(
            &actor,
            &space,
            HistoryQuery {
                before_rev: empty.next_before_rev,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(last.entries.len(), 1);
    assert_eq!(last.entries[0].rev, first.revision);
    assert_eq!(last.next_before_rev, None);
}

async fn test_history_redaction_preserves_gapless_revisions(storage: Arc<dyn StorageDriver>) {
    let clock = Arc::new(SimClock::new(50_000));
    let kernel = Kernel::with_clock_and_config(
        storage,
        clock,
        KernelConfig::default(),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("space-redact").unwrap();
    kernel
        .create_space(&actor, space.clone(), demo_ontology(), None)
        .await
        .unwrap();

    for title in ["one", "two"] {
        kernel
            .apply_tx(
                &actor,
                &space,
                ChangeSet {
                    ops: vec![Op::CreateNode {
                        temp_key: None,
                        node_type: TypeKey::from("item"),
                        fields: serde_json::json!({ "title": title })
                            .as_object()
                            .unwrap()
                            .clone(),
                    }],
                    expect: vec![],
                },
                None,
                false,
            )
            .await
            .unwrap();
    }

    kernel
        .redact_revision(&actor, &space, Revision(1))
        .await
        .unwrap();

    let hist = kernel
        .history(&actor, &space, Revision::ZERO, 10)
        .await
        .unwrap();
    assert_eq!(hist.len(), 2);
    assert_eq!(hist[0].rev, Revision(1));
    assert!(hist[0].redacted);
    assert!(hist[0].node_diffs.is_empty());
    assert_eq!(hist[1].rev, Revision(2));
    assert!(!hist[1].redacted);
    assert_eq!(hist[1].node_diffs.len(), 1);

    // Reverse seeks use the same tombstones and ordering across memory, both
    // SQLite snapshot modes, PostgreSQL, and the staged overlay view.
    let raw = kernel.storage().snapshot(&space).await.unwrap();
    let overlay = crate::OverlayReader::new(raw.as_ref());
    let authorized = kernel.authorized_snapshot(&actor, &space).await.unwrap();
    for reader in [raw.as_ref(), &overlay, &authorized] as [&dyn plug_plugin_api::StorageReader; 3]
    {
        assert_eq!(
            reader.scan_revisions_desc(None, 10).await.unwrap(),
            vec![hist[1].clone(), hist[0].clone()]
        );
        assert_eq!(
            reader
                .scan_revisions_desc(Some(Revision(u64::MAX)), 1)
                .await
                .unwrap(),
            hist[1..]
        );
        assert_eq!(
            reader
                .scan_revisions_desc(Some(Revision(2)), 10)
                .await
                .unwrap(),
            hist[..1]
        );
        assert!(
            reader
                .scan_revisions_desc(Some(Revision::ZERO), 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            reader
                .scan_revisions_desc(None, 0)
                .await
                .unwrap()
                .is_empty()
        );
    }
    drop(raw);
    let page = kernel
        .query_history(
            &actor,
            &space,
            crate::HistoryQuery {
                limit: 0,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].rev, Revision(2));
    assert_eq!(page.next_before_rev, Some(Revision(2)));
    let older = kernel
        .query_history(
            &actor,
            &space,
            crate::HistoryQuery {
                before_rev: page.next_before_rev,
                include_empty: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(older.entries.is_empty());
    assert_eq!(older.next_before_rev, None);
}

#[allow(dead_code)]
fn _assert_storage_error_send_sync() {
    fn assert_ss<T: Send + Sync>() {}
    assert_ss::<StorageError>();
    assert_ss::<Digest>();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory_store::InMemoryStorageDriver;

    #[tokio::test]
    async fn in_memory_passes_full_conformance_suite() {
        let store = Arc::new(InMemoryStorageDriver::new());
        run_storage_conformance_suite(store).await;
    }
}

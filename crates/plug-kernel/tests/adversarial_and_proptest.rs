use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use plug_kernel::{
    AllowAllAuthorization, InMemoryStorageDriver, Kernel, KernelConfig, QueryRequest,
    MAX_CASCADE_DEPTH, MAX_CHANGESET_OPS, MAX_NODE_BYTES, MAX_QUERY_SCAN_ROWS,
};
use plug_model::{
    ActionKey, ActorId, ApiError, ChangeSet, Digest, EdgeKindKey, EdgeTypeDef, Endpoint,
    EndpointInput, ErrorCode, IndexDef, NodeId, NodeRef, NodeTypeDef, OnDeletePolicy,
    OntologyDocument, Op, PluginId, Precondition, Revision, SpaceId, TraitDef, TraitKey, TraitUse,
    TypeKey,
};
use plug_plugin_api::{
    ActorContext, AuthorizationAction, AuthorizationDecision, AuthorizationPlugin,
    AuthorizationRequest, AuthorizationResource, Clock, GraphPlugin, GraphPluginManifest,
    MutationPhaseCtx, PluginCommand, PluginCommandPlan, PluginStateOp, SimClock, StorageDriver,
    StorageReader, TokenCaveats,
};
use proptest::prelude::*;

fn adversarial_ontology() -> OntologyDocument {
    let mut doc = OntologyDocument::empty();

    doc.node_types.insert(
        TypeKey::from("box"),
        NodeTypeDef {
            display_name: "Box".into(),
            compose: vec![],
            fields_schema: serde_json::json!({
                "type": "object",
                "required": ["label"],
                "properties": {
                    "label": { "type": "string", "minLength": 1 },
                    "rank": { "type": "integer" },
                    "code": { "type": "string" },
                    "blob": { "type": "string" },
                    "hidden": { "type": "boolean" }
                },
                "additionalProperties": true
            }),
            indexes: vec![
                IndexDef {
                    name: "by_rank".into(),
                    keys: vec!["fields.rank".into(), "$created_at_ms".into()],
                    unique: false,
                    sparse: true,
                },
                IndexDef {
                    name: "by_code".into(),
                    keys: vec!["fields.code".into()],
                    unique: true,
                    sparse: true,
                },
            ],
        },
    );

    // Acyclic edge with Restrict on target delete
    doc.edge_types.insert(
        EdgeKindKey::from("depends_on"),
        EdgeTypeDef {
            from_types: vec![TypeKey::from("box")],
            to_types: vec![TypeKey::from("box")],
            acyclic: true,
            max_out: Some(3),
            on_delete_from: OnDeletePolicy::Detach,
            on_delete_to: OnDeletePolicy::Restrict,
            ..Default::default()
        },
    );

    // Non-acyclic cascade edge (from -> to cascades to `to` when `from` is deleted)
    doc.edge_types.insert(
        EdgeKindKey::from("owns"),
        EdgeTypeDef {
            from_types: vec![TypeKey::from("box")],
            to_types: vec![TypeKey::from("box")],
            acyclic: false,
            on_delete_from: OnDeletePolicy::Cascade,
            on_delete_to: OnDeletePolicy::Detach,
            ..Default::default()
        },
    );

    // Simple detachable non-acyclic edge
    doc.edge_types.insert(
        EdgeKindKey::from("relates"),
        EdgeTypeDef {
            from_types: vec![TypeKey::from("box")],
            to_types: vec![TypeKey::from("box")],
            allow_external: true,
            on_delete_from: OnDeletePolicy::Detach,
            on_delete_to: OnDeletePolicy::Detach,
            ..Default::default()
        },
    );

    doc
}

// ============================================================================
// 1. ADVERSARIAL CASCADE & ROLLBACK ATOMICITY TESTS
// ============================================================================

#[tokio::test]
async fn multi_op_failure_rolls_back_all_nodes_edges_unique_indexes_and_revs() {
    let storage = Arc::new(InMemoryStorageDriver::new());
    let kernel = Kernel::new(
        storage.clone(),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("adv-rollback").unwrap();
    kernel
        .create_space(&actor, space.clone(), adversarial_ontology(), None)
        .await
        .unwrap();

    // Op 1 is valid (creates node with unique code "u1"); Op 2 fails schema (empty label).
    let err = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: Some("$good".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "ok", "code": "u1" })
                            .as_object()
                            .unwrap()
                            .clone(),
                    },
                    Op::CreateNode {
                        temp_key: None,
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "" })
                            .as_object()
                            .unwrap()
                            .clone(),
                    },
                ],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::OntologyViolation);

    // Space head_rev must still be 0 and unique code "u1" must still be free!
    assert_eq!(
        kernel.get_space_meta(&space).await.unwrap().unwrap().head_rev,
        Revision::ZERO
    );
    let c = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("box"),
                    fields: serde_json::json!({ "label": "fresh", "code": "u1" })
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
    assert_eq!(c.revision, Revision(1));
}

#[tokio::test]
async fn diamond_and_cyclic_cascades_terminate_cleanly_without_double_counting() {
    let kernel = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("adv-cascade-shapes").unwrap();
    kernel
        .create_space(&actor, space.clone(), adversarial_ontology(), None)
        .await
        .unwrap();

    // Diamond: A -> B, A -> C, B -> D, C -> D (all `owns`, on_delete_from = Cascade)
    let c = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: Some("$a".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "A" }).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$b".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "B" }).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$c".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "C" }).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$d".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "D" }).as_object().unwrap().clone(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$a".into()),
                        kind: EdgeKindKey::from("owns"),
                        to: EndpointInput::Local(NodeRef::TempKey("$b".into())),
                        props: serde_json::Map::new(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$a".into()),
                        kind: EdgeKindKey::from("owns"),
                        to: EndpointInput::Local(NodeRef::TempKey("$c".into())),
                        props: serde_json::Map::new(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$b".into()),
                        kind: EdgeKindKey::from("owns"),
                        to: EndpointInput::Local(NodeRef::TempKey("$d".into())),
                        props: serde_json::Map::new(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$c".into()),
                        kind: EdgeKindKey::from("owns"),
                        to: EndpointInput::Local(NodeRef::TempKey("$d".into())),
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
    let a = c.results[0].node_id.unwrap();
    let d = c.results[3].node_id.unwrap();

    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::DeleteNode {
                    target: NodeRef::Id(a),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        kernel.get_node(&actor, &space, d).await.unwrap_err().code,
        ErrorCode::NotFound
    );

    // Cyclic cascade: X -owns-> Y -owns-> X must terminate cleanly and delete both!
    let cyc = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: Some("$x".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "X" }).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$y".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "Y" }).as_object().unwrap().clone(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$x".into()),
                        kind: EdgeKindKey::from("owns"),
                        to: EndpointInput::Local(NodeRef::TempKey("$y".into())),
                        props: serde_json::Map::new(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$y".into()),
                        kind: EdgeKindKey::from("owns"),
                        to: EndpointInput::Local(NodeRef::TempKey("$x".into())),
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
    let x = cyc.results[0].node_id.unwrap();
    let y = cyc.results[1].node_id.unwrap();

    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::DeleteNode {
                    target: NodeRef::Id(x),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        kernel.get_node(&actor, &space, x).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    assert_eq!(
        kernel.get_node(&actor, &space, y).await.unwrap_err().code,
        ErrorCode::NotFound
    );
}

#[tokio::test]
async fn cascade_depth_overflow_and_deep_restrict_abort_atomically() {
    let kernel = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("adv-cascade-limits").unwrap();
    kernel
        .create_space(&actor, space.clone(), adversarial_ontology(), None)
        .await
        .unwrap();

    // Build chain of MAX_CASCADE_DEPTH + 2 nodes (depth 0..=17 -> exceeds 16).
    let chain_len = MAX_CASCADE_DEPTH + 2;
    let mut ops = Vec::new();
    for i in 0..chain_len {
        ops.push(Op::CreateNode {
            temp_key: Some(format!("$n{i}").into()),
            node_type: TypeKey::from("box"),
            fields: serde_json::json!({ "label": format!("N{i}") })
                .as_object()
                .unwrap()
                .clone(),
        });
        if i > 0 {
            ops.push(Op::LinkEdge {
                from: NodeRef::TempKey(format!("$n{}", i - 1).into()),
                kind: EdgeKindKey::from("owns"),
                to: EndpointInput::Local(NodeRef::TempKey(format!("$n{i}").into())),
                props: serde_json::Map::new(),
            });
        }
    }
    let c = kernel
        .apply_tx(&actor, &space, ChangeSet { ops, expect: vec![] }, None, false)
        .await
        .unwrap();
    let head = c.results[0].node_id.unwrap();

    let err = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::DeleteNode {
                    target: NodeRef::Id(head),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ClosureTooLarge);
    assert!(kernel.get_node(&actor, &space, head).await.is_ok());

    // Deep Restrict: A -owns-> B -owns-> C, and D -depends_on-> C (on_delete_to = Restrict).
    let deep = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: Some("$a".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "A" }).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$b".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "B" }).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$c".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "C" }).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$d".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "D" }).as_object().unwrap().clone(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$a".into()),
                        kind: EdgeKindKey::from("owns"),
                        to: EndpointInput::Local(NodeRef::TempKey("$b".into())),
                        props: serde_json::Map::new(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$b".into()),
                        kind: EdgeKindKey::from("owns"),
                        to: EndpointInput::Local(NodeRef::TempKey("$c".into())),
                        props: serde_json::Map::new(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$d".into()),
                        kind: EdgeKindKey::from("depends_on"),
                        to: EndpointInput::Local(NodeRef::TempKey("$c".into())),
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
    let a = deep.results[0].node_id.unwrap();
    let b = deep.results[1].node_id.unwrap();
    let c_node = deep.results[2].node_id.unwrap();

    let restrict_err = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::DeleteNode {
                    target: NodeRef::Id(a),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(restrict_err.code, ErrorCode::EdgeConstraintViolation);
    // All nodes must survive untouched.
    assert!(kernel.get_node(&actor, &space, a).await.is_ok());
    assert!(kernel.get_node(&actor, &space, b).await.is_ok());
    assert!(kernel.get_node(&actor, &space, c_node).await.is_ok());
}

// ============================================================================
// 2. OWNED FIELDS, ROGUE PLUGIN ISOLATION, AND BLOB PINNING ATTACKS
// ============================================================================

struct OwnerPluginA;
struct RoguePluginB;

#[async_trait]
impl GraphPlugin for OwnerPluginA {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: PluginId::from("plug.a"),
            traits: vec![TraitDef {
                key: TraitKey::from("plug.a.locked"),
                owner_plugin: Some(PluginId::from("plug.a")),
                config_schema: serde_json::json!({ "type": "object" }),
                fields_schema: serde_json::json!({ "type": "object" }),
                owned_fields: vec!["sealed".into()],
                allow_direct_write: false,
                indexes: vec![],
            }],
            default_node_types: BTreeMap::new(),
            default_edge_types: BTreeMap::new(),
            commands: vec![],
        }
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        let targets: Vec<(NodeId, Option<String>)> = ctx
            .nodes
            .iter()
            .filter(|(id, _)| ctx.owned_fields_by_node.contains_key(id))
            .map(|(id, n)| {
                (
                    *id,
                    n.fields
                        .get("pin_blob")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                )
            })
            .collect();
        for (id, pin_hex) in targets {
            ctx.set_owned_field(id, "sealed", serde_json::json!("v1"))?;
            if let Some(hex_str) = pin_hex {
                let digest = Digest::from_hex(&hex_str)?;
                ctx.pin_blob(digest);
            }
        }
        Ok(())
    }
}

#[async_trait]
impl GraphPlugin for RoguePluginB {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: PluginId::from("plug.rogue"),
            traits: vec![],
            default_node_types: BTreeMap::new(),
            default_edge_types: BTreeMap::new(),
            commands: vec![],
        }
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        // Attempt to tamper with plug.a's owned field if flag `trigger_rogue_write` is set.
        let targets: Vec<NodeId> = ctx
            .nodes
            .iter()
            .filter(|(_, n)| n.fields.get("trigger_rogue_write") == Some(&serde_json::json!(true)))
            .map(|(id, _)| *id)
            .collect();
        for id in targets {
            ctx.set_owned_field(id, "sealed", serde_json::json!("hijacked"))?;
        }
        Ok(())
    }

    async fn handle_command(
        &self,
        _space_id: &SpaceId,
        _actor: &ActorContext,
        _cmd: &PluginCommand,
        _reader: &dyn StorageReader,
        _now_ms: i64,
    ) -> Result<PluginCommandPlan, ApiError> {
        // Attempt to overwrite plug.a's private plugin_state!
        Ok(PluginCommandPlan {
            changeset: ChangeSet::default(),
            plugin_state_ops: vec![PluginStateOp::Set {
                plugin_id: PluginId::from("plug.a"),
                key: b"secret".to_vec(),
                value: b"pwned".to_vec(),
                expires_at_ms: None,
            }],
            pin_blobs: vec![],
            intents: vec![],
        })
    }
}

#[tokio::test]
async fn owned_field_null_delete_rogue_plugin_and_blob_pin_attacks_fail_closed() {
    let clock = Arc::new(SimClock::new(1_000));
    let kernel = Kernel::with_clock_and_config(
        Arc::new(InMemoryStorageDriver::new()),
        clock.clone(),
        KernelConfig::default(),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![Arc::new(OwnerPluginA), Arc::new(RoguePluginB)],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("adv-plugins").unwrap();

    let mut doc = OntologyDocument::empty();
    doc.node_types.insert(
        TypeKey::from("vault"),
        NodeTypeDef {
            display_name: "Vault".into(),
            compose: vec![TraitUse {
                trait_key: TraitKey::from("plug.a.locked"),
                config: serde_json::json!({}),
            }],
            fields_schema: serde_json::json!({ "type": "object" }),
            indexes: vec![],
        },
    );
    kernel.create_space(&actor, space.clone(), doc, None).await.unwrap();

    // 1. Create valid vault node -> `sealed` initialized by OwnerPluginA.
    let c = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("vault"),
                    fields: serde_json::Map::new(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    let vid = c.results[0].node_id.unwrap();
    assert_eq!(c.results[0].node.as_ref().unwrap().fields["sealed"], "v1");

    // 2. Trying to clear `sealed` via PatchNode { "sealed": null } fails with OwnedFieldProtected!
    let clear_err = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::PatchNode {
                    target: NodeRef::Id(vid),
                    fields: serde_json::json!({ "sealed": null }).as_object().unwrap().clone(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(clear_err.code, ErrorCode::OwnedFieldProtected);

    // 3. RoguePluginB attempting to mutate plug.a's owned field fails with OwnedFieldProtected!
    let rogue_field_err = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::PatchNode {
                    target: NodeRef::Id(vid),
                    fields: serde_json::json!({ "trigger_rogue_write": true })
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
    assert_eq!(rogue_field_err.code, ErrorCode::OwnedFieldProtected);

    // 4. RoguePluginB trying to write plug.a's plugin_state fails with Forbidden!
    let rogue_state_err = kernel
        .invoke_plugin_command(
            &actor,
            &space,
            PluginCommand {
                plugin_id: PluginId::from("plug.rogue"),
                name: "steal".into(),
                params: serde_json::json!({}),
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(rogue_state_err.code, ErrorCode::Forbidden);

    // 5. Pinning a real blob protects it from GC; pinning a nonexistent blob rolls back cleanly!
    let real_digest = kernel
        .put_blob(&actor, &space, Bytes::from_static(b"important-artifact"))
        .await
        .unwrap();
    let unpinned_digest = kernel
        .put_blob(&actor, &space, Bytes::from_static(b"abandoned-upload"))
        .await
        .unwrap();

    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("vault"),
                    fields: serde_json::json!({ "pin_blob": real_digest.to_hex() })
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

    clock.advance_ms(100_000);
    let swept = kernel
        .sweep_unpinned_blobs(&actor, &space, clock.now_ms() - 10_000)
        .await
        .unwrap();
    assert_eq!(swept, 1);
    assert!(kernel.get_blob(&actor, &space, real_digest).await.is_ok());
    assert_eq!(
        kernel.get_blob(&actor, &space, unpinned_digest).await.unwrap_err().code,
        ErrorCode::BlobNotFound
    );

    let fake_digest = Digest::of_bytes(b"never-uploaded");
    let bad_pin = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("vault"),
                    fields: serde_json::json!({ "pin_blob": fake_digest.to_hex() })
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
    assert_eq!(bad_pin.code, ErrorCode::NotFound);
}

// ============================================================================
// 3. RESOURCE CEILINGS, QUERY SCAN YIELD, CAVEATS, CLOCK ROLLBACK & RAILS
// ============================================================================

struct HideFirst2050Authorization;

#[async_trait]
impl AuthorizationPlugin for HideFirst2050Authorization {
    fn id(&self) -> &str {
        "hide-many"
    }

    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        if let AuthorizationAction::ReadNode = req.action
            && let AuthorizationResource::Node(n) = req.resource
            && n.fields.get("hidden") == Some(&serde_json::json!(true))
        {
            return Ok(AuthorizationDecision::Deny {
                reason: "hidden".into(),
                policy_id: None,
            });
        }
        Ok(AuthorizationDecision::Allow)
    }
}

#[tokio::test]
async fn resource_ceilings_and_resumable_query_scan_limit_yield() {
    let clock = Arc::new(SimClock::new(100_000));
    let kernel = Kernel::with_clock_and_config(
        Arc::new(InMemoryStorageDriver::new()),
        clock.clone(),
        KernelConfig::default(),
        vec![],
        vec![Arc::new(HideFirst2050Authorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("adv-limits").unwrap();
    kernel
        .create_space(&actor, space.clone(), adversarial_ontology(), None)
        .await
        .unwrap();

    // 1. ChangeSet > MAX_CHANGESET_OPS (1001 ops) rejected with PayloadTooLarge.
    let too_many: Vec<Op> = (0..=MAX_CHANGESET_OPS)
        .map(|i| Op::CreateNode {
            temp_key: None,
            node_type: TypeKey::from("box"),
            fields: serde_json::json!({ "label": format!("x{i}") })
                .as_object()
                .unwrap()
                .clone(),
        })
        .collect();
    let err = kernel
        .apply_tx(&actor, &space, ChangeSet { ops: too_many, expect: vec![] }, None, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PayloadTooLarge);

    // 2. Oversized node (> 256 KiB) rejected with PayloadTooLarge.
    let huge = "A".repeat(MAX_NODE_BYTES + 100);
    let err = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("box"),
                    fields: serde_json::json!({ "label": huge }).as_object().unwrap().clone(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PayloadTooLarge);

    // 3. Clock rollback monotonicity: jumping backward by 1 hour never produces earlier timestamps!
    let c1 = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("box"),
                    fields: serde_json::json!({ "label": "t1", "hidden": true })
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
    let ts1 = c1.results[0].node.as_ref().unwrap().created_at_ms;
    clock.set(ts1 - 3_600_000);
    let c2 = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("box"),
                    fields: serde_json::json!({ "label": "t2", "hidden": true })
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
    let ts2 = c2.results[0].node.as_ref().unwrap().created_at_ms;
    assert!(ts2 >= ts1, "expected monotonic commit ts {ts2} >= {ts1}");

    // 4. Query scan ceiling yield: insert 2,050 hidden nodes + 3 visible nodes in batches.
    for batch_idx in 0..5 {
        let mut ops = Vec::new();
        for j in 0..410 {
            let n = batch_idx * 410 + j;
            ops.push(Op::CreateNode {
                temp_key: None,
                node_type: TypeKey::from("box"),
                fields: serde_json::json!({ "label": format!("h{n}"), "rank": n as i64, "hidden": true })
                    .as_object()
                    .unwrap()
                    .clone(),
            });
        }
        kernel
            .apply_tx(&actor, &space, ChangeSet { ops, expect: vec![] }, None, false)
            .await
            .unwrap();
    }
    let vis_ops: Vec<Op> = (0..3)
        .map(|k| Op::CreateNode {
            temp_key: None,
            node_type: TypeKey::from("box"),
            fields: serde_json::json!({
                "label": format!("visible-{k}"),
                "rank": 10_000 + k as i64,
                "hidden": false
            })
            .as_object()
            .unwrap()
            .clone(),
        })
        .collect();
    kernel
        .apply_tx(&actor, &space, ChangeSet { ops: vis_ops, expect: vec![] }, None, false)
        .await
        .unwrap();

    // First query hits MAX_QUERY_SCAN_ROWS (2000) hidden rows, yields scan_limit_reached + cursor!
    let page1 = kernel
        .query_nodes(
            &actor,
            &space,
            QueryRequest {
                index_name: Some("by_rank".into()),
                limit: 10,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(page1.scan_limit_reached);
    assert!(page1.nodes.is_empty());
    assert!(page1.next_cursor.is_some());
    assert_eq!(MAX_QUERY_SCAN_ROWS, 2_000);

    // Resuming from cursor finds all 3 visible rows!
    let page2 = kernel
        .query_nodes(
            &actor,
            &space,
            QueryRequest {
                index_name: Some("by_rank".into()),
                cursor: page1.next_cursor,
                limit: 10,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!page2.scan_limit_reached);
    assert_eq!(page2.nodes.len(), 3);
    assert_eq!(page2.nodes[0].fields["label"], "visible-0");
}

struct DenyAllAuthorization;
struct AbstainAllAuthorization;
struct ExternalDenyCreateAuthorization;

#[async_trait]
impl AuthorizationPlugin for DenyAllAuthorization {
    fn id(&self) -> &str {
        "deny-all"
    }
    async fn authorize(&self, _req: &AuthorizationRequest<'_>) -> Result<AuthorizationDecision, ApiError> {
        Ok(AuthorizationDecision::Deny {
            reason: "explicit deny".into(),
            policy_id: Some("deny_rule".into()),
        })
    }
}

#[async_trait]
impl AuthorizationPlugin for AbstainAllAuthorization {
    fn id(&self) -> &str {
        "abstain-all"
    }
    async fn authorize(&self, _req: &AuthorizationRequest<'_>) -> Result<AuthorizationDecision, ApiError> {
        Ok(AuthorizationDecision::Abstain)
    }
}

#[async_trait]
impl AuthorizationPlugin for ExternalDenyCreateAuthorization {
    fn id(&self) -> &str {
        "tier2-deny-create"
    }
    fn is_in_process_safe(&self) -> bool {
        false
    }
    async fn authorize(&self, req: &AuthorizationRequest<'_>) -> Result<AuthorizationDecision, ApiError> {
        if matches!(req.action, AuthorizationAction::CreateNode) {
            return Ok(AuthorizationDecision::Deny {
                reason: "tier2 blocked create".into(),
                policy_id: None,
            });
        }
        Ok(AuthorizationDecision::Allow)
    }
}

// Grants depend on both the action and the actual node or edge seen in Step 4.
struct ResourceAuthorization;

#[async_trait]
impl AuthorizationPlugin for ResourceAuthorization {
    fn id(&self) -> &str {
        "test.resource"
    }

    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        assert_ne!(
            req.actor.id.as_str(),
            "system:vetoed",
            "external veto must short-circuit"
        );
        let matches_resource = match (&req.action, &req.resource) {
            (AuthorizationAction::SpaceAdmin, AuthorizationResource::Space) => true,
            (
                AuthorizationAction::CreateNode,
                AuthorizationResource::NodeMutation {
                    before: None,
                    after: Some(node),
                },
            )
            | (
                AuthorizationAction::DeleteNode,
                AuthorizationResource::NodeMutation {
                    before: Some(node),
                    after: None,
                },
            ) => node.node_type.as_str() == "box",
            (
                AuthorizationAction::PatchNode { changed_fields },
                AuthorizationResource::NodeMutation {
                    before: Some(old),
                    after: Some(new),
                },
            ) => {
                old.id == new.id
                    && old.fields["label"] != new.fields["label"]
                    && changed_fields.iter().any(|f| f == "label")
            }
            (
                AuthorizationAction::LinkEdge
                | AuthorizationAction::PatchEdge
                | AuthorizationAction::UnlinkEdge,
                AuthorizationResource::Edge(edge),
            ) => edge.kind.as_str() == "relates",
            _ => panic!("unexpected resource for {:?}", req.action),
        };
        Ok(
            if matches_resource && req.actor.id.as_str() == "system:permitted" {
                AuthorizationDecision::Allow
            } else {
                AuthorizationDecision::Abstain
            },
        )
    }
}

struct ExternalAuthorization;

#[async_trait]
impl AuthorizationPlugin for ExternalAuthorization {
    fn id(&self) -> &str {
        "test.external"
    }

    fn is_in_process_safe(&self) -> bool {
        false
    }

    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        assert!(matches!(req.resource, AuthorizationResource::Space));
        Ok(match req.actor.id.as_str() {
            "system:vetoed" => AuthorizationDecision::Deny {
                reason: "external veto".into(),
                policy_id: Some("veto".into()),
            },
            "system:externally-permitted" => AuthorizationDecision::Allow,
            _ => AuthorizationDecision::Abstain,
        })
    }
}

fn create_box(label: &str) -> Op {
    Op::CreateNode {
        temp_key: None,
        node_type: "box".into(),
        fields: [("label".into(), label.into())].into_iter().collect(),
    }
}

#[tokio::test]
async fn mixed_mutations_require_resource_grants_and_respect_external_vetoes() {
    let kernel = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![
            Arc::new(ResourceAuthorization),
            Arc::new(ExternalAuthorization),
        ],
        vec![],
        vec![],
    );
    let space = SpaceId::parse("mixed-mutations").unwrap();
    let permitted = ActorContext::system("permitted");
    kernel
        .create_space(&permitted, space.clone(), adversarial_ontology(), None)
        .await
        .unwrap();

    let tx = ChangeSet {
        ops: vec![create_box("veto")],
        expect: vec![],
    };
    let mut vetoed = ActorContext::system("vetoed");
    let err = kernel
        .apply_tx(&vetoed, &space, tx.clone(), None, false)
        .await
        .unwrap_err();
    assert_eq!(err.message, "external veto");
    assert_eq!(err.details.unwrap()["policy_id"], "veto");
    vetoed.caveats.allowed_actions = Some(vec![]);
    let err = kernel
        .apply_tx(&vetoed, &space, tx, None, false)
        .await
        .unwrap_err();
    assert!(err.message.contains("caveats forbid action"));
    assert!(
        kernel
            .get_space_meta(&space)
            .await
            .unwrap()
            .unwrap()
            .writer_holder
            .is_none()
    );

    // Try each negative case before committing the permitted operation. Later ops
    // use the node and edge actually created by the earlier commits.
    async fn check(kernel: &Kernel, space: &SpaceId, op: Op) -> NodeId {
        let tx = ChangeSet {
            ops: vec![op],
            expect: vec![],
        };
        for (actor, reason) in [
            ("unpermitted", "default-deny"),
            ("externally-permitted", "default-deny"),
            ("vetoed", "external veto"),
        ] {
            let err = kernel
                .apply_tx(&ActorContext::system(actor), space, tx.clone(), None, false)
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert!(err.message.contains(reason), "{err}");
        }
        kernel
            .apply_tx(&ActorContext::system("permitted"), space, tx, None, false)
            .await
            .unwrap()
            .results[0]
            .node_id
            .unwrap()
    }

    let id = check(&kernel, &space, create_box("before")).await;
    let from = NodeRef::Id(id);
    let kind = EdgeKindKey::from("relates");
    let to = EndpointInput::External("https://example.test".into());
    check(
        &kernel,
        &space,
        Op::PatchNode {
            target: from.clone(),
            fields: [("label".into(), "after".into())].into_iter().collect(),
        },
    )
    .await;
    check(
        &kernel,
        &space,
        Op::LinkEdge {
            from: from.clone(),
            kind: kind.clone(),
            to: to.clone(),
            props: Default::default(),
        },
    )
    .await;
    check(
        &kernel,
        &space,
        Op::PatchEdge {
            from: from.clone(),
            kind: kind.clone(),
            to: to.clone(),
            props: [("weight".into(), 1.into())].into_iter().collect(),
        },
    )
    .await;
    check(
        &kernel,
        &space,
        Op::UnlinkEdge {
            from: from.clone(),
            kind,
            to,
        },
    )
    .await;
    check(&kernel, &space, Op::DeleteNode { target: from }).await;
}

#[tokio::test]
async fn external_only_mutations_require_an_allow_and_enforce_caveats() {
    let kernel = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(ExternalAuthorization)],
        vec![],
        vec![],
    );
    let space = SpaceId::parse("external-only").unwrap();
    let allowed = ActorContext::system("externally-permitted");
    kernel
        .create_space(&allowed, space.clone(), adversarial_ontology(), None)
        .await
        .unwrap();
    let tx = ChangeSet {
        ops: vec![create_box("new")],
        expect: vec![],
    };

    let err = kernel
        .apply_tx(&ActorContext::anonymous(), &space, tx.clone(), None, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);
    assert!(err.message.contains("default-deny"));
    let mut restricted = allowed.clone();
    restricted.caveats.allowed_actions = Some(vec![]);
    let err = kernel
        .apply_tx(&restricted, &space, tx.clone(), None, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);
    assert!(err.message.contains("caveats forbid action"));
    let commit = kernel
        .apply_tx(&allowed, &space, tx, None, false)
        .await
        .unwrap();
    assert_eq!(commit.revision, Revision(1));
}

#[tokio::test]
async fn authorization_deny_overrides_allow_default_deny_and_tier2_precheck() {
    let space = SpaceId::parse("adv-authorization-chain").unwrap();
    let actor = ActorContext::anonymous();

    // 1. Allow followed by Deny -> Deny wins.
    let k1 = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(AllowAllAuthorization), Arc::new(DenyAllAuthorization)],
        vec![],
        vec![],
    );
    assert_eq!(
        k1.create_space(&actor, space.clone(), adversarial_ontology(), None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );

    // 2. All Abstain -> default-deny Forbidden.
    let k2 = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(AbstainAllAuthorization)],
        vec![],
        vec![],
    );
    assert_eq!(
        k2.create_space(&actor, space.clone(), adversarial_ontology(), None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );

    // 3. Tier 2 (is_in_process_safe = false) plugin blocks CreateNode before Commit Sequencer.
    let k3 = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(ExternalDenyCreateAuthorization)],
        vec![],
        vec![],
    );
    k3.create_space(&actor, space.clone(), adversarial_ontology(), None)
        .await
        .unwrap();
    let blocked = k3
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("box"),
                    fields: serde_json::json!({ "label": "nope" }).as_object().unwrap().clone(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(blocked.code, ErrorCode::Forbidden);

    // 4. TokenCaveats.allowed_targets blocks cascaded delete of a child not in allowed_targets!
    let k4 = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    k4.create_space(&actor, space.clone(), adversarial_ontology(), None)
        .await
        .unwrap();
    let c = k4
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: Some("$p".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "P" }).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$c".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "C" }).as_object().unwrap().clone(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$p".into()),
                        kind: EdgeKindKey::from("owns"),
                        to: EndpointInput::Local(NodeRef::TempKey("$c".into())),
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
    let p_id = c.results[0].node_id.unwrap();
    let c_id = c.results[1].node_id.unwrap();

    let scoped_actor = ActorContext {
        id: ActorId::new("user:scoped").unwrap(),
        authentication_plugin: "test".into(),
        caveats: TokenCaveats {
            allowed_spaces: Some(vec![space.clone()]),
            allowed_actions: Some(vec![ActionKey::from("delete_node")]),
            allowed_targets: Some(vec![p_id]), // does NOT include c_id!
            expires_at_ms: None,
        },
        claims: serde_json::Map::new(),
    };
    let caveat_err = k4
        .apply_tx(
            &scoped_actor,
            &space,
            ChangeSet {
                ops: vec![Op::DeleteNode {
                    target: NodeRef::Id(p_id),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(caveat_err.code, ErrorCode::Forbidden);
    assert!(k4.get_node(&actor, &space, p_id).await.is_ok());
    assert!(k4.get_node(&actor, &space, c_id).await.is_ok());
}

#[tokio::test]
async fn rail_apply_rejects_tampered_plan_and_invalidating_concurrent_delta() {
    let kernel = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("adv-rail").unwrap();
    kernel
        .create_space(&actor, space.clone(), adversarial_ontology(), None)
        .await
        .unwrap();

    // Candidate tightens schema: `rank` is now required on `box`.
    let mut strict_ont = adversarial_ontology();
    strict_ont
        .node_types
        .get_mut(&TypeKey::from("box"))
        .unwrap()
        .fields_schema = serde_json::json!({
        "type": "object",
        "required": ["label", "rank"],
        "properties": {
            "label": { "type": "string", "minLength": 1 },
            "rank": { "type": "integer" }
        }
    });

    let plan = kernel
        .rail_plan(&actor, &space, strict_ont.clone())
        .await
        .unwrap();

    // 1. Tampering with candidate ontology after rail_plan fails digest check (InvalidRequest).
    let mut tampered = plan.clone();
    tampered.candidate_ontology.version += 10;
    assert_eq!(
        kernel
            .rail_apply(&actor, &space, &tampered, None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidRequest
    );

    // 2. Concurrent write creates a `box` WITHOUT `rank` -> valid under v1, invalid under v2!
    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("box"),
                    fields: serde_json::json!({ "label": "no-rank" })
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

    // rail_apply MUST catch this in delta re-validation and reject with PlanStale!
    let err = kernel
        .rail_apply(&actor, &space, &plan, None)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PlanStale);
}

#[tokio::test]
async fn preconditions_detect_stale_rev_and_field_hash_changes() {
    let kernel = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("adv-precond").unwrap();
    kernel
        .create_space(&actor, space.clone(), adversarial_ontology(), None)
        .await
        .unwrap();

    let c = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("box"),
                    fields: serde_json::json!({ "label": "initial" })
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
    let nid = c.results[0].node_id.unwrap();

    // Wrong rev precondition -> PreconditionFailed.
    let err = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::PatchNode {
                    target: NodeRef::Id(nid),
                    fields: serde_json::json!({ "label": "updated" }).as_object().unwrap().clone(),
                }],
                expect: vec![Precondition {
                    target: Some(NodeRef::Id(nid)),
                    rev: Some(Revision(99)),
                    ontology_rev: None,
                    field: None,
                    value_hash: None,
                }],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PreconditionFailed);

    // Correct field value_hash succeeds; wrong one fails.
    let expected_hash = Digest::of_bytes(&serde_json::to_vec(&serde_json::json!("initial")).unwrap());
    let wrong_hash = Digest::of_bytes(&serde_json::to_vec(&serde_json::json!("other")).unwrap());
    assert_eq!(
        kernel
            .apply_tx(
                &actor,
                &space,
                ChangeSet {
                    ops: vec![Op::PatchNode {
                        target: NodeRef::Id(nid),
                        fields: serde_json::json!({ "label": "v2" }).as_object().unwrap().clone(),
                    }],
                    expect: vec![Precondition {
                        target: Some(NodeRef::Id(nid)),
                        rev: Some(Revision(1)),
                        ontology_rev: Some(1),
                        field: Some("label".into()),
                        value_hash: Some(wrong_hash),
                    }],
                },
                None,
                false,
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::PreconditionFailed
    );

    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::PatchNode {
                    target: NodeRef::Id(nid),
                    fields: serde_json::json!({ "label": "v2" }).as_object().unwrap().clone(),
                }],
                expect: vec![Precondition {
                    target: Some(NodeRef::Id(nid)),
                    rev: Some(Revision(1)),
                    ontology_rev: Some(1),
                    field: Some("label".into()),
                    value_hash: Some(expected_hash),
                }],
            },
            None,
            false,
        )
        .await
        .unwrap();
}

// ============================================================================
// 4. REGRESSION TESTS FOR ADVERSARIAL AUDIT BUGS
// ============================================================================

#[tokio::test]
async fn dry_run_enforces_unique_indexes_and_allows_atomic_unique_key_swap() {
    let kernel = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("adv-dryrun-uniq").unwrap();
    kernel
        .create_space(&actor, space.clone(), adversarial_ontology(), None)
        .await
        .unwrap();

    // 1. dry_run catches intra-ChangeSet duplicate unique key!
    let dup_intra = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: None,
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "a", "code": "dup" })
                            .as_object()
                            .unwrap()
                            .clone(),
                    },
                    Op::CreateNode {
                        temp_key: None,
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "b", "code": "dup" })
                            .as_object()
                            .unwrap()
                            .clone(),
                    },
                ],
                expect: vec![],
            },
            None,
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(dup_intra.code, ErrorCode::OntologyViolation);

    // 2. Create two nodes with codes "c1" and "c2".
    let c = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: None,
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "a", "code": "c1" })
                            .as_object()
                            .unwrap()
                            .clone(),
                    },
                    Op::CreateNode {
                        temp_key: None,
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "b", "code": "c2" })
                            .as_object()
                            .unwrap()
                            .clone(),
                    },
                ],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    let id1 = c.results[0].node_id.unwrap();
    let id2 = c.results[1].node_id.unwrap();

    // 3. dry_run catches collision against existing stored node!
    let dup_stored = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("box"),
                    fields: serde_json::json!({ "label": "c", "code": "c1" })
                        .as_object()
                        .unwrap()
                        .clone(),
                }],
                expect: vec![],
            },
            None,
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(dup_stored.code, ErrorCode::OntologyViolation);

    // 4. Atomic swap of unique codes ("c1" <-> "c2") succeeds in BOTH dry_run and real commit!
    let swap = ChangeSet {
        ops: vec![
            Op::PatchNode {
                target: NodeRef::Id(id1),
                fields: serde_json::json!({ "code": "c2" }).as_object().unwrap().clone(),
            },
            Op::PatchNode {
                target: NodeRef::Id(id2),
                fields: serde_json::json!({ "code": "c1" }).as_object().unwrap().clone(),
            },
        ],
        expect: vec![],
    };
    kernel
        .apply_tx(&actor, &space, swap.clone(), None, true)
        .await
        .unwrap();
    kernel
        .apply_tx(&actor, &space, swap, None, false)
        .await
        .unwrap();
    assert_eq!(kernel.get_node(&actor, &space, id1).await.unwrap().fields["code"], "c2");
    assert_eq!(kernel.get_node(&actor, &space, id2).await.unwrap().fields["code"], "c1");
}

#[tokio::test]
async fn create_then_delete_temp_key_and_temp_key_precondition_behave_cleanly() {
    let kernel = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("adv-temp-lifecycle").unwrap();
    kernel
        .create_space(&actor, space.clone(), adversarial_ontology(), None)
        .await
        .unwrap();

    // Precondition with TempKey must be rejected as InvalidRequest (not silently ignored).
    let bad_pre = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: Some("$x".into()),
                    node_type: TypeKey::from("box"),
                    fields: serde_json::json!({ "label": "x" }).as_object().unwrap().clone(),
                }],
                expect: vec![Precondition {
                    target: Some(NodeRef::TempKey("$x".into())),
                    rev: Some(Revision(1)),
                    ontology_rev: None,
                    field: None,
                    value_hash: None,
                }],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(bad_pre.code, ErrorCode::InvalidRequest);

    // Creating then deleting a transient `$tmp` node in the same ChangeSet produces zero phantom diffs.
    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: Some("$tmp".into()),
                        node_type: TypeKey::from("box"),
                        fields: serde_json::json!({ "label": "ephemeral" })
                            .as_object()
                            .unwrap()
                            .clone(),
                    },
                    Op::DeleteNode {
                        target: NodeRef::TempKey("$tmp".into()),
                    },
                ],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    let hist = kernel.history(&actor, &space, Revision::ZERO, 10).await.unwrap();
    assert_eq!(hist.len(), 1);
    assert!(hist[0].node_diffs.is_empty(), "transient temp node must not emit phantom delete diff");
}

#[tokio::test]
async fn rail_apply_catches_concurrent_edge_only_commit_violating_candidate_edge_rules() {
    let kernel = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("adv-rail-edge-delta").unwrap();
    kernel
        .create_space(&actor, space.clone(), adversarial_ontology(), None)
        .await
        .unwrap();

    let c = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("box"),
                    fields: serde_json::json!({ "label": "host" }).as_object().unwrap().clone(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    let host_id = c.results[0].node_id.unwrap();

    // Candidate ontology tightens `relates`: disallows External endpoints!
    let mut tighter = adversarial_ontology();
    tighter
        .edge_types
        .get_mut(&EdgeKindKey::from("relates"))
        .unwrap()
        .allow_external = false;

    let plan = kernel.rail_plan(&actor, &space, tighter).await.unwrap();

    // Concurrent edge-only commit links an External endpoint (zero node_diffs, only edge_diffs!).
    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::LinkEdge {
                    from: NodeRef::Id(host_id),
                    kind: EdgeKindKey::from("relates"),
                    to: EndpointInput::External("https://example.com/1".into()),
                    props: serde_json::Map::new(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();

    // rail_apply MUST detect the concurrent edge-only commit and fail with PlanStale!
    let err = kernel
        .rail_apply(&actor, &space, &plan, None)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PlanStale);
}

// ============================================================================
// 5. PROPTEST STATEFUL RANDOM GRAPH FUZZER
// ============================================================================

#[derive(Clone, Debug)]
enum FuzzAction {
    Create { label: String, rank: i64, code: Option<u8> },
    Patch { idx: usize, rank: Option<i64>, code: Option<u8> },
    Delete { idx: usize },
    LinkDepends { from: usize, to: usize },
    LinkOwns { from: usize, to: usize },
    LinkExternal { from: usize, ext: u8 },
    PatchEdge { from: usize, to: usize, note: u8 },
    UnlinkDepends { from: usize, to: usize },
    MultiOpBatch { label: String, bad_second_op: bool },
}

fn fuzz_action_strategy() -> impl Strategy<Value = FuzzAction> {
    prop_oneof![
        4 => ("[a-z]{1,6}", -50i64..50i64, proptest::option::of(0u8..8u8))
            .prop_map(|(label, rank, code)| FuzzAction::Create { label, rank, code }),
        3 => (0usize..12, proptest::option::of(-50i64..50i64), proptest::option::of(0u8..8u8))
            .prop_map(|(idx, rank, code)| FuzzAction::Patch { idx, rank, code }),
        2 => (0usize..12).prop_map(|idx| FuzzAction::Delete { idx }),
        4 => (0usize..12, 0usize..12)
            .prop_map(|(from, to)| FuzzAction::LinkDepends { from, to }),
        2 => (0usize..12, 0usize..12)
            .prop_map(|(from, to)| FuzzAction::LinkOwns { from, to }),
        2 => (0usize..12, 0u8..4u8)
            .prop_map(|(from, ext)| FuzzAction::LinkExternal { from, ext }),
        2 => (0usize..12, 0usize..12, 0u8..10u8)
            .prop_map(|(from, to, note)| FuzzAction::PatchEdge { from, to, note }),
        2 => (0usize..12, 0usize..12)
            .prop_map(|(from, to)| FuzzAction::UnlinkDepends { from, to }),
        2 => ("[a-z]{1,6}", any::<bool>())
            .prop_map(|(label, bad_second_op)| FuzzAction::MultiOpBatch { label, bad_second_op }),
    ]
}

async fn assert_graph_invariants(storage: &Arc<InMemoryStorageDriver>, space: &SpaceId) {
    let reader = storage.snapshot(space).await.unwrap();
    let meta = reader.space_meta().await.unwrap();
    let nodes = reader.scan_nodes(None, None, 10_000).await.unwrap();
    let live_ids: BTreeSet<NodeId> = nodes.iter().map(|n| n.id).collect();

    // 1. Unique index `by_code` has zero duplicates across live nodes.
    let mut seen_codes = BTreeSet::new();
    for n in &nodes {
        if let Some(code) = n.fields.get("code").and_then(|v| v.as_str()) {
            assert!(
                seen_codes.insert(code.to_string()),
                "duplicate unique code '{code}' found in live nodes"
            );
        }
    }

    // 2. Zero dangling local edges & max_out respected & `depends_on` is strictly acyclic!
    let mut depends_adj: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    for n in &nodes {
        let out = reader.list_edges_out(n.id, None).await.unwrap();
        let mut dep_count = 0usize;
        for e in out {
            if let Endpoint::Local(tid) = e.to {
                assert!(
                    live_ids.contains(&tid),
                    "dangling local edge ({}, {}, {})",
                    e.from,
                    e.kind,
                    tid
                );
                if e.kind.as_str() == "depends_on" {
                    dep_count += 1;
                    depends_adj.entry(n.id).or_default().push(tid);
                }
            }
        }
        assert!(dep_count <= 3, "max_out=3 violated on depends_on");
    }

    // Cycle check via Kahn's topological sort on `depends_on`.
    let mut indeg: BTreeMap<NodeId, usize> = live_ids.iter().map(|&id| (id, 0)).collect();
    for targets in depends_adj.values() {
        for &t in targets {
            *indeg.entry(t).or_default() += 1;
        }
    }
    let mut q: VecDeque<NodeId> = indeg
        .iter()
        .filter(|&(_, &d)| d == 0)
        .map(|(&id, _)| id)
        .collect();
    let mut visited = 0usize;
    while let Some(u) = q.pop_front() {
        visited += 1;
        if let Some(nbrs) = depends_adj.get(&u) {
            for &v in nbrs {
                let d = indeg.get_mut(&v).unwrap();
                *d -= 1;
                if *d == 0 {
                    q.push_back(v);
                }
            }
        }
    }
    assert_eq!(visited, live_ids.len(), "cycle detected in acyclic depends_on graph!");

    // 3. Revisions are strictly gapless 1..=head_rev.
    let revs = reader.scan_revisions(Revision::ZERO, 10_000).await.unwrap();
    assert_eq!(revs.len() as u64, meta.head_rev.0);
    for (i, entry) in revs.iter().enumerate() {
        assert_eq!(entry.rev.0, (i + 1) as u64);
    }

    // 4. `by_rank` index scan returns nodes in strictly non-decreasing `rank` order!
    let idx_rows = reader.scan_index("by_rank", &[], None, 10_000).await.unwrap();
    let mut prev_rank: Option<i64> = None;
    for (_, nid) in idx_rows {
        assert!(live_ids.contains(&nid), "stale index entry for deleted node {nid}");
        let node = reader.get_node(nid).await.unwrap().unwrap();
        let r = node.fields["rank"].as_i64().unwrap();
        if let Some(p) = prev_rank {
            assert!(r >= p, "index order inverted: {r} < {p}");
        }
        prev_rank = Some(r);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn stateful_random_op_sequences_preserve_all_kernel_invariants(
        actions in prop::collection::vec(fuzz_action_strategy(), 1..40)
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let storage = Arc::new(InMemoryStorageDriver::new());
            let clock = Arc::new(SimClock::new(10_000));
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
            let space = SpaceId::parse("fuzz-space").unwrap();
            kernel
                .create_space(&actor, space.clone(), adversarial_ontology(), None)
                .await
                .unwrap();

            let mut known_ids: Vec<NodeId> = Vec::new();
            let mut expected_rev = 0u64;

            for act in actions {
                clock.advance_ms(1);
                let changeset = match act {
                    FuzzAction::Create { label, rank, code } => {
                        let mut f = serde_json::json!({ "label": label, "rank": rank })
                            .as_object()
                            .unwrap()
                            .clone();
                        if let Some(c) = code {
                            f.insert("code".into(), serde_json::json!(format!("c{c}")));
                        }
                        ChangeSet {
                            ops: vec![Op::CreateNode {
                                temp_key: None,
                                node_type: TypeKey::from("box"),
                                fields: f,
                            }],
                            expect: vec![],
                        }
                    }
                    FuzzAction::Patch { idx, rank, code } => {
                        if known_ids.is_empty() { continue; }
                        let id = known_ids[idx % known_ids.len()];
                        let mut f = serde_json::Map::new();
                        if let Some(r) = rank {
                            f.insert("rank".into(), serde_json::json!(r));
                        }
                        match code {
                            Some(c) => { f.insert("code".into(), serde_json::json!(format!("c{c}"))); }
                            None => { f.insert("code".into(), serde_json::Value::Null); }
                        }
                        ChangeSet {
                            ops: vec![Op::PatchNode { target: NodeRef::Id(id), fields: f }],
                            expect: vec![],
                        }
                    }
                    FuzzAction::Delete { idx } => {
                        if known_ids.is_empty() { continue; }
                        let id = known_ids[idx % known_ids.len()];
                        ChangeSet {
                            ops: vec![Op::DeleteNode { target: NodeRef::Id(id) }],
                            expect: vec![],
                        }
                    }
                    FuzzAction::LinkDepends { from, to } => {
                        if known_ids.is_empty() { continue; }
                        let a = known_ids[from % known_ids.len()];
                        let b = known_ids[to % known_ids.len()];
                        ChangeSet {
                            ops: vec![Op::LinkEdge {
                                from: NodeRef::Id(a),
                                kind: EdgeKindKey::from("depends_on"),
                                to: EndpointInput::Local(NodeRef::Id(b)),
                                props: serde_json::Map::new(),
                            }],
                            expect: vec![],
                        }
                    }
                    FuzzAction::LinkOwns { from, to } => {
                        if known_ids.is_empty() { continue; }
                        let a = known_ids[from % known_ids.len()];
                        let b = known_ids[to % known_ids.len()];
                        ChangeSet {
                            ops: vec![Op::LinkEdge {
                                from: NodeRef::Id(a),
                                kind: EdgeKindKey::from("owns"),
                                to: EndpointInput::Local(NodeRef::Id(b)),
                                props: serde_json::Map::new(),
                            }],
                            expect: vec![],
                        }
                    }
                    FuzzAction::LinkExternal { from, ext } => {
                        if known_ids.is_empty() { continue; }
                        let a = known_ids[from % known_ids.len()];
                        ChangeSet {
                            ops: vec![Op::LinkEdge {
                                from: NodeRef::Id(a),
                                kind: EdgeKindKey::from("relates"),
                                to: EndpointInput::External(format!("ext://{ext}").into()),
                                props: serde_json::Map::new(),
                            }],
                            expect: vec![],
                        }
                    }
                    FuzzAction::PatchEdge { from, to, note } => {
                        if known_ids.is_empty() { continue; }
                        let a = known_ids[from % known_ids.len()];
                        let b = known_ids[to % known_ids.len()];
                        ChangeSet {
                            ops: vec![Op::PatchEdge {
                                from: NodeRef::Id(a),
                                kind: EdgeKindKey::from("depends_on"),
                                to: EndpointInput::Local(NodeRef::Id(b)),
                                props: serde_json::json!({ "note": note }).as_object().unwrap().clone(),
                            }],
                            expect: vec![],
                        }
                    }
                    FuzzAction::UnlinkDepends { from, to } => {
                        if known_ids.is_empty() { continue; }
                        let a = known_ids[from % known_ids.len()];
                        let b = known_ids[to % known_ids.len()];
                        ChangeSet {
                            ops: vec![Op::UnlinkEdge {
                                from: NodeRef::Id(a),
                                kind: EdgeKindKey::from("depends_on"),
                                to: EndpointInput::Local(NodeRef::Id(b)),
                            }],
                            expect: vec![],
                        }
                    }
                    FuzzAction::MultiOpBatch { label, bad_second_op } => {
                        let mut ops = vec![Op::CreateNode {
                            temp_key: Some("$tmp".into()),
                            node_type: TypeKey::from("box"),
                            fields: serde_json::json!({ "label": label, "rank": 0 })
                                .as_object()
                                .unwrap()
                                .clone(),
                        }];
                        if bad_second_op {
                            ops.push(Op::LinkEdge {
                                from: NodeRef::TempKey("$tmp".into()),
                                kind: EdgeKindKey::from("depends_on"),
                                to: EndpointInput::Local(NodeRef::TempKey("$tmp".into())), // self-cycle!
                                props: serde_json::Map::new(),
                            });
                        } else {
                            ops.push(Op::PatchNode {
                                target: NodeRef::TempKey("$tmp".into()),
                                fields: serde_json::json!({ "rank": 7 }).as_object().unwrap().clone(),
                            });
                        }
                        ChangeSet { ops, expect: vec![] }
                    }
                };

                match kernel.apply_tx(&actor, &space, changeset, None, false).await {
                    Ok(commit) => {
                        expected_rev += 1;
                        assert_eq!(commit.revision.0, expected_rev);
                        for r in &commit.results {
                            if let Some(node) = &r.node
                                && !known_ids.contains(&node.id)
                            {
                                known_ids.push(node.id);
                            }
                        }
                    }
                    Err(err) => {
                        // Never panic or leak internal errors on valid random inputs.
                        assert_ne!(err.code, ErrorCode::InternalError, "unexpected internal error: {err}");
                        assert_eq!(
                            kernel.get_space_meta(&space).await.unwrap().unwrap().head_rev.0,
                            expected_rev
                        );
                    }
                }
            }

            assert_graph_invariants(&storage, &space).await;
        });
    }
}

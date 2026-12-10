use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use plug_kernel::{
    AllowAllAuthorization, CompiledOntology, InMemoryStorageDriver, Kernel, KernelConfig,
};
use plug_model::{
    ActionKey, ActorId, ApiError, BootstrapBatch, BootstrapPluginState, ChangeSet, EdgeKindKey,
    EdgeTypeDef, EndpointInput, ErrorCode, NodeRef, NodeTypeDef, OnDeletePolicy, OntologyDocument,
    Op, PluginId, Revision, SpaceId, TraitDef, TraitKey, TraitUse, TypeKey,
};
use plug_plugin_api::{
    ActorContext, AuthenticationOutcome, AuthenticationPlugin, AuthenticationRequest,
    AuthorizationAction, AuthorizationDecision, AuthorizationPlugin, AuthorizationRequest,
    AuthorizationResource, SimClock, StorageDriver, TokenCaveats, TransportKind,
};

struct RejectingAuth;

#[async_trait]
impl AuthenticationPlugin for RejectingAuth {
    fn id(&self) -> &str {
        "reject"
    }

    async fn authenticate(
        &self,
        req: &AuthenticationRequest,
    ) -> Result<AuthenticationOutcome, ApiError> {
        if req.bearer_token.as_deref() == Some("bad-token") {
            return Ok(AuthenticationOutcome::Rejected(ApiError::new(
                ErrorCode::Unauthenticated,
                "invalid bearer token",
            )));
        }
        Ok(AuthenticationOutcome::Abstain)
    }
}

struct TokenAuth {
    actor: ActorContext,
}

#[async_trait]
impl AuthenticationPlugin for TokenAuth {
    fn id(&self) -> &str {
        "token"
    }

    async fn authenticate(
        &self,
        req: &AuthenticationRequest,
    ) -> Result<AuthenticationOutcome, ApiError> {
        if req.bearer_token.is_some() {
            return Ok(AuthenticationOutcome::Authenticated(self.actor.clone()));
        }
        Ok(AuthenticationOutcome::Abstain)
    }
}

#[tokio::test]
async fn authentication_chain_fail_closed_and_caveat_enforcement() {
    let clock = Arc::new(SimClock::new(10_000));
    let space_a = SpaceId::parse("space-a").unwrap();
    let space_b = SpaceId::parse("space-b").unwrap();

    let actor = ActorContext {
        id: ActorId::new("user:alice").unwrap(),
        authentication_plugin: "token".into(),
        caveats: TokenCaveats {
            allowed_spaces: Some(vec![space_a.clone()]),
            allowed_actions: Some(vec![ActionKey::from("read_node")]),
            allowed_targets: None,
            expires_at_ms: Some(15_000),
        },
        claims: serde_json::Map::new(),
    };

    let kernel = Kernel::with_clock_and_config(
        Arc::new(InMemoryStorageDriver::new()),
        clock.clone(),
        KernelConfig::default(),
        vec![Arc::new(RejectingAuth), Arc::new(TokenAuth { actor })],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );

    // 1. Bad token is Rejected by first plugin and NEVER falls through to second plugin.
    let bad = kernel
        .authenticate(&AuthenticationRequest {
            space_id: space_a.clone(),
            transport: TransportKind::Http,
            bearer_token: Some("bad-token".into()),
            headers: BTreeMap::new(),
            client_cert_subject: None,
            remote_addr: None,
        })
        .await
        .unwrap_err();
    assert_eq!(bad.code, ErrorCode::Unauthenticated);

    // 2. All Abstain -> Unauthenticated.
    let none = kernel
        .authenticate(&AuthenticationRequest {
            space_id: space_a.clone(),
            transport: TransportKind::Http,
            bearer_token: None,
            headers: BTreeMap::new(),
            client_cert_subject: None,
            remote_addr: None,
        })
        .await
        .unwrap_err();
    assert_eq!(none.code, ErrorCode::Unauthenticated);

    // 3. Cross-Space replay blocked by allowed_spaces caveat.
    let cross = kernel
        .authenticate(&AuthenticationRequest {
            space_id: space_b.clone(),
            transport: TransportKind::Http,
            bearer_token: Some("good-token".into()),
            headers: BTreeMap::new(),
            client_cert_subject: None,
            remote_addr: None,
        })
        .await
        .unwrap_err();
    assert_eq!(cross.code, ErrorCode::Forbidden);

    // 4. Valid in space_a, then expires after clock advance.
    let authed = kernel
        .authenticate(&AuthenticationRequest {
            space_id: space_a.clone(),
            transport: TransportKind::Http,
            bearer_token: Some("good-token".into()),
            headers: BTreeMap::new(),
            client_cert_subject: None,
            remote_addr: None,
        })
        .await
        .unwrap();
    assert_eq!(authed.id.as_str(), "user:alice");

    clock.advance_ms(6_000);
    let expired = kernel
        .authenticate(&AuthenticationRequest {
            space_id: space_a,
            transport: TransportKind::Http,
            bearer_token: Some("good-token".into()),
            headers: BTreeMap::new(),
            client_cert_subject: None,
            remote_addr: None,
        })
        .await
        .unwrap_err();
    assert_eq!(expired.code, ErrorCode::TokenExpired);
}

struct FieldAndCascadeAuthorization;

#[async_trait]
impl AuthorizationPlugin for FieldAndCascadeAuthorization {
    fn id(&self) -> &str {
        "field-and-cascade"
    }

    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        match &req.action {
            AuthorizationAction::ReadNode => {
                if let AuthorizationResource::Node(n) = req.resource
                    && n.fields.get("secret") == Some(&serde_json::json!(true))
                {
                    return Ok(AuthorizationDecision::Deny {
                        reason: "secret node".into(),
                        policy_id: Some("hide_secret".into()),
                    });
                }
                Ok(AuthorizationDecision::Allow)
            }
            AuthorizationAction::PatchNode { changed_fields } => {
                if changed_fields.iter().any(|f| f.as_str() == "budget_cents") {
                    return Ok(AuthorizationDecision::Deny {
                        reason: "budget_cents is locked".into(),
                        policy_id: Some("lock_budget".into()),
                    });
                }
                Ok(AuthorizationDecision::Allow)
            }
            AuthorizationAction::DeleteNode => {
                if let AuthorizationResource::NodeMutation {
                    before: Some(n), ..
                } = req.resource
                    && n.fields.get("protected") == Some(&serde_json::json!(true))
                {
                    return Ok(AuthorizationDecision::Deny {
                        reason: "cannot delete protected child".into(),
                        policy_id: Some("protect_child".into()),
                    });
                }
                Ok(AuthorizationDecision::Allow)
            }
            _ => Ok(AuthorizationDecision::Allow),
        }
    }
}

#[tokio::test]
async fn field_level_acl_no_existence_oracle_and_cascaded_delete_authorization() {
    let storage = Arc::new(InMemoryStorageDriver::new());
    let kernel = Kernel::new(
        storage,
        vec![],
        vec![Arc::new(FieldAndCascadeAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("space-authorization").unwrap();

    let mut doc = OntologyDocument::empty();
    doc.node_types.insert(
        TypeKey::from("doc"),
        NodeTypeDef {
            display_name: "Doc".into(),
            compose: vec![],
            fields_schema: serde_json::json!({ "type": "object" }),
            indexes: vec![],
        },
    );
    doc.edge_types.insert(
        EdgeKindKey::from("child_of"),
        EdgeTypeDef {
            from_types: vec![TypeKey::from("doc")],
            to_types: vec![TypeKey::from("doc")],
            on_delete_from: OnDeletePolicy::Detach,
            on_delete_to: OnDeletePolicy::Cascade,
            ..Default::default()
        },
    );
    kernel.create_space(&actor, space.clone(), doc, None).await.unwrap();

    let c = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: Some("$parent".into()),
                        node_type: TypeKey::from("doc"),
                        fields: serde_json::json!({ "title": "P", "budget_cents": 100 })
                            .as_object()
                            .unwrap()
                            .clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$child".into()),
                        node_type: TypeKey::from("doc"),
                        fields: serde_json::json!({ "secret": true, "protected": true })
                            .as_object()
                            .unwrap()
                            .clone(),
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$child".into()),
                        kind: EdgeKindKey::from("child_of"),
                        to: EndpointInput::Local(NodeRef::TempKey("$parent".into())),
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
    let parent_id = c.results[0].node_id.unwrap();
    let child_id = c.results[1].node_id.unwrap();

    // No existence oracle: unauthorized get_node returns NotFound.
    assert_eq!(
        kernel.get_node(&actor, &space, child_id).await.unwrap_err().code,
        ErrorCode::NotFound
    );

    // Field-level ACL blocks patching `budget_cents`, allows patching `title`.
    let blocked = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::PatchNode {
                    target: NodeRef::Id(parent_id),
                    fields: serde_json::json!({ "budget_cents": 999 })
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
    assert_eq!(blocked.code, ErrorCode::Forbidden);

    kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::PatchNode {
                    target: NodeRef::Id(parent_id),
                    fields: serde_json::json!({ "title": "P2" }).as_object().unwrap().clone(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();

    // Deleting parent would cascade to protected child -> entire tx fails Forbidden, parent stays alive!
    let cas_err = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::DeleteNode {
                    target: NodeRef::Id(parent_id),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(cas_err.code, ErrorCode::Forbidden);
    assert!(kernel.get_node(&actor, &space, parent_id).await.is_ok());
}

struct SpaceAdminOnlyAuthorization;

#[async_trait]
impl AuthorizationPlugin for SpaceAdminOnlyAuthorization {
    fn id(&self) -> &str {
        "admin-only"
    }

    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        if matches!(req.action, AuthorizationAction::SpaceAdmin) {
            Ok(AuthorizationDecision::Allow)
        } else {
            Ok(AuthorizationDecision::Abstain)
        }
    }
}

#[tokio::test]
async fn atomic_space_bootstrap_works_under_default_deny() {
    let storage = Arc::new(InMemoryStorageDriver::new());
    let kernel = Kernel::new(
        storage.clone(),
        vec![],
        vec![Arc::new(SpaceAdminOnlyAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("space-boot").unwrap();

    let mut doc = OntologyDocument::empty();
    doc.node_types.insert(
        TypeKey::from("admin"),
        NodeTypeDef {
            display_name: "Admin".into(),
            compose: vec![],
            fields_schema: serde_json::json!({ "type": "object" }),
            indexes: vec![],
        },
    );

    let boot = BootstrapBatch {
        changeset: ChangeSet {
            ops: vec![Op::CreateNode {
                temp_key: Some("$admin".into()),
                node_type: TypeKey::from("admin"),
                fields: serde_json::json!({ "handle": "founder" })
                    .as_object()
                    .unwrap()
                    .clone(),
            }],
            expect: vec![],
        },
        plugin_state: vec![BootstrapPluginState {
            plugin_id: PluginId::from("std.principals"),
            key: b"bind:founder".to_vec(),
            value: b"ok".to_vec(),
            expires_at_ms: None,
        }],
    };

    let meta = kernel
        .create_space(&actor, space.clone(), doc, Some(boot))
        .await
        .unwrap();
    assert_eq!(meta.head_rev, Revision(1));

    let reader = storage.snapshot(&space).await.unwrap();
    assert_eq!(
        reader
            .get_plugin_state(&PluginId::from("std.principals"), b"bind:founder", 0)
            .await
            .unwrap(),
        Some(b"ok".to_vec())
    );
}

struct LockoutDetectingAuthorization;

#[async_trait]
impl AuthorizationPlugin for LockoutDetectingAuthorization {
    fn id(&self) -> &str {
        "lockout-detector"
    }

    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        let meta = req.reader.space_meta().await?;
        let ont = req.reader.get_ontology(meta.ontology_rev).await?;
        let lock_out = ont
            .as_ref()
            .and_then(|o| o.plugins.get(&PluginId::from("policy")))
            .and_then(|v| v.get("deny_rail_apply"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if lock_out && matches!(req.action, AuthorizationAction::RailApply) {
            return Ok(AuthorizationDecision::Deny {
                reason: "candidate ontology removes rail_apply".into(),
                policy_id: None,
            });
        }
        Ok(AuthorizationDecision::Allow)
    }
}

#[tokio::test]
async fn rail_plan_refuses_admin_lockout() {
    let kernel = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(LockoutDetectingAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("space-lockout").unwrap();
    kernel
        .create_space(&actor, space.clone(), OntologyDocument::empty(), None)
        .await
        .unwrap();

    let mut bad_candidate = OntologyDocument::empty();
    bad_candidate.plugins.insert(
        PluginId::from("policy"),
        serde_json::json!({ "deny_rail_apply": true }),
    );
    let err = kernel
        .rail_plan(&actor, &space, bad_candidate)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::LockoutRefused);
}

#[test]
fn trait_composition_rejects_owned_field_collisions_and_duplicates() {
    let space = SpaceId::parse("space-comp").unwrap();
    let mut doc = OntologyDocument::empty();
    doc.traits.insert(
        TraitKey::from("t1"),
        TraitDef {
            key: TraitKey::from("t1"),
            owner_plugin: None,
            config_schema: serde_json::json!({ "type": "object" }),
            fields_schema: serde_json::json!({ "type": "object" }),
            owned_fields: vec!["status".into()],
            allow_direct_write: false,
            indexes: vec![],
        },
    );
    doc.traits.insert(
        TraitKey::from("t2"),
        TraitDef {
            key: TraitKey::from("t2"),
            owner_plugin: None,
            config_schema: serde_json::json!({ "type": "object" }),
            fields_schema: serde_json::json!({ "type": "object" }),
            owned_fields: vec!["status".into()],
            allow_direct_write: false,
            indexes: vec![],
        },
    );
    doc.node_types.insert(
        TypeKey::from("task"),
        NodeTypeDef {
            display_name: "Task".into(),
            compose: vec![
                TraitUse {
                    trait_key: TraitKey::from("t1"),
                    config: serde_json::json!({}),
                },
                TraitUse {
                    trait_key: TraitKey::from("t2"),
                    config: serde_json::json!({}),
                },
            ],
            fields_schema: serde_json::json!({ "type": "object" }),
            indexes: vec![],
        },
    );
    let err = CompiledOntology::compile(&space, &doc, &[]).err().unwrap();
    assert_eq!(err.code, ErrorCode::OntologyViolation);
}

#[tokio::test]
async fn concurrent_writers_produce_gapless_revisions() {
    let kernel = Arc::new(Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    ));
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("space-conc").unwrap();
    let mut doc = OntologyDocument::empty();
    doc.node_types.insert(
        TypeKey::from("job"),
        NodeTypeDef {
            display_name: "Job".into(),
            compose: vec![],
            fields_schema: serde_json::json!({ "type": "object" }),
            indexes: vec![],
        },
    );
    kernel.create_space(&actor, space.clone(), doc, None).await.unwrap();

    let mut handles = Vec::new();
    for i in 0..25 {
        let k = kernel.clone();
        let a = actor.clone();
        let s = space.clone();
        handles.push(tokio::spawn(async move {
            k.apply_tx(
                &a,
                &s,
                ChangeSet {
                    ops: vec![Op::CreateNode {
                        temp_key: None,
                        node_type: TypeKey::from("job"),
                        fields: serde_json::json!({ "n": i }).as_object().unwrap().clone(),
                    }],
                    expect: vec![],
                },
                None,
                false,
            )
            .await
            .unwrap()
            .revision
            .0
        }));
    }

    let mut revs = Vec::new();
    for h in handles {
        revs.push(h.await.unwrap());
    }
    revs.sort_unstable();
    assert_eq!(revs, (1..=25).collect::<Vec<u64>>());
}

struct TimeStampingCommandPlugin {
    calls: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait]
impl plug_plugin_api::GraphPlugin for TimeStampingCommandPlugin {
    fn manifest(&self) -> plug_plugin_api::GraphPluginManifest {
        plug_plugin_api::GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: PluginId::from("test.clock_cmd"),
            traits: vec![],
            default_node_types: Default::default(),
            default_edge_types: Default::default(),
            commands: vec![plug_plugin_api::PluginCommandSpec {
                name: "stamp".into(),
                params_schema: serde_json::json!({ "type": "object" }),
                description: "Creates a node stamped with current time".into(),
            }],
        }
    }

    async fn handle_command(
        &self,
        _space_id: &SpaceId,
        _actor: &ActorContext,
        cmd: &plug_plugin_api::PluginCommand,
        _reader: &dyn plug_plugin_api::StorageReader,
        now_ms: i64,
    ) -> Result<plug_plugin_api::PluginCommandPlan, ApiError> {
        self.calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let label = cmd
            .params
            .get("label")
            .and_then(|v| v.as_str())
            .unwrap_or("default");
        Ok(plug_plugin_api::PluginCommandPlan {
            changeset: ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: TypeKey::from("event"),
                    fields: serde_json::json!({
                        "label": label,
                        "stamped_at": now_ms,
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                }],
                expect: vec![],
            },
            ..Default::default()
        })
    }
}

#[tokio::test]
async fn plugin_command_idempotency_replays_across_clock_and_rejects_mismatched_params() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let clock = Arc::new(SimClock::new(10_000));
    let calls = Arc::new(AtomicUsize::new(0));
    let kernel = Kernel::with_clock_and_config(
        Arc::new(InMemoryStorageDriver::new()),
        clock.clone(),
        KernelConfig::default(),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![Arc::new(TimeStampingCommandPlugin {
            calls: calls.clone(),
        })],
        vec![],
    );

    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("space-cmd-idem").unwrap();
    let mut doc = OntologyDocument::empty();
    doc.node_types.insert(
        TypeKey::from("event"),
        NodeTypeDef {
            display_name: "Event".into(),
            compose: vec![],
            fields_schema: serde_json::json!({ "type": "object" }),
            indexes: vec![],
        },
    );
    kernel
        .create_space(&actor, space.clone(), doc, None)
        .await
        .unwrap();

    let cmd = plug_plugin_api::PluginCommand {
        plugin_id: PluginId::from("test.clock_cmd"),
        name: "stamp".into(),
        params: serde_json::json!({ "label": "alpha" }),
    };
    let key = plug_model::IdempotencyKey::parse("cmd-idem-1").unwrap();

    let first = kernel
        .invoke_plugin_command(&actor, &space, cmd.clone(), Some(key.clone()), false)
        .await
        .unwrap();
    assert!(!first.replayed);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Advance the clock so re-lowering would produce a different ChangeSet timestamp.
    clock.advance_ms(15_000);

    let replayed = kernel
        .invoke_plugin_command(&actor, &space, cmd, Some(key.clone()), false)
        .await
        .unwrap();
    assert!(replayed.replayed);
    assert_eq!(replayed.revision, first.revision);
    assert_eq!(replayed.results[0].node_id, first.results[0].node_id);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Same key with different params must fail with IdempotencyKeyReused.
    let different = plug_plugin_api::PluginCommand {
        plugin_id: PluginId::from("test.clock_cmd"),
        name: "stamp".into(),
        params: serde_json::json!({ "label": "beta" }),
    };
    let err = kernel
        .invoke_plugin_command(&actor, &space, different, Some(key), false)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::IdempotencyKeyReused);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

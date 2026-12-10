use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use plug_kernel::{Kernel, KernelConfig, QueryRequest};
use plug_model::{
    ActorId, BootstrapBatch, ChangeSet, EdgeTypeDef, EndpointInput, ErrorCode, IdempotencyKey,
    NodeId, NodeRef, NodeTypeDef, OnDeletePolicy, OntologyDocument, Op, PluginId, SpaceId,
    TraitUse, TypeKey,
};
use plug_plugin_api::{
    ActorContext, AuthenticationRequest, Clock, PluginCommand, SimClock, StorageDriver,
    TokenCaveats, TransportKind,
};
use plug_std::{
    StdBundle,
    cel::{CelPolicyDef, PolicyEffect, computed_trait},
    crdt::CrdtRoom,
    merge_ontology_fragment, merge_plugin_defaults,
    obligations::ObligationPolicyDef,
    scopes::{ForbidEffect, OverlayForbidRule, ScopeOverlay},
    state_machine::{GuardDef, MachineDef, StateDef, TransitionDef},
    surfaces::{DeclarativeSpec, SurfaceKind, ViewKind},
    templates::{TemplateDef, TemplateEdgeSpec, TemplateNodeSpec},
    work_lease::lease_for_commit,
};
use plug_store_sqlite::SqliteStorageDriver;
use serde_json::{Value, json};

struct TempSqlite {
    path: PathBuf,
}

impl TempSqlite {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}.sqlite", ulid::Ulid::new()));
        Self { path }
    }
}

impl Drop for TempSqlite {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(format!("{}-wal", self.path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.path.display()));
    }
}

fn admin_actor() -> ActorContext {
    let mut actor = ActorContext::system("bootstrap-admin");
    actor.claims.insert("admin".into(), json!(true));
    actor
}

fn buildbetter_ontology(bundle: &StdBundle) -> OntologyDocument {
    let mut doc = OntologyDocument::empty();
    merge_ontology_fragment(&mut doc, plug_std::artifacts::default_ontology_fragment());
    merge_ontology_fragment(&mut doc, plug_std::threads::default_ontology_fragment());
    merge_ontology_fragment(&mut doc, plug_std::obligations::default_ontology_fragment());
    merge_plugin_defaults(&mut doc, bundle.surfaces.as_ref());

    // Computed trait owned by std.cel
    doc.traits.insert(
        "computed_issue_fields".into(),
        computed_trait("computed_issue_fields", ["label_tag"]),
    );

    // Hierarchy & domain edges
    doc.edge_types.insert(
        "parent_project".into(),
        EdgeTypeDef {
            from_types: vec!["project".into()],
            to_types: vec!["project".into()],
            max_out: Some(1),
            acyclic: true,
            ..Default::default()
        },
    );
    doc.edge_types.insert(
        "in_scope".into(),
        EdgeTypeDef {
            from_types: vec!["issue".into()],
            to_types: vec!["project".into()],
            max_out: Some(1),
            on_delete_from: OnDeletePolicy::Detach,
            on_delete_to: OnDeletePolicy::Restrict,
            ..Default::default()
        },
    );
    doc.edge_types.insert(
        "blocks".into(),
        EdgeTypeDef {
            from_types: vec!["issue".into()],
            to_types: vec!["issue".into()],
            acyclic: true,
            ..Default::default()
        },
    );
    doc.edge_types.insert(
        "delegated_by".into(),
        EdgeTypeDef {
            from_types: vec!["agent".into()],
            to_types: vec!["human".into()],
            max_out: Some(1),
            acyclic: true,
            ..Default::default()
        },
    );

    // Node types: project (std.scope), human & agent (std.principal), issue (full composition)
    doc.node_types.insert(
        "project".into(),
        NodeTypeDef {
            display_name: "Project".into(),
            compose: vec![TraitUse {
                trait_key: "std.scope".into(),
                config: json!({
                    "allow_overlay": true,
                    "allow_nesting": true,
                    "hierarchy_edge": "parent_project",
                }),
            }],
            fields_schema: json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string" },
                    "created_ts": { "type": "integer" }
                }
            }),
            indexes: vec![],
        },
    );

    doc.node_types.insert(
        "human".into(),
        NodeTypeDef {
            display_name: "Human".into(),
            compose: vec![TraitUse {
                trait_key: "std.principal".into(),
                config: json!({
                    "authenticatable": true,
                    "human_presence_capable": true,
                    "active_when": "node.fields.active == true",
                }),
            }],
            fields_schema: json!({
                "type": "object",
                "required": ["name", "active"],
                "properties": {
                    "name": { "type": "string" },
                    "active": { "type": "boolean" }
                }
            }),
            indexes: vec![],
        },
    );

    doc.node_types.insert(
        "agent".into(),
        NodeTypeDef {
            display_name: "Agent".into(),
            compose: vec![TraitUse {
                trait_key: "std.principal".into(),
                config: json!({
                    "authenticatable": true,
                    "human_presence_capable": false,
                }),
            }],
            fields_schema: json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string" }
                }
            }),
            indexes: vec![],
        },
    );

    let issue_fsm = MachineDef {
        order: None,
        field: "state".into(),
        initial: "open".into(),
        states: BTreeMap::from([
            (
                "open".into(),
                StateDef {
                    display_name: Some("Open".into()),
                    terminal: false,
                    archived: false,
                },
            ),
            (
                "in_progress".into(),
                StateDef {
                    display_name: Some("In Progress".into()),
                    terminal: false,
                    archived: false,
                },
            ),
            (
                "in_review".into(),
                StateDef {
                    display_name: Some("In Review".into()),
                    terminal: false,
                    archived: false,
                },
            ),
            (
                "done".into(),
                StateDef {
                    display_name: Some("Done".into()),
                    terminal: true,
                    archived: false,
                },
            ),
        ]),
        transitions: vec![
            TransitionDef {
                action: "start".into(),
                from: vec!["open".into()],
                to: "in_progress".into(),
                required_fields: vec![],
                guards: vec![],
            },
            TransitionDef {
                action: "submit_review".into(),
                from: vec!["in_progress".into()],
                to: "in_review".into(),
                required_fields: vec![],
                guards: vec![],
            },
            TransitionDef {
                action: "merge".into(),
                from: vec!["in_review".into()],
                to: "done".into(),
                required_fields: vec![],
                guards: vec![GuardDef {
                    id: "review_and_unblocked".into(),
                    when: r#"open_incoming_edges(node.id, "blocks", ["done"]) == 0 && obligation_satisfied(node.id, "code_review")"#.into(),
                    hint: "issue must have no open blockers and a satisfied code_review obligation".into(),
                }],
            },
        ],
    };

    doc.node_types.insert(
        "issue".into(),
        NodeTypeDef {
            display_name: "Issue".into(),
            compose: vec![
                TraitUse {
                    trait_key: "std.scoped".into(),
                    config: json!({}),
                },
                TraitUse {
                    trait_key: "std.stateful".into(),
                    config: serde_json::to_value(&issue_fsm).unwrap(),
                },
                TraitUse {
                    trait_key: "std.claimable".into(),
                    config: json!({
                        "default_ttl_ms": 60_000,
                        "max_ttl_ms": 300_000,
                        "claimable_states": ["open", "in_progress"]
                    }),
                },
                TraitUse {
                    trait_key: "std.attachable".into(),
                    config: json!({}),
                },
                TraitUse {
                    trait_key: "std.commentable".into(),
                    config: json!({}),
                },
                TraitUse {
                    trait_key: "std.rich_text".into(),
                    config: json!({ "fields": ["spec"] }),
                },
                TraitUse {
                    trait_key: "computed_issue_fields".into(),
                    config: json!({}),
                },
            ],
            fields_schema: json!({
                "type": "object",
                "required": ["title", "priority"],
                "properties": {
                    "title": { "type": "string" },
                    "priority": { "type": "integer", "minimum": 0, "maximum": 4 },
                    "state": { "type": "string" },
                    "spec": { "type": "string" },
                    "label_tag": { "type": "string" },
                    "created_ts": { "type": "integer" }
                }
            }),
            indexes: vec![],
        },
    );

    // std.cel: computed field + Space-level authorization policies
    let policies = vec![
        CelPolicyDef {
            id: "allow_admin_all".into(),
            effect: PolicyEffect::Permit,
            when: r#"actor.claims.admin == true"#.into(),
        },
        CelPolicyDef {
            id: "allow_principals_standard_ops".into(),
            effect: PolicyEffect::Permit,
            when: r#"actor.claims.principal_node_id != null && action != "rail_apply" && action != "rail_plan""#.into(),
        },
    ];
    doc.plugins.insert(
        PluginId::from("std.cel"),
        json!({
            "before_commit": [
                {
                    "id": "compute_issue_tag",
                    "node_types": ["issue"],
                    "owns": ["label_tag"],
                    "set": {
                        "label_tag": r#""P" + string(node.fields.priority) + ":" + node.fields.title"#
                    }
                }
            ],
            "policies": policies,
        }),
    );

    // std.obligations: code_review policy deduplicating delegated agents to their human sponsor
    let review_policy = ObligationPolicyDef {
        response_schema: None,
        allow_custom_response_schema: false,
        require_matching_response: false,
        eligible_node_types: vec!["human".into(), "agent".into()],
        eligible_traits: vec![],
        min_approvals: 2,
        dedupe_root_edge: Some("delegated_by".into()),
        dedupe_max_depth: 4,
        require_human_presence: false,
        veto_on_any_reject: true,
        exclude_creator: false,
    };
    doc.plugins.insert(
        PluginId::from("std.obligations"),
        json!({
            "policies": {
                "code_review": review_policy
            }
        }),
    );

    // std.templates: sprint_kickoff creates a project + N issues stamped with now_ms
    let kickoff = TemplateDef {
        id: "sprint_kickoff".into(),
        display_name: "Sprint Kickoff".into(),
        description: "Creates a project and its initial issues atomically".into(),
        params_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["project_name", "titles"],
            "properties": {
                "project_name": { "type": "string" },
                "titles": { "type": "array", "items": { "type": "string" }, "minItems": 1 }
            }
        }),
        nodes: vec![
            TemplateNodeSpec {
                temp_key: "$proj".into(),
                for_each: None,
                when: None,
                node_type: "project".into(),
                fields_exprs: BTreeMap::from([
                    ("name".into(), "params.project_name".into()),
                    ("created_ts".into(), "now_ms".into()),
                ]),
            },
            TemplateNodeSpec {
                temp_key: "$issue_${item}".into(),
                for_each: Some("params.titles".into()),
                when: None,
                node_type: "issue".into(),
                fields_exprs: BTreeMap::from([
                    ("title".into(), "item".into()),
                    ("priority".into(), "1".into()),
                    ("spec".into(), r#""Initial spec for " + item"#.into()),
                    ("created_ts".into(), "now_ms".into()),
                ]),
            },
        ],
        edges: vec![TemplateEdgeSpec {
            from: "$issue_${item}".into(),
            kind: "in_scope".into(),
            to: "$proj".into(),
            for_each: Some("params.titles".into()),
            when: None,
            props_exprs: BTreeMap::new(),
        }],
    };
    doc.plugins.insert(
        PluginId::from("std.templates"),
        json!({
            "templates": {
                "sprint_kickoff": kickoff
            }
        }),
    );

    doc
}

fn wedding_ontology() -> OntologyDocument {
    let mut doc = OntologyDocument::empty();
    merge_ontology_fragment(&mut doc, plug_std::threads::default_ontology_fragment());

    let vendor_fsm = MachineDef {
        order: None,
        field: "state".into(),
        initial: "shortlisted".into(),
        states: BTreeMap::from([
            (
                "shortlisted".into(),
                StateDef {
                    display_name: Some("Shortlisted".into()),
                    terminal: false,
                    archived: false,
                },
            ),
            (
                "booked".into(),
                StateDef {
                    display_name: Some("Booked".into()),
                    terminal: false,
                    archived: false,
                },
            ),
            (
                "paid".into(),
                StateDef {
                    display_name: Some("Paid".into()),
                    terminal: true,
                    archived: false,
                },
            ),
        ]),
        transitions: vec![
            TransitionDef {
                action: "book".into(),
                from: vec!["shortlisted".into()],
                to: "booked".into(),
                required_fields: vec!["deposit_usd".into()],
                guards: vec![],
            },
            TransitionDef {
                action: "mark_paid".into(),
                from: vec!["booked".into()],
                to: "paid".into(),
                required_fields: vec![],
                guards: vec![],
            },
        ],
    };

    doc.node_types.insert(
        "vendor".into(),
        NodeTypeDef {
            display_name: "Wedding Vendor".into(),
            compose: vec![
                TraitUse {
                    trait_key: "std.stateful".into(),
                    config: serde_json::to_value(&vendor_fsm).unwrap(),
                },
                TraitUse {
                    trait_key: "std.commentable".into(),
                    config: json!({}),
                },
            ],
            fields_schema: json!({
                "type": "object",
                "required": ["name", "category"],
                "properties": {
                    "name": { "type": "string" },
                    "category": { "type": "string" },
                    "state": { "type": "string" },
                    "deposit_usd": { "type": "integer", "minimum": 0 }
                }
            }),
            indexes: vec![],
        },
    );

    doc.plugins.insert(
        PluginId::from("std.cel"),
        json!({
            "policies": [
                {
                    "id": "allow_planner_all",
                    "effect": "permit",
                    "when": "actor.claims.admin == true"
                }
            ]
        }),
    );

    doc
}

#[tokio::test]
async fn multi_ontology_end_to_end_on_sqlite_wal() {
    let db = TempSqlite::new("plug-std-multi-e2e");
    let storage: Arc<dyn StorageDriver> = Arc::new(
        SqliteStorageDriver::open_path(&db.path)
            .await
            .expect("open sqlite wal"),
    );
    let clock = Arc::new(SimClock::new(1_700_000_000_000));
    let bundle = StdBundle::new(storage.clone(), clock.clone());
    let auth_chain = bundle.principal_auth_chain(vec![bundle.api_key_auth.clone()]);

    let kernel = Kernel::with_clock_and_config(
        storage.clone(),
        clock.clone(),
        KernelConfig::default(),
        vec![auth_chain],
        bundle.authorization_plugins(),
        bundle.graph_plugins(),
        vec![],
    );

    let admin = admin_actor();

    // =========================================================================
    // SPACE A: BuildBetter Engineering Ontology
    // =========================================================================
    let eng_space = SpaceId::parse("buildbetter-eng").unwrap();
    let eng_doc = buildbetter_ontology(&bundle);
    kernel
        .create_space(
            &admin,
            eng_space.clone(),
            eng_doc.clone(),
            Some(BootstrapBatch {
                changeset: ChangeSet {
                    ops: vec![
                        Op::CreateNode {
                            temp_key: Some("$alice".into()),
                            node_type: "human".into(),
                            fields: json!({ "name": "Alice", "active": true })
                                .as_object()
                                .unwrap()
                                .clone(),
                        },
                        Op::CreateNode {
                            temp_key: Some("$bob".into()),
                            node_type: "human".into(),
                            fields: json!({ "name": "Bob", "active": true })
                                .as_object()
                                .unwrap()
                                .clone(),
                        },
                        Op::CreateNode {
                            temp_key: Some("$astra".into()),
                            node_type: "agent".into(),
                            fields: json!({ "name": "Astra" })
                                .as_object()
                                .unwrap()
                                .clone(),
                        },
                        Op::LinkEdge {
                            from: NodeRef::TempKey("$astra".into()),
                            kind: "delegated_by".into(),
                            to: EndpointInput::Local(NodeRef::TempKey("$alice".into())),
                            props: Default::default(),
                        },
                    ],
                    expect: vec![],
                },
                plugin_state: vec![],
            }),
        )
        .await
        .expect("create buildbetter-eng space");

    // Locate bootstrapped principals
    let humans = kernel
        .query_nodes(
            &admin,
            &eng_space,
            QueryRequest {
                node_type: Some(TypeKey::from("human")),
                index_name: None,
                index_prefix: Vec::new(),
                cursor: None,
                limit: 10,
                count_only: false,
            },
        )
        .await
        .unwrap();
    let alice_id = humans
        .nodes
        .iter()
        .find(|n| n.fields["name"] == "Alice")
        .unwrap()
        .id;
    let bob_id = humans
        .nodes
        .iter()
        .find(|n| n.fields["name"] == "Bob")
        .unwrap()
        .id;
    let agents = kernel
        .query_nodes(
            &admin,
            &eng_space,
            QueryRequest {
                node_type: Some(TypeKey::from("agent")),
                index_name: None,
                index_prefix: Vec::new(),
                cursor: None,
                limit: 10,
                count_only: false,
            },
        )
        .await
        .unwrap();
    let astra_id = agents.nodes[0].id;

    // Mint API keys and bind them to graph principal nodes
    let mint_and_bind = |subject: &str, node_id: NodeId| {
        let kernel = &kernel;
        let bundle = &bundle;
        let admin = &admin;
        let eng_space = &eng_space;
        let subject = ActorId::new(subject).unwrap();
        async move {
            let token = bundle
                .api_key_auth
                .mint(
                    kernel,
                    admin,
                    eng_space,
                    subject.clone(),
                    TokenCaveats::default(),
                )
                .await
                .unwrap();
            bundle
                .principals
                .bind_credential(
                    kernel,
                    admin,
                    eng_space,
                    "builtin.api_key",
                    &subject,
                    node_id,
                )
                .await
                .unwrap();
            kernel
                .authenticate(&AuthenticationRequest {
                    transport: TransportKind::Http,
                    space_id: eng_space.clone(),
                    bearer_token: Some(token),
                    headers: BTreeMap::new(),
                    client_cert_subject: None,
                    remote_addr: None,
                })
                .await
                .unwrap()
        }
    };

    let alice_actor = mint_and_bind("apikey:alice", alice_id).await;
    let bob_actor = mint_and_bind("apikey:bob", bob_id).await;
    let astra_actor = mint_and_bind("apikey:astra", astra_id).await;
    assert_eq!(alice_actor.id.as_str(), format!("node:{alice_id}"));
    assert_eq!(
        alice_actor.claims["principal_node_id"],
        json!(alice_id.to_string())
    );

    // 1. std.templates + Kernel command idempotency replay across advancing clock!
    let tpl_cmd = PluginCommand {
        plugin_id: PluginId::from("std.templates"),
        name: "template.apply".into(),
        params: json!({
            "template_id": "sprint_kickoff",
            "params": {
                "project_name": "Core v2",
                "titles": ["Auth-Hardening", "CRDT-Sync"]
            }
        }),
    };
    let tpl_key = IdempotencyKey::parse("kickoff-idem-1").unwrap();
    let tpl_commit = kernel
        .invoke_plugin_command(
            &alice_actor,
            &eng_space,
            tpl_cmd.clone(),
            Some(tpl_key.clone()),
            false,
        )
        .await
        .expect("template.apply");
    assert!(!tpl_commit.replayed);

    // Advance clock (template writes now_ms!) and retry with same idempotency key
    clock.advance_ms(5_000);
    let tpl_replay = kernel
        .invoke_plugin_command(&alice_actor, &eng_space, tpl_cmd, Some(tpl_key), false)
        .await
        .expect("template.apply replay must succeed across clock advance");
    assert!(tpl_replay.replayed);
    assert_eq!(tpl_replay.revision, tpl_commit.revision);

    // Verify computed field from std.cel and owned-field protection
    let project_id = tpl_commit.results[0].node_id.unwrap();
    let issue_id = tpl_commit.results[1].node_id.unwrap();

    // Assign issue to project scope via std.scoped's indexed `scope_id` field
    kernel
        .apply_tx(
            &alice_actor,
            &eng_space,
            ChangeSet {
                ops: vec![Op::PatchNode {
                    target: NodeRef::Id(issue_id),
                    fields: json!({ "scope_id": project_id.to_string() })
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
        .expect("assign issue scope_id");

    let issue = kernel.get_node(&alice_actor, &eng_space, issue_id).await.unwrap();
    assert_eq!(issue.fields["state"], json!("open"));
    assert_eq!(issue.fields["label_tag"], json!("P1:Auth-Hardening"));

    let tamper_err = kernel
        .apply_tx(
            &alice_actor,
            &eng_space,
            ChangeSet {
                ops: vec![Op::PatchNode {
                    target: NodeRef::Id(issue_id),
                    fields: json!({ "label_tag": "forged" }).as_object().unwrap().clone(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(tamper_err.code, ErrorCode::OwnedFieldProtected);

    // 2. std.artifacts: put_blob + artifact.attach + immutability check
    let blob_digest = kernel
        .put_blob(&alice_actor, &eng_space, Bytes::from_static(b"spec pdf bytes"))
        .await
        .unwrap();
    let attach_commit = kernel
        .invoke_plugin_command(
            &alice_actor,
            &eng_space,
            PluginCommand {
                plugin_id: PluginId::from("std.artifacts"),
                name: "artifact.attach".into(),
                params: json!({
                    "target_id": issue_id,
                    "kind": "design_doc",
                    "media_type": "application/pdf",
                    "blob_digest": blob_digest.to_hex(),
                    "size_bytes": 14,
                    "summary": "Architecture spec"
                }),
            },
            None,
            false,
        )
        .await
        .expect("artifact.attach");
    let artifact_id = attach_commit.results[0].node_id.unwrap();
    let immut_err = kernel
        .apply_tx(
            &alice_actor,
            &eng_space,
            ChangeSet {
                ops: vec![Op::PatchNode {
                    target: NodeRef::Id(artifact_id),
                    fields: json!({ "media_type": "text/plain" })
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
    assert_eq!(immut_err.code, ErrorCode::OntologyViolation);

    // 3. std.threads running alongside std.state_machine
    let thread_commit = kernel
        .invoke_plugin_command(
            &alice_actor,
            &eng_space,
            PluginCommand {
                plugin_id: PluginId::from("std.threads"),
                name: "thread.open".into(),
                params: json!({
                    "target_id": issue_id,
                    "title": "Security notes",
                    "initial_body": "Check sponsor dedup"
                }),
            },
            None,
            false,
        )
        .await
        .expect("thread.open");
    let thread_id = thread_commit.results[0].node_id.unwrap();
    kernel
        .invoke_plugin_command(
            &bob_actor,
            &eng_space,
            PluginCommand {
                plugin_id: PluginId::from("std.threads"),
                name: "thread.reply".into(),
                params: json!({
                    "thread_id": thread_id,
                    "body": "Confirmed"
                }),
            },
            None,
            false,
        )
        .await
        .expect("thread.reply");
    kernel
        .invoke_plugin_command(
            &alice_actor,
            &eng_space,
            PluginCommand {
                plugin_id: PluginId::from("std.threads"),
                name: "thread.resolve".into(),
                params: json!({
                    "thread_id": thread_id,
                    "reason": "verified"
                }),
            },
            None,
            false,
        )
        .await
        .expect("thread.resolve");

    // 4. std.work_lease: atomic claim_next, heartbeat, release
    let lease_commit = kernel
        .invoke_plugin_command(
            &astra_actor,
            &eng_space,
            PluginCommand {
                plugin_id: PluginId::from("std.work_lease"),
                name: "lease.claim_next".into(),
                params: json!({
                    "node_type": "issue",
                    "state": "open",
                    "scope_id": project_id,
                    "agent_label": "astra-1"
                }),
            },
            None,
            false,
        )
        .await
        .expect("lease.claim_next");
    let reader = storage.snapshot(&eng_space).await.unwrap();
    let claimed = lease_for_commit(reader.as_ref(), &lease_commit, clock.now_ms())
        .await
        .unwrap()
        .expect("active lease for commit");
    drop(reader);
    assert_eq!(claimed.holder, astra_actor.id);

    kernel
        .invoke_plugin_command(
            &astra_actor,
            &eng_space,
            PluginCommand {
                plugin_id: PluginId::from("std.work_lease"),
                name: "lease.release".into(),
                params: json!({ "node_id": claimed.node_id }),
            },
            None,
            false,
        )
        .await
        .expect("lease.release");

    // 5. std.state_machine + std.obligations + std.cel guard composition
    for action in ["start", "submit_review"] {
        kernel
            .invoke_plugin_command(
                &astra_actor,
                &eng_space,
                PluginCommand {
                    plugin_id: PluginId::from("std.state_machine"),
                    name: "transition".into(),
                    params: json!({ "node_id": issue_id, "action": action }),
                },
                None,
                false,
            )
            .await
            .unwrap();
    }

    // Attempt merge BEFORE code_review obligation exists -> guard must reject!
    let merge_cmd = PluginCommand {
        plugin_id: PluginId::from("std.state_machine"),
        name: "transition".into(),
        params: json!({ "node_id": issue_id, "action": "merge" }),
    };
    let blocked_err = kernel
        .invoke_plugin_command(&alice_actor, &eng_space, merge_cmd.clone(), None, false)
        .await
        .unwrap_err();
    assert_eq!(blocked_err.code, ErrorCode::OntologyViolation);

    // Open code_review obligation (requires 2 distinct root human sponsors)
    let ob_commit = kernel
        .invoke_plugin_command(
            &alice_actor,
            &eng_space,
            PluginCommand {
                plugin_id: PluginId::from("std.obligations"),
                name: "obligation.open".into(),
                params: json!({
                    "target_id": issue_id,
                    "policy_key": "code_review"
                }),
            },
            None,
            false,
        )
        .await
        .expect("obligation.open");
    let obligation_id = ob_commit.results[0].node_id.unwrap();

    // Alice approves (1/2)
    kernel
        .invoke_plugin_command(
            &alice_actor,
            &eng_space,
            PluginCommand {
                plugin_id: PluginId::from("std.obligations"),
                name: "obligation.attest".into(),
                params: json!({
                    "obligation_id": obligation_id,
                    "expected_epoch": 1,
                    "outcome": "approve"
                }),
            },
            None,
            false,
        )
        .await
        .unwrap();

    // Astra (delegated_by Alice) approves -> deduplicates to Alice, STILL 1/2!
    kernel
        .invoke_plugin_command(
            &astra_actor,
            &eng_space,
            PluginCommand {
                plugin_id: PluginId::from("std.obligations"),
                name: "obligation.attest".into(),
                params: json!({
                    "obligation_id": obligation_id,
                    "expected_epoch": 1,
                    "outcome": "approve"
                }),
            },
            None,
            false,
        )
        .await
        .unwrap();
    let still_blocked = kernel
        .invoke_plugin_command(&alice_actor, &eng_space, merge_cmd.clone(), None, false)
        .await
        .unwrap_err();
    assert_eq!(still_blocked.code, ErrorCode::OntologyViolation);

    // Bob approves (2/2) with an idempotency key; verify replay across advancing clock!
    let bob_attest = PluginCommand {
        plugin_id: PluginId::from("std.obligations"),
        name: "obligation.attest".into(),
        params: json!({
            "obligation_id": obligation_id,
            "expected_epoch": 1,
            "outcome": "approve"
        }),
    };
    let attest_key = IdempotencyKey::parse("bob-attest-1").unwrap();
    let bob_att_commit = kernel
        .invoke_plugin_command(
            &bob_actor,
            &eng_space,
            bob_attest.clone(),
            Some(attest_key.clone()),
            false,
        )
        .await
        .unwrap();
    assert!(!bob_att_commit.replayed);
    clock.advance_ms(3_000);
    let bob_att_replay = kernel
        .invoke_plugin_command(&bob_actor, &eng_space, bob_attest, Some(attest_key), false)
        .await
        .expect("obligation.attest replay must succeed across clock advance");
    assert!(bob_att_replay.replayed);
    assert_eq!(bob_att_replay.revision, bob_att_commit.revision);

    // Now merge succeeds because obligation_satisfied(node.id, "code_review") == true!
    kernel
        .invoke_plugin_command(&alice_actor, &eng_space, merge_cmd, None, false)
        .await
        .expect("merge succeeds once quorum satisfied");
    let merged_issue = kernel.get_node(&alice_actor, &eng_space, issue_id).await.unwrap();
    assert_eq!(merged_issue.fields["state"], json!("done"));

    // 6. std.crdt: plain-text agent patch + Yjs v1 update
    kernel
        .apply_tx(
            &astra_actor,
            &eng_space,
            ChangeSet {
                ops: vec![Op::PatchNode {
                    target: NodeRef::Id(issue_id),
                    fields: json!({ "spec": "Initial spec for Auth-Hardening (reviewed)" })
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
        .expect("agent plain-text splice into CRDT room");

    let snapshot = bundle
        .crdt
        .export_snapshot(&eng_space, issue_id, "spec", clock.now_ms())
        .await
        .expect("crdt snapshot exists");

    let mut browser_room = CrdtRoom::from_snapshot(&snapshot).unwrap();
    browser_room
        .reconcile_plain_text("Initial spec for Auth-Hardening (reviewed & shipped)")
        .unwrap();
    let browser_update = browser_room.export_snapshot();
    kernel
        .invoke_plugin_command(
            &alice_actor,
            &eng_space,
            PluginCommand {
                plugin_id: PluginId::from("std.crdt"),
                name: "crdt.apply_update".into(),
                params: json!({
                    "node_id": issue_id,
                    "field": "spec",
                    "update": browser_update
                }),
            },
            None,
            false,
        )
        .await
        .expect("crdt.apply_update");
    let synced_issue = kernel.get_node(&alice_actor, &eng_space, issue_id).await.unwrap();
    assert_eq!(
        synced_issue.fields["spec"],
        json!("Initial spec for Auth-Hardening (reviewed & shipped)")
    );

    // 7. std.surfaces: declarative board view scoped to project
    let board_spec = DeclarativeSpec {
        kind: ViewKind::Board,
        node_type: "issue".into(),
        fields: vec!["title".into(), "state".into(), "label_tag".into()],
        actions: vec!["start".into(), "merge".into()],
    };
    kernel
        .invoke_plugin_command(
            &alice_actor,
            &eng_space,
            PluginCommand {
                plugin_id: PluginId::from("std.surfaces"),
                name: "surface.upsert".into(),
                params: json!({
                    "scope_id": project_id,
                    "surface_kind": SurfaceKind::Declarative,
                    "spec": board_spec
                }),
            },
            None,
            false,
        )
        .await
        .expect("surface.upsert");

    // 8. std.scopes Level 2 overlay via rail.plan + rail.apply forbidding deletes in this project
    let mut upgraded_doc = eng_doc;
    upgraded_doc.plugins.insert(
        PluginId::from("std.scopes"),
        json!({
            "overlays": {
                project_id.to_string(): ScopeOverlay {
                    additional_fields_schema: BTreeMap::new(),
                    forbid_rules: vec![OverlayForbidRule {
                        when: "true".into(),
                        actions: vec!["delete_node".into()],
                        id: Some("freeze_project_deletes".into()),
                        effect: ForbidEffect::Forbid,
                    }],
                }
            }
        }),
    );
    let plan = kernel
        .rail_plan(&admin, &eng_space, upgraded_doc)
        .await
        .expect("rail_plan with scope overlay");
    kernel
        .rail_apply(&admin, &eng_space, &plan, None)
        .await
        .expect("rail_apply with scope overlay");

    let del_err = kernel
        .apply_tx(
            &alice_actor,
            &eng_space,
            ChangeSet {
                ops: vec![Op::DeleteNode {
                    target: NodeRef::Id(issue_id),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(del_err.code, ErrorCode::Forbidden);

    // =========================================================================
    // SPACE B: Alice's Wedding Planning Ontology (same Kernel + same SQLite WAL!)
    // =========================================================================
    let wedding_space = SpaceId::parse("alice-wedding").unwrap();
    kernel
        .create_space(&admin, wedding_space.clone(), wedding_ontology(), None)
        .await
        .expect("create alice-wedding space");

    let vendor_commit = kernel
        .apply_tx(
            &admin,
            &wedding_space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: "vendor".into(),
                    fields: json!({
                        "name": "Golden Gate Florals",
                        "category": "flowers"
                    })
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
        .expect("create wedding vendor");
    let vendor_id = vendor_commit.results[0].node_id.unwrap();

    // Missing required deposit_usd must block booking
    let no_deposit = kernel
        .invoke_plugin_command(
            &admin,
            &wedding_space,
            PluginCommand {
                plugin_id: PluginId::from("std.state_machine"),
                name: "transition".into(),
                params: json!({
                    "node_id": vendor_id,
                    "action": "book"
                }),
            },
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(no_deposit.code, ErrorCode::OntologyViolation);

    // Providing deposit_usd books and then marks paid
    kernel
        .invoke_plugin_command(
            &admin,
            &wedding_space,
            PluginCommand {
                plugin_id: PluginId::from("std.state_machine"),
                name: "transition".into(),
                params: json!({
                    "node_id": vendor_id,
                    "action": "book",
                    "patch_fields": { "deposit_usd": 1500 }
                }),
            },
            None,
            false,
        )
        .await
        .expect("book vendor");
    kernel
        .invoke_plugin_command(
            &admin,
            &wedding_space,
            PluginCommand {
                plugin_id: PluginId::from("std.state_machine"),
                name: "transition".into(),
                params: json!({
                    "node_id": vendor_id,
                    "action": "mark_paid"
                }),
            },
            None,
            false,
        )
        .await
        .expect("mark vendor paid");

    let final_vendor: Value = serde_json::to_value(
        kernel
            .get_node(&admin, &wedding_space, vendor_id)
            .await
            .unwrap()
            .fields,
    )
    .unwrap();
    assert_eq!(final_vendor["state"], json!("paid"));
    assert_eq!(final_vendor["deposit_usd"], json!(1500));

    // Confirm complete Space isolation: eng_space issue does not exist in wedding_space
    let cross_space_err = kernel
        .get_node(&admin, &wedding_space, issue_id)
        .await
        .unwrap_err();
    assert_eq!(cross_space_err.code, ErrorCode::NotFound);
}

use plug_kernel::{AllowAllAuthorization, InMemoryStorageDriver, Kernel, KernelConfig};
use plug_model::{
    ActorId, ApiError, ChangeSet, Commit, EdgeTypeDef, Endpoint, EndpointInput, ErrorCode, NodeId,
    NodeRef, NodeTypeDef, Op, SpaceId, TraitDef, TraitUse,
};
use plug_plugin_api::{ActorContext, GraphPlugin, PluginCommand, SimClock, StorageReader};
use plug_std_obligations::{
    ObligationsPlugin, PLUGIN_ID, default_ontology_fragment, obligation_satisfied,
};
use serde_json::{Value, json};
use std::sync::Arc;

fn caller(node: NodeId, present: bool) -> ActorContext {
    let mut actor = ActorContext {
        id: ActorId::new(format!("node:{node}")).unwrap(),
        ..ActorContext::anonymous()
    };
    actor
        .claims
        .insert("human_presence_verified".into(), json!(present));
    actor
}
fn author() -> ActorContext {
    ActorContext::system("author")
}

struct Space {
    kernel: Kernel,
    space: SpaceId,
    clock: Arc<SimClock>,
}
impl Space {
    async fn new(policy: Value) -> Self {
        Self::configured(
            json!({"policies":{"review":policy}}),
            ObligationsPlugin::default(),
        )
        .await
    }
    async fn configured(config: Value, plugin: ObligationsPlugin) -> Self {
        let manifest = plugin.manifest();
        let mut doc = default_ontology_fragment();
        assert_eq!(manifest.default_edge_types, doc.edge_types);
        assert_eq!(manifest.default_node_types, doc.node_types);
        doc.traits.insert(
            "credentialed".into(),
            TraitDef {
                key: "credentialed".into(),
                owner_plugin: None,
                config_schema: json!({}),
                fields_schema: json!({}),
                owned_fields: vec![],
                allow_direct_write: false,
                indexes: vec![],
            },
        );
        for ty in ["task", "human", "agent", "outsider"] {
            let compose = if ty == "agent" {
                vec![TraitUse {
                    trait_key: "credentialed".into(),
                    config: json!({}),
                }]
            } else {
                vec![]
            };
            doc.node_types.insert(
                ty.into(),
                NodeTypeDef {
                    display_name: ty.into(),
                    compose,
                    fields_schema: json!({}),
                    indexes: vec![],
                },
            );
        }
        for name in ["delegated_by", "sponsored_by"] {
            doc.edge_types.insert(name.into(), EdgeTypeDef::default());
        }
        doc.plugins.insert(PLUGIN_ID.into(), config);
        let clock = Arc::new(SimClock::new(1000));
        let kernel = Kernel::with_clock_and_config(
            Arc::new(InMemoryStorageDriver::new()),
            clock.clone(),
            KernelConfig::default(),
            vec![],
            vec![Arc::new(AllowAllAuthorization)],
            vec![Arc::new(plugin)],
            vec![],
        );
        let space = SpaceId::parse("obligations-test").unwrap();
        kernel
            .create_space(&author(), space.clone(), doc, None)
            .await
            .unwrap();
        Self {
            kernel,
            space,
            clock,
        }
    }
    async fn tx(&self, who: &ActorContext, ops: Vec<Op>) -> Result<Commit, ApiError> {
        self.kernel
            .apply_tx(
                who,
                &self.space,
                ChangeSet {
                    ops,
                    expect: vec![],
                },
                None,
                false,
            )
            .await
    }
    async fn create(&self, who: &ActorContext, ty: &str) -> NodeId {
        self.tx(
            who,
            vec![Op::CreateNode {
                temp_key: None,
                node_type: ty.into(),
                fields: Default::default(),
            }],
        )
        .await
        .unwrap()
        .results[0]
            .node_id
            .unwrap()
    }
    async fn link(&self, from: NodeId, kind: &str, to: NodeId) {
        self.tx(
            &author(),
            vec![Op::LinkEdge {
                from: NodeRef::Id(from),
                kind: kind.into(),
                to: EndpointInput::Local(NodeRef::Id(to)),
                props: Default::default(),
            }],
        )
        .await
        .unwrap();
    }
    async fn cmd(&self, who: &ActorContext, name: &str, p: Value) -> Result<Commit, ApiError> {
        self.kernel
            .invoke_plugin_command(
                who,
                &self.space,
                PluginCommand {
                    plugin_id: PLUGIN_ID.into(),
                    name: name.into(),
                    params: p,
                },
                None,
                false,
            )
            .await
    }
    async fn open(&self, target: NodeId) -> NodeId {
        let c = self
            .cmd(
                &author(),
                "obligation.open",
                json!({"target_id":target,"policy_key":"review","sealed_digest":"v1"}),
            )
            .await
            .unwrap();
        let n = c.results[0].node.as_ref().unwrap();
        assert_eq!(n.fields["epoch"], 1);
        assert_eq!(n.fields["status"], "pending");
        assert_eq!(n.fields["target_node_id"], target.to_string());
        n.id
    }
    async fn attest(
        &self,
        who: &ActorContext,
        id: NodeId,
        epoch: u64,
        outcome: &str,
    ) -> Result<Commit, ApiError> {
        self.cmd(
            who,
            "obligation.attest",
            json!({"obligation_id":id,"expected_epoch":epoch,"outcome":outcome}),
        )
        .await
    }
    async fn snapshot(&self) -> Box<dyn StorageReader> {
        self.kernel.storage().snapshot(&self.space).await.unwrap()
    }
    async fn status(&self, id: NodeId) -> String {
        self.snapshot()
            .await
            .get_node(id)
            .await
            .unwrap()
            .unwrap()
            .fields["status"]
            .as_str()
            .unwrap()
            .to_owned()
    }
    async fn satisfied(&self, target: NodeId) -> bool {
        obligation_satisfied(self.snapshot().await.as_ref(), target, "review")
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn distinct_roots_quorum_veto_and_new_epochs() {
    let s = Space::new(
        json!({"eligible_node_types":["human"],"eligible_traits":["credentialed"],"min_approvals":2,
        "veto_on_any_reject":true,"require_human_presence":true,"dedupe_root_edge":"delegated_by"}),
    )
    .await;
    let target = s.create(&author(), "task").await;
    let human = s.create(&author(), "human").await;
    let second = s.create(&author(), "human").await;
    let a = s.create(&author(), "agent").await;
    let b = s.create(&author(), "agent").await;
    s.link(a, "delegated_by", b).await;
    s.link(b, "delegated_by", human).await;
    assert!(!s.satisfied(target).await);
    let id = s.open(target).await;
    // A different authenticated subject can also supply a verified principal_node_id claim.
    let mut alice = author();
    alice.claims.insert("principal_node_id".into(), json!(a));
    alice
        .claims
        .insert("human_presence_verified".into(), json!(true));
    s.cmd(
        &alice,
        "obligation.attest",
        json!({"obligation_id":id,"expected_epoch":1,"outcome":"approve","evidence_uri":"test:e1"}),
    )
    .await
    .unwrap();
    s.attest(&caller(b, true), id, 1, "approve").await.unwrap();
    assert_eq!(s.status(id).await, "pending");
    assert!(!s.satisfied(target).await);
    let votes = s
        .snapshot()
        .await
        .list_edges_in(&Endpoint::Local(id), Some(&"_attests".into()))
        .await
        .unwrap();
    assert_eq!(votes.len(), 2);
    for e in votes {
        assert_eq!(e.props["counted_identity"], json!(human));
    }
    s.attest(&caller(second, true), id, 1, "approve")
        .await
        .unwrap();
    assert_eq!(s.status(id).await, "satisfied");
    assert!(s.satisfied(target).await);
    s.attest(&caller(human, true), id, 1, "veto").await.unwrap();
    assert_eq!(s.status(id).await, "vetoed");
    assert!(!s.satisfied(target).await);
    let reset = s
        .cmd(
            &author(),
            "obligation.new_epoch",
            json!({"obligation_id":id,"sealed_digest":"v2"}),
        )
        .await
        .unwrap();
    let n = reset.results[0].node.as_ref().unwrap();
    assert_eq!(n.fields["status"], "pending");
    assert_eq!(n.fields["epoch"], 2);
    assert_eq!(n.fields["sealed_digest"], "v2");
    assert_eq!(
        s.attest(&alice, id, 1, "approve").await.unwrap_err().code,
        ErrorCode::PreconditionFailed
    );
    s.clock.advance_ms(7);
    s.attest(&alice, id, 2, "approve").await.unwrap();
    assert_eq!(s.status(id).await, "pending");
    let votes = s
        .snapshot()
        .await
        .list_edges_in(&Endpoint::Local(id), Some(&"_attests".into()))
        .await
        .unwrap();
    assert_eq!(votes.len(), 4);
    let vote = votes.iter().find(|e| e.from == a).unwrap();
    assert_eq!(vote.props["epoch"], 2);
    assert_eq!(vote.props["attested_at_ms"], 1007);
    assert!(!vote.props.contains_key("evidence_uri"));
    s.attest(&caller(second, true), id, 2, "approve")
        .await
        .unwrap();
    assert!(s.satisfied(target).await);
}

#[tokio::test]
async fn excludes_creator_and_requires_eligible_present_principal() {
    let s = Space::new(json!({"eligible_node_types":["human"],"min_approvals":1,"exclude_creator":true,"require_human_presence":true})).await;
    let a = s.create(&author(), "human").await;
    let b = s.create(&author(), "human").await;
    let outsider = s.create(&author(), "outsider").await;
    let target = s.create(&caller(a, true), "task").await;
    let id = s.open(target).await;
    let mut alias = author();
    alias.claims.insert("principal_node_id".into(), json!(a));
    alias
        .claims
        .insert("human_presence_verified".into(), json!(true));
    let mut malformed = caller(b, true);
    malformed
        .claims
        .insert("principal_node_id".into(), json!(false));
    for who in [
        caller(a, true),
        alias,
        caller(b, false),
        caller(outsider, true),
        malformed,
    ] {
        assert_eq!(
            s.attest(&who, id, 1, "approve").await.unwrap_err().code,
            ErrorCode::Forbidden
        );
    }
    assert!(
        s.snapshot()
            .await
            .list_edges_in(&Endpoint::Local(id), Some(&"_attests".into()))
            .await
            .unwrap()
            .is_empty()
    );
    s.attest(&caller(b, true), id, 1, "approve").await.unwrap();
    assert!(s.satisfied(target).await);
}

#[tokio::test]
async fn custom_root_walk_rejects_ambiguous_truncated_and_cyclic_paths() {
    let s = Space::new(json!({"eligible_node_types":["human"],"min_approvals":1,"dedupe_root_edge":"sponsored_by","dedupe_max_depth":1})).await;
    let target = s.create(&author(), "task").await;
    let id = s.open(target).await;
    let a = s.create(&author(), "human").await;
    let b = s.create(&author(), "human").await;
    let c = s.create(&author(), "human").await;
    s.link(a, "sponsored_by", a).await;
    assert_eq!(
        s.attest(&caller(a, false), id, 1, "approve")
            .await
            .unwrap_err()
            .code,
        ErrorCode::CycleDetected
    );
    s.link(a, "sponsored_by", b).await;
    assert_eq!(
        s.attest(&caller(a, false), id, 1, "approve")
            .await
            .unwrap_err()
            .code,
        ErrorCode::EdgeConstraintViolation
    );
    s.link(c, "sponsored_by", a).await;
    let d = s.create(&author(), "human").await;
    s.link(d, "sponsored_by", c).await;
    assert_eq!(
        s.attest(&caller(d, false), id, 1, "approve")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ClosureTooLarge
    );
    assert_eq!(s.status(id).await, "pending");
}

#[tokio::test]
async fn obligation_fields_and_relationships_preserve_the_target_binding() {
    let s = Space::new(json!({"eligible_node_types":["human"],"min_approvals":1})).await;
    let target = s.create(&author(), "task").await;
    let other = s.create(&author(), "task").await;
    let id = s.open(target).await;
    for (field, value, code) in [
        ("epoch", json!(9), ErrorCode::OwnedFieldProtected),
        ("status", json!("satisfied"), ErrorCode::OwnedFieldProtected),
        (
            "dismiss_reason",
            json!("duplicate"),
            ErrorCode::OwnedFieldProtected,
        ),
        (
            "dismiss_note",
            json!("note"),
            ErrorCode::OwnedFieldProtected,
        ),
        (
            "dismissed_by",
            json!("node:actor"),
            ErrorCode::OwnedFieldProtected,
        ),
        ("dismissed_at_ms", json!(0), ErrorCode::OwnedFieldProtected),
        (
            "superseded_by",
            json!(other),
            ErrorCode::OwnedFieldProtected,
        ),
        (
            "policy_key",
            json!("different"),
            ErrorCode::OntologyViolation,
        ),
        ("target_node_id", json!(other), ErrorCode::OntologyViolation),
        (
            "sealed_digest",
            json!("bypass"),
            ErrorCode::OntologyViolation,
        ),
    ] {
        let err = s
            .tx(
                &author(),
                vec![Op::PatchNode {
                    target: NodeRef::Id(id),
                    fields: [(field.to_owned(), value)].into_iter().collect(),
                }],
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, code);
    }
    let forged_link = Op::LinkEdge {
        from: NodeRef::Id(other),
        kind: "_requires".into(),
        to: EndpointInput::Local(NodeRef::Id(id)),
        props: Default::default(),
    };
    assert_eq!(
        s.tx(&author(), vec![forged_link]).await.unwrap_err().code,
        ErrorCode::OntologyViolation
    );
    let voter = s.create(&author(), "human").await;
    s.attest(&caller(voter, false), id, 1, "approve")
        .await
        .unwrap();
    assert!(s.satisfied(target).await);
    let second = s.open(target).await;
    assert!(!s.satisfied(target).await);
    s.tx(
        &author(),
        vec![Op::DeleteNode {
            target: NodeRef::Id(second),
        }],
    )
    .await
    .unwrap();
    assert!(s.satisfied(target).await);
    s.tx(
        &author(),
        vec![Op::DeleteNode {
            target: NodeRef::Id(target),
        }],
    )
    .await
    .unwrap();
    let r = s.snapshot().await;
    assert!(r.get_node(id).await.unwrap().is_none());
    assert!(r.get_node(voter).await.unwrap().is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_distinct_attesters_commit_a_complete_quorum() {
    let s = Arc::new(Space::new(json!({"eligible_node_types":["human"],"min_approvals":8})).await);
    let target = s.create(&author(), "task").await;
    let id = s.open(target).await;
    let mut voters = Vec::new();
    for _ in 0..8 {
        voters.push(s.create(&author(), "human").await);
    }
    let barrier = Arc::new(tokio::sync::Barrier::new(voters.len()));
    let mut tasks = tokio::task::JoinSet::new();
    for v in voters {
        let (space, barrier) = (s.clone(), barrier.clone());
        tasks.spawn(async move {
            barrier.wait().await;
            space
                .attest(&caller(v, false), id, 1, "approve")
                .await
                .unwrap()
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    assert!(s.satisfied(target).await);
}

#[tokio::test]
async fn spaces_can_use_their_own_edge_types_without_installing_obligations() {
    let kernel = Kernel::with_clock_and_config(
        Arc::new(InMemoryStorageDriver::new()),
        Arc::new(SimClock::new(0)),
        KernelConfig::default(),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![Arc::new(ObligationsPlugin)],
        vec![],
    );
    let space = SpaceId::parse("independent").unwrap();
    let mut doc = plug_model::OntologyDocument::empty();
    doc.node_types.insert(
        "item".into(),
        NodeTypeDef {
            display_name: "Item".into(),
            fields_schema: json!({}),
            indexes: vec![],
            compose: vec![],
        },
    );
    doc.edge_types
        .insert("_requires".into(), EdgeTypeDef::default());
    kernel
        .create_space(&author(), space.clone(), doc, None)
        .await
        .unwrap();
    let ops = vec![
        Op::CreateNode {
            temp_key: Some("$a".into()),
            node_type: "item".into(),
            fields: Default::default(),
        },
        Op::CreateNode {
            temp_key: Some("$b".into()),
            node_type: "item".into(),
            fields: Default::default(),
        },
        Op::LinkEdge {
            from: NodeRef::TempKey("$a".into()),
            kind: "_requires".into(),
            to: EndpointInput::Local(NodeRef::TempKey("$b".into())),
            props: Default::default(),
        },
    ];
    kernel
        .apply_tx(
            &author(),
            &space,
            ChangeSet {
                ops,
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn structured_response_schema_validates_resolves_and_resets_on_new_epoch() {
    let s = Space::new(json!({
        "eligible_node_types": ["human"],
        "min_approvals": 1,
        "veto_on_any_reject": true,
        "allow_custom_response_schema": true
    }))
    .await;
    let target = s.create(&author(), "task").await;
    let voter = s.create(&author(), "human").await;
    let schema = json!({
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "title": "Action",
                "enum": ["xtrim", "scale", "wait"],
                "default": "xtrim"
            },
            "notify": {
                "type": "array",
                "items": { "type": "string", "enum": ["ops", "eng", "exec"] },
                "uniqueItems": true
            },
            "reason": { "type": "string", "minLength": 3 }
        },
        "required": ["action"],
        "additionalProperties": false
    });
    let open = s
        .cmd(
            &author(),
            "obligation.open",
            json!({
                "target_id": target,
                "policy_key": "review",
                "prompt": "Redis at 81% — choose mitigation",
                "response_schema": schema
            }),
        )
        .await
        .unwrap();
    let ob_id = open.results[0].node.as_ref().unwrap().id;

    // Missing response on approve is rejected.
    assert_eq!(
        s.attest(&caller(voter, false), ob_id, 1, "approve")
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidRequest
    );
    // Schema-invalid response on approve is rejected.
    assert_eq!(
        s.cmd(
            &caller(voter, false),
            "obligation.attest",
            json!({
                "obligation_id": ob_id,
                "expected_epoch": 1,
                "outcome": "approve",
                "response": { "action": "invalid_option" }
            }),
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::InvalidRequest
    );
    // Direct patch of prompt, response_schema, or resolved_response is rejected.
    for (field, val, code) in [
        ("prompt", json!("tampered"), ErrorCode::OntologyViolation),
        (
            "response_schema",
            json!({"type": "object"}),
            ErrorCode::OntologyViolation,
        ),
        (
            "resolved_response",
            json!({"action": "scale"}),
            ErrorCode::OwnedFieldProtected,
        ),
    ] {
        let err = s
            .tx(
                &author(),
                vec![Op::PatchNode {
                    target: NodeRef::Id(ob_id),
                    fields: [(field.to_owned(), val)].into_iter().collect(),
                }],
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, code);
    }

    // Valid structured response satisfies the obligation and sets resolved_response.
    let answer = json!({
        "action": "xtrim",
        "notify": ["ops", "eng"],
        "reason": "safe immediate relief"
    });
    let attested = s
        .cmd(
            &caller(voter, false),
            "obligation.attest",
            json!({
                "obligation_id": ob_id,
                "expected_epoch": 1,
                "outcome": "approve",
                "response": answer,
                "note": "run during off-peak"
            }),
        )
        .await
        .unwrap();
    let ob = attested.results[1].node.as_ref().unwrap();
    assert_eq!(ob.fields["status"], "satisfied");
    assert_eq!(ob.fields["resolved_response"], answer);
    assert!(s.satisfied(target).await);

    // Veto does not require a response, records note, clears stale response & resolved_response.
    s.cmd(
        &caller(voter, false),
        "obligation.attest",
        json!({
            "obligation_id": ob_id,
            "expected_epoch": 1,
            "outcome": "veto",
            "note": "wait for metrics first"
        }),
    )
    .await
    .unwrap();
    let ob_node = s.snapshot().await.get_node(ob_id).await.unwrap().unwrap();
    assert_eq!(ob_node.fields["status"], "vetoed");
    assert!(!ob_node.fields.contains_key("resolved_response"));
    let edges = s
        .snapshot()
        .await
        .list_edges_in(&Endpoint::Local(ob_id), Some(&"_attests".into()))
        .await
        .unwrap();
    assert!(!edges[0].props.contains_key("response"));
    assert_eq!(edges[0].props["note"], "wait for metrics first");

    // Re-approve, then start new_epoch with updated schema; resolved_response resets.
    s.cmd(
        &caller(voter, false),
        "obligation.attest",
        json!({
            "obligation_id": ob_id,
            "expected_epoch": 1,
            "outcome": "approve",
            "response": { "action": "scale" }
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        s.snapshot()
            .await
            .get_node(ob_id)
            .await
            .unwrap()
            .unwrap()
            .fields["resolved_response"],
        json!({ "action": "scale" })
    );
    let next_schema = json!({
        "type": "object",
        "properties": { "tier": { "enum": ["r7g.large", "r7g.xlarge"] } },
        "required": ["tier"]
    });
    let reset = s
        .cmd(
            &author(),
            "obligation.new_epoch",
            json!({
                "obligation_id": ob_id,
                "prompt": "Pick target instance size",
                "response_schema": next_schema
            }),
        )
        .await
        .unwrap();
    let ob = reset.results[0].node.as_ref().unwrap();
    assert_eq!(ob.fields["epoch"], 2);
    assert_eq!(ob.fields["status"], "pending");
    assert!(!ob.fields.contains_key("resolved_response"));
    assert_eq!(ob.fields["prompt"], "Pick target instance size");
}

#[tokio::test]
async fn policy_controls_custom_schema_and_matching_response_consensus() {
    // Disallow custom response_schema by default, enforce policy-level schema + consensus.
    let s = Space::new(json!({
        "eligible_node_types": ["human"],
        "min_approvals": 2,
        "veto_on_any_reject": true,
        "require_matching_response": true,
        "response_schema": {
            "type": "object",
            "properties": { "choice": { "enum": ["a", "b"] } },
            "required": ["choice"],
            "additionalProperties": false
        }
    }))
    .await;
    let target = s.create(&author(), "task").await;
    let h1 = s.create(&author(), "human").await;
    let h2 = s.create(&author(), "human").await;

    // Custom response_schema is rejected when allow_custom_response_schema is false.
    assert_eq!(
        s.cmd(
            &author(),
            "obligation.open",
            json!({
                "target_id": target,
                "policy_key": "review",
                "response_schema": { "type": "object" }
            }),
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::OntologyViolation
    );

    let ob_id = s.open(target).await;
    // Two approvers choosing different options do not reach consensus.
    s.cmd(
        &caller(h1, false),
        "obligation.attest",
        json!({ "obligation_id": ob_id, "expected_epoch": 1, "outcome": "approve", "response": { "choice": "a" } }),
    )
    .await
    .unwrap();
    s.cmd(
        &caller(h2, false),
        "obligation.attest",
        json!({ "obligation_id": ob_id, "expected_epoch": 1, "outcome": "approve", "response": { "choice": "b" } }),
    )
    .await
    .unwrap();
    assert_eq!(s.status(ob_id).await, "pending");
    assert!(!s.satisfied(target).await);

    // Once h2 aligns on "a", consensus is met and resolved_response is {"choice": "a"}.
    s.clock.advance_ms(10);
    s.cmd(
        &caller(h2, false),
        "obligation.attest",
        json!({ "obligation_id": ob_id, "expected_epoch": 1, "outcome": "approve", "response": { "choice": "a" } }),
    )
    .await
    .unwrap();
    assert_eq!(s.status(ob_id).await, "satisfied");
    assert_eq!(
        s.snapshot()
            .await
            .get_node(ob_id)
            .await
            .unwrap()
            .unwrap()
            .fields["resolved_response"],
        json!({ "choice": "a" })
    );
}

fn dismiss_item(id: NodeId) -> Value {
    json!({"obligation_id":id,"expected_epoch":1,"reason":"proceeded_without_answer"})
}

fn reviewer_policy() -> Value {
    json!({"eligible_node_types":["human"],"veto_on_any_reject":true,"min_approvals":1})
}

#[tokio::test]
async fn dismiss_is_final_and_never_grants_approval_to_a_sibling() {
    let s = Space::new(reviewer_policy()).await;
    let target = s.create(&author(), "task").await;
    let voter = caller(s.create(&author(), "human").await, false);
    let approved = s.open(target).await;
    s.attest(&voter, approved, 1, "approve").await.unwrap();
    assert!(s.satisfied(target).await);
    let pending = s.open(target).await;
    assert!(!s.satisfied(target).await);
    let mut item = dismiss_item(pending);
    item["note"] = json!("work withdrawn");
    let c = s
        .cmd(&voter, "obligation.dismiss", item.clone())
        .await
        .unwrap();
    let n = c.results[0].node.as_ref().unwrap();
    assert_eq!(n.fields["dismiss_reason"], "proceeded_without_answer");
    assert_eq!(n.fields["dismiss_note"], "work withdrawn");
    assert_eq!(n.fields["dismissed_by"], json!(voter.id));
    assert_eq!(n.fields["dismissed_at_ms"], 1000);
    assert!(!n.fields.contains_key("superseded_by"));
    assert!(!s.satisfied(target).await);
    for (name, params) in [
        ("obligation.dismiss", item),
        ("obligation.new_epoch", json!({"obligation_id": pending})),
    ] {
        assert_eq!(
            s.cmd(&voter, name, params).await.unwrap_err().code,
            ErrorCode::PreconditionFailed
        );
    }
    assert_eq!(
        s.attest(&voter, pending, 1, "approve")
            .await
            .unwrap_err()
            .code,
        ErrorCode::PreconditionFailed
    );
    let deletion = Op::DeleteNode {
        target: NodeRef::Id(pending),
    };
    assert_eq!(
        s.tx(&author(), vec![deletion]).await.unwrap_err().code,
        ErrorCode::OntologyViolation
    );
    assert!(!s.satisfied(target).await);
    let only = s.create(&author(), "task").await;
    s.cmd(
        &voter,
        "obligation.dismiss",
        dismiss_item(s.open(only).await),
    )
    .await
    .unwrap();
    assert!(!s.satisfied(only).await);
    assert!(
        s.snapshot()
            .await
            .list_edges_in(&Endpoint::Local(pending), Some(&"_attests".into()))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn dismiss_batch_is_one_commit_and_last_item_failure_rolls_back_all_fifty() {
    let s = Space::new(reviewer_policy()).await;
    let target = s.create(&author(), "task").await;
    let voter = caller(s.create(&author(), "human").await, false);
    let mut items = Vec::new();
    for _ in 0..50 {
        items.push(dismiss_item(s.open(target).await));
    }
    let head = s.snapshot().await.space_meta().await.unwrap().head_rev;
    for bad in [
        json!({"items":[]}),
        json!({"items":vec![items[0].clone();51]}),
        json!({"items":[items[0],items[0]]}),
        json!({"items":items, "reason":"duplicate"}),
    ] {
        assert_eq!(
            s.cmd(&voter, "obligation.dismiss", bad)
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidRequest
        );
    }
    items[49]["expected_epoch"] = json!(2);
    assert_eq!(
        s.cmd(&voter, "obligation.dismiss", json!({"items":items}))
            .await
            .unwrap_err()
            .code,
        ErrorCode::PreconditionFailed
    );
    assert_eq!(
        s.snapshot().await.space_meta().await.unwrap().head_rev,
        head
    );
    for i in &items {
        assert_eq!(
            s.status(i["obligation_id"].as_str().unwrap().parse().unwrap())
                .await,
            "pending"
        );
    }
    items[49]["expected_epoch"] = json!(1);
    let c = s
        .cmd(&voter, "obligation.dismiss", json!({"items":items}))
        .await
        .unwrap();
    assert_eq!(c.revision.0, head.0 + 1);
    assert_eq!(c.results.len(), 50);
    for (op, item) in c.results.iter().zip(&items) {
        let n = op.node.as_ref().unwrap();
        assert_eq!(json!(n.id), item["obligation_id"]);
        assert_eq!(n.rev, c.revision);
        assert_eq!(n.fields["status"], "dismissed");
    }
}

#[tokio::test]
async fn dismiss_requires_current_eligible_identity_pending_state_and_configured_reason() {
    let mut policy = reviewer_policy();
    policy["dismiss_reasons"] = json!(["withdrawn"]);
    policy["exclude_creator"] = json!(true);
    policy["dedupe_root_edge"] = json!("delegated_by");
    let s = Space::new(policy).await;
    let creator = caller(s.create(&author(), "human").await, false);
    let voter = caller(s.create(&author(), "human").await, false);
    let outsider = caller(s.create(&author(), "outsider").await, false);
    let target = s.create(&creator, "task").await;
    let id = s.open(target).await;
    assert_eq!(
        s.cmd(&voter, "obligation.dismiss", dismiss_item(id))
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidRequest
    );
    let d = json!({"obligation_id":id,"expected_epoch":1,"reason":"withdrawn"});
    for denied in [&creator, &outsider] {
        assert_eq!(
            s.cmd(denied, "obligation.dismiss", d.clone())
                .await
                .unwrap_err()
                .code,
            ErrorCode::Forbidden
        );
    }
    let cyclic = s.create(&author(), "human").await;
    s.link(cyclic, "delegated_by", cyclic).await;
    assert_eq!(
        s.cmd(&caller(cyclic, false), "obligation.dismiss", d.clone())
            .await
            .unwrap_err()
            .code,
        ErrorCode::CycleDetected
    );
    for outcome in ["approve", "veto"] {
        s.attest(&voter, id, 1, outcome).await.unwrap();
        assert_eq!(
            s.cmd(&voter, "obligation.dismiss", d.clone())
                .await
                .unwrap_err()
                .code,
            ErrorCode::PreconditionFailed
        );
    }
    s.cmd(
        &creator,
        "obligation.new_epoch",
        json!({"obligation_id":id}),
    )
    .await
    .unwrap();
    assert_eq!(
        s.cmd(&voter, "obligation.dismiss", d)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PreconditionFailed
    );
    s.cmd(
        &voter,
        "obligation.dismiss",
        json!({"obligation_id":id,"expected_epoch":2,"reason":"withdrawn"}),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn verified_presence_does_not_authorize_dismiss_for_a_presence_gated_policy() {
    let mut policy = reviewer_policy();
    policy["require_human_presence"] = json!(true);
    let s = Space::new(policy).await;
    let voter = caller(s.create(&author(), "human").await, true);
    let target = s.create(&author(), "task").await;
    let item = dismiss_item(s.open(target).await);
    assert_eq!(
        s.cmd(&voter, "obligation.dismiss", item)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PreconditionFailed
    );
}

fn replace(id: NodeId, next: NodeId) -> Value {
    json!({"obligation_id":id,"expected_epoch":1,"reason":"superseded","superseded_by":next})
}

#[tokio::test]
async fn only_a_newer_pending_matching_gate_can_replace_a_slot_and_it_must_eventually_be_answered()
{
    let s = Space::configured(
        json!({"policies":{"review":reviewer_policy(),"other":reviewer_policy()}}),
        ObligationsPlugin::default(),
    )
    .await;
    let target = s.create(&author(), "task").await;
    let voter = caller(s.create(&author(), "human").await, false);
    let first = s.open(target).await;
    let second = s.open(target).await;
    let third = s.open(target).await;
    let other_target = s.create(&author(), "task").await;
    let unrelated = s.open(other_target).await;
    let other_policy = s
        .cmd(
            &author(),
            "obligation.open",
            json!({"target_id":target,"policy_key":"other"}),
        )
        .await
        .unwrap()
        .results[0]
        .node_id
        .unwrap();
    for bad in [
        replace(first, first),
        replace(second, first),
        replace(first, unrelated),
        replace(first, other_policy),
        json!({"obligation_id":first,"expected_epoch":1,"reason":"superseded"}),
        json!({"obligation_id":first,"expected_epoch":1,"reason":"duplicate","superseded_by":second}),
        json!({"items":[replace(first,second),dismiss_item(second)]}),
    ] {
        assert_eq!(
            s.cmd(&voter, "obligation.dismiss", bad)
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidRequest
        );
    }
    s.cmd(&voter, "obligation.dismiss", replace(first, second))
        .await
        .unwrap();
    s.cmd(&voter, "obligation.dismiss", replace(second, third))
        .await
        .unwrap();
    assert!(!s.satisfied(target).await);
    s.attest(&voter, third, 1, "approve").await.unwrap();
    assert!(s.satisfied(target).await);
    let last = s.open(target).await;
    assert!(
        s.cmd(&voter, "obligation.dismiss", replace(last, third))
            .await
            .is_err()
    );
    assert!(!s.satisfied(target).await);
}

// The kernel fixture injects image-only predicates. CEL syntax and helper
// bounds are tested in plug-std-cel.
struct ImagePredicates;
const DECISION: &str = "node.fields.kind == \"decision\"";
const DONE: &str = "node.fields.state == \"done\"";

#[async_trait::async_trait]
impl plug_plugin_api::ExprEvaluator for ImagePredicates {
    fn validate_expr(&self, expr: &str) -> Result<(), ApiError> {
        match expr {
            DECISION | DONE => Ok(()),
            _ => Err(ApiError::new(
                ErrorCode::OntologyViolation,
                "unknown test predicate",
            )),
        }
    }
    async fn eval_value(
        &self,
        expr: &str,
        ctx: &plug_plugin_api::ExprEvalCtx<'_>,
    ) -> Result<Value, ApiError> {
        self.validate_expr(expr)?;
        let fields = &ctx.vars["node"]["fields"];
        Ok(json!(if expr == DECISION {
            fields["kind"] == "decision"
        } else {
            fields["state"] == "done"
        }))
    }
}

fn requirement_config() -> Value {
    json!({"policies":{"review":reviewer_policy()},"requirements":[
        {"id":"answered_decision","policy_key":"review","node_types":["task"],"mode":"must_be_satisfied","applies_when":DECISION,"enforced_when":DONE},
        {"id":"no_unanswered","policy_key":"review","node_types":["task"],"mode":"none_unanswered","enforced_when":DONE}
    ]})
}
async fn task(s: &Space, kind: &str, state: &str) -> NodeId {
    s.tx(
        &author(),
        vec![Op::CreateNode {
            temp_key: None,
            node_type: "task".into(),
            fields: json!({"kind":kind,"state":state})
                .as_object()
                .unwrap()
                .clone(),
        }],
    )
    .await
    .unwrap()
    .results[0]
        .node_id
        .unwrap()
}
fn patch_node(id: NodeId, fields: Value) -> Op {
    Op::PatchNode {
        target: NodeRef::Id(id),
        fields: fields.as_object().unwrap().clone(),
    }
}
async fn patch(s: &Space, id: NodeId, fields: Value) -> Result<Commit, ApiError> {
    s.tx(&author(), vec![patch_node(id, fields)]).await
}

#[tokio::test]
async fn both_requirement_modes_guard_entry_and_leave_historical_done_edits_alone() {
    let s = Space::configured(
        requirement_config(),
        ObligationsPlugin::with_evaluator(Arc::new(ImagePredicates)),
    )
    .await;
    let voter = caller(s.create(&author(), "human").await, false);
    let legacy = task(&s, "decision", "done").await;
    patch(&s, legacy, json!({"title":"edit"})).await.unwrap();
    patch(&s, legacy, json!({"state":"open"})).await.unwrap();
    assert_eq!(
        patch(&s, legacy, json!({"state":"done"}))
            .await
            .unwrap_err()
            .code,
        ErrorCode::PreconditionFailed
    );
    let ordinary = task(&s, "task", "open").await;
    patch(&s, ordinary, json!({"state":"done"})).await.unwrap();
    assert!(
        patch(&s, ordinary, json!({"kind":"decision"}))
            .await
            .is_err()
    );
    for (kind, dismissed_may_complete) in [("task", true), ("decision", false)] {
        let id = task(&s, kind, "open").await;
        let g = s.open(id).await;
        assert!(patch(&s, id, json!({"state":"done"})).await.is_err());
        s.attest(&voter, g, 1, "veto").await.unwrap();
        assert!(patch(&s, id, json!({"state":"done"})).await.is_err());
        s.cmd(
            &author(),
            "obligation.new_epoch",
            json!({"obligation_id":g}),
        )
        .await
        .unwrap();
        s.cmd(
            &voter,
            "obligation.dismiss",
            json!({"obligation_id":g,"expected_epoch":2,"reason":"duplicate"}),
        )
        .await
        .unwrap();
        assert_eq!(
            patch(&s, id, json!({"state":"done"})).await.is_ok(),
            dismissed_may_complete
        );
    }
    let g = s.open(legacy).await;
    s.attest(&voter, g, 1, "approve").await.unwrap();
    patch(&s, legacy, json!({"state":"done"})).await.unwrap();
    patch(&s, legacy, json!({"state":"open"})).await.unwrap();
    let sibling = s.open(legacy).await;
    s.cmd(&voter, "obligation.dismiss", dismiss_item(sibling))
        .await
        .unwrap();
    assert!(patch(&s, legacy, json!({"state":"done"})).await.is_err());
}

#[tokio::test]
async fn reclassification_uses_final_images_and_requires_an_eligible_human_for_unresolved_work() {
    let s = Space::configured(
        requirement_config(),
        ObligationsPlugin::with_evaluator(Arc::new(ImagePredicates)),
    )
    .await;
    let mut human = caller(s.create(&author(), "human").await, false);
    human
        .claims
        .insert("human_presence_capable".into(), json!(true));
    let outsider = caller(s.create(&author(), "outsider").await, true);
    let mut system_admin = author();
    system_admin.claims.insert("admin".into(), json!(true));
    for state in ["open", "done"] {
        let id = task(&s, "decision", state).await;
        let edit = || patch_node(id, json!({"kind":"task"}));
        for who in [&author(), &outsider] {
            assert_eq!(
                s.tx(who, vec![edit()]).await.unwrap_err().code,
                ErrorCode::Forbidden
            );
        }
        assert_eq!(
            s.tx(
                &author(),
                vec![edit(), patch_node(id, json!({"state":"done"}))]
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::Forbidden
        );
        s.tx(&human, vec![edit()]).await.unwrap();
        patch(&s, id, json!({"state":"done"})).await.unwrap();
    }
    let id = task(&s, "decision", "open").await;
    let gate = s.open(id).await;
    assert!(patch(&s, id, json!({"kind":"task"})).await.is_err());
    s.attest(&human, gate, 1, "veto").await.unwrap();
    assert!(patch(&s, id, json!({"kind":"task"})).await.is_err());
    s.tx(&system_admin, vec![patch_node(id, json!({"kind":"task"}))])
        .await
        .unwrap();
    let answered = task(&s, "decision", "open").await;
    let gate = s.open(answered).await;
    s.attest(&human, gate, 1, "approve").await.unwrap();
    patch(&s, answered, json!({"kind":"task","state":"done"}))
        .await
        .unwrap();
}

#[tokio::test]
async fn reclassification_guard_can_be_disabled_without_disabling_completion_guards() {
    let mut config = requirement_config();
    config["requirements"][0]["reclassify_requires_eligible"] = json!(false);
    let s = Space::configured(
        config,
        ObligationsPlugin::with_evaluator(Arc::new(ImagePredicates)),
    )
    .await;
    let id = task(&s, "decision", "open").await;
    s.open(id).await;
    patch(&s, id, json!({"kind":"task"})).await.unwrap();
    assert!(patch(&s, id, json!({"state":"done"})).await.is_err());
}

#[test]
fn invalid_or_unwired_requirements_fail_at_ontology_compilation() {
    use plug_kernel::CompiledOntology;
    let sp = SpaceId::parse("validation").unwrap();
    let mut doc = default_ontology_fragment();
    doc.node_types.insert(
        "task".into(),
        serde_json::from_value(json!({"display_name":"Task"})).unwrap(),
    );
    let config = requirement_config();
    doc.plugins.insert(PLUGIN_ID.into(), config.clone());
    assert!(
        CompiledOntology::compile(&sp, &doc, &[Arc::new(ObligationsPlugin::default())]).is_err()
    );
    let plugins: Vec<Arc<dyn GraphPlugin>> = vec![Arc::new(ObligationsPlugin::with_evaluator(
        Arc::new(ImagePredicates),
    ))];
    for (field, value) in [
        ("id", json!("no_unanswered")),
        ("policy_key", json!("missing")),
        ("node_types", json!(["missing"])),
        ("mode", json!("unknown")),
        ("enforced_when", json!("node.")),
    ] {
        let mut bad = config.clone();
        bad["requirements"][0][field] = value;
        doc.plugins.insert(PLUGIN_ID.into(), bad);
        assert!(
            CompiledOntology::compile(&sp, &doc, &plugins).is_err(),
            "{field}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn racing_new_epoch_and_dismiss_can_only_commit_one_outcome() {
    let s = Arc::new(Space::new(reviewer_policy()).await);
    let target = s.create(&author(), "task").await;
    let id = s.open(target).await;
    let actor = caller(s.create(&author(), "human").await, false);
    let start = Arc::new(tokio::sync::Barrier::new(2));
    let run = |name: &'static str, params: Value| {
        let (s, actor, start) = (s.clone(), actor.clone(), start.clone());
        tokio::spawn(async move {
            start.wait().await;
            s.cmd(&actor, name, params).await
        })
    };
    let (dismiss, reopen) = tokio::join!(
        run("obligation.dismiss", dismiss_item(id)),
        run("obligation.new_epoch", json!({"obligation_id":id}))
    );
    let node = s.snapshot().await.get_node(id).await.unwrap().unwrap();
    match (dismiss.unwrap(), reopen.unwrap()) {
        (Ok(_), Err(error)) => {
            assert_eq!(error.code, ErrorCode::PreconditionFailed);
            assert_eq!(node.fields["status"], "dismissed");
            assert_eq!(node.fields["epoch"], 1);
        }
        (Err(error), Ok(_)) => {
            assert_eq!(error.code, ErrorCode::PreconditionFailed);
            assert_eq!(node.fields["status"], "pending");
            assert_eq!(node.fields["epoch"], 2);
            assert!(!node.fields.contains_key("dismiss_reason"));
        }
        _ => panic!("exactly one command must commit"),
    }
}

#[test]
fn discoverable_dismiss_schema_matches_both_forms() {
    let cmd = ObligationsPlugin::default()
        .manifest()
        .commands
        .into_iter()
        .find(|c| c.name == "obligation.dismiss")
        .unwrap();
    let schema = jsonschema::validator_for(&cmd.params_schema).unwrap();
    let item = dismiss_item(NodeId::new());
    assert!(schema.is_valid(&item));
    assert!(schema.is_valid(&json!({"items":[item]})));
    for bad in [
        json!({"items":[]}),
        json!({"items":[item],"reason":"duplicate"}),
        json!({"items":vec![&item; 51]}),
        json!({"obligation_id":"a","expected_epoch":1,"reason":"superseded"}),
        json!({"obligation_id":"a","expected_epoch":1,"reason":"duplicate","superseded_by":"b"}),
    ] {
        assert!(!schema.is_valid(&bad), "{bad}");
    }
}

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
        let plugin = ObligationsPlugin;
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
        doc.plugins
            .insert(PLUGIN_ID.into(), json!({"policies":{"review":policy}}));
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

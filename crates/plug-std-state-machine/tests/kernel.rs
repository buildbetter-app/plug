use std::{fmt::Display, sync::Arc};

use async_trait::async_trait;
use plug_kernel::{AllowAllAuthorization, InMemoryStorageDriver, Kernel, KernelConfig};
use plug_model::{ApiError, ErrorCode, OntologyDocument, SpaceId};
use plug_plugin_api::{ActorContext, ExprEvalCtx, ExprEvaluator, PluginCommand, SimClock};
use serde_json::{Value, json};

struct Cel;

fn cel_error(e: impl Display) -> ApiError {
    ApiError::new(ErrorCode::OntologyViolation, e.to_string())
}

#[async_trait]
impl ExprEvaluator for Cel {
    fn validate_expr(&self, expr: &str) -> Result<(), ApiError> {
        cel::Program::compile(expr).map(|_| ()).map_err(cel_error)
    }

    async fn eval_value(&self, expr: &str, ctx: &ExprEvalCtx<'_>) -> Result<Value, ApiError> {
        let program = cel::Program::compile(expr).map_err(cel_error)?;
        let mut cel = cel::Context::default();
        cel.add_variable("actor", ctx.actor).unwrap();
        cel.add_variable("now_ms", ctx.now_ms).unwrap();
        for (key, val) in &ctx.vars {
            cel.add_variable(key, val).unwrap();
        }
        program
            .execute(&cel)
            .map_err(cel_error)?
            .json()
            .map_err(cel_error)
    }
}

use plug_model::{ChangeSet, Commit, Node, NodeId, NodeRef, Op};
use plug_plugin_api::{GraphPlugin, GraphPluginManifest, MutationPhaseCtx, StorageDriver};
use plug_std_state_machine::{PLUGIN_ID, StateMachinePlugin};

const APPROVED_HINT: &str = "Only a verified reviewer can approve.";

fn review() -> Value {
    json!({
        "initial":"draft", "states":{"draft":{},"approved":{"terminal":true},"retired":{"archived":true}},
        "transitions":[
            {"action":"approve","from":["draft"],"to":"approved","required_fields":["title"],
             "guards":[{"id":"verified","when":"has(node.fields.verified) && node.fields.verified && before.fields.state == 'draft' && node.fields.state == 'approved'","hint":APPROVED_HINT}]},
            {"action":"retire","to":"retired"},{"action":"restore","from":["retired"],"to":"draft"}
        ]
    })
}

struct Fixture {
    kernel: Kernel,
    store: Arc<InMemoryStorageDriver>,
    actor: ActorContext,
    space: SpaceId,
}

impl Fixture {
    async fn with(config: Value, extra: Vec<Arc<dyn GraphPlugin>>) -> Result<Self, ApiError> {
        let mut plugins: Vec<Arc<dyn GraphPlugin>> =
            vec![Arc::new(StateMachinePlugin::new(Some(Arc::new(Cel))))];
        plugins.extend(extra);
        let store = Arc::new(InMemoryStorageDriver::new());
        let kernel = Kernel::with_clock_and_config(
            store.clone(),
            Arc::new(SimClock::new(1234)),
            KernelConfig::default(),
            vec![],
            vec![Arc::new(AllowAllAuthorization)],
            plugins,
            vec![],
        );
        let actor = ActorContext::anonymous();
        let space = SpaceId::parse("fsm-tests").unwrap();
        let mut doc = OntologyDocument::empty();
        doc.node_types.insert(
            "work".into(),
            serde_json::from_value(json!({"display_name":"Work",
            "compose":[{"trait":"std.stateful","config":config}]}))
            .unwrap(),
        );
        kernel
            .create_space(&actor, space.clone(), doc, None)
            .await?;
        Ok(Self {
            store,
            kernel,
            actor,
            space,
        })
    }
    async fn op(&self, op: Op) -> Result<Commit, ApiError> {
        self.kernel
            .apply_tx(
                &self.actor,
                &self.space,
                ChangeSet {
                    ops: vec![op],
                    expect: vec![],
                },
                None,
                false,
            )
            .await
    }
    async fn create(&self, fields: Value) -> Result<NodeId, ApiError> {
        Ok(self
            .op(Op::CreateNode {
                temp_key: None,
                node_type: "work".into(),
                fields: fields.as_object().unwrap().clone(),
            })
            .await?
            .results[0]
            .node_id
            .unwrap())
    }
    async fn patch(&self, node: NodeId, fields: Value) -> Result<Commit, ApiError> {
        self.op(Op::PatchNode {
            target: NodeRef::Id(node),
            fields: fields.as_object().unwrap().clone(),
        })
        .await
    }
    async fn get(&self, id: NodeId) -> Node {
        self.kernel
            .get_node(&self.actor, &self.space, id)
            .await
            .unwrap()
    }
    async fn transition(&self, node: NodeId, mut params: Value) -> Result<Commit, ApiError> {
        params["node_id"] = json!(node);
        self.kernel
            .invoke_plugin_command(
                &self.actor,
                &self.space,
                PluginCommand {
                    plugin_id: PLUGIN_ID.into(),
                    name: "transition".into(),
                    params,
                },
                None,
                false,
            )
            .await
    }
}

#[tokio::test]
async fn shorthand_initial_state_and_direct_patch_protection() {
    let f = Fixture::with(review(), vec![]).await.unwrap();
    let id = f.create(json!({})).await.unwrap();
    assert_eq!(f.get(id).await.fields["state"], "draft");
    f.create(json!({"state":"draft"})).await.unwrap();
    for bad in [json!("approved"), json!(null), json!(1)] {
        assert!(f.create(json!({"state":bad})).await.is_err());
        assert_eq!(
            f.patch(id, json!({"state":bad})).await.unwrap_err().code,
            ErrorCode::OwnedFieldProtected
        );
    }
    f.patch(id, json!({"title":"editable"})).await.unwrap();
    assert_eq!(f.get(id).await.fields["state"], "draft");
}

#[tokio::test]
async fn action_reflection_guard_hints_and_atomic_postimage() {
    let f = Fixture::with(review(), vec![]).await.unwrap();
    let id = f.create(json!({})).await.unwrap();
    let original = f.get(id).await;
    let actions = f
        .kernel
        .available_actions(&f.actor, &f.space, id)
        .await
        .unwrap();
    assert_eq!(actions.len(), 2);
    assert_eq!(actions[0].action, "approve");
    assert!(!actions[0].available);
    assert_eq!(
        actions[0].unmet_reasons,
        ["missing required field 'title'", APPROVED_HINT]
    );
    assert!(actions[1].available);
    let missing = f
        .transition(id, json!({"action":"approve"}))
        .await
        .unwrap_err();
    assert_eq!(missing.message, actions[0].unmet_reasons[0]);
    let denied = f
        .transition(
            id,
            json!({"action":"approve","patch_fields":{"title":"draft"}}),
        )
        .await
        .unwrap_err();
    assert_eq!(denied.hint.as_deref(), Some(APPROVED_HINT));
    assert_eq!(f.get(id).await, original);
    f.patch(id, json!({"title":"release","verified":true}))
        .await
        .unwrap();
    assert!(
        f.kernel
            .available_actions(&f.actor, &f.space, id)
            .await
            .unwrap()[0]
            .available
    );
    f.transition(
        id,
        json!({"action":"approve","patch_fields":{"title":"signed"}}),
    )
    .await
    .unwrap();
    let approved = f.get(id).await;
    assert_eq!(approved.fields["state"], "approved");
    assert_eq!(approved.fields["title"], "signed");
    assert!(f.transition(id, json!({"action":"approve"})).await.is_err());
    f.transition(id, json!({"action":"retire"})).await.unwrap();
    let actions = f
        .kernel
        .available_actions(&f.actor, &f.space, id)
        .await
        .unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].action, "restore");
    f.transition(id, json!({"action":"restore"})).await.unwrap();
    assert_eq!(f.get(id).await.fields["state"], "draft");
}

fn named() -> Value {
    json!({"machines":{
        "review":{"field":"review_state","initial":"todo","states":{"todo":{},"done":{},"skipped":{}},
            "transitions":[{"action":"finish","from":["todo"],"to":"done"},{"action":"finish","from":["todo"],"to":"skipped"}]},
        "lifecycle":{"field":"lifecycle_state","initial":"active","states":{"active":{},"closed":{}},
            "transitions":[{"action":"finish","to":"closed"}]}
    }})
}

#[tokio::test]
async fn named_machines_share_actions_but_only_authorize_the_selected_field() {
    let f = Fixture::with(named(), vec![]).await.unwrap();
    let id = f.create(json!({"review_state":"todo"})).await.unwrap();
    assert_eq!(
        f.get(id).await.fields,
        *json!({"review_state":"todo","lifecycle_state":"active"})
            .as_object()
            .unwrap()
    );
    assert_eq!(
        f.kernel
            .available_actions(&f.actor, &f.space, id)
            .await
            .unwrap()
            .len(),
        3
    );
    for params in [
        json!({"action":"finish"}),
        json!({"action":"finish","machine":"review"}),
        json!({"action":"finish","machine":"missing"}),
        json!({"action":"finish","machine":"lifecycle","to_state":"done"}),
    ] {
        assert!(f.transition(id, params).await.is_err());
    }
    assert_eq!(
        f.patch(id, json!({"review_state":"done"}))
            .await
            .unwrap_err()
            .code,
        ErrorCode::OwnedFieldProtected
    );
    assert_eq!(
        f.transition(
            id,
            json!({"action":"finish","machine":"lifecycle","patch_fields":{"review_state":"done"}})
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::OwnedFieldProtected
    );
    f.transition(
        id,
        json!({"action":"finish","machine":"review","to_state":"skipped"}),
    )
    .await
    .unwrap();
    assert_eq!(f.get(id).await.fields["lifecycle_state"], "active");
    f.transition(id, json!({"action":"finish","machine":"lifecycle"}))
        .await
        .unwrap();
    assert_eq!(f.get(id).await.fields["review_state"], "skipped");
    assert_eq!(f.get(id).await.fields["lifecycle_state"], "closed");
}

#[tokio::test]
async fn invalid_initial_source_destination_guard_or_overlapping_fields_rejected() {
    for path in [
        "/machines/review/initial",
        "/machines/review/transitions/0/from/0",
        "/machines/review/transitions/0/to",
    ] {
        let mut cfg = named();
        *cfg.pointer_mut(path).unwrap() = json!("unknown");
        assert!(Fixture::with(cfg, vec![]).await.is_err(), "{path}");
    }
    let mut cfg = named();
    cfg["machines"]["review"]["field"] = json!("lifecycle_state");
    assert!(Fixture::with(cfg, vec![]).await.is_err());
    let mut cfg = review();
    cfg["transitions"][0]["guards"][0]["when"] = json!("node.");
    assert!(Fixture::with(cfg, vec![]).await.is_err());
}

// Models a later mutator changing the final image after the state machine's mutation hook.
struct LateMutation;

#[async_trait]
impl GraphPlugin for LateMutation {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: "test.late".into(),
            traits: vec![],
            default_node_types: Default::default(),
            default_edge_types: Default::default(),
            commands: vec![],
        }
    }
    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        for node in ctx.nodes.values_mut() {
            if node.fields.contains_key("tamper") {
                node.fields.insert("state".into(), json!("approved"));
            }
            if node.fields.contains_key("invalidate") {
                node.fields.remove("verified");
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn final_validation_rejects_late_state_changes_and_guard_invalidation() {
    let f = Fixture::with(review(), vec![Arc::new(LateMutation)])
        .await
        .unwrap();
    let id = f
        .create(json!({"title":"release","verified":true}))
        .await
        .unwrap();
    let before = f.get(id).await;
    assert_eq!(
        f.patch(id, json!({"tamper":true})).await.unwrap_err().code,
        ErrorCode::OwnedFieldProtected
    );
    assert_eq!(
        f.transition(
            id,
            json!({"action":"approve","patch_fields":{"invalidate":true}})
        )
        .await
        .unwrap_err()
        .hint
        .as_deref(),
        Some(APPROVED_HINT)
    );
    assert_eq!(f.get(id).await, before);
}

#[tokio::test]
async fn previous_transition_cannot_authorize_a_later_write_at_the_same_timestamp() {
    let f = Fixture::with(review(), vec![Arc::new(LateMutation)])
        .await
        .unwrap();
    let id = f.create(json!({})).await.unwrap();
    f.transition(id, json!({"action":"retire"})).await.unwrap();
    let before = f.get(id).await;
    assert_eq!(
        f.patch(id, json!({"tamper":true})).await.unwrap_err().code,
        ErrorCode::OwnedFieldProtected
    );
    assert_eq!(f.get(id).await, before);
}

#[tokio::test]
async fn transition_plan_pins_the_node_revision_seen_at_command_entry() {
    let f = Fixture::with(review(), vec![]).await.unwrap();
    let id = f.create(json!({})).await.unwrap();
    let before = f.get(id).await;
    let reader = f.store.snapshot(&f.space).await.unwrap();
    let plan = StateMachinePlugin::new(Some(Arc::new(Cel)))
        .handle_command(
            &f.space,
            &f.actor,
            &PluginCommand {
                plugin_id: PLUGIN_ID.into(),
                name: "transition".into(),
                params: json!({"node_id":id,"action":"retire","reason":"superseded"}),
            },
            reader.as_ref(),
            1234,
        )
        .await
        .unwrap();
    assert_eq!(plan.changeset.expect[0].target, Some(NodeRef::Id(id)));
    assert_eq!(plan.changeset.expect[0].rev, Some(before.rev));
    assert_eq!(plan.intents[0].target, Some(id));
    assert_eq!(plan.intents[0].payload["reason"], "superseded");
    f.patch(id, json!({"title":"concurrent edit"}))
        .await
        .unwrap();
    let err = f
        .kernel
        .apply_tx(&f.actor, &f.space, plan.changeset, None, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PreconditionFailed);
    assert_eq!(f.get(id).await.fields["state"], "draft");
}

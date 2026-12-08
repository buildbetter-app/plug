use async_trait::async_trait;
use plug_kernel::*;
use plug_model::*;
use plug_plugin_api::*;
use plug_std_scopes::*;
use serde_json::{Value, json};
use std::sync::Arc;

struct Expr;
#[async_trait]
impl ExprEvaluator for Expr {
    fn validate_expr(&self, s: &str) -> Result<(), ApiError> {
        match s {
            "active" | "locked" | "error" => Ok(()),
            _ => Err(ApiError::new(
                ErrorCode::OntologyViolation,
                "unknown predicate",
            )),
        }
    }
    async fn eval_value(&self, s: &str, ctx: &ExprEvalCtx<'_>) -> Result<Value, ApiError> {
        match s {
            "active" => Ok(ctx.vars["node"]["fields"]["active"].clone()),
            "locked" => Ok(json!(ctx.vars["node"]["fields"]["locked"] == true)),
            _ => Err(ApiError::new(ErrorCode::InvalidRequest, "predicate failed")),
        }
    }
}

fn doc(nesting: bool) -> OntologyDocument {
    serde_json::from_value(json!({"format":"plug.ontology/2","version":1,
      "node_types":{
        "project":{"display_name":"Project","compose":[{"trait":"std.scope","config":{"allow_overlay":true,"allow_nesting":nesting,"hierarchy_edge":"portfolio","active_when":"active"}}]},
        "task":{"display_name":"Task","compose":[{"trait":"std.scoped"}],"fields_schema":{"type":"object","required":["title"]}},
        "plain":{"display_name":"Plain"}
      },"edge_types":{"portfolio":{}}})).unwrap()
}

struct Fixture {
    kernel: Kernel,
    scopes: Arc<ScopesPlugin>,
    auth: Arc<ScopesOverlayAuthorizationPlugin>,
    space: SpaceId,
    actor: ActorContext,
}
impl Fixture {
    async fn new(nesting: bool) -> Self {
        let store = Arc::new(InMemoryStorageDriver::new());
        let clock = Arc::new(SimClock::new(1000));
        let scopes = Arc::new(ScopesPlugin::new(Some(Arc::new(Expr))));
        let auth = Arc::new(scopes.authorization(store.clone(), clock.clone()));
        let kernel = Kernel::with_clock_and_config(
            store,
            clock,
            KernelConfig::default(),
            vec![],
            vec![Arc::new(AllowAllAuthorization), auth.clone()],
            vec![scopes.clone()],
            vec![],
        );
        let space = SpaceId::parse("test").unwrap();
        let actor = ActorContext::system("test");
        kernel
            .create_space(&actor, space.clone(), doc(nesting), None)
            .await
            .unwrap();
        Self {
            kernel,
            scopes,
            auth,
            space,
            actor,
        }
    }
    async fn apply(&self, ops: Vec<Op>) -> Result<Commit, ApiError> {
        self.kernel
            .apply_tx(
                &self.actor,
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
    async fn create(&self, ty: &str, fields: Value) -> Result<NodeId, ApiError> {
        Ok(self
            .apply(vec![Op::CreateNode {
                temp_key: None,
                node_type: ty.into(),
                fields: fields.as_object().unwrap().clone(),
            }])
            .await?
            .results[0]
            .node_id
            .unwrap())
    }
    async fn scope(&self) -> NodeId {
        self.create("project", json!({"active":true}))
            .await
            .unwrap()
    }
    async fn overlay(&self, id: NodeId, overlay: Value) -> Result<(), ApiError> {
        let mut ontology = doc(true);
        ontology.plugins.insert(
            PLUGIN_ID.into(),
            json!({"overlays":{id.to_string():overlay}}),
        );
        let plan = self
            .kernel
            .rail_plan(&self.actor, &self.space, ontology)
            .await?;
        self.kernel
            .rail_apply(&self.actor, &self.space, &plan, None)
            .await?;
        Ok(())
    }
}
fn link(child: NodeId, parent: NodeId) -> Op {
    Op::LinkEdge {
        from: NodeRef::Id(child),
        kind: "portfolio".into(),
        to: EndpointInput::Local(NodeRef::Id(parent)),
        props: Default::default(),
    }
}
fn patch(id: NodeId, fields: Value) -> Op {
    Op::PatchNode {
        target: NodeRef::Id(id),
        fields: fields.as_object().unwrap().clone(),
    }
}

#[tokio::test]
async fn project_nodes_membership_activity_and_index() {
    let f = Fixture::new(true).await;
    let project = f.scope().await;
    let task = f
        .create("task", json!({"title":"a","scope_id":project}))
        .await
        .unwrap();
    let reader = f.kernel.storage().snapshot(&f.space).await.unwrap();
    let prefix = encode_tuple(&[TupleValue::Str(&project.to_string())]).unwrap();
    assert_eq!(
        reader
            .scan_index("std_scope_by_type", &prefix, None, 4)
            .await
            .unwrap()[0]
            .1,
        task
    );
    let inactive = f.create("project", json!({"active":false})).await.unwrap();
    let plain = f.create("plain", json!({})).await.unwrap();
    for id in [NodeId::new(), inactive, plain] {
        assert_eq!(
            f.create("task", json!({"title":"bad","scope_id":id}))
                .await
                .unwrap_err()
                .code,
            ErrorCode::OntologyViolation
        );
    }
    assert!(
        f.apply(vec![Op::DeleteNode {
            target: NodeRef::Id(project)
        }])
        .await
        .is_err()
    );
    assert!(
        f.apply(vec![patch(project, json!({"active":false}))])
            .await
            .is_err()
    );
    f.create("task", json!({"title":"global","scope_id":null}))
        .await
        .unwrap();
}

#[tokio::test]
async fn hierarchy_is_checked_on_the_final_graph() {
    let f = Fixture::new(false).await;
    assert!(
        f.apply(vec![link(f.scope().await, f.scope().await)])
            .await
            .is_err()
    );
    let f = Fixture::new(true).await;
    let a = f.scope().await;
    let b = f.scope().await;
    let c = f.scope().await;
    assert_eq!(
        f.apply(vec![link(a, b), link(b, c), link(c, a)])
            .await
            .unwrap_err()
            .code,
        ErrorCode::CycleDetected
    );
    f.apply(vec![link(a, b), link(b, c)]).await.unwrap();
    // Reverse an edge inside one transaction, leaving an acyclic final graph.
    f.apply(vec![
        Op::UnlinkEdge {
            from: NodeRef::Id(b),
            kind: "portfolio".into(),
            to: EndpointInput::Local(NodeRef::Id(c)),
        },
        link(c, b),
    ])
    .await
    .unwrap();
}
#[tokio::test]
async fn hierarchy_depth_counts_paths_through_existing_descendants() {
    let f = Fixture::new(true).await;
    let mut nodes = Vec::new();
    for _ in 0..34 {
        nodes.push(f.scope().await);
    }
    f.apply(
        nodes[..33]
            .windows(2)
            .map(|ids| link(ids[0], ids[1]))
            .collect(),
    )
    .await
    .unwrap();
    assert_eq!(
        f.apply(vec![link(nodes[32], nodes[33])])
            .await
            .unwrap_err()
            .code,
        ErrorCode::ClosureTooLarge
    );
}

#[tokio::test]
async fn ancestor_schema_is_conjoined_on_create_move_and_reparent() {
    let f = Fixture::new(true).await;
    let root = f.scope().await;
    let child = f.scope().await;
    let other = f.scope().await;
    f.apply(vec![link(child, root)]).await.unwrap();
    f.overlay(root,json!({"additional_fields_schema":{"task":{"required":["score"],"properties":{"score":{"type":"integer","minimum":4}}}}})).await.unwrap();
    assert!(
        f.create("task", json!({"title":"a","scope_id":child,"score":3}))
            .await
            .is_err()
    );
    assert!(
        f.create("task", json!({"scope_id":child,"score":4}))
            .await
            .is_err()
    );
    let item = f
        .create(
            "task",
            json!({"title":"a","scope_id":other.to_string().to_lowercase()}),
        )
        .await
        .unwrap();
    assert!(
        f.apply(vec![patch(item, json!({"scope_id":child}))])
            .await
            .is_err()
    );
    assert!(f.apply(vec![link(other, root)]).await.is_err());
    f.apply(vec![patch(item, json!({"score":4,"scope_id":child}))])
        .await
        .unwrap();
    assert!(
        f.overlay(root, json!({"additional_fields_schema":{"task":false}}))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn ancestor_forbids_only_deny_and_abstain_and_cannot_be_evaded_by_a_move() {
    let f = Fixture::new(true).await;
    let root = f.scope().await;
    let child = f.scope().await;
    f.apply(vec![link(child, root)]).await.unwrap();
    let item = f
        .create("task", json!({"title":"a","scope_id":child,"locked":true}))
        .await
        .unwrap();
    f.overlay(
        root,
        json!({"forbid_rules":[{"id":"frozen","actions":["patch_node"],"when":"locked"}]}),
    )
    .await
    .unwrap();
    let reader = f.kernel.storage().snapshot(&f.space).await.unwrap();
    let node = reader.get_node(item).await.unwrap().unwrap();
    let req = AuthorizationRequest {
        space_id: &f.space,
        actor: &f.actor,
        action: AuthorizationAction::ReadNode,
        resource: AuthorizationResource::Node(&node),
        reader: reader.as_ref(),
    };
    assert_eq!(
        f.auth.authorize(&req).await.unwrap(),
        AuthorizationDecision::Abstain
    );
    let req = AuthorizationRequest {
        action: AuthorizationAction::PatchNode {
            changed_fields: vec![],
        },
        ..req
    };
    assert!(matches!(
        f.auth.authorize(&req).await.unwrap(),
        AuthorizationDecision::Deny { .. }
    ));
    assert_eq!(
        f.apply(vec![
            Op::UnlinkEdge {
                from: NodeRef::Id(child),
                kind: "portfolio".into(),
                to: EndpointInput::Local(NodeRef::Id(root))
            },
            patch(item, json!({"scope_id":null,"locked":false}))
        ])
        .await
        .unwrap_err()
        .code,
        ErrorCode::Forbidden
    );
    f.overlay(root, json!({"forbid_rules":[{"when":"error"}]}))
        .await
        .unwrap();
    assert_eq!(
        f.kernel
            .get_node(&f.actor, &f.space, item)
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
}

#[tokio::test]
async fn nonmonotonic_and_invalid_policies_fail_at_compilation() {
    let f = Fixture::new(true).await;
    let scope = f.scope().await;
    for bad in [
        json!({"node_types":{}}),
        json!({"traits":{}}),
        json!({"permit":[]}),
        json!({"forbid_rules":[{"when":"active","effect":"permit"}]}),
        json!({"additional_fields_schema":{"unknown":true}}),
        json!({"additional_fields_schema":{"task":{"type":3}}}),
        json!({"forbid_rules":[{"when":"bad-syntax"}]}),
    ] {
        let mut ontology = doc(true);
        ontology.plugins.insert(
            PLUGIN_ID.into(),
            json!({"overlays":{scope.to_string():bad}}),
        );
        assert!(
            f.scopes
                .validate_ontology(&OntologyCompileView {
                    space_id: &f.space,
                    ontology: &ontology
                })
                .is_err()
        );
    }
    let plain = f.create("plain", json!({})).await.unwrap();
    assert!(f.overlay(plain, json!({})).await.is_err());
}

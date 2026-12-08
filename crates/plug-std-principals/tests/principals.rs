use async_trait::async_trait;
use plug_kernel::*;
use plug_model::*;
use plug_plugin_api::*;
use plug_std_auth::{AnonymousLoopbackAuthPlugin, ApiKeyAuthPlugin};
use plug_std_principals::*;
use serde_json::{Value, json};
use std::sync::Arc;

struct Active;
#[async_trait]
impl ExprEvaluator for Active {
    fn validate_expr(&self, expr: &str) -> Result<(), ApiError> {
        if expr == "node.fields.active" {
            Ok(())
        } else {
            Err(ApiError::new(
                ErrorCode::OntologyViolation,
                "unknown predicate",
            ))
        }
    }
    async fn eval_value(&self, expr: &str, ctx: &ExprEvalCtx<'_>) -> Result<Value, ApiError> {
        self.validate_expr(expr)?;
        Ok(ctx.vars["node"]["fields"]["active"].clone())
    }
}

fn doc() -> OntologyDocument {
    serde_json::from_value(json!({"format":"plug.ontology/2","version":1,"node_types":{
    "employee":{"display_name":"Employee","compose":[{"trait":"std.principal","config":{"authenticatable":true,"active_when":"node.fields.active","human_presence_capable":true}}]},
    "object":{"display_name":"Object"}
}})).unwrap()
}
fn create(ty: &str) -> Op {
    Op::CreateNode {
        temp_key: None,
        node_type: ty.into(),
        fields: json!({"active":true}).as_object().unwrap().clone(),
    }
}
fn patch(id: NodeId, v: Value) -> ChangeSet {
    ChangeSet {
        ops: vec![Op::PatchNode {
            target: NodeRef::Id(id),
            fields: v.as_object().unwrap().clone(),
        }],
        expect: vec![],
    }
}

#[tokio::test]
async fn bindings_are_private_and_only_live_principal_nodes_authenticate() {
    let store = Arc::new(InMemoryStorageDriver::new());
    let clock = Arc::new(SimClock::new(1_000));
    let principals = Arc::new(PrincipalsPlugin::new(store.clone(), Some(Arc::new(Active))));
    let keys = Arc::new(ApiKeyAuthPlugin::new(store.clone(), clock.clone()));
    let decorator = Arc::new(PrincipalAuthenticationDecorator::new(
        vec![Arc::new(AnonymousLoopbackAuthPlugin), keys.clone()],
        store.clone(),
        clock.clone(),
        Some(Arc::new(Active)),
    ));
    let kernel = Kernel::with_clock_and_config(
        store.clone(),
        clock,
        KernelConfig::default(),
        vec![decorator],
        vec![Arc::new(AllowAllAuthorization)],
        vec![principals.clone(), keys.clone()],
        vec![],
    );
    let admin = ActorContext::system("admin");
    let space = SpaceId::parse("company").unwrap();
    kernel
        .create_space(&admin, space.clone(), doc(), None)
        .await
        .unwrap();
    let nodes = kernel
        .apply_tx(
            &admin,
            &space,
            ChangeSet {
                ops: vec![create("employee"), create("employee"), create("object")],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap()
        .results;
    let employee = nodes[0].node_id.unwrap();
    let other = nodes[1].node_id.unwrap();
    let subject = ActorId::new("external|alice").unwrap();
    let caveats = TokenCaveats {
        allowed_actions: Some(vec!["read_node".into()]),
        ..Default::default()
    };
    let key = keys
        .mint(&kernel, &admin, &space, subject.clone(), caveats.clone())
        .await
        .unwrap();
    let req = AuthenticationRequest {
        space_id: space.clone(),
        transport: TransportKind::Embedded,
        bearer_token: Some(key),
        headers: Default::default(),
        client_cert_subject: None,
        remote_addr: None,
    };
    assert_eq!(
        kernel.authenticate(&req).await.unwrap_err().code,
        ErrorCode::Unauthenticated
    );
    assert!(
        principals
            .bind_credential(
                &kernel,
                &admin,
                &space,
                keys.id(),
                &subject,
                nodes[2].node_id.unwrap()
            )
            .await
            .is_err()
    );
    principals
        .bind_credential(&kernel, &admin, &space, keys.id(), &subject, employee)
        .await
        .unwrap();
    let actor = kernel.authenticate(&req).await.unwrap();
    assert_eq!(actor.id.as_str(), format!("node:{employee}"));
    assert_eq!(actor.claims["principal_node_id"], json!(employee));
    assert_eq!(actor.claims["principal_type"], "employee");
    assert_eq!(actor.claims["human_presence_capable"], true);
    assert_eq!(actor.caveats, caveats);
    let reader = store.snapshot(&space).await.unwrap();
    let rows = reader
        .scan_plugin_state(&PLUGIN_ID.into(), b"", 1000, 20)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        serde_json::from_slice::<NodeId>(&rows[0].1).unwrap(),
        employee
    );
    let entries = reader.scan_revisions(Revision::ZERO, 20).await.unwrap();
    assert!(
        !serde_json::to_string(&entries)
            .unwrap()
            .contains(subject.as_str())
    );
    kernel.apply_tx(&admin,&space,patch(other,json!({"actor_id":subject,"inner_plugin_id":keys.id(),"principal_node_id":employee,"credential":subject})),None,false).await.unwrap();
    assert_eq!(kernel.authenticate(&req).await.unwrap().id, actor.id);
    kernel
        .apply_tx(
            &admin,
            &space,
            patch(employee, json!({"active":false})),
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        kernel.authenticate(&req).await.unwrap_err().code,
        ErrorCode::Forbidden
    );
    kernel
        .apply_tx(
            &admin,
            &space,
            patch(employee, json!({"active":true})),
            None,
            false,
        )
        .await
        .unwrap();
    principals
        .revoke_credential(&kernel, &admin, &space, keys.id(), &subject)
        .await
        .unwrap();
    assert_eq!(
        kernel.authenticate(&req).await.unwrap_err().code,
        ErrorCode::Unauthenticated
    );
    principals
        .bind_credential(&kernel, &admin, &space, keys.id(), &subject, employee)
        .await
        .unwrap();
    let mut disabled = doc();
    disabled
        .node_types
        .get_mut(&"employee".into())
        .unwrap()
        .compose[0]
        .config["authenticatable"] = json!(false);
    let plan = kernel.rail_plan(&admin, &space, disabled).await.unwrap();
    kernel
        .rail_apply(&admin, &space, &plan, None)
        .await
        .unwrap();
    assert_eq!(
        kernel.authenticate(&req).await.unwrap_err().code,
        ErrorCode::Forbidden
    );
    kernel
        .apply_tx(
            &admin,
            &space,
            ChangeSet {
                ops: vec![Op::DeleteNode {
                    target: NodeRef::Id(employee),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        kernel.authenticate(&req).await.unwrap_err().code,
        ErrorCode::Forbidden
    );
}

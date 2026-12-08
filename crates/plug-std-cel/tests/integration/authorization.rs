use plug_std_cel::{CelAuthorizationPlugin, CelPolicyDef, PolicyEffect};

use super::*;

fn policy(id: &str, effect: &str, when: &str) -> Value {
    json!({"id":id, "effect":effect, "when":when})
}

#[tokio::test]
async fn policy_matrix_observes_precedence_and_errors_in_either_order() {
    let auth = CelAuthorizationPlugin::default().with_clock(Arc::new(SimClock::new(42)));
    let kernel = initialized(ontology(json!({}))).await;
    let base = kernel.storage().snapshot(&space()).await.unwrap();
    let allow = policy(
        "allow",
        "permit",
        "now_ms == 42 && action == 'read_node' && space_id == 'test_space'",
    );
    for (rules, expected) in [
        (vec![], "abstain"),
        (vec![policy("miss", "permit", "false")], "abstain"),
        (vec![policy("err", "permit", "missing")], "abstain"),
        (
            vec![policy("err", "permit", "missing"), allow.clone()],
            "allow",
        ),
        (
            vec![allow.clone(), policy("veto", "forbid", "false")],
            "allow",
        ),
        (
            vec![allow.clone(), policy("veto", "forbid", "true")],
            "veto",
        ),
        (
            vec![policy("veto", "forbid", "true"), allow.clone()],
            "veto",
        ),
        (
            vec![allow.clone(), policy("veto", "forbid", "missing")],
            "veto",
        ),
        (vec![policy("veto", "forbid", "1"), allow], "veto"),
    ] {
        let mut reader = plug_kernel::OverlayReader::new(base.as_ref());
        reader.ontology_override = Some((2, ontology(json!({"policies":rules}))));
        let result = auth
            .authorize(&AuthorizationRequest {
                space_id: &space(),
                actor: &admin(),
                action: AuthorizationAction::ReadNode,
                resource: AuthorizationResource::Space,
                reader: &reader,
            })
            .await
            .unwrap();
        match result {
            AuthorizationDecision::Abstain => assert_eq!(expected, "abstain"),
            AuthorizationDecision::Allow => assert_eq!(expected, "allow"),
            AuthorizationDecision::Deny { policy_id, .. } => {
                assert_eq!(policy_id.as_deref(), Some(expected))
            }
        }
    }
}

#[tokio::test]
async fn explicit_empty_policy_list_supersedes_fallback_and_invalid_config_fails_closed() {
    let auth = CelAuthorizationPlugin::with_fallback(vec![CelPolicyDef {
        id: "fallback".into(),
        effect: PolicyEffect::Permit,
        when: "true".into(),
    }])
    .unwrap();
    let kernel = initialized(ontology(json!({}))).await;
    let base = kernel.storage().snapshot(&space()).await.unwrap();
    let mut overlay = plug_kernel::OverlayReader::new(base.as_ref());
    for (config, expected) in [
        (json!({}), AuthorizationDecision::Allow),
        (json!({"policies":[]}), AuthorizationDecision::Abstain),
    ] {
        overlay.ontology_override = Some((2, ontology(config)));
        assert_eq!(
            auth.authorize(&AuthorizationRequest {
                space_id: &space(),
                actor: &admin(),
                action: AuthorizationAction::SpaceAdmin,
                resource: AuthorizationResource::Space,
                reader: &overlay
            })
            .await
            .unwrap(),
            expected
        );
    }

    overlay.ontology_override = Some((2, ontology(json!({"policies":null}))));
    assert_eq!(
        auth.authorize(&AuthorizationRequest {
            space_id: &space(),
            actor: &admin(),
            action: AuthorizationAction::SpaceAdmin,
            resource: AuthorizationResource::Space,
            reader: &overlay
        })
        .await
        .unwrap_err()
        .code,
        ErrorCode::OntologyViolation
    );
}

#[tokio::test]
async fn command_and_edge_policies_inspect_resource_shapes() {
    let rules = vec![
        policy(
            "command",
            "permit",
            "action == 'plugin_command' && command.plugin_id == 'test.plugin' && command.name == 'run' && command.params.delta == 2 && edge == null",
        ),
        policy(
            "edge",
            "permit",
            "action == 'link_edge' && edge.kind == 'relation' && edge.to.kind == 'external' && edge.props.public && command == null",
        ),
    ];
    let kernel = initialized(ontology(json!({"policies":rules}))).await;
    let reader = kernel.storage().snapshot(&space()).await.unwrap();
    let edge = Edge {
        space_id: space(),
        from: NodeId::new(),
        kind: "relation".into(),
        to: Endpoint::External("ref".into()),
        props: json!({"public":true}).as_object().unwrap().clone(),
        rev: Revision(1),
        created_at_ms: 1,
    };
    let payload = json!({"delta":2});
    for (action, resource) in [
        (
            AuthorizationAction::PluginCommand {
                plugin_id: "test.plugin".into(),
                command: "run".into(),
            },
            AuthorizationResource::CommandPayload(&payload),
        ),
        (
            AuthorizationAction::LinkEdge,
            AuthorizationResource::Edge(&edge),
        ),
    ] {
        assert_eq!(
            CelAuthorizationPlugin::default()
                .authorize(&AuthorizationRequest {
                    space_id: &space(),
                    actor: &admin(),
                    action,
                    resource,
                    reader: reader.as_ref()
                })
                .await
                .unwrap(),
            AuthorizationDecision::Allow
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kernel_enforces_field_acls_rebac_and_point_read_masking() {
    let auth = Arc::new(CelAuthorizationPlugin::default());
    let kernel = kernel(auth);
    let doc = ontology(json!({"policies":[
        policy("admin","permit","actor.id == 'system:admin'"),
        policy("editor","permit","action == 'patch_node' && 'editor' in actor.claims.roles && before.created_by == 'system:admin' && after.id == before.id && node == after"),
        policy("protect","forbid","action == 'patch_node' && actor.id != 'system:admin' && changed_fields.contains('budget_cents')"),
        policy("member","permit","action == 'read_node' && has(actor.claims.principal) && reachable(actor.claims.principal,'relation',node.id,2)")
    ]}));
    kernel
        .create_space(&admin(), space(), doc.clone(), None)
        .await
        .unwrap();
    let nodes = apply(
        &kernel,
        &admin(),
        (0..4).map(|_| create(json!({}))).collect(),
    )
    .await
    .unwrap();
    let [principal, group, visible, hidden] =
        [0, 1, 2, 3].map(|i| nodes.results[i].node_id.unwrap());
    apply(
        &kernel,
        &admin(),
        vec![link(principal, group), link(group, visible)],
    )
    .await
    .unwrap();
    let mut editor = ActorContext::anonymous();
    editor.claims = json!({"roles":["editor"], "principal":principal})
        .as_object()
        .unwrap()
        .clone();
    assert_eq!(
        kernel
            .get_node(&editor, &space(), visible)
            .await
            .unwrap()
            .id,
        visible
    );
    for id in [hidden, NodeId::new()] {
        assert_eq!(
            kernel
                .get_node(&editor, &space(), id)
                .await
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
    }
    apply(
        &kernel,
        &editor,
        vec![patch(visible, json!({"title":"ok"}))],
    )
    .await
    .unwrap();
    let denied = apply(
        &kernel,
        &editor,
        vec![patch(
            visible,
            json!({"budget_cents":500,"title":"rollback"}),
        )],
    )
    .await
    .unwrap_err();
    assert_eq!(denied.code, ErrorCode::Forbidden);
    assert_eq!(denied.details.unwrap()["policy_id"], "protect");
    assert_eq!(
        kernel
            .get_node(&admin(), &space(), visible)
            .await
            .unwrap()
            .fields["title"],
        "ok"
    );
    assert_eq!(
        apply(&kernel, &editor, vec![create(json!({}))])
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );

    // The candidate overlay must supply policies for the non-lockout proof.
    let mut lockout = doc.clone();
    lockout
        .plugins
        .insert(PLUGIN_ID.into(), json!({"policies":[]}));
    assert_eq!(
        kernel
            .rail_plan(&admin(), &space(), lockout)
            .await
            .unwrap_err()
            .code,
        ErrorCode::LockoutRefused
    );
    let mut closed = doc;
    closed.plugins.insert(
        PLUGIN_ID.into(),
        json!({"policies":[policy("admin","permit","actor.id == 'system:admin'")]}),
    );
    let plan = kernel.rail_plan(&admin(), &space(), closed).await.unwrap();
    kernel
        .rail_apply(&admin(), &space(), &plan, None)
        .await
        .unwrap();
    assert_eq!(
        kernel
            .get_node(&editor, &space(), visible)
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
}

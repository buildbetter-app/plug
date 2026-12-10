use std::collections::BTreeMap;

use plug_kernel::OverlayReader;
use plug_std_cel::CelEvaluator;

use super::*;

#[tokio::test]
async fn expressions_bind_json_and_protect_the_actor_and_clock() {
    let kernel = initialized(ontology(json!({}))).await;
    let reader = kernel.storage().snapshot(&space()).await.unwrap();
    let mut actor = admin();
    actor.claims.insert("roles".into(), json!(["editor"]));
    let ctx = ExprEvalCtx {
        actor: &actor,
        now_ms: 123,
        space_id: &space(),
        reader: reader.as_ref(),
        ontology: None,
        vars: BTreeMap::from([
            ("actor".into(), json!({"id": "fake"})),
            ("now_ms".into(), json!(-1)),
            ("scope".into(), json!("wedding")),
            ("item".into(), json!(7)),
            (
                "params".into(),
                json!({"data": [1, -5, 3.5, null, true, u64::MAX]}),
            ),
        ]),
    };
    assert_eq!(
        CelEvaluator
            .eval_value(
                "{'scope': scope, 'data': params.data, 'sum': item + 2}",
                &ctx
            )
            .await
            .unwrap(),
        json!({"scope":"wedding", "data":[1,-5,3.5,null,true,u64::MAX], "sum":9})
    );
    assert!(CelEvaluator.eval_bool("actor.id == 'system:admin' && actor.authentication_plugin == 'kernel.system' && actor.caveats.expires_at_ms == null && 'editor' in actor.claims.roles && now_ms == 123 && space_id == 'test_space'", &ctx).await.unwrap());
    assert!(
        CelEvaluator
            .validate_expr("params.data.map(n, n * 2)")
            .is_ok()
    );
    assert!(CelEvaluator.validate_expr("true &&").is_err());
    for expr in [
        "missing",
        "item + true",
        "1 / 0",
        "{'value': {1: true}}",
        "[double('NaN')]",
    ] {
        assert_eq!(
            CelEvaluator.eval_value(expr, &ctx).await.unwrap_err().code,
            ErrorCode::OntologyViolation
        );
    }
    assert_eq!(
        CelEvaluator.eval_bool("item", &ctx).await.unwrap_err().code,
        ErrorCode::OntologyViolation
    );
}

async fn exercise_helpers() {
    let kernel = initialized(ontology(json!({}))).await;
    let nodes = apply(
        &kernel,
        &admin(),
        vec![
            create(json!({"state":"open"})),
            create(json!({"state":"closed"})),
            create(json!({})),
        ],
    )
    .await
    .unwrap();
    let [a, b, c] = [0, 1, 2].map(|i| nodes.results[i].node_id.unwrap());
    apply(
        &kernel,
        &admin(),
        vec![
            link(a, b),
            link(b, c),
            link(a, c),
            Op::LinkEdge {
                from: NodeRef::Id(c),
                kind: "relation".into(),
                to: EndpointInput::External(a.to_string().into()),
                props: JsonMap::new(),
            },
        ],
    )
    .await
    .unwrap();
    let reader = kernel.storage().snapshot(&space()).await.unwrap();
    let ctx = ExprEvalCtx {
        actor: &admin(),
        now_ms: 1,
        space_id: &space(),
        reader: reader.as_ref(),
        ontology: None,
        vars: BTreeMap::from([
            ("a".into(), json!(a)),
            ("b".into(), json!(b)),
            ("c".into(), json!(c)),
            ("absent".into(), json!(NodeId::new())),
        ]),
    };
    for expr in [
        "has_edge(a,'relation',b) && !has_edge(b,'relation',a) && !has_edge(a,'other',b)",
        "edge_count(a,'out','relation') == 2 && edge_count(c,'in','relation') == 2",
        "reachable(a,'relation',b,1) && !reachable(a,'relation',b,0) && reachable(a,'relation',a,0)",
        "!reachable(c,'relation',a,16) && !has_edge(c,'relation',a)",
        "root_along(b,'relation',1) == c && root_along(c,'relation',0) == c",
        "node_get(a) == {'id':a,'type':'record','rev':1,'created_by':'system:admin','fields':{'state':'open'}} && node_get(absent) == null",
        "open_incoming_edges(c,'relation',['closed']) == 1 && open_incoming_edges(c,'relation',[]) == 2",
        "open_incoming_edges(a,'relation',[]) == 0",
        "has_edge(a, 'relation', root_along(b,'relation',2)) && [a,b].all(n, node_get(n) != null)",
        "true || has_edge('invalid','relation','invalid')",
    ] {
        assert!(CelEvaluator.eval_bool(expr, &ctx).await.unwrap(), "{expr}");
    }
    for expr in [
        "edge_count(a,'side','relation')",
        "node_get('bad/id')",
        "node_get()",
        "open_incoming_edges(c,'relation',[1])",
        "root_along(b,'relation',0)",
        "root_along(a,'relation',2)",
        "reachable(a, 'relation', c, -1)",
        "has_edge(a, 'bad kind', c)",
    ] {
        assert!(CelEvaluator.eval_value(expr, &ctx).await.is_err(), "{expr}");
    }

    apply(&kernel, &admin(), vec![link(c, b)]).await.unwrap();
    let cycle = kernel.storage().snapshot(&space()).await.unwrap();
    let ctx = ExprEvalCtx {
        reader: cycle.as_ref(),
        ..ctx
    };
    assert!(
        !CelEvaluator
            .eval_bool("reachable(b,'relation',a,16)", &ctx)
            .await
            .unwrap()
    );
    assert!(
        CelEvaluator
            .eval_value("root_along(b,'relation',16)", &ctx)
            .await
            .unwrap_err()
            .message
            .contains("cycle")
    );
}

#[tokio::test]
async fn graph_helpers_on_current_thread() {
    exercise_helpers().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graph_helpers_on_multi_thread() {
    exercise_helpers().await;
}

fn edge(from: NodeId, to: NodeId) -> Edge {
    Edge {
        space_id: space(),
        from,
        kind: "relation".into(),
        to: Endpoint::Local(to),
        props: JsonMap::new(),
        rev: Revision(1),
        created_at_ms: 1,
    }
}

#[tokio::test]
async fn traversal_clamps_depth_and_rejects_incomplete_counts_and_searches() {
    let kernel = initialized(ontology(json!({}))).await;
    let base = kernel.storage().snapshot(&space()).await.unwrap();
    let mut overlay = OverlayReader::new(base.as_ref());
    let id = |i| NodeId::from_parts(1, i);
    for i in 0..17 {
        overlay.stage_put_edge(edge(id(i), id(i + 1)));
    }
    let vars = BTreeMap::from([
        ("start".into(), json!(id(0))),
        ("at16".into(), json!(id(16))),
        ("at17".into(), json!(id(17))),
        ("far".into(), json!(id(100_000))),
    ]);
    let ctx = ExprEvalCtx {
        actor: &admin(),
        now_ms: 0,
        space_id: &space(),
        reader: &overlay,
        ontology: None,
        vars: vars.clone(),
    };
    assert!(
        CelEvaluator
            .eval_bool("reachable(start,'relation',at16,500)", &ctx)
            .await
            .unwrap()
    );
    assert!(
        !CelEvaluator
            .eval_bool("reachable(start,'relation',at17,500)", &ctx)
            .await
            .unwrap()
    );
    assert!(
        CelEvaluator
            .eval_value("root_along(start,'relation',500)", &ctx)
            .await
            .is_err()
    );
    assert_eq!(
        CelEvaluator
            .eval_value("root_along(at16,'relation',1)", &ctx)
            .await
            .unwrap(),
        json!(id(17))
    );

    // 5,000 distinct children plus their starting vertex exceed the vertex
    // budget even though the individual adjacency list still fits.
    for i in 1..=5000 {
        overlay.stage_put_edge(edge(id(0), id(i)));
    }
    let ctx = ExprEvalCtx {
        actor: &admin(),
        now_ms: 0,
        space_id: &space(),
        reader: &overlay,
        ontology: None,
        vars: vars.clone(),
    };
    assert!(
        CelEvaluator
            .eval_value("reachable(start,'relation',far,1)", &ctx)
            .await
            .unwrap_err()
            .message
            .contains("5000")
    );
    for expr in [
        "reachable_any(start,['relation'],far,1)",
        "ancestors(start,['relation'],1)",
    ] {
        assert!(
            CelEvaluator
                .eval_value(expr, &ctx)
                .await
                .unwrap_err()
                .message
                .contains("5000")
        );
    }
    for i in 1..=5001 {
        overlay.stage_put_edge(edge(id(i), id(0)));
    }
    let ctx = ExprEvalCtx {
        actor: &admin(),
        now_ms: 0,
        space_id: &space(),
        reader: &overlay,
        ontology: None,
        vars,
    };
    for expr in [
        "edge_count(start,'in','relation')",
        "open_incoming_edges(start,'relation',[])",
    ] {
        assert!(
            CelEvaluator
                .eval_value(expr, &ctx)
                .await
                .unwrap_err()
                .message
                .contains("5000"),
            "{expr}"
        );
    }
}

#[tokio::test]
async fn mixed_edge_ancestry_is_breadth_first_and_cycle_safe() {
    let kernel = initialized(ontology(json!({}))).await;
    let base = kernel.storage().snapshot(&space()).await.unwrap();
    let mut overlay = OverlayReader::new(base.as_ref());
    let ids: Vec<_> = (0..6).map(|i| NodeId::from_parts(1, i)).collect();
    let kinds = [
        "in_thread",
        "discusses",
        "in_milestone",
        "in_project",
        "parent_project",
    ];
    for (pair, kind) in ids.windows(2).zip(kinds) {
        overlay.stage_put_edge(Edge {
            kind: kind.into(),
            ..edge(pair[0], pair[1])
        });
    }
    overlay.stage_put_edge(Edge {
        kind: "parent_project".into(),
        ..edge(ids[5], ids[0])
    });
    let ctx = ExprEvalCtx {
        actor: &admin(),
        now_ms: 0,
        space_id: &space(),
        reader: &overlay,
        ontology: None,
        vars: BTreeMap::from([
            ("s".into(), json!(ids[0])),
            ("t".into(), json!(ids[5])),
            ("k".into(), json!(kinds)),
        ]),
    };
    assert_eq!(
        CelEvaluator
            .eval_value("ancestors(s,k,16)", &ctx)
            .await
            .unwrap(),
        json!(ids[1..])
    );
    assert_eq!(
        CelEvaluator
            .eval_value("ancestors(s,k,3)", &ctx)
            .await
            .unwrap(),
        json!(ids[1..4])
    );
    assert!(
        CelEvaluator
            .eval_bool(
                "reachable_any(s,k,t,5) && !reachable_any(s,k,t,4) && reachable_any(s,k,s,0)",
                &ctx
            )
            .await
            .unwrap()
    );
    for expr in ["ancestors(s,k,-1)", "reachable_any(s,[1],t,4)"] {
        assert!(CelEvaluator.eval_value(expr, &ctx).await.is_err());
    }
}

#[test]
fn prospective_predicates_are_node_local() {
    use plug_std_cel::NodePredicateEvaluator;
    for valid in [
        "true",
        "has(node.fields.kind) && node.fields.kind == 'decision'",
        "node.fields.kinds.exists(k, k == 'decision')",
    ] {
        NodePredicateEvaluator.validate_expr(valid).unwrap();
    }
    for bad in [
        "node_get(node.id).fields.ready",
        "actor.id == node.created_by",
        "now_ms > 0",
        "before.fields.done",
        "node.",
    ] {
        assert!(NodePredicateEvaluator.validate_expr(bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn obligation_helpers_agree_on_mixed_gates_replacements_and_stale_responses() {
    let k = initialized(ontology(json!({}))).await;
    let base = k.storage().snapshot(&space()).await.unwrap();
    let target = NodeId::parse("task").unwrap();
    let get_id = |i: usize| NodeId::parse(format!("g{i}")).unwrap();
    // A number denotes a dismissed predecessor with an explicit pointer to that gate.
    for (states, expected) in [
        (vec![], false),
        (vec!["dismissed"], false),
        (vec!["satisfied"], true),
        (vec!["satisfied", "dismissed"], false),
        (vec!["satisfied", "pending"], false),
        (vec!["satisfied", "vetoed"], false),
        (vec!["1", "pending"], false),
        (vec!["1", "satisfied"], true),
        (vec!["1", "2", "satisfied", "satisfied"], true),
        (vec!["1", "0", "satisfied"], false),
        (vec!["9", "satisfied"], false),
        (vec!["2", "2", "satisfied"], false),
        (vec!["1", "other-policy", "satisfied"], false),
    ] {
        let mut overlay = OverlayReader::new(base.as_ref());
        for (i, state) in states.iter().enumerate() {
            let id = get_id(i);
            let mut fields =
                json!({"target_node_id":target, "policy_key":"review", "status":state});
            if let Ok(next) = state.parse::<usize>() {
                fields["status"] = json!("dismissed");
                fields["dismiss_reason"] = json!("superseded");
                fields["superseded_by"] = json!(get_id(next));
            } else if *state == "other-policy" {
                fields["policy_key"] = json!("other");
                fields["status"] = json!("satisfied");
            } else if *state == "satisfied" {
                fields["resolved_response"] = json!("approved");
            }
            overlay.stage_put_node(Node {
                id,
                space_id: space(),
                node_type: "_obligation".into(),
                fields: fields.as_object().unwrap().clone(),
                rev: Revision(1),
                created_at_ms: 1,
                updated_at_ms: 1,
                created_by: admin().id,
            });
            overlay.stage_put_edge(Edge {
                kind: "_requires".into(),
                ..edge(target, id)
            });
        }
        let ctx = ExprEvalCtx {
            actor: &admin(),
            space_id: &space(),
            now_ms: 5,
            ontology: None,
            reader: &overlay,
            vars: BTreeMap::from([("t".into(), json!(target))]),
        };
        assert_eq!(
            CelEvaluator
                .eval_bool("obligation_satisfied(t,'review')", &ctx)
                .await
                .unwrap(),
            expected,
            "{states:?}"
        );
        let response = CelEvaluator
            .eval_value("obligation_response(t,'review')", &ctx)
            .await
            .unwrap();
        assert_eq!(
            response,
            if expected {
                json!("approved")
            } else {
                Value::Null
            },
            "{states:?}"
        );
    }
}

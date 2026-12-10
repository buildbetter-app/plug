use plug_kernel::CompiledOntology;
use plug_std_cel::computed_trait;

use super::*;

fn wedding(rules: Value) -> OntologyDocument {
    let mut doc = ontology(json!({"before_commit": rules}));
    let t = computed_trait(
        "std.cel_computed",
        ["remaining_cents", "reserved_cents", "price_cents"],
    );
    doc.node_types
        .get_mut(&"record".into())
        .unwrap()
        .compose
        .push(TraitUse {
            trait_key: t.key.clone(),
            config: Value::Null,
        });
    doc.traits.insert(t.key.clone(), t);
    doc.node_types.insert(
        "guest".into(),
        serde_json::from_value(json!({"display_name":"Guest"})).unwrap(),
    );
    doc
}

#[tokio::test]
async fn wedding_budget_computes_in_dependency_order_and_rolls_back_a_failed_guard() {
    let mut doc = wedding(json!([
        {"id":"balance", "node_types":["record"], "owns":["remaining_cents"],
         "set":{"remaining_cents":"node.fields.budget_cents - node.fields['price_cents']"},
         "validate":"node == null || (node.fields.remaining_cents >= 0 && (before == null || before.created_by == actor.id) && now_ms > 0)",
         "hint":"Reduce expenses or raise the wedding budget."},
        {"id":"price", "node_types":["record"], "owns":["price_cents","reserved_cents"],
         "set":{"price_cents":"node.fields.reserved_cents + node.fields.tax_cents", "reserved_cents":"node.fields.expenses_cents"}}
    ]));
    doc.node_types
        .get_mut(&"record".into())
        .unwrap()
        .fields_schema = json!({"required":["remaining_cents","price_cents","reserved_cents"]});
    let kernel = initialized(doc).await;
    let created = apply(
        &kernel,
        &admin(),
        vec![
            create(json!({"budget_cents":1000,"expenses_cents":550,"tax_cents":50})),
            Op::CreateNode {
                temp_key: None,
                node_type: "guest".into(),
                fields: JsonMap::new(),
            },
        ],
    )
    .await
    .unwrap();
    let record = created.results[0].node.as_ref().unwrap();
    assert_eq!(record.fields["remaining_cents"], 400);
    assert_eq!(created.results[1].node.as_ref().unwrap().fields.len(), 0);
    let id = record.id;

    let updated = apply(
        &kernel,
        &admin(),
        vec![patch(id, json!({"expenses_cents":850}))],
    )
    .await
    .unwrap();
    assert_eq!(
        updated.results[0].node.as_ref().unwrap().fields["remaining_cents"],
        100
    );
    let err = apply(
        &kernel,
        &admin(),
        vec![patch(id, json!({"expenses_cents":1050}))],
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::OntologyViolation);
    assert_eq!(
        err.hint.as_deref(),
        Some("Reduce expenses or raise the wedding budget.")
    );
    let after = kernel.get_node(&admin(), &space(), id).await.unwrap();
    assert_eq!(after.rev, updated.revision);
    assert_eq!(after.fields["expenses_cents"], 850);
    assert_eq!(after.fields["remaining_cents"], 100);
    let direct = apply(
        &kernel,
        &admin(),
        vec![patch(id, json!({"remaining_cents":9999}))],
    )
    .await
    .unwrap_err();
    assert_eq!(direct.code, ErrorCode::OwnedFieldProtected);
}

#[test]
fn ontology_rejects_ambiguous_ownership_cycles_and_invalid_expressions() {
    let compile = |doc: &OntologyDocument| {
        CompiledOntology::compile(&space(), doc, &[Arc::new(CelGraphPlugin)])
    };
    for (rules, expected) in [
        (
            json!([{"id":"a","node_types":["record"],"owns":["remaining_cents"]},{"id":"b","node_types":["record"],"owns":["remaining_cents"]}]),
            "owned by both",
        ),
        (
            json!([{"id":"a","node_types":["record"],"set":{"remaining_cents":"1"}}]),
            "missing from owns",
        ),
        (
            json!([{"id":"a","node_types":["record"],"owns":["other"]}]),
            "composed std.cel-owned trait",
        ),
        (
            json!([{"id":"a","node_types":["record"],"owns":["price_cents"],"set":{"price_cents":"node.fields.remaining_cents"}},
           {"id":"b","node_types":["record"],"owns":["remaining_cents"],"set":{"remaining_cents":"has(node.fields.price_cents) ? 1 : 2"}}]),
            "cycle",
        ),
        (
            json!([{"id":"a","node_types":["record"],"owns":["remaining_cents"],"set":{"remaining_cents":"node.fields['remaining_cents']"}}]),
            "cycle",
        ),
        (
            json!([{"id":"a","node_types":["record"],"owns":["remaining_cents"],"set":{"remaining_cents":"1 +"}}]),
            "std.cel",
        ),
        (json!([{"id":"a","validate":"actor."}]), "std.cel"),
    ] {
        let err = compile(&wedding(rules)).err().unwrap();
        assert_eq!(err.code, ErrorCode::OntologyViolation);
        assert!(err.message.contains(expected), "{}", err.message);
    }
    let err = compile(&ontology(
        json!({"policies":[{"id":"bad","effect":"forbid","when":"actor."}]}),
    ))
    .err()
    .unwrap();
    assert_eq!(err.code, ErrorCode::OntologyViolation);
}

#[tokio::test]
async fn guards_see_staged_edges_and_can_protect_deletions() {
    let kernel = initialized(ontology(json!({"before_commit":[{"id":"owner","validate":
        "before == null || (node != null && edge_count(node.id,'out','relation') > 0)", "hint":"Keep the owner link."}]}))).await;
    let created = apply(
        &kernel,
        &admin(),
        vec![create(json!({})), create(json!({}))],
    )
    .await
    .unwrap();
    let [a, b] = [0, 1].map(|i| created.results[i].node_id.unwrap());
    apply(
        &kernel,
        &admin(),
        vec![patch(a, json!({"updated":true})), link(a, b)],
    )
    .await
    .unwrap();
    assert_eq!(
        apply(
            &kernel,
            &admin(),
            vec![Op::DeleteNode {
                target: NodeRef::Id(a)
            }]
        )
        .await
        .unwrap_err()
        .hint
        .as_deref(),
        Some("Keep the owner link.")
    );
}

#[tokio::test]
async fn project_depth_is_eight_parent_edges_and_archived_projects_refuse_new_links() {
    use plug_std_cel::CelAuthorizationPlugin;
    let mut doc = ontology(json!({
        "before_commit":[{
            "id":"depth","node_types":["record"],
            "validate":"node == null || ancestors(node.id, ['parent_project'], 9).size() <= 8",
            "recheck":{"edge_sources":["parent_project"],"incoming":{"kind":"parent_project","max_depth":8}}
        }],
        "policies":[{"id":"allow","effect":"permit","when":"true"},
            {"id":"archived_parent","effect":"forbid","when":"action == 'link_edge' && edge.kind == 'parent_project' && node_get(edge.to.value).fields.archived == true"}]
    }));
    doc.edge_types.insert(
        "parent_project".into(),
        EdgeTypeDef {
            acyclic: true,
            max_out: Some(1),
            ..Default::default()
        },
    );
    let k = kernel(Arc::new(CelAuthorizationPlugin::default()));
    k.create_space(&admin(), space(), doc, None).await.unwrap();
    let created = apply(
        &k,
        &admin(),
        (0..12).map(|_| create(json!({"archived":false}))).collect(),
    )
    .await
    .unwrap();
    let ids: Vec<_> = created
        .results
        .iter()
        .map(|op| op.node_id.unwrap())
        .collect();
    let parent = |child: usize, parent: usize| Op::LinkEdge {
        from: NodeRef::Id(ids[child]),
        kind: "parent_project".into(),
        to: EndpointInput::Local(NodeRef::Id(ids[parent])),
        props: JsonMap::new(),
    };
    let unlink = |child: usize, parent: usize| Op::UnlinkEdge {
        from: NodeRef::Id(ids[child]),
        kind: "parent_project".into(),
        to: EndpointInput::Local(NodeRef::Id(ids[parent])),
    };
    // Root through seven edges, then exactly eight, all legal.
    apply(&k, &admin(), (1..=7).map(|i| parent(i, i - 1)).collect())
        .await
        .unwrap();
    apply(&k, &admin(), vec![parent(8, 7)]).await.unwrap();
    assert_eq!(
        apply(&k, &admin(), vec![parent(9, 8)])
            .await
            .unwrap_err()
            .code,
        ErrorCode::OntologyViolation
    );
    // Moving node 2 under a three-edge path is legal for 2 and its immediate
    // child, but would put the untouched leaf (8) at depth ten.
    apply(
        &k,
        &admin(),
        vec![parent(9, 0), parent(10, 9), parent(11, 10)],
    )
    .await
    .unwrap();
    let err = apply(&k, &admin(), vec![unlink(2, 1), parent(2, 11)])
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::OntologyViolation);
    let reader = k.storage().snapshot(&space()).await.unwrap();
    assert!(
        reader
            .has_edge(ids[2], &"parent_project".into(), &Endpoint::Local(ids[1]))
            .await
            .unwrap()
    );
    assert!(
        !reader
            .has_edge(ids[2], &"parent_project".into(), &Endpoint::Local(ids[11]))
            .await
            .unwrap()
    );
    // Archiving an existing parent and editing an existing child remain legal.
    apply(&k, &admin(), vec![patch(ids[1], json!({"archived":true}))])
        .await
        .unwrap();
    apply(
        &k,
        &admin(),
        vec![patch(ids[2], json!({"title":"existing child"}))],
    )
    .await
    .unwrap();
    let err = apply(&k, &admin(), vec![unlink(11, 10), parent(11, 1)])
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);
    // The archived flag is read from the final overlay on same-transaction writes.
    assert_eq!(
        apply(
            &k,
            &admin(),
            vec![
                patch(ids[0], json!({"archived":true})),
                unlink(11, 10),
                parent(11, 0)
            ]
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::Forbidden
    );
}

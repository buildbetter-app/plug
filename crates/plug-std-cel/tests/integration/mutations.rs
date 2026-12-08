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

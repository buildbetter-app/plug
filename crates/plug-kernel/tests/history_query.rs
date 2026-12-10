use std::sync::Arc;

use async_trait::async_trait;
use plug_kernel::{HistoryQuery, InMemoryStorageDriver, Kernel, KernelConfig};
use plug_model::*;
use plug_plugin_api::*;
use serde_json::{Value, json};

struct Visibility;
#[async_trait]
impl AuthorizationPlugin for Visibility {
    fn id(&self) -> &str {
        "visibility"
    }
    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        let deny = matches!(req.actor.id.as_str(), "viewer" | "scoped-admin")
            && match req.resource {
                AuthorizationResource::Space => {
                    req.actor.id.as_str() == "viewer"
                        && matches!(req.action, AuthorizationAction::SpaceAdmin)
                }
                AuthorizationResource::Node(n) => {
                    n.fields.get("veiled") == Some(&Value::Bool(true))
                }
                AuthorizationResource::Edge(e) => e.props.get("veiled") == Some(&Value::Bool(true)),
                _ => false,
            };
        Ok(if deny {
            AuthorizationDecision::Deny {
                reason: "private".into(),
                policy_id: None,
            }
        } else {
            AuthorizationDecision::Allow
        })
    }
}

fn actor(name: &str) -> ActorContext {
    ActorContext {
        id: ActorId::new(name).unwrap(),
        ..ActorContext::anonymous()
    }
}

struct Fixture {
    kernel: Kernel,
    space: SpaceId,
    clock: Arc<SimClock>,
    doc: OntologyDocument,
}
impl Fixture {
    async fn new() -> Self {
        let clock = Arc::new(SimClock::new(10000));
        let kernel = Kernel::with_clock_and_config(
            Arc::new(InMemoryStorageDriver::new()),
            clock.clone(),
            KernelConfig::default(),
            vec![],
            vec![Arc::new(Visibility)],
            vec![],
            vec![],
        );
        let doc: OntologyDocument = serde_json::from_value(json!({
            "format":"plug.ontology/2", "version":1,
            "node_types":{"quartz":{"display_name":"Quartz"}},
            "edge_types":{"nested":{"from_types":["quartz"],"to_types":["quartz"]}}
        }))
        .unwrap();
        let space = SpaceId::parse("mineral-journal").unwrap();
        kernel
            .create_space(&actor("owner"), space.clone(), doc.clone(), None)
            .await
            .unwrap();
        Self {
            kernel,
            space,
            clock,
            doc,
        }
    }
    async fn commit(&self, author: &str, ops: Value) -> Commit {
        let tx = serde_json::from_value(json!({"ops":ops})).unwrap();
        self.kernel
            .apply_tx(&actor(author), &self.space, tx, None, false)
            .await
            .unwrap()
    }
    async fn page(&self, user: &str, params: Value) -> Value {
        let q: HistoryQuery = serde_json::from_value(params).unwrap();
        let page = self
            .kernel
            .query_history(&actor(user), &self.space, q)
            .await
            .unwrap();
        assert!(serde_json::to_vec(&page).unwrap().len() <= 256 * 1024);
        serde_json::to_value(page).unwrap()
    }
}
fn kinds(entry: &Value) -> Vec<&str> {
    entry["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["kind"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn structural_filters_follow_new_ontology_types_and_changed_keys() {
    let f = Fixture::new().await;
    let mut next = f.doc.clone();
    next.node_types.insert(
        "crystal".into(),
        serde_json::from_value(json!({"display_name":"Crystal"})).unwrap(),
    );
    let plan = f
        .kernel
        .rail_plan(&actor("owner"), &f.space, next)
        .await
        .unwrap();
    f.kernel
        .rail_apply(&actor("owner"), &f.space, &plan, None)
        .await
        .unwrap();
    let created = f.commit("artist", json!([{"op":"create_node","node_type":"crystal","fields":{"hue":"amber","facets":[1,2]}}])).await;
    let id = created.results[0].node_id.unwrap();
    f.commit("polisher", json!([{"op":"patch_node","target":id,"fields":{"hue":null,"facets":[1,2],"shine":{"fine":true}}}])).await;
    let page = f
        .page("viewer", json!({"kinds":["node:crystal"],"node_ids":[id]}))
        .await;
    assert_eq!(page["entries"].as_array().unwrap().len(), 2);
    let update = &page["entries"][0];
    assert_eq!(
        kinds(update),
        ["node:crystal:field:hue", "node:crystal:field:shine"]
    );
    assert_eq!(update["changes"][0]["changed_fields"], json!(["hue"]));
    assert_eq!(update["ontology_rev"], 2);
    assert_eq!(kinds(&page["entries"][1]), ["node:crystal:created"]);
    assert!(!page.to_string().contains("amber"));
    assert!(!page.to_string().contains("fine"));
    let exact = f
        .page(
            "viewer",
            json!({"kinds":["node:crystal:field:hue"],"actor_ids":["polisher"]}),
        )
        .await;
    assert_eq!(kinds(&exact["entries"][0]), ["node:crystal:field:hue"]);
    for params in [
        json!({"kinds":["node:cryst"]}),
        json!({"actor_ids":["unused"]}),
        json!({"node_ids":["other"]}),
    ] {
        assert_eq!(f.page("viewer", params).await["entries"], json!([]));
    }
}

#[tokio::test]
async fn current_and_removed_membership_obey_depth_direction_and_both_edge_endpoints() {
    let f = Fixture::new().await;
    let nodes = f.commit("owner",json!([
        {"op":"create_node","node_type":"quartz","temp_key":"$root"},
        {"op":"create_node","node_type":"quartz","temp_key":"$middle"},
        {"op":"create_node","node_type":"quartz","temp_key":"$leaf"},
        {"op":"create_node","node_type":"quartz"},
        {"op":"link_edge","kind":"nested","from":"$middle","to":{"kind":"local","value":"$root"}},
        {"op":"link_edge","kind":"nested","from":"$leaf","to":{"kind":"local","value":"$middle"}}
    ])).await;
    let id = |i: usize| nodes.results[i].node_id.unwrap();
    let (root, middle, leaf, outside) = (id(0), id(1), id(2), id(3));
    let within = |depth| json!({"root":root,"edges":["nested"],"max_depth":depth});
    f.commit("owner", json!([{"op":"patch_node","target":leaf,"fields":{"grain":2}},{"op":"patch_node","target":outside,"fields":{"grain":3}}])).await;
    for (depth, matches) in [(0, 0), (1, 0), (2, 1), (255, 1)] {
        let p = f
            .page(
                "viewer",
                json!({"within":within(depth),"kinds":["node:quartz:field"]}),
            )
            .await;
        assert_eq!(p["entries"].as_array().unwrap().len(), matches);
        if matches == 1 {
            assert_eq!(p["entries"][0]["changes"][0]["node_id"], json!(leaf));
        }
    }
    let removed = f.commit("mover",json!([
        {"op":"unlink_edge","kind":"nested","from":middle,"to":{"kind":"local","value":root}},
        {"op":"delete_node","target":leaf}
    ])).await;
    let p = f
        .page("viewer", json!({"within":within(2),"actor_ids":["mover"]}))
        .await;
    assert_eq!(p["entries"][0]["rev"], json!(removed.revision));
    assert_eq!(
        kinds(&p["entries"][0]),
        [
            "node:quartz:deleted",
            "edge:nested:unlinked",
            "edge:nested:unlinked"
        ]
    );
    for (target, expected) in [(root, 1), (leaf, 1), (middle, 2), (outside, 0)] {
        let p = f
            .page(
                "viewer",
                json!({"actor_ids":["mover"],"kinds":["edge:nested"],"node_ids":[target]}),
            )
            .await;
        if expected == 0 {
            assert_eq!(p["entries"], json!([]));
        } else {
            assert_eq!(
                p["entries"][0]["changes"].as_array().unwrap().len(),
                expected
            );
        }
    }
    let older = f
        .page(
            "viewer",
            json!({"within":within(2),"kinds":["node:quartz:field"]}),
        )
        .await;
    assert_eq!(older["entries"], json!([]));
}

#[tokio::test]
async fn invisible_commits_and_hidden_before_images_remain_private_at_identical_timestamps() {
    let f = Fixture::new().await;
    let root = f
        .commit("owner", json!([{"op":"create_node","node_type":"quartz"}]))
        .await
        .results[0]
        .node_id
        .unwrap();
    f.clock.set(12345);
    let mixed = f.commit("hidden-author",json!([
        {"op":"create_node","node_type":"quartz","temp_key":"$secret","fields":{"veiled":true,"private_field":"private-value"}},
        {"op":"link_edge","from":"$secret","kind":"nested","to":{"kind":"local","value":root},"props":{"veiled":true,"secret_prop":19}}
    ])).await;
    let secret = mixed.results[0].node_id.unwrap();
    assert_eq!(
        f.page("viewer", json!({"node_ids":[secret]})).await["entries"],
        json!([])
    );
    let list = f
        .kernel
        .history(&actor("viewer"), &f.space, Revision(1), 10)
        .await
        .unwrap();
    assert!(list.is_empty());
    let open = f.commit("publisher",json!([
        {"op":"patch_node","target":secret,"fields":{"veiled":false,"private_field":null}},
        {"op":"patch_edge","from":secret,"kind":"nested","to":{"kind":"local","value":root},"props":{"veiled":false,"secret_prop":null}}
    ])).await;
    let p = f.page("viewer", json!({"node_ids":[secret]})).await;
    assert_eq!(p["entries"].as_array().unwrap().len(), 1);
    let row = &p["entries"][0];
    assert_eq!(row["rev"], json!(open.revision));
    assert_eq!(kinds(row), ["node:quartz:updated", "edge:nested:updated"]);
    for (i, names) in ["changed_fields", "changed_props"].iter().enumerate() {
        assert_eq!(row["changes"][i]["op"], "updated");
        assert_eq!(row["changes"][i][names], json!([]));
    }
    for text in [
        "private_field",
        "private-value",
        "secret_prop",
        "hidden-author",
    ] {
        assert!(!p.to_string().contains(text));
    }
    let list = f
        .kernel
        .history(&actor("viewer"), &f.space, Revision(1), 1)
        .await
        .unwrap();
    assert_eq!(list[0].rev, open.revision);
    assert!(list[0].node_diffs[0].before.is_none() && list[0].edge_diffs[0].before.is_none());
    // A visible edge property edit has a structural kind even if its new value is private data.
    f.commit("owner",json!([{"op":"patch_edge","from":secret,"kind":"nested","to":{"kind":"local","value":root},"props":{"weight":"value-free"}}])).await;
    let prop = f
        .page("viewer", json!({"kinds":["edge:nested:prop:weight"]}))
        .await;
    assert_eq!(
        prop["entries"][0]["changes"][0]["changed_props"],
        json!(["weight"])
    );
    assert!(!prop.to_string().contains("value-free"));
    f.clock.set(723456);
    f.commit(
        "hidden-again",
        json!([{"op":"patch_node","target":secret,"fields":{"veiled":true}}]),
    )
    .await;
    let p = f.page("viewer", json!({"node_ids":[secret]})).await;
    assert_eq!(p["entries"], json!([]));
    let p = f
        .page(
            "viewer",
            json!({"within":{"root":secret,"edges":["nested"],"max_depth":16}}),
        )
        .await;
    assert_eq!(p["entries"], json!([]));
    let visible = f
        .kernel
        .history(&actor("viewer"), &f.space, Revision::ZERO, 20)
        .await
        .unwrap();
    assert_eq!(visible.len(), 1);
    assert!(!serde_json::to_string(&visible).unwrap().contains("723456"));
    let error = f
        .kernel
        .query_history(
            &actor("viewer"),
            &f.space,
            HistoryQuery {
                include_empty: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Forbidden);
}

#[tokio::test]
async fn mixed_commits_never_count_hidden_siblings_or_reveal_private_edges() {
    let f = Fixture::new().await;
    let mut ops = vec![
        json!({"op":"create_node","node_type":"quartz","temp_key":"$a"}),
        json!({"op":"create_node","node_type":"quartz","temp_key":"$b"}),
        json!({"op":"link_edge","kind":"nested","from":"$a","to":{"kind":"local","value":"$b"}}),
    ];
    // The truncation count must be computed after authorization and filtering.
    ops.extend(
        (0..201).map(|_| json!({"op":"create_node","node_type":"quartz","fields":{"veiled":true}})),
    );
    let mixed = f.commit("owner", Value::Array(ops)).await;
    let p = f.page("viewer", json!({})).await;
    assert_eq!(p["entries"][0]["changes"].as_array().unwrap().len(), 3);
    assert_eq!(p["entries"][0]["changes_truncated"], 0);
    let (a, b) = (
        mixed.results[0].node_id.unwrap(),
        mixed.results[1].node_id.unwrap(),
    );
    f.commit("private-edge-writer", json!([{"op":"patch_edge","kind":"nested","from":a,"to":{"kind":"local","value":b},"props":{"veiled":true}}])).await;
    assert_eq!(
        f.page("viewer", json!({"kinds":["edge"]})).await["entries"],
        json!([])
    );
    let admin = f.page("scoped-admin", json!({"include_empty":true})).await;
    assert_eq!(admin["entries"].as_array().unwrap().len(), 1);
    assert_eq!(admin["entries"][0]["changes"].as_array().unwrap().len(), 2);
    assert!(!admin.to_string().contains("private-edge-writer"));
}

#[tokio::test]
async fn sparse_empty_pages_and_giant_revisions_advance_once_across_a_moving_head() {
    let f = Fixture::new().await;
    f.commit("sample", json!([{"op":"create_node","node_type":"quartz"}]))
        .await;
    let empty_ops = json!([{"op":"create_node","node_type":"quartz","temp_key":"$tmp"},{"op":"delete_node","target":"$tmp"}]);
    for _ in 0..4_300 {
        f.commit("checkpoint", empty_ops.clone()).await;
    }
    let giant: Vec<_> = (0..213).map(|_| json!({"op":"create_node","node_type":"quartz","fields":{"spectrum":"X".repeat(4500)}})).collect();
    let head = f.commit("bulk", Value::Array(giant)).await.revision;
    let newest = f.page("viewer", json!({"limit":0})).await;
    let main = &newest["entries"][0];
    assert_eq!(main["rev"], json!(head));
    assert_eq!(main["changes"].as_array().unwrap().len(), 200);
    assert_eq!(main["changes_truncated"], 13);
    assert_eq!(newest["next_before_rev"], json!(head));
    assert_eq!(newest["scan_limit_reached"], false);
    f.commit("later", json!([{"op":"create_node","node_type":"quartz"}]))
        .await;
    let mut before = head.0;
    // Compare every cursor and public revision while walking back over 4,300
    // checkpoints. A newer head must never shift the original continuation.
    while before > 513 {
        let sparse = f.page("viewer", json!({"before_rev":before})).await;
        assert_eq!(sparse["head_rev"], head.0 + 1);
        assert_eq!(sparse["entries"], json!([]));
        assert_eq!(sparse["next_before_rev"], before - 512);
        assert_eq!(sparse["scan_limit_reached"], true);
        before -= 512;
    }
    let last = f.page("viewer", json!({"before_rev":before})).await;
    assert_eq!(last["entries"].as_array().unwrap().len(), 1);
    assert_eq!(last["entries"][0]["rev"], 1);
    assert_eq!(last["next_before_rev"], Value::Null);
    let all = f
        .page(
            "owner",
            json!({"include_empty":true,"limit":999,"actor_ids":["checkpoint"]}),
        )
        .await;
    assert_eq!(all["entries"].as_array().unwrap().len(), 100);
    assert_eq!(all["entries"][0]["changes"], json!([]));
    let reject = f
        .kernel
        .query_history(
            &actor("viewer"),
            &f.space,
            HistoryQuery {
                node_ids: vec![NodeId::new(); 201],
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(reject.code, ErrorCode::InvalidRequest);
}

#[tokio::test]
async fn byte_budget_defers_whole_entries_and_truncates_single_oversize_changes() {
    let f = Fixture::new().await;
    let id = f
        .commit("owner", json!([{"op":"create_node","node_type":"quartz"}]))
        .await
        .results[0]
        .node_id
        .unwrap();
    // Each medium key fits twice in a summary; two such entries exceed one page.
    let medium = "é\"".repeat(20_000);
    let huge = "é\"".repeat(34_000);
    for n in 1..=2 {
        f.commit(
            "owner",
            json!([{"op":"patch_node","target":id,"fields":{(medium.clone()):n}}]),
        )
        .await;
    }
    f.commit(
        "owner",
        json!([{"op":"patch_node","target":id,"fields":{(huge):1}}]),
    )
    .await;
    let mut seen = vec![];
    let mut before = Value::Null;
    loop {
        let page = f.page("viewer", json!({"before_rev":before})).await;
        for entry in page["entries"].as_array().unwrap() {
            seen.push(entry["rev"].as_u64().unwrap());
            if entry["rev"] == 4 {
                assert_eq!(entry["changes"], json!([]));
                assert_eq!(entry["changes_truncated"], 1);
            } else {
                assert_eq!(entry["changes_truncated"], 0);
            }
        }
        before = page["next_before_rev"].clone();
        if before.is_null() {
            break;
        }
        assert_eq!(page["scan_limit_reached"], true);
        assert_eq!(before.as_u64(), seen.last().copied());
        assert!(seen.len() < 4);
    }
    assert_eq!(seen, [4, 3, 2, 1]);
}

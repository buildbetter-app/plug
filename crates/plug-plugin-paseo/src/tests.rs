use super::*;
use plug_kernel::{AllowAllAuthorization, InMemoryStorageDriver};
use plug_model::{ChangeSet, OntologyDocument};
use std::sync::Arc;

#[tokio::test]
async fn routes_to_owner_creator_manager_then_project_assignee() {
    let mut ontology = OntologyDocument::empty();
    for kind in ["task", "project", "agent", "human"] {
        ontology.node_types.insert(
            kind.into(),
            serde_json::from_value(json!({
                "display_name": kind
            }))
            .unwrap(),
        );
    }
    for (kind, from, to) in [
        ("owned_by", vec!["task"], vec!["agent", "human"]),
        (
            "assigned_to",
            vec!["task", "agent"],
            vec!["agent", "project"],
        ),
        ("in_project", vec!["task"], vec!["project"]),
        ("parent_project", vec!["project"], vec!["project"]),
        ("agent_manager", vec!["project"], vec!["agent"]),
    ] {
        ontology.edge_types.insert(
            kind.into(),
            serde_json::from_value(json!({
                "from_types": from, "to_types": to
            }))
            .unwrap(),
        );
    }
    let kernel = Kernel::new(
        Arc::new(InMemoryStorageDriver::new()),
        vec![],
        vec![Arc::new(AllowAllAuthorization)],
        vec![],
        vec![],
    );
    let actor = ActorContext::anonymous();
    let space = SpaceId::parse("routes").unwrap();
    kernel
        .create_space(&actor, space.clone(), ontology, None)
        .await
        .unwrap();

    let mut ops = vec![];
    for (key, kind) in [
        ("task", "task"),
        ("child", "project"),
        ("root", "project"),
        ("owner", "agent"),
        ("worker", "agent"),
        ("creator", "agent"),
        ("manager", "agent"),
        ("member", "agent"),
        ("human", "human"),
    ] {
        ops.push(
            json!({"op":"create_node","temp_key":format!("${key}"),"node_type":kind,
            "fields":{"paseo_agent_id": key}}),
        );
    }
    for (from, kind, to) in [
        ("task", "owned_by", "owner"),
        ("task", "owned_by", "human"),
        ("task", "assigned_to", "worker"),
        ("task", "in_project", "child"),
        ("child", "parent_project", "root"),
        ("root", "agent_manager", "manager"),
        ("member", "assigned_to", "child"),
        ("owner", "assigned_to", "root"),
    ] {
        ops.push(
            json!({"op":"link_edge","from":format!("${from}"),"kind":kind,
            "to":{"kind":"local","value":format!("${to}")}}),
        );
    }
    let changes: ChangeSet = serde_json::from_value(json!({"ops":ops})).unwrap();
    let commit = kernel
        .apply_tx(&actor, &space, changes, None, false)
        .await
        .unwrap();
    let task = commit.results[0].node.as_ref().unwrap();
    let mut obligation = task.clone();
    obligation.created_by = plug_model::ActorId::new("agent:creator").unwrap();
    let candidates = collect_candidates(&kernel, &actor, &space, &obligation, Some(task.id)).await;
    let expected = [
        ("owner", "task_owner"),
        ("worker", "task_assignee"),
        ("creator", "obligation_creator"),
        ("manager", "project_coordinator"),
        ("member", "project_assignee"),
    ];
    assert_eq!(
        candidates
            .iter()
            .map(|c| (c.paseo_agent_id.as_str(), c.source))
            .collect::<Vec<_>>(),
        expected
    );
    let agents: Vec<PaseoAgent> = expected
        .iter()
        .map(|(id, _)| serde_json::from_value(json!({"id":id,"status":"idle"})).unwrap())
        .collect();
    for (i, (id, source)) in expected.iter().enumerate() {
        let route = resolve_from_candidates(&candidates, &agents[i..]);
        assert_eq!(route.status, "live");
        assert_eq!(route.paseo_agent_id.as_deref(), Some(*id));
        assert_eq!(route.source, *source);
        assert_eq!(route.fallback_used, i > 0);
    }
}

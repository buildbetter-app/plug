use super::*;
use plug_kernel::{AllowAllAuthorization, InMemoryStorageDriver};
use plug_model::{ChangeSet, OntologyDocument};
use std::{collections::BTreeSet, sync::Arc};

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
    let bridge = PaseoBridge::new(PaseoConfig {
        enabled: false,
        bin: None,
    });
    let child = commit.results[1].node_id.unwrap();
    let root = commit.results[2].node_id.unwrap();
    let project = bridge
        .target_route(&kernel, &actor, &space, child, true)
        .await
        .unwrap();
    assert_eq!(project["inherited_from_project_id"], json!(root));
    assert_eq!(project["manager"]["paseo_agent_id"], "manager");
    let members = project["project_agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["paseo_agent_id"].as_str().unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        members,
        BTreeSet::from(["member", "manager", "worker", "owner"])
    );
    let direct = bridge
        .target_route(&kernel, &actor, &space, root, true)
        .await
        .unwrap();
    assert!(direct["inherited_from_project_id"].is_null());
    assert_eq!(direct["resolution"]["paseo_agent_id"], "manager");
    let target = bridge
        .target_route(&kernel, &actor, &space, task.id, false)
        .await
        .unwrap();
    assert_eq!(target["resolution"]["paseo_agent_id"], "owner");

    // Deliver through the same bridge used by the mounted POST route. The stub
    // echoes its prompt and never contacts a live Paseo agent.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("paseo-delivery-{}", ulid::Ulid::new()));
        std::fs::write(&path,r#"#!/bin/sh
case "$1" in
  --json) echo '[{"id":"free-agent","status":"idle"}]' ;;
  workspace) echo '[]' ;;
  send) case "$8" in *'Project message'*'Release update'*'threads '*) echo '{"queued":true}';; *) exit 1;; esac ;;
esac
"#).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let delivery_bridge = PaseoBridge::new(PaseoConfig {
            enabled: true,
            bin: Some(path.clone()),
        });
        let req=serde_json::from_value(json!({"event_kind":"project_message","paseo_agent_id":"free-agent","target_node_id":child,"message":"Release update"})).unwrap();
        let result = delivery_bridge.deliver(&kernel, &actor, &space, req).await;
        std::fs::remove_file(path).unwrap();
        let result = result.unwrap();
        assert_eq!(result["receipt"]["status"], "sent");
        assert_eq!(result["paseo"]["queued"], true);
        let project = delivery_bridge
            .target_route(&kernel, &actor, &space, child, true)
            .await
            .unwrap();
        assert_eq!(project["deliveries"][0]["id"], result["receipt"]["id"]);
    }
    let agents: Vec<PaseoAgent> = expected
        .iter()
        .map(|(id, _)| {
            serde_json::from_value(
                json!({"id":id,"status":"idle","workspaceTitle": "DB Optimization"}),
            )
            .unwrap()
        })
        .collect();
    for (i, (id, source)) in expected.iter().enumerate() {
        let route = resolve_from_candidates(&candidates, &agents[i..]);
        assert_eq!(route.status, "live");
        assert_eq!(route.paseo_agent_id.as_deref(), Some(*id));
        assert_eq!(route.workspace_title.as_deref(), Some("DB Optimization"));
        assert_eq!(route.source, *source);
        assert_eq!(route.fallback_used, i > 0);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn joins_workspace_names_and_only_refreshes_delivery_on_a_cache_miss() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let bin = std::env::temp_dir().join(format!("paseo-test-{}", ulid::Ulid::new()));
    fs::write(&bin, r#"#!/bin/sh
case "$*" in
  "workspace --json ls") echo '[{"workspaceId":"db","name":"DB Optimization"}]' ;;
  "--json ls") echo '[{"id":"one","workspaceId":"db","name":"coordinator","status":"idle","cwd":"~/worktree"},{"id":"two","cwd":"~/review/notes"}]' ;;
  *) exit 1 ;;
esac
"#).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    let bridge = PaseoBridge::new(PaseoConfig {
        enabled: true,
        bin: Some(bin.clone()),
    });
    let agents = bridge.list_agents(false).await.unwrap();
    assert_eq!(
        agents[0].workspace_title.as_deref(),
        Some("DB Optimization")
    );
    assert_eq!(agents[1].workspace_title.as_deref(), Some("notes"));

    // Change the CLI's reply while the cached agent is still reachable.
    fs::write(
        &bin,
        r#"#!/bin/sh
[ "$*" = "--json ls" ] || exit 1
echo '[{"id":"new","status":"running","labels":{"project":"Fallback project"},"cwd":"~/checkout"}]'
"#,
    )
    .unwrap();
    let cached = bridge.list_agents_for(false, Some("one")).await.unwrap();
    assert_eq!(cached[0].id, "one");
    let refreshed = bridge.list_agents_for(false, Some("new")).await.unwrap();
    fs::remove_file(bin).unwrap();
    assert_eq!(
        refreshed[0].workspace_title.as_deref(),
        Some("Fallback project")
    );
}

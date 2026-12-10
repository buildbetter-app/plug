use super::fixture::*;
use plug_model::*;
use plug_ontology_bb::*;
use serde_json::json;

#[test]
fn distributed_document_matches_the_plugin_defaults_and_embedded_ontology() {
    let doc: OntologyDocument =
        serde_json::from_str(include_str!("../../../../ontologies/buildbetter-v2.json")).unwrap();
    assert_eq!(doc, buildbetter_v2_ontology());
    for fragment in [
        plug_std::threads::default_ontology_fragment(),
        plug_std::artifacts::default_ontology_fragment(),
        plug_std::obligations::default_ontology_fragment(),
    ] {
        for (k, mut v) in fragment.node_types {
            if k.as_str() == "comment" {
                v.compose.push(
                    serde_json::from_value(json!({"trait":"std.attachable","config":{}})).unwrap(),
                );
            }
            assert_eq!(doc.node_types[&k], v);
        }
        for (k, v) in fragment.edge_types {
            assert_eq!(doc.edge_types[&k], v);
        }
    }
    assert_eq!(doc.node_types.len(), 11);
    assert!(!doc.plugins.contains_key(&"std.scopes".into()));
    assert!(!doc.node_types.contains_key(&"lane".into()));
    assert!(doc.node_types.values().all(|t| {
        t.compose
            .iter()
            .all(|u| !u.trait_key.as_str().starts_with("std.scope"))
    }));
}

#[tokio::test]
async fn default_surfaces_attach_to_local_projects_milestones_and_releases() {
    let f = Fixture::new().await;
    let admin = &f.actors["admin"];
    let project = f
        .create(admin, "project", json!({"name":"Core"}))
        .await;
    let milestone = f.create(admin, "milestone", json!({"name":"M1"})).await;
    let release = f
        .create(admin, "release", release_fields("staging", "v1"))
        .await;
    assert_eq!(project.as_str(), "bb-proj-1");
    assert_eq!(milestone.as_str(), "bb-mile-1");
    assert_eq!(release.as_str(), "bb-rel-1");
    assert_eq!(f.node(project).await.fields["archived"], false);
    let specs = default_surfaces();
    assert_eq!(specs.len(), 5);
    for ((spec, target), kind) in specs
        .into_iter()
        .zip([project, milestone, release, f.id("admin"), project])
        .zip([
            "board",
            "table",
            "timeline",
            "approval_inbox",
            "rail_plan_review",
        ])
    {
        let id = f
            .cmd(
                admin,
                "std.surfaces",
                "surface.upsert",
                json!({"scope_id":target,"surface_kind":"declarative","spec":spec}),
            )
            .await
            .unwrap()
            .results[0]
            .node_id
            .unwrap();
        assert_eq!(f.node(id).await.fields["spec"]["kind"], kind);
        assert!(f.edge(id, "surface_scope", target).await);
    }
}

#[tokio::test]
async fn graph_constraints_and_milestone_moves_validate_the_final_overlay() {
    let f = Fixture::new().await;
    let coord = &f.actors["coordinator"];
    let p = f
        .create(coord, "project", json!({"name":"Parent"}))
        .await;
    let child = f
        .create(
            coord,
            "project",
            json!({"name":"Sub","archived":true}),
        )
        .await;
    let m = f.create(coord, "milestone", json!({"name":"Beta"})).await;
    let t = f.create(coord, "task", task_fields("Build")).await;
    f.tx(
        coord,
        vec![
            link(child, "parent_project", p),
            link(p, "human_manager", f.id("admin")),
            link(p, "agent_manager", f.id("worker")),
            link(m, "in_project", p),
            link(t, "in_project", p),
            link(t, "in_milestone", m),
        ],
    )
    .await
    .unwrap();
    assert!(f.edge(p, "human_manager", f.id("admin")).await);
    assert!(f.edge(p, "agent_manager", f.id("worker")).await);
    assert!(f.edge(child, "parent_project", p).await);
    assert_eq!(f.node(child).await.fields["archived"], true);
    f.tx(coord, vec![patch(child, json!({"archived":false}))])
        .await
        .unwrap();
    assert_eq!(f.node(child).await.fields["archived"], false);
    let cycle = f
        .tx(coord, vec![link(p, "parent_project", child)])
        .await
        .unwrap_err();
    assert_eq!(cycle.code, ErrorCode::CycleDetected);
    let second = f
        .tx(coord, vec![link(p, "human_manager", f.id("member"))])
        .await
        .unwrap_err();
    assert_eq!(second.code, ErrorCode::EdgeConstraintViolation);
    let referenced = f
        .tx(
            &f.actors["admin"],
            vec![Op::DeleteNode {
                target: NodeRef::Id(p),
            }],
        )
        .await
        .unwrap_err();
    assert_eq!(referenced.code, ErrorCode::EdgeConstraintViolation);
    for source in [m, t] {
        let err = f
            .tx(
                coord,
                vec![
                    unlink(source, "in_project", p),
                    link(source, "in_project", child),
                ],
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::OntologyViolation);
        assert!(
            err.message.contains("task_milestone_project_match"),
            "{err}"
        );
        assert!(f.edge(source, "in_project", p).await);
        assert!(!f.edge(source, "in_project", child).await);
    }
    let other = f.create(coord, "task", task_fields("Other")).await;
    f.tx(coord, vec![link(other, "in_project", child)])
        .await
        .unwrap();
    assert!(
        f.tx(coord, vec![link(other, "in_milestone", m)])
            .await
            .unwrap_err()
            .message
            .contains("task_milestone_project_match")
    );
    let rev = f.node(t).await.rev;
    f.tx(
        coord,
        vec![
            unlink(m, "in_project", p),
            link(m, "in_project", child),
            unlink(t, "in_project", p),
            link(t, "in_project", child),
        ],
    )
    .await
    .unwrap();
    assert_eq!(f.node(t).await.rev, rev);
    f.tx(coord, vec![link(other, "in_milestone", m)])
        .await
        .unwrap();
    f.transition(coord, m, "activate").await.unwrap();
    f.transition(coord, m, "complete").await.unwrap();
    assert_eq!(f.node(m).await.fields["state"], "completed");
}

#[tokio::test]
async fn graph_schema_and_unique_indexes_are_enforced_in_sqlite() {
    let f = Fixture::new().await;
    let admin = &f.actors["admin"];
    for (ty, v) in [
        (
            "human",
            json!({"name":"One","handle":"first","role":"member","active":true}),
        ),
        (
            "agent",
            json!({"name":"Bot","paseo_agent_id":"unique","role":"worker","active":true}),
        ),
        ("project", json!({"legacy_id":"proj-p","name":"P"})),
        ("milestone", json!({"legacy_id":"mile-m","name":"M"})),
        (
            "task",
            json!({"title":"Work item","kind":"task","priority":4,"labels":[],"legacy_id":"123"}),
        ),
        ("release", release_fields("production", "v123")),
    ] {
        f.create(admin, ty, v.clone()).await;
        let err = f.tx(admin, vec![create_op(ty, v)]).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::OntologyViolation, "{ty}: {err}");
        assert!(
            err.message.contains("unique index violation"),
            "{ty}: {err}"
        );
    }
    f.create(admin, "release", release_fields("staging", "v123"))
        .await;
    for _ in 0..2 {
        f.create(admin, "milestone", json!({"name":"Unkeyed"}))
            .await;
        f.create(admin, "task", task_fields("Local")).await;
    }
    for invalid in [
        json!({"priority":5}),
        json!({"priority":-1}),
        json!({"labels":[1]}),
        json!({"kind":"lane"}),
    ] {
        let mut fields = task_fields("Bad schema");
        fields
            .as_object_mut()
            .unwrap()
            .extend(invalid.as_object().unwrap().clone());
        assert_eq!(
            f.tx(admin, vec![create_op("task", fields)])
                .await
                .unwrap_err()
                .code,
            ErrorCode::OntologyViolation
        );
    }
}

#[tokio::test]
async fn task_dependencies_release_membership_and_assignment_properties() {
    let f = Fixture::new().await;
    let coord = &f.actors["coordinator"];
    let admin = &f.actors["admin"];
    let p = f
        .create(coord, "project", json!({"name":"Core"}))
        .await;
    let m = f.create(coord, "milestone", json!({"name":"M1"})).await;
    let t = f.create(coord, "task", task_fields("Build")).await;
    let next = f.create(coord, "task", task_fields("Ship")).await;
    let rel = f
        .create(coord, "release", release_fields("staging", "v1"))
        .await;
    let w = f.id("worker");
    f.tx(
        coord,
        vec![
            link(w, "assigned_to", p),
            link(t, "blocks", next),
            link(t, "shipped_in", rel),
            link(m, "shipped_in", rel),
            link(t, "in_milestone", m),
            link(rel, "owned_by", w),
        ],
    )
    .await
    .unwrap();
    let assignment = |role| Op::PatchEdge {
        from: NodeRef::Id(w),
        kind: "assigned_to".into(),
        to: EndpointInput::Local(NodeRef::Id(p)),
        props: json!({"role":role}).as_object().unwrap().clone(),
    };
    f.tx(coord, vec![assignment("lead")]).await.unwrap();
    assert!(f.tx(coord, vec![assignment("admin")]).await.is_err());
    assert_eq!(
        f.tx(coord, vec![link(next, "blocks", t)])
            .await
            .unwrap_err()
            .code,
        ErrorCode::CycleDetected
    );
    for id in [m, rel] {
        f.tx(
            admin,
            vec![Op::DeleteNode {
                target: NodeRef::Id(id),
            }],
        )
        .await
        .unwrap();
    }
    assert_eq!(f.node(t).await.id, t);
    assert!(!f.edge(t, "in_milestone", m).await);
    assert!(!f.edge(t, "shipped_in", rel).await);
}

#[tokio::test]
async fn archiving_preserves_membership_and_rejects_only_new_project_links() {
    let f = Fixture::new().await;
    let human = &f.actors["admin"];
    let project = f.create(human, "project", json!({"name":"Parent"})).await;
    let child = f.create(human, "project", json!({"name":"Child"})).await;
    let task = f.create(human, "task", task_fields("Existing")).await;
    f.tx(human, vec![link(task, "in_project", project)])
        .await
        .unwrap();
    f.tx(human, vec![patch(project, json!({"archived":true}))])
        .await
        .unwrap();
    assert!(f.edge(task, "in_project", project).await);
    f.tx(
        human,
        vec![Op::PatchEdge {
            from: NodeRef::Id(task),
            kind: "in_project".into(),
            to: EndpointInput::Local(NodeRef::Id(project)),
            props: Default::default(),
        }],
    )
    .await
    .unwrap();
    let other = f.create(human, "task", task_fields("New")).await;
    for op in [
        link(child, "parent_project", project),
        link(other, "in_project", project),
    ] {
        assert!(
            f.tx(human, vec![op])
                .await
                .unwrap_err()
                .message
                .contains("archived_project_placement")
        );
    }
    let surface = f
        .cmd(
            human,
            "std.surfaces",
            "surface.upsert",
            json!({"scope_id":project,"surface_kind":"declarative","spec":default_surfaces()[0]}),
        )
        .await
        .unwrap_err();
    assert!(
        surface.message.contains("archived_project_placement"),
        "{surface}"
    );
    let thread = f
        .cmd(
            human,
            "std.threads",
            "thread.open",
            json!({"target_id":project,"initial_body":"New discussion"}),
        )
        .await
        .unwrap_err();
    assert!(
        thread.message.contains("archived_project_placement"),
        "{thread}"
    );
    f.tx(human, vec![unlink(task, "in_project", project)])
        .await
        .unwrap();
}

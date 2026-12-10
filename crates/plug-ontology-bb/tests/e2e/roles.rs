use super::fixture::*;
use plug_model::*;
use plug_ontology_bb::*;
use plug_plugin_api::StorageDriver;
use serde_json::json;

#[tokio::test]
async fn edge_filtered_claim_next_and_worker_workflow() {
    use plug_plugin_api::Clock;
    let f = Fixture::new().await;
    let coord = &f.actors["coordinator"];
    let worker = &f.actors["worker"];
    let p = f
        .create(coord, "project", json!({"name":"P"}))
        .await;
    let other = f
        .create(coord, "project", json!({"name":"Q"}))
        .await;
    let outside = f.create(coord, "task", task_fields("Outside")).await;
    let t = f.create(coord, "task", task_fields("Inside")).await;
    f.tx(
        coord,
        vec![
            link(t, "in_project", p),
            link(outside, "in_project", other),
            link(t, "owned_by", f.id("worker")),
        ],
    )
    .await
    .unwrap();
    // Both candidates are available. Every supplied filter must match the same task.
    assert_eq!(
        f.cmd(
            worker,
            "std.work_lease",
            "lease.claim_next",
            json!({"edge_kind":"in_project","edge_to":p,"scope_id":p})
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::NotFound
    );
    let claim = f
        .cmd(
            worker,
            "std.work_lease",
            "lease.claim_next",
            json!({"node_type":"task","state":"open","edge_kind":"in_project","edge_to":p}),
        )
        .await
        .unwrap();
    let reader = f.store.snapshot(&f.space).await.unwrap();
    let lease = plug_std::work_lease::lease_for_commit(reader.as_ref(), &claim, f.clock.now_ms())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lease.node_id, t);
    assert_eq!(lease.holder, worker.id);
    drop(reader);
    for params in [json!({"edge_to":p}), json!({"edge_kind":"owned_by"})] {
        assert_eq!(
            f.cmd(worker, "std.work_lease", "lease.claim_next", params)
                .await
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
    }
    for name in [
        "lease.heartbeat",
        "lease.release",
        "lease.claim",
        "lease.release",
    ] {
        f.cmd(worker, "std.work_lease", name, json!({"node_id":t}))
            .await
            .unwrap();
    }
    let lease = f
        .cmd(
            worker,
            "std.work_lease",
            "lease.claim_next",
            json!({"edge_to":p}),
        )
        .await
        .unwrap();
    let r = f.store.snapshot(&f.space).await.unwrap();
    assert_eq!(
        plug_std::work_lease::lease_for_commit(r.as_ref(), &lease, f.clock.now_ms())
            .await
            .unwrap()
            .unwrap()
            .node_id,
        t
    );
    drop(r);
    f.cmd(
        worker,
        "std.work_lease",
        "lease.release",
        json!({"node_id":t}),
    )
    .await
    .unwrap();
    f.cmd(
        worker,
        "std.work_lease",
        "lease.claim_next",
        json!({"edge_kind":"owned_by"}),
    )
    .await
    .unwrap();
    f.tx(
        worker,
        vec![patch(
            t,
            json!({"description":"Work in progress","labels":["core"]}),
        )],
    )
    .await
    .unwrap();
    denied(f.tx(worker, vec![patch(t, json!({"priority":0}))]).await);
    for action in ["start", "block", "start", "defer", "start", "submit_review"] {
        f.transition(worker, t, action).await.unwrap();
    }
    denied(f.transition(worker, t, "complete").await);
    denied(
        f.tx(
            worker,
            vec![Op::DeleteNode {
                target: NodeRef::Id(t),
            }],
        )
        .await,
    );
    denied(f.tx(worker, vec![patch(p, json!({"name":"Rename"}))]).await);
    let rel = f
        .create(coord, "release", release_fields("staging", "v1"))
        .await;
    denied(f.transition(worker, rel, "deploy").await);
    denied(
        f.tx(worker, vec![patch(rel, json!({"notes":"release notes"}))])
            .await,
    );
    f.transition(coord, t, "complete").await.unwrap();
    assert_eq!(f.node(t).await.fields["state"], "done");
    f.cmd(
        coord,
        "std.work_lease",
        "lease.claim",
        json!({"node_id":outside}),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn admin_can_manage_credentials_and_rails_and_other_roles_cannot() {
    use plug_plugin_api::TokenCaveats;
    let f = Fixture::new().await;
    let admin = &f.actors["admin"];
    let subject = ActorId::new("key:secondary").unwrap();
    // Arbitrary provider claims cannot promote an authenticated domain principal.
    let mut observer_with_claim = f.actors["observer"].clone();
    observer_with_claim
        .claims
        .insert("admin".into(), json!(true));
    denied(
        f.k.rail_plan(&observer_with_claim, &f.space, buildbetter_v2_ontology())
            .await,
    );
    let plan =
        f.k.rail_plan(admin, &f.space, buildbetter_v2_ontology())
            .await
            .unwrap();
    for role in ["coordinator", "worker", "reviewer", "observer", "member"] {
        let a = &f.actors[role];
        denied(f.k.rail_plan(a, &f.space, buildbetter_v2_ontology()).await);
        denied(f.k.rail_apply(a, &f.space, &plan, None).await);
        denied(
            f.bundle
                .api_key_auth
                .mint(&f.k, a, &f.space, subject.clone(), TokenCaveats::default())
                .await,
        );
        denied(
            f.bundle
                .api_key_auth
                .revoke(&f.k, a, &f.space, "unused")
                .await,
        );
        denied(
            f.bundle
                .principals
                .bind_credential(
                    &f.k,
                    a,
                    &f.space,
                    "builtin.api_key",
                    &subject,
                    f.id("admin"),
                )
                .await,
        );
        denied(
            f.bundle
                .principals
                .revoke_credential(&f.k, a, &f.space, "builtin.api_key", &subject)
                .await,
        );
        denied(
            f.tx(
                a,
                vec![patch(
                    f.id(role),
                    json!({"role":if role=="member" {"admin"} else {"coordinator"}}),
                )],
            )
            .await,
        );
    }
    let token = f
        .bundle
        .api_key_auth
        .mint(&f.k, admin, &f.space, subject.clone(), Default::default())
        .await
        .unwrap();
    f.bundle
        .principals
        .bind_credential(
            &f.k,
            admin,
            &f.space,
            "builtin.api_key",
            &subject,
            f.id("member"),
        )
        .await
        .unwrap();
    let mut req = request(&f.space);
    req.bearer_token = Some(token.clone());
    assert_eq!(
        f.k.authenticate(&req).await.unwrap().id,
        f.actors["member"].id
    );
    f.bundle
        .principals
        .revoke_credential(&f.k, admin, &f.space, "builtin.api_key", &subject)
        .await
        .unwrap();
    assert!(f.k.authenticate(&req).await.is_err());
    f.bundle
        .api_key_auth
        .revoke(&f.k, admin, &f.space, token.split_once('.').unwrap().0)
        .await
        .unwrap();
    assert!(f.k.authenticate(&req).await.is_err());
    f.k.rail_apply(admin, &f.space, &plan, None).await.unwrap();
    assert_eq!(
        f.k.get_space_meta(&f.space)
            .await
            .unwrap()
            .unwrap()
            .ontology_rev,
        plan.base_ontology_rev + 1
    );
}

#[tokio::test]
async fn domain_writes_comments_artifacts_and_read_only_observers() {
    let f = Fixture::new().await;
    let member = &f.actors["member"];
    let coord = &f.actors["coordinator"];
    let reviewer = &f.actors["reviewer"];
    let observer = &f.actors["observer"];
    let p = f
        .create(member, "project", json!({"name":"Project"}))
        .await;
    let t = f.create(member, "task", task_fields("Main task")).await;
    let rel = f
        .create(member, "release", release_fields("staging", "v1"))
        .await;
    f.tx(
        member,
        vec![
            link(t, "in_project", p),
            patch(rel, json!({"notes":"Initial"})),
        ],
    )
    .await
    .unwrap();
    f.tx(
        coord,
        vec![
            patch(p, json!({"name":"Managed"})),
            patch(t, json!({"priority":1})),
            patch(rel, json!({"notes":"Ready"})),
            link(t, "owned_by", f.id("worker")),
        ],
    )
    .await
    .unwrap();
    let tmp = f
        .create(member, "project", json!({"name":"Temp"}))
        .await;
    assert!(
        f.tx(
            member,
            vec![Op::DeleteNode {
                target: NodeRef::Id(tmp)
            }]
        )
        .await
        .unwrap_err()
        .message
        .contains("project_archive_before_delete")
    );
    f.tx(member, vec![patch(tmp, json!({"archived":true}))])
        .await
        .unwrap();
    denied(
        f.tx(
            coord,
            vec![Op::DeleteNode {
                target: NodeRef::Id(tmp),
            }],
        )
        .await,
    );
    f.tx(
        member,
        vec![Op::DeleteNode {
            target: NodeRef::Id(tmp),
        }],
    )
    .await
    .unwrap();
    for role in ["coordinator", "worker", "reviewer", "member"] {
        let a = &f.actors[role];
        let thread = f
            .cmd(
                a,
                "std.threads",
                "thread.open",
                json!({"target_id":t,"initial_body":"First"}),
            )
            .await
            .unwrap()
            .results[0]
            .node_id
            .unwrap();
        f.cmd(
            a,
            "std.threads",
            "thread.reply",
            json!({"thread_id":thread,"body":"Follow-up"}),
        )
        .await
        .unwrap();
    }
    let digest =
        f.k.put_blob(coord, &f.space, vec![1, 2, 3].into())
            .await
            .unwrap();
    for role in ["coordinator", "worker", "member"] {
        let artifact = f
            .cmd(
                &f.actors[role],
                "std.artifacts",
                "artifact.attach",
                json!({"target_id":t,"kind":"spec","media_type":"text/plain","blob_digest":digest}),
            )
            .await
            .unwrap()
            .results[0]
            .node_id
            .unwrap();
        assert!(f.edge(artifact, "attached_to", t).await);
    }
    for a in [reviewer, observer] {
        for (id, field) in [
            (p, json!({"name":"bad"})),
            (t, json!({"title":"bad"})),
            (rel, json!({"notes":"bad"})),
        ] {
            assert_eq!(f.k.get_node(a, &f.space, id).await.unwrap().id, id);
            denied(f.tx(a, vec![patch(id, field)]).await);
        }
        denied(
            f.cmd(a, "std.work_lease", "lease.claim", json!({"node_id":t}))
                .await,
        );
        denied(f.transition(a, t, "start").await);
        denied(
            f.tx(a, vec![create_op("task", task_fields("Denied"))])
                .await,
        );
        denied(f.tx(a, vec![unlink(t, "in_project", p)]).await);
    }
    let ob = f.obligation(coord, rel, "human_decision").await;
    denied(f.attest(reviewer, ob, "approve").await);
    f.attest(member, ob, "approve").await.unwrap();
    assert_eq!(f.node(ob).await.fields["status"], "satisfied");
    assert_eq!(
        f.k.get_blob(observer, &f.space, digest)
            .await
            .unwrap()
            .as_ref(),
        &[1, 2, 3]
    );
    assert!(
        !f.k.list_edges_out(observer, &f.space, t, None)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        !f.k.available_actions(observer, &f.space, t)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        f.k.query_nodes(
            observer,
            &f.space,
            plug_kernel::QueryRequest {
                node_type: Some("task".into()),
                ..Default::default()
            }
        )
        .await
        .unwrap()
        .nodes
        .len(),
        1
    );
    assert!(
        f.k.history(observer, &f.space, Revision::ZERO, 100)
            .await
            .unwrap()
            .iter()
            .any(|e| !e.node_diffs.is_empty())
    );
    denied(f.k.put_blob(observer, &f.space, vec![1].into()).await);
    denied(
        f.cmd(
            observer,
            "std.threads",
            "thread.open",
            json!({"target_id":t}),
        )
        .await,
    );
    denied(
        f.cmd(
            observer,
            "std.obligations",
            "obligation.open",
            json!({"target_id":t,"policy_key":"code_review"}),
        )
        .await,
    );
}

#[tokio::test]
async fn manager_grant_requires_an_authorized_assignment_and_is_revocable() {
    let f = Fixture::new().await;
    let worker = &f.actors["worker"];
    let coord = &f.actors["coordinator"];
    let p = f
        .create(coord, "project", json!({"name":"Core"}))
        .await;
    let w = f.id("worker");
    let edit = patch(p, json!({"name":"Managed"}));
    denied(
        f.tx(worker, vec![link(p, "agent_manager", w), edit.clone()])
            .await,
    );
    assert!(!f.edge(p, "agent_manager", w).await);
    f.tx(coord, vec![link(p, "agent_manager", w)])
        .await
        .unwrap();
    f.tx(worker, vec![edit.clone()]).await.unwrap();
    denied(
        f.tx(
            worker,
            vec![create_op("milestone", json!({"name":"Unplaced"}))],
        )
        .await,
    );
    f.tx(coord, vec![patch(p, json!({"archived":true}))])
        .await
        .unwrap();
    denied(
        f.tx(
            worker,
            vec![Op::DeleteNode {
                target: NodeRef::Id(p),
            }],
        )
        .await,
    );
    f.tx(coord, vec![patch(p, json!({"archived":false}))])
        .await
        .unwrap();
    let placed: ChangeSet = serde_json::from_value(json!({"ops":[
        {"op":"create_node","node_type":"milestone","temp_key":"$m","fields":{"name":"M2"}},
        {"op":"link_edge","from":"$m","kind":"in_project","to":{"kind":"local","value":p}}
    ]}))
    .unwrap();
    f.tx(worker, placed.ops).await.unwrap();
    f.tx(coord, vec![unlink(p, "agent_manager", w)])
        .await
        .unwrap();
    denied(f.tx(worker, vec![edit]).await);
}

#[tokio::test]
async fn project_status_and_milestone_updates_follow_management_grants() {
    let f = Fixture::new().await;
    let coord = &f.actors["coordinator"];
    let worker = &f.actors["worker"];
    let root = f.create(coord, "project", json!({"name":"Root"})).await;
    let child = f.create(coord, "project", json!({"name":"Child"})).await;
    let outside = f.create(coord, "project", json!({"name":"Outside"})).await;
    let milestone = f.create(coord, "milestone", json!({"name":"Launch"})).await;
    let task = f.create(coord, "task", task_fields("Release")).await;
    let other = f.create(coord, "task", task_fields("Unrelated")).await;
    f.tx(
        coord,
        vec![
            link(child, "parent_project", root),
            link(milestone, "in_project", child),
            link(task, "in_milestone", milestone),
            link(other, "in_project", outside),
            link(root, "agent_manager", f.id("worker")),
        ],
    )
    .await
    .unwrap();
    let update = plug_std::crdt::CrdtRoom::from_plain_text("Waiting for review")
        .unwrap()
        .export_snapshot();
    for project in [root, child] {
        f.cmd(
            worker,
            "std.crdt",
            "crdt.apply_update",
            json!({"node_id":project,"field":"status_note","update":update}),
        )
        .await
        .unwrap();
        f.tx(
            worker,
            vec![patch(project, json!({"status_health":"at_risk"}))],
        )
        .await
        .unwrap();
        assert_eq!(
            f.node(project).await.fields["status_note"],
            "Waiting for review"
        );
    }
    f.tx(
        worker,
        vec![
            patch(milestone, json!({"summary":"Ready"})),
            patch(task, json!({"title":"Verified"})),
        ],
    )
    .await
    .unwrap();
    f.transition(worker, milestone, "activate").await.unwrap();
    f.transition(worker, task, "start").await.unwrap();
    let thread = f
        .cmd(
            worker,
            "std.threads",
            "thread.open",
            json!({"target_id":task,"initial_body":"Review"}),
        )
        .await
        .unwrap();
    let comment = thread
        .results
        .iter()
        .find(|r| r.temp_key.as_deref() == Some("$comment"))
        .unwrap()
        .node_id
        .unwrap();
    let blob =
        f.k.put_blob(worker, &f.space, vec![1, 2].into())
            .await
            .unwrap();
    f.cmd(worker,"std.artifacts","artifact.attach",json!({"target_id":comment,"kind":"file","blob_digest":blob,"media_type":"application/octet-stream"})).await.unwrap();
    let ob = f.obligation(worker, task, "human_decision").await;
    f.cmd(
        worker,
        "std.obligations",
        "obligation.new_epoch",
        json!({"obligation_id":ob,"prompt":"Revised"}),
    )
    .await
    .unwrap();
    f.tx(
        worker,
        vec![Op::PatchEdge {
            from: NodeRef::Id(milestone),
            kind: "in_project".into(),
            to: EndpointInput::Local(NodeRef::Id(child)),
            props: Default::default(),
        }],
    )
    .await
    .unwrap();
    // Both ends of a move inside the subtree are permitted.
    f.tx(
        worker,
        vec![
            unlink(milestone, "in_project", child),
            link(milestone, "in_project", root),
        ],
    )
    .await
    .unwrap();
    denied(
        f.tx(
            worker,
            vec![patch(outside, json!({"status_health":"paused"}))],
        )
        .await,
    );
    denied(
        f.tx(
            worker,
            vec![patch(other, json!({"description":"Unrelated"}))],
        )
        .await,
    );
    denied(
        f.cmd(
            worker,
            "std.crdt",
            "crdt.apply_update",
            json!({"node_id":outside,"field":"status_note","update":update}),
        )
        .await,
    );
    denied(
        f.cmd(
            worker,
            "std.crdt",
            "crdt.apply_update",
            json!({"node_id":other,"field":"description","update":update}),
        )
        .await,
    );
    denied(
        f.tx(
            worker,
            vec![
                unlink(milestone, "in_project", root),
                link(milestone, "in_project", outside),
            ],
        )
        .await,
    );
    denied(
        f.tx(
            worker,
            vec![
                unlink(other, "in_project", outside),
                link(other, "in_project", child),
            ],
        )
        .await,
    );
    denied(
        f.tx(
            worker,
            vec![
                link(outside, "parent_project", root),
                patch(other, json!({"title":"Unrelated"})),
            ],
        )
        .await,
    );
    assert!(f.edge(other, "in_project", outside).await);
    assert!(f.edge(milestone, "in_project", root).await);
    assert_eq!(f.node(other).await.fields["title"], "Unrelated");
    f.tx(coord, vec![unlink(root, "agent_manager", f.id("worker"))])
        .await
        .unwrap();
    denied(
        f.tx(worker, vec![patch(milestone, json!({"summary":"Revoked"}))])
            .await,
    );
}

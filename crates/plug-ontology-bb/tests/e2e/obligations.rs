use super::fixture::*;
use plug_model::*;
use plug_ontology_bb::*;
use plug_plugin_api::StorageDriver;
use serde_json::json;

#[tokio::test]
async fn multi_hop_review_votes_count_one_identity_per_sponsor() {
    let f = Fixture::new().await;
    let admin = &f.actors["admin"];
    let coord = &f.actors["coordinator"];
    let reviewer = &f.actors["reviewer"];
    let r = f.id("reviewer");
    let c = f.id("coordinator");
    let n = f.id("admin");
    f.tx(
        admin,
        vec![unlink(r, "delegated_by", n), link(r, "delegated_by", c)],
    )
    .await
    .unwrap();
    assert!(
        f.tx(admin, vec![unlink(c, "delegated_by", n)])
            .await
            .unwrap_err()
            .message
            .contains("agent_delegation_roots_to_human")
    );
    let task = f
        .create(&f.actors["member"], "task", task_fields("Review me"))
        .await;
    let ob = f.obligation(coord, task, "code_review").await;
    denied(f.attest(&f.actors["member"], ob, "approve").await);
    f.attest(reviewer, ob, "approve").await.unwrap();
    f.attest(admin, ob, "approve").await.unwrap();
    let incoming =
        f.k.list_edges_in(
            admin,
            &f.space,
            &Endpoint::Local(ob),
            Some(&"_attests".into()),
        )
        .await
        .unwrap();
    assert_eq!(incoming.len(), 2);
    assert!(
        incoming
            .iter()
            .all(|e| e.props["counted_identity"] == json!(n))
    );
    assert_eq!(f.node(ob).await.fields["status"], "satisfied");
    // Raise the quorum in a new ontology version to exercise an observable deduplication.
    let mut doc = buildbetter_v2_ontology();
    doc.plugins.get_mut(&"std.obligations".into()).unwrap()["policies"]["code_review"]["min_approvals"] =
        json!(2);
    let plan = f.k.rail_plan(admin, &f.space, doc).await.unwrap();
    f.k.rail_apply(admin, &f.space, &plan, None).await.unwrap();
    let task2 = f.create(coord, "task", task_fields("Two sponsors")).await;
    let ob2 = f.obligation(coord, task2, "code_review").await;
    for actor in [reviewer, admin] {
        f.attest(actor, ob2, "approve").await.unwrap();
    }
    assert_eq!(f.node(ob2).await.fields["status"], "pending");
    f.attest(&f.actors["member"], ob2, "approve").await.unwrap();
    assert_eq!(f.node(ob2).await.fields["status"], "satisfied");
    f.attest(reviewer, ob2, "veto").await.unwrap();
    assert_eq!(f.node(ob2).await.fields["status"], "vetoed");
}

#[tokio::test]
async fn production_go_live_requires_operation_bound_passkey_approval() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use plug_plugin_api::Clock;
    use plug_std::auth::{PRESENCE_HEADER, PRESENCE_ID, PresenceAssertion, verified_rail_actor};
    use ring::digest::{SHA256, digest};
    let f = Fixture::new().await;
    let admin = &f.actors["admin"];
    let coord = &f.actors["coordinator"];
    let stage = f
        .create(coord, "release", release_fields("staging", "v3"))
        .await;
    let prod = f
        .create(coord, "release", release_fields("production", "v3"))
        .await;
    f.tx(coord, vec![link(prod, "promoted_from", stage)])
        .await
        .unwrap();
    let other = f
        .create(coord, "release", release_fields("production", "v2"))
        .await;
    assert!(
        f.tx(coord, vec![link(other, "promoted_from", prod)])
            .await
            .unwrap_err()
            .message
            .contains("prod_release_promotion_check")
    );
    assert!(
        f.tx(
            coord,
            vec![patch(
                stage,
                json!({"environment":"production","version":"v4"})
            )]
        )
        .await
        .unwrap_err()
        .message
        .contains("prod_release_promotion_check")
    );
    for id in [stage, prod] {
        f.transition(coord, id, "deploy").await.unwrap();
    }
    f.transition(coord, stage, "go_live").await.unwrap();
    let ob = f.obligation(coord, prod, "prod_release_go").await;
    let guard = f.transition(admin, prod, "go_live").await.unwrap_err();
    assert_eq!(guard.code, ErrorCode::OntologyViolation);
    denied(f.attest(admin, ob, "approve").await);
    denied(f.attest(&f.actors["reviewer"], ob, "approve").await);

    let pk = ActorId::new(SUBJECT).unwrap();
    f.bundle
        .principals
        .bind_credential(&f.k, admin, &f.space, PRESENCE_ID, &pk, f.id("admin"))
        .await
        .unwrap();
    let target = obligation_attest_target_digest(&f.space, ob, 1, "approve");
    let c = f
        .presence
        .issue(admin, &f.space, CREDENTIAL, target, 60_000)
        .await
        .unwrap();
    let client=serde_json::to_vec(&json!({"type":"webauthn.get","challenge":B64.encode(c.bytes().unwrap()),"origin":ORIGIN,"crossOrigin":false})).unwrap();
    let mut auth = digest(&SHA256, RP.as_bytes()).as_ref().to_vec();
    auth.extend_from_slice(&[1, 0, 0, 0, 1]);
    let mut signed = auth.clone();
    signed.extend_from_slice(digest(&SHA256, &client).as_ref());
    let nonce = c.nonce.clone();
    let assertion = PresenceAssertion {
        challenge: c,
        client_data_json: B64.encode(client),
        authenticator_data: B64.encode(auth),
        signature: B64.encode(f.signer.sign(&signed).as_ref()),
    };
    let mut req = request(&f.space);
    req.headers.insert(
        PRESENCE_HEADER.into(),
        serde_json::to_string(&assertion).unwrap(),
    );
    let mut actor = f.k.authenticate(&req).await.unwrap();
    assert_eq!(actor.authentication_plugin, PRESENCE_ID);
    assert_eq!(actor.id, admin.id);
    assert_eq!(actor.claims["human_presence_capable"], true);
    assert_eq!(actor.claims["presence_nonce"], nonce);
    assert!(f.k.authenticate(&req).await.is_err());
    denied(f.attest(&actor, ob, "approve").await);

    // The wire adapter checks the signed receipt for this call, then passes a
    // one-call actor to the kernel. An ordinary principal session has no flag.
    let reader = f.store.snapshot(&f.space).await.unwrap();
    let version = reader.space_meta().await.unwrap().ontology_rev;
    for mismatch in [
        obligation_attest_target_digest(&f.space, ob, 1, "veto"),
        obligation_attest_target_digest(&f.space, ob, 2, "approve"),
        obligation_attest_target_digest(&f.space, prod, 1, "approve"),
        obligation_attest_target_digest(&SpaceId::parse("other").unwrap(), ob, 1, "approve"),
    ] {
        assert!(
            verified_rail_actor(
                reader.as_ref(),
                &f.space,
                &nonce,
                mismatch,
                version,
                f.clock.now_ms()
            )
            .await
            .is_err()
        );
    }
    assert_eq!(
        verified_rail_actor(
            reader.as_ref(),
            &f.space,
            &nonce,
            target,
            version,
            f.clock.now_ms()
        )
        .await
        .unwrap(),
        pk
    );
    drop(reader);
    actor
        .claims
        .insert("human_presence_verified".into(), json!(true));
    f.attest(&actor, ob, "approve").await.unwrap();
    assert_eq!(f.node(ob).await.fields["status"], "satisfied");
    f.transition(coord, prod, "go_live").await.unwrap();
    assert_eq!(f.node(prod).await.fields["state"], "live");
    f.transition(coord, prod, "rollback").await.unwrap();
    let sec = f.obligation(coord, prod, "security_signoff").await;
    denied(f.attest(admin, sec, "approve").await);
}

#[tokio::test]
async fn active_coordinators_and_project_managers_can_rewrite_decisions() {
    let f = Fixture::new().await;
    let coord = &f.actors["coordinator"];
    let worker = &f.actors["worker"];
    let project = f.create(coord, "project", json!({"name": "Roadmap"})).await;
    let ob = f.obligation(coord, project, "human_decision").await;
    let schema = json!({"type": "string", "enum": ["ship", "defer"]});
    let params = json!({
        "obligation_id": ob,
        "prompt": "When should this ship?",
        "response_schema": schema
    });
    denied(
        f.cmd(
            worker,
            "std.obligations",
            "obligation.new_epoch",
            params.clone(),
        )
        .await,
    );
    f.tx(coord, vec![link(project, "agent_manager", f.id("worker"))])
        .await
        .unwrap();
    for (actor, epoch) in [(coord, 2), (worker, 3)] {
        f.cmd(
            actor,
            "std.obligations",
            "obligation.new_epoch",
            params.clone(),
        )
        .await
        .unwrap();
        let fields = f.node(ob).await.fields;
        assert_eq!(fields["epoch"], epoch);
        assert_eq!(fields["prompt"], params["prompt"]);
        assert_eq!(fields["response_schema"], schema);
    }
}

#[tokio::test]
async fn worker_can_ask_on_owned_or_actively_leased_tasks_and_only_humans_dismiss() {
    let f = Fixture::new().await;
    let worker = &f.actors["worker"];
    let member = &f.actors["member"];
    let task = f.create(member, "task", task_fields("Question")).await;
    let ask = |policy: &str| {
        f.cmd(
            worker,
            "std.obligations",
            "obligation.open",
            json!({"target_id":task,"policy_key":policy}),
        )
    };
    denied(ask("human_decision").await);
    f.cmd(
        worker,
        "std.work_lease",
        "lease.claim",
        json!({"node_id":task}),
    )
    .await
    .unwrap();
    let gate = f.obligation(worker, task, "human_decision").await;
    denied(ask("code_review").await);
    f.clock.advance_ms(7 * 24 * 60 * 60 * 1000);
    denied(ask("human_decision").await);
    f.tx(member, vec![link(task, "owned_by", f.id("worker"))])
        .await
        .unwrap();
    ask("human_decision").await.unwrap();
    let dismiss = |actor| {
        f.cmd(
            actor,
            "std.obligations",
            "obligation.dismiss",
            json!({"obligation_id":gate,"expected_epoch":1,"reason":"no_longer_needed"}),
        )
    };
    denied(dismiss(worker).await);
    denied(dismiss(&f.actors["coordinator"]).await);
    dismiss(member).await.unwrap();
    assert_eq!(f.node(gate).await.fields["status"], "dismissed");
}

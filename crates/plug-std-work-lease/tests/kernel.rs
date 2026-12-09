use async_trait::async_trait;
use plug_kernel::{AllowAllAuthorization, InMemoryStorageDriver, Kernel, KernelConfig};
use plug_model::{
    ActorId, ApiError, ChangeSet, Commit, ErrorCode, IdempotencyKey, NodeId, NodeTypeDef,
    OntologyDocument, Op, SpaceId, TraitUse,
};
use plug_plugin_api::{
    ActorContext, AuthorizationAction, AuthorizationDecision, AuthorizationPlugin,
    AuthorizationRequest, Clock, PluginCommand, SimClock, StorageReader,
};
use plug_std_work_lease::{
    CLAIMABLE, PLUGIN_ID, WorkLeasePlugin, get_lease, lease_for_commit, list_active_leases,
};
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::Arc};
use tokio::{sync::Barrier, task::JoinSet};

fn actor(name: &str) -> ActorContext {
    ActorContext {
        id: ActorId::new(name).unwrap(),
        ..ActorContext::anonymous()
    }
}

struct FreezePlanning(Barrier);
#[async_trait]
impl AuthorizationPlugin for FreezePlanning {
    fn id(&self) -> &str {
        "freeze-planning"
    }
    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        if let AuthorizationAction::PluginCommand { command, .. } = &req.action
            && command == "lease.claim_next"
        {
            // Every caller already holds a snapshot of the same head at this point.
            self.0.wait().await;
        }
        Ok(AuthorizationDecision::Allow)
    }
}

struct Space {
    kernel: Kernel,
    space: SpaceId,
    clock: Arc<SimClock>,
}

impl Space {
    async fn new(auth: Arc<dyn AuthorizationPlugin>) -> Self {
        let clock = Arc::new(SimClock::new(1000));
        let kernel = Kernel::with_clock_and_config(
            Arc::new(InMemoryStorageDriver::new()),
            clock.clone(),
            KernelConfig::default(),
            vec![],
            vec![auth],
            vec![Arc::new(WorkLeasePlugin)],
            vec![],
        );
        let space = SpaceId::parse("lease-test").unwrap();
        let mut doc = OntologyDocument::empty();
        for (ty, cfg) in [
            (
                "task",
                Some(json!({"default_ttl_ms":10,"max_ttl_ms":100,"claimable_states":["ready"]})),
            ),
            ("job", Some(Value::Null)),
            ("plain", None),
        ] {
            doc.node_types.insert(
                ty.into(),
                NodeTypeDef {
                    display_name: ty.into(),
                    compose: cfg
                        .map(|config| TraitUse {
                            trait_key: CLAIMABLE.into(),
                            config,
                        })
                        .into_iter()
                        .collect(),
                    fields_schema: json!({"type":"object"}),
                    indexes: vec![],
                },
            );
        }
        kernel
            .create_space(&actor("owner"), space.clone(), doc, None)
            .await
            .unwrap();
        Self {
            kernel,
            space,
            clock,
        }
    }

    async fn add(&self, ty: &str, fields: Value, count: usize) -> Vec<NodeId> {
        let ops = (0..count)
            .map(|_| Op::CreateNode {
                temp_key: None,
                node_type: ty.into(),
                fields: fields.as_object().unwrap().clone(),
            })
            .collect();
        self.kernel
            .apply_tx(
                &actor("owner"),
                &self.space,
                ChangeSet {
                    ops,
                    expect: vec![],
                },
                None,
                false,
            )
            .await
            .unwrap()
            .results
            .into_iter()
            .map(|r| r.node_id.unwrap())
            .collect()
    }

    fn command(name: &str, params: Value) -> PluginCommand {
        PluginCommand {
            plugin_id: PLUGIN_ID.into(),
            name: name.into(),
            params,
        }
    }

    async fn call(&self, who: &ActorContext, name: &str, p: Value) -> Result<Commit, ApiError> {
        self.kernel
            .invoke_plugin_command(who, &self.space, Self::command(name, p), None, false)
            .await
    }

    async fn snapshot(&self) -> Box<dyn StorageReader> {
        self.kernel.storage().snapshot(&self.space).await.unwrap()
    }

    async fn actions(&self, who: &ActorContext, id: NodeId) -> Vec<String> {
        self.kernel
            .available_actions(who, &self.space, id)
            .await
            .unwrap()
            .into_iter()
            .filter(|a| a.available)
            .map(|a| a.action.to_string())
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_concurrent_claim_next_commands_each_acquire_a_distinct_node() {
    const COUNT: usize = 50;
    let s = Arc::new(Space::new(Arc::new(FreezePlanning(Barrier::new(COUNT)))).await);
    let expected: BTreeSet<_> = s
        .add("task", json!({"state":"ready"}), COUNT)
        .await
        .into_iter()
        .collect();
    let mut workers = JoinSet::new();
    for i in 0..COUNT {
        let s = s.clone();
        workers.spawn(async move {
            let who = actor(&format!("worker-{i}"));
            let commit = s.call(&who, "lease.claim_next", json!({})).await.unwrap();
            (who.id, commit)
        });
    }
    let mut commits = vec![];
    while let Some(result) = workers.join_next().await {
        commits.push(result.unwrap());
    }
    assert_eq!(commits.len(), COUNT);
    let snapshot = s.snapshot().await;
    let mut acquired = BTreeSet::new();
    for (holder, commit) in commits {
        let lease = lease_for_commit(snapshot.as_ref(), &commit, s.clock.now_ms())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lease.holder, holder);
        assert!(acquired.insert(lease.node_id));
    }
    assert_eq!(acquired, expected);
    assert_eq!(
        list_active_leases(snapshot.as_ref(), s.clock.now_ms())
            .await
            .unwrap()
            .len(),
        COUNT
    );
    let state = snapshot
        .scan_plugin_state(&PLUGIN_ID.into(), b"", s.clock.now_ms(), 100)
        .await
        .unwrap();
    assert_eq!(state.len(), COUNT);
    assert!(state.iter().all(|(k, _)| {
        k.starts_with(b"lease/")
            && std::str::from_utf8(&k[6..])
                .ok()
                .and_then(|id| NodeId::parse(id).ok())
                .is_some()
    }));
}

#[tokio::test]
async fn expiry_heartbeat_release_and_actions_follow_the_live_holder() {
    let s = Space::new(Arc::new(AllowAllAuthorization)).await;
    let id = s.add("task", json!({"state":"ready"}), 1).await[0];
    let target = json!({"node_id":id});
    let alice = actor("alice");
    let mut bob = actor("bob");
    assert_eq!(s.actions(&alice, id).await, ["lease.claim"]);
    let first = s
        .call(
            &alice,
            "lease.claim",
            json!({"node_id":id,"agent_label":"A","branch":"topic","worktree":"scratch"}),
        )
        .await
        .unwrap();
    assert_eq!(
        s.actions(&alice, id).await,
        ["lease.heartbeat", "lease.release"]
    );
    assert!(s.actions(&bob, id).await.is_empty());
    assert_eq!(
        s.call(&bob, "lease.claim", target.clone())
            .await
            .unwrap_err()
            .code,
        ErrorCode::AlreadyExists
    );
    for cmd in ["lease.heartbeat", "lease.release"] {
        assert_eq!(
            s.call(&bob, cmd, target.clone()).await.unwrap_err().code,
            ErrorCode::Forbidden
        );
    }
    bob.claims.insert("admin".into(), json!("true"));
    assert_eq!(
        s.call(&bob, "lease.release", json!({"node_id":id,"force":true}))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    s.clock.advance_ms(9);
    s.call(&alice, "lease.heartbeat", json!({"node_id":id,"ttl_ms":20}))
        .await
        .unwrap();
    let held = lease_for_commit(s.snapshot().await.as_ref(), &first, s.clock.now_ms())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((held.acquired_at_ms, held.expires_at_ms), (1000, 1029));
    assert_eq!(
        (
            held.agent_label.as_deref(),
            held.branch.as_deref(),
            held.worktree.as_deref()
        ),
        (Some("A"), Some("topic"), Some("scratch"))
    );
    s.clock.advance_ms(20);
    assert!(
        get_lease(s.snapshot().await.as_ref(), id, s.clock.now_ms())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(s.actions(&bob, id).await, ["lease.claim"]);
    assert_eq!(
        s.call(&alice, "lease.heartbeat", target.clone())
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    s.call(&bob, "lease.claim_next", json!({})).await.unwrap();
    s.call(&bob, "lease.release", target.clone()).await.unwrap();
    s.call(&alice, "lease.claim", target.clone()).await.unwrap();
    bob.claims.insert("admin".into(), json!(true));
    assert_eq!(
        s.call(&bob, "lease.release", target)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    s.call(&bob, "lease.release", json!({"node_id":id,"force":true}))
        .await
        .unwrap();
    assert!(
        list_active_leases(s.snapshot().await.as_ref(), s.clock.now_ms())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn filters_traits_ttl_and_pagination() {
    let s = Space::new(Arc::new(AllowAllAuthorization)).await;
    let who = actor("worker");
    let scope = NodeId::new();
    let plain = s.add("plain", json!({}), 1).await[0];
    assert_eq!(
        s.call(&who, "lease.claim", json!({"node_id":plain}))
            .await
            .unwrap_err()
            .code,
        ErrorCode::OntologyViolation
    );
    assert!(s.actions(&who, plain).await.is_empty());
    let closed = s
        .add("task", json!({"state":"done","scope_id":scope}), 75)
        .await;
    assert_eq!(
        s.call(&who, "lease.claim", json!({"node_id":closed[0]}))
            .await
            .unwrap_err()
            .code,
        ErrorCode::PreconditionFailed
    );
    s.add("task", json!({"state":"ready","scope_id":NodeId::new()}), 1)
        .await;
    let job = s
        .add("job", json!({"state":"ready","scope_id":scope}), 1)
        .await[0];
    let wanted = s
        .add("task", json!({"state":"ready","scope_id":scope}), 1)
        .await[0];
    let p = json!({"scope_id":scope,"node_type":"task","state":"ready"});
    let c = s.call(&who, "lease.claim_next", p.clone()).await.unwrap();
    assert_eq!(
        lease_for_commit(s.snapshot().await.as_ref(), &c, s.clock.now_ms())
            .await
            .unwrap()
            .unwrap()
            .node_id,
        wanted
    );
    assert_eq!(
        s.call(&who, "lease.claim_next", p).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    assert_eq!(
        s.call(
            &who,
            "lease.heartbeat",
            json!({"node_id":wanted,"ttl_ms":101})
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::InvalidRequest
    );
    assert_eq!(
        s.call(&who, "lease.claim", json!({"node_id":job,"ttl_ms":0}))
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidRequest
    );
    s.call(&who, "lease.claim", json!({"node_id":job}))
        .await
        .unwrap();
    assert_eq!(
        get_lease(s.snapshot().await.as_ref(), job, 1000)
            .await
            .unwrap()
            .unwrap()
            .expires_at_ms,
        301_000
    );
}

#[tokio::test]
async fn dry_run_is_private_and_retry_replays_the_same_claim() {
    let s = Space::new(Arc::new(AllowAllAuthorization)).await;
    s.add("job", json!({}), 2).await;
    let who = actor("worker");
    let key = Some(IdempotencyKey::parse("same-request").unwrap());
    let cmd = Space::command("lease.claim_next", json!({"ttl_ms":10}));
    s.kernel
        .invoke_plugin_command(&who, &s.space, cmd.clone(), None, true)
        .await
        .unwrap();
    assert!(
        list_active_leases(s.snapshot().await.as_ref(), 1000)
            .await
            .unwrap()
            .is_empty()
    );
    let first = s
        .kernel
        .invoke_plugin_command(&who, &s.space, cmd.clone(), key.clone(), false)
        .await
        .unwrap();
    let replay = s
        .kernel
        .invoke_plugin_command(&who, &s.space, cmd, key.clone(), false)
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(first.revision, replay.revision);
    let changed = Space::command("lease.claim_next", json!({"ttl_ms":20}));
    assert_eq!(
        s.kernel
            .invoke_plugin_command(&who, &s.space, changed, key, false)
            .await
            .unwrap_err()
            .code,
        ErrorCode::IdempotencyKeyReused
    );
    assert_eq!(
        list_active_leases(s.snapshot().await.as_ref(), 1000)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn claims_respect_credential_targets_and_deleted_nodes_release_their_state() {
    let s = Space::new(Arc::new(AllowAllAuthorization)).await;
    let ids = s.add("job", json!({}), 2).await;
    let mut who = actor("worker");
    who.caveats.allowed_targets = Some(vec![ids[1]]);
    assert_eq!(
        s.call(&who, "lease.claim", json!({"node_id":ids[0]}))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    let commit = s.call(&who, "lease.claim_next", json!({})).await.unwrap();
    let lease = lease_for_commit(s.snapshot().await.as_ref(), &commit, 1000)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lease.node_id, ids[1]);
    s.kernel
        .apply_tx(
            &who,
            &s.space,
            ChangeSet {
                ops: vec![Op::DeleteNode {
                    target: plug_model::NodeRef::Id(ids[1]),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    assert!(
        list_active_leases(s.snapshot().await.as_ref(), 1000)
            .await
            .unwrap()
            .is_empty()
    );
}

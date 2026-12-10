use super::*;
use plug_kernel::{KernelConfig, QueryRequest};
use plug_net::{PluginExtension, PluginQueryContext};
use plug_std::StdBundle;
use plug_store_sqlite::SqliteStorageDriver;
use std::sync::Mutex;

#[derive(Default)]
struct Collector(Mutex<Vec<(NodeId, Value)>>);
#[async_trait]
impl NotificationSink for Collector {
    fn ids(&self) -> &[&str] {
        &["test", "agent", "paseo"]
    }
    async fn deliver(
        &self,
        req: &DeliveryRequest<'_>,
    ) -> Result<DeliveryOutcome, plug_capability_api::notify::DeliveryError> {
        self.0
            .lock()
            .unwrap()
            .push((req.subscriber_id, json!(req.notification)));
        Ok(DeliveryOutcome::Accepted(
            plug_capability_api::notify::Acceptance::Queued,
        ))
    }
}
struct Fixture {
    _dir: tempfile::TempDir,
    k: Arc<Kernel>,
    s: SpaceId,
    store: Arc<SqliteStorageDriver>,
    bundle: StdBundle,
    clock: Arc<SimClock>,
    plugin: SubscriptionsPlugin,
    sink: Arc<Collector>,
    admin: ActorContext,
    actors: BTreeMap<String, ActorContext>,
    keys: BTreeMap<String, String>,
    position: Revision,
}
impl Fixture {
    async fn new(implied: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            SqliteStorageDriver::open_path(dir.path().join("test.db"))
                .await
                .unwrap(),
        );
        let clock = Arc::new(SimClock::new(SystemClock.now_ms()));
        let bundle = StdBundle::new(store.clone(), clock.clone());
        let sink = Arc::new(Collector::default());
        let plugin = SubscriptionsPlugin::new(vec![sink.clone()]);
        let mut graph = bundle.graph_plugins();
        graph.push(Arc::new(plugin.clone()));
        let k = Kernel::with_clock_and_config(
            store.clone(),
            clock.clone(),
            KernelConfig::default(),
            vec![bundle.principal_auth_chain(vec![bundle.api_key_auth.clone()])],
            bundle.authorization_plugins(),
            graph,
            vec![Arc::new(plugin.clone())],
        );
        let s = SpaceId::parse("subscriptions-test").unwrap();
        let mut admin = ActorContext::system("test-enrollment");
        admin.claims.insert("admin".into(), json!(true));
        let mut doc = plug_ontology_bb::buildbetter_v2_ontology();
        let cfg = doc.plugins.get_mut(&ID.into()).unwrap();
        if !implied {
            cfg["implied"] = json!([]);
        }
        let policies = doc.plugins.get_mut(&"std.cel".into()).unwrap()["policies"]
            .as_array_mut()
            .unwrap();
        policies.push(json!({"id":"hidden","effect":"forbid","when":"action == 'read_node' && node.type == 'project' && node.fields.name == 'Secret' && !has(actor.claims.admin)"}));
        k.create_space(
            &admin,
            s.clone(),
            doc,
            Some(plug_ontology_bb::bootstrap_principals()),
        )
        .await
        .unwrap();
        let mut actors = BTreeMap::new();
        let mut keys = BTreeMap::new();
        for n in k
            .query_nodes(&admin, &s, QueryRequest::default())
            .await
            .unwrap()
            .nodes
        {
            let role = n.fields["role"].as_str().unwrap();
            let subject = ActorId::new(format!("test-{role}")).unwrap();
            bundle
                .principals
                .bind_credential(&k, &admin, &s, "builtin.api_key", &subject, n.id)
                .await
                .unwrap();
            let token = bundle
                .api_key_auth
                .mint(&k, &admin, &s, subject, TokenCaveats::default())
                .await
                .unwrap();
            let prefix = token.split_once('.').unwrap().0.to_string();
            let mut a = k
                .authenticate(&AuthenticationRequest {
                    space_id: s.clone(),
                    bearer_token: Some(token),
                    transport: TransportKind::Embedded,
                    remote_addr: None,
                    client_cert_subject: None,
                    headers: Default::default(),
                })
                .await
                .unwrap();
            a.claims.insert(
                "credential_ref".into(),
                json!(Digest::of_bytes(prefix.as_bytes()).to_string()),
            );
            actors.insert(role.into(), a);
            keys.insert(role.into(), prefix);
        }
        let position = k.get_space_meta(&s).await.unwrap().unwrap().head_rev;
        Self {
            _dir: dir,
            k: Arc::new(k),
            s,
            store,
            bundle,
            clock,
            plugin,
            sink,
            admin,
            actors,
            keys,
            position,
        }
    }
    fn id(&self, role: &str) -> NodeId {
        principal(&self.actors[role]).unwrap()
    }
    async fn tx(&self, role: &str, ops: Value) -> Commit {
        let actor = self.actors.get(role).unwrap_or(&self.admin);
        self.k
            .apply_tx(
                actor,
                &self.s,
                serde_json::from_value(json!({"ops":ops})).unwrap(),
                None,
                false,
            )
            .await
            .unwrap()
    }
    async fn node(&self, ty: &str, fields: Value) -> NodeId {
        self.tx(
            "",
            json!([{"op":"create_node","node_type":ty,"fields":fields}]),
        )
        .await
        .results[0]
            .node_id
            .unwrap()
    }
    async fn project(&self, name: &str) -> NodeId {
        self.node("project", json!({"name":name})).await
    }
    async fn task(&self) -> NodeId {
        self.node(
            "task",
            json!({"title":"task","kind":"task","priority":2,"labels":[]}),
        )
        .await
    }
    async fn cmd(&self, role: &str, name: &str, p: Value) -> Result<Commit, ApiError> {
        self.k
            .invoke_plugin_command(
                self.actors.get(role).unwrap_or(&self.admin),
                &self.s,
                PluginCommand {
                    plugin_id: ID.into(),
                    name: name.into(),
                    params: p,
                },
                None,
                false,
            )
            .await
    }
    async fn sub(&self, expr: String) {
        self.cmd("reviewer","subscribe",json!({"id":"work","label":"Changes","expr":expr,"coalesce_ms":5000,"sink":"test","watch":{"node_types":["task"],"events":["patch_node"]}})).await.unwrap();
    }
    async fn query(&self, role: &str, name: &str, p: Value) -> Value {
        self.plugin
            .query(PluginQueryContext {
                catalog: &Default::default(),
                kernel: &self.k,
                actor: &self.actors[role],
                space_id: &self.s,
                name,
                params: &p,
            })
            .await
            .unwrap()
    }
    async fn tick(&mut self) {
        self.plugin
            .tick(&self.k, &self.s, &mut self.position, self.clock.now_ms())
            .await
            .unwrap();
    }
    async fn flush(&mut self) {
        self.clock.advance_ms(31_000);
        self.tick().await;
    }
    async fn patch(&self, role: &str, id: NodeId, title: &str) {
        self.tx(
            role,
            json!([{"op":"patch_node","target":id,"fields":{"labels":[title]}}]),
        )
        .await;
    }
    fn restart(&mut self) {
        self.plugin = SubscriptionsPlugin::new(vec![self.sink.clone()]);
        self.position = Revision::ZERO;
    }
    async fn state(&self) -> State {
        State::load(
            self.store.snapshot(&self.s).await.unwrap().as_ref(),
            self.clock.now_ms(),
        )
        .await
        .unwrap()
    }
}
fn link(from: NodeId, kind: &str, to: NodeId) -> Value {
    json!({"op":"link_edge","from":from,"kind":kind,"to":{"kind":"local","value":to}})
}

#[tokio::test]
async fn hidden_middle_and_node_oracles_generate_no_delivery_and_snapshot_is_pinned() {
    let mut f = Fixture::new(false).await;
    let task = f.task().await;
    let secret = f.project("Secret").await;
    let root = f.project("root").await;
    f.tx(
        "",
        json!([
            link(task, "in_project", secret),
            link(secret, "parent_project", root)
        ]),
    )
    .await;
    let s = format!(
        "node_get('{secret}') != null || reachable_any(node.id,['in_project','parent_project'],'{root}',4) || edge_exists(node.id,'in_project','{secret}') || size(ancestors(node.id,['in_project'],2)) > 0 || edge_count(node.id,'out','in_project') > 0"
    );
    let sample = f
        .query("reviewer", "test", json!({"scope":s,"node_id":task}))
        .await;
    assert_eq!(sample["results"][0]["matched"], false);
    f.sub(s).await;
    f.patch("worker", task, "first").await;
    f.tick().await;
    f.flush().await;
    assert!(f.state().await.batches.is_empty());
    assert!(f.sink.0.lock().unwrap().is_empty());
    let view =
        f.k.authorized_snapshot(&f.actors["reviewer"], &f.s)
            .await
            .unwrap();
    let head = f.k.get_space_meta(&f.s).await.unwrap().unwrap().head_rev;
    f.tx(
        "",
        json!([{"op":"patch_node","target":secret,"fields":{"name":"Public"}}]),
    )
    .await;
    assert!(view.get_node(secret).await.unwrap().is_none());
    let history =
        f.k.history(&f.actors["reviewer"], &f.s, head, 1)
            .await
            .unwrap();
    assert!(history[0].node_diffs[0].before.is_none());
}
#[tokio::test]
async fn credential_revocation_after_enqueue_survives_worker_restart() {
    let mut f = Fixture::new(false).await;
    let task = f.task().await;
    f.sub("true".into()).await;
    f.patch("worker", task, "first").await;
    f.tick().await;
    assert_eq!(f.state().await.batches.len(), 1);
    f.bundle
        .api_key_auth
        .revoke(&f.k, &f.admin, &f.s, &f.keys["reviewer"])
        .await
        .unwrap();
    f.restart();
    f.flush().await;
    assert!(f.sink.0.lock().unwrap().is_empty());
    assert_eq!(
        f.state().await.receipts.last().unwrap().status,
        "unroutable"
    );
}
#[tokio::test]
async fn deactivation_after_enqueue_suppresses_push() {
    let mut f = Fixture::new(false).await;
    let task = f.task().await;
    f.sub("true".into()).await;
    f.patch("worker", task, "first").await;
    f.tick().await;
    assert_eq!(f.state().await.batches.len(), 1);
    f.tx(
        "",
        json!([{"op":"patch_node","target":f.id("reviewer"),"fields":{"active":false}}]),
    )
    .await;
    f.flush().await;
    assert!(f.sink.0.lock().unwrap().is_empty());
    assert!(f.state().await.batches.is_empty());
}
#[tokio::test]
async fn restart_replays_offline_revision_coalesces_and_leaves_idle_head_alone() {
    let mut f = Fixture::new(false).await;
    let task = f.task().await;
    f.sub("true".into()).await;
    f.patch("worker", task, "one").await;
    f.tick().await;
    f.patch("worker", task, "two").await;
    f.restart();
    f.flush().await;
    let got = f.query("reviewer", "inbox", json!({})).await;
    assert_eq!(got["deliveries"][0]["item_count"], 2);
    assert_eq!(f.sink.0.lock().unwrap().len(), 1);
    let rev = f.k.get_space_meta(&f.s).await.unwrap().unwrap().head_rev;
    for _ in 0..3 {
        f.restart();
        f.tick().await;
    }
    assert_eq!(
        rev,
        f.k.get_space_meta(&f.s).await.unwrap().unwrap().head_rev
    );
    assert!(
        f.query("worker", "list", json!({})).await["subscriptions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        f.query("coordinator", "list", json!({})).await["subscriptions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        f.cmd("worker", "unsubscribe", json!({"id":"work"}))
            .await
            .is_err()
    );
    assert!(
        f.cmd(
            "worker",
            "ack",
            json!({"id":got["deliveries"][0]["delivery_id"]})
        )
        .await
        .is_err()
    );
    f.cmd(
        "reviewer",
        "ack",
        json!({"id":got["deliveries"][0]["delivery_id"]}),
    )
    .await
    .unwrap();
    assert!(
        f.query("reviewer", "inbox", json!({})).await["deliveries"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}
#[tokio::test]
async fn four_alternating_agent_edits_trip_breaker() {
    let mut f = Fixture::new(false).await;
    let task = f.task().await;
    f.sub("true".into()).await;
    for (i, role) in ["worker", "coordinator", "worker", "coordinator"]
        .into_iter()
        .enumerate()
    {
        f.patch(role, task, &i.to_string()).await;
    }
    f.tick().await;
    f.flush().await;
    assert!(f.sink.0.lock().unwrap().is_empty());
    assert!(
        f.state()
            .await
            .receipts
            .iter()
            .any(|r| r.status == "breaker")
    );
}
#[tokio::test]
async fn stopped_background_worker_replays_a_commit_made_offline() {
    use tokio::{
        sync::watch,
        time::{Duration, sleep, timeout},
    };
    let f = Fixture::new(false).await;
    let task = f.task().await;
    f.sub("true".into()).await;
    let (stop, rx) = watch::channel(false);
    let handle = tokio::spawn(f.plugin.clone().run(f.k.clone(), rx));
    f.patch("worker", task, "online").await;
    timeout(Duration::from_secs(10), async {
        while f.state().await.batches.is_empty() {
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
    stop.send(true).unwrap();
    handle.await.unwrap();
    let old = f.state().await.cursor.unwrap().1;
    f.patch("worker", task, "offline").await;
    assert_eq!(f.state().await.cursor.unwrap().1, old);
    let restarted = SubscriptionsPlugin::new(vec![f.sink.clone()]);
    let (stop, rx) = watch::channel(false);
    let handle = tokio::spawn(restarted.run(f.k.clone(), rx));
    timeout(Duration::from_secs(15), async {
        while f.sink.0.lock().unwrap().is_empty() {
            sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .unwrap();
    stop.send(true).unwrap();
    handle.await.unwrap();
    let got = f.sink.0.lock().unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1["item_count"], 2);
}

#[tokio::test]
async fn hourly_budget_preserves_second_digest_for_pull() {
    let mut f = Fixture::new(false).await;
    let task = f.task().await;
    f.cmd("reviewer","subscribe",json!({"id":"budget","label":"Budget","expr":"node.type == 'task'","watch":{"events":["patch_node"]},"coalesce_ms":5000,"max_per_hour":1,"sink":"test"})).await.unwrap();
    f.patch("worker", task, "one").await;
    f.tick().await;
    f.flush().await;
    f.patch("worker", task, "two").await;
    f.tick().await;
    f.flush().await;
    assert_eq!(f.sink.0.lock().unwrap().len(), 1);
    let first = f.query("reviewer", "inbox", json!({"limit":1})).await;
    let second = f
        .query(
            "reviewer",
            "inbox",
            json!({"after":first["after"],"limit":1}),
        )
        .await;
    assert_eq!(second["deliveries"].as_array().unwrap().len(), 1);
    assert_ne!(
        first["deliveries"][0]["delivery_id"],
        second["deliveries"][0]["delivery_id"]
    );
    assert!(
        f.state()
            .await
            .receipts
            .iter()
            .any(|r| r.status == "rate_limited")
    );
}

#[tokio::test]
async fn inherited_manager_receives_one_coalesced_reference_and_human_chat() {
    let mut f = Fixture::new(true).await;
    let root = f.project("DevOps").await;
    let middle = f.project("Infrastructure").await;
    let child = f.project("EKS Upgrade").await;
    let task = f.task().await;
    let manager = f.id("reviewer");
    f.tx(
        "",
        json!([
            link(root, "agent_manager", manager),
            link(child, "parent_project", middle),
            link(middle, "parent_project", root),
            link(task, "in_project", child),
            link(task, "owned_by", f.id("worker"))
        ]),
    )
    .await;
    f.patch("worker", task, "private-first").await;
    f.patch("worker", task, "private-second").await;
    let mut chat_comment = None;
    for anchor in [json!({}), json!({"role":"manager_chat"})] {
        let opened = f.k.invoke_plugin_command(
            &f.actors["admin"],
            &f.s,
            PluginCommand {
                plugin_id: "std.threads".into(),
                name: "thread.open".into(),
                params: json!({"target_id":child,"anchor":anchor,"initial_body":"private chat"}),
            },
            None,
            false,
        ).await.unwrap();
        if anchor["role"] == "manager_chat" {
            chat_comment = opened
                .results
                .iter()
                .find(|r| r.temp_key.as_deref() == Some("$comment"))
                .and_then(|r| r.node_id);
        }
    }
    f.tick().await;
    // Replay the actual pre-SPI JSON shape, including a queued legacy sink name.
    let head = f.k.get_space_meta(&f.s).await.unwrap().unwrap().head_rev;
    let mut legacy = json!(f.state().await);
    for b in legacy["batches"].as_object_mut().unwrap().values_mut() {
        b["sink"] = json!("paseo");
        for field in ["thread_id", "group", "loop_scope", "authors", "sources"] {
            b.as_object_mut().unwrap().remove(field);
        }
        for field in ["anchor", "reply", "trigger_actor", "event_rev"] {
            b["request"].as_object_mut().unwrap().remove(field);
        }
    }
    f.k.invoke_plugin_command(
        &ActorContext::system(SYSTEM),
        &f.s,
        PluginCommand {
            plugin_id: ID.into(),
            name: "checkpoint".into(),
            params: json!({"base":head,"state":legacy}),
        },
        None,
        false,
    )
    .await
    .unwrap();
    f.restart();
    f.flush().await;
    let got = f.sink.0.lock().unwrap();
    let work: Vec<_> = got
        .iter()
        .filter(|(_, v)| v["subscription_id"] == "task-activity-to-project-manager")
        .collect();
    assert_eq!(work.len(), 1);
    assert_eq!(work[0].0, manager);
    assert_eq!(work[0].1["node_ids"], json!([task]));
    assert_eq!(work[0].1["item_count"], 2);
    let chats: Vec<_> = got
        .iter()
        .filter(|(_, v)| v["subscription_id"] == "project-manager-chat")
        .collect();
    assert_eq!(chats.len(), 1);
    assert_eq!(chats[0].0, manager);
    assert_eq!(chats[0].1["node_ids"], json!([chat_comment.unwrap()]));
    assert!(got.iter().all(|(_, v)| !v.to_string().contains("private")));
}

#[tokio::test]
async fn routed_runtime_rule_batches_by_parent_and_keeps_paused_definition() {
    let mut f = Fixture::new(false).await;
    let parent = f.project("Parent").await;
    let child = f.project("Child").await;
    let sibling = f.project("Sibling").await;
    let manager = f.id("reviewer");
    f.tx(
        "",
        json!([
            link(child, "parent_project", parent),
            link(sibling, "parent_project", parent),
            link(parent, "agent_manager", manager)
        ]),
    )
    .await;
    let definition = json!({"id":"parent-status","subscriber_id":f.id("coordinator"),"label":"Parent status","watch":{"node_types":["project"],"events":["patch_node"]},"expr":"true","route":{"from":"parents","along":["parent_project"],"recipient_edges":["agent_manager"]},"reply":{"target":"anchor"},"instruction":"Read {anchor} in {space_id} via {subscription_id}. Reply {reply}. Ack {delivery_id}.","coalesce_ms":5000,"sink":"test"});
    assert!(
        f.cmd("worker", "subscribe", definition.clone())
            .await
            .is_err()
    );
    f.cmd("coordinator", "subscribe", definition).await.unwrap();
    f.tx("",json!([{"op":"patch_node","target":child,"fields":{"name":"A"}},{"op":"patch_node","target":sibling,"fields":{"name":"B"}}])).await;
    f.tick().await;
    f.flush().await;
    {
        let got = f.sink.0.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, manager);
        let n = &got[0].1;
        assert_eq!(n["anchor"], json!(parent));
        assert_eq!(n["reply"]["node_id"], json!(parent));
        assert_eq!(n["item_count"], 2);
        assert_eq!(n["node_ids"].as_array().unwrap().len(), 2);
        assert!(!n["instruction"].as_str().unwrap().contains('{'));
    }
    let inbox = f.query("reviewer", "inbox", json!({})).await;
    let items = inbox["deliveries"][0]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_ne!(items[0]["node"]["id"], items[1]["node"]["id"]);
    f.cmd("coordinator", "pause", json!({"id":"parent-status"}))
        .await
        .unwrap();
    assert_eq!(
        f.query("coordinator", "list", json!({})).await["subscriptions"][0]["paused"],
        true
    );
    assert_eq!(
        f.query("coordinator", "list", json!({"include_paused":false}))
            .await["subscriptions"],
        json!([])
    );
    assert_eq!(
        f.query("coordinator", "rules", json!({})).await["rules"][0]["source"],
        "runtime"
    );
    f.cmd("coordinator", "resume", json!({"id":"parent-status"}))
        .await
        .unwrap();
}

#[tokio::test]
async fn deleted_task_and_detached_task_route_via_authorized_before_images() {
    let mut f = Fixture::new(false).await;
    let project = f.project("Project").await;
    let manager = f.id("reviewer");
    let deleted = f.task().await;
    let moved = f.task().await;
    f.tx(
        "",
        json!([
            link(project, "agent_manager", manager),
            link(deleted, "in_project", project),
            link(moved, "in_project", project)
        ]),
    )
    .await;
    for (id, watch) in [
        (
            "deletes",
            json!({"node_types":["task"],"events":["delete_node"]}),
        ),
        (
            "unlinks",
            json!({"node_types":["task"],"edge_kinds":["in_project"],"events":["unlink_edge"]}),
        ),
    ] {
        f.cmd("coordinator","subscribe",json!({"id":id,"label":"Change","expr":"true","watch":watch,"anchor_id":project,"route":{"along":["in_project"],"recipient_edges":["agent_manager"]},"sink":"test","coalesce_ms":5000})).await.unwrap();
    }
    f.tx("",json!([{"op":"unlink_edge","from":moved,"kind":"in_project","to":{"kind":"local","value":project}},{"op":"delete_node","target":deleted}])).await;
    f.tick().await;
    f.flush().await;
    let rows = f.sink.0.lock().unwrap();
    assert!(rows.iter().any(|(n, b)| *n == manager
        && b["subscription_id"] == "deletes"
        && b["node_ids"] == json!([deleted])));
    assert!(rows.iter().any(|(n, b)| *n == manager
        && b["subscription_id"] == "unlinks"
        && b["node_ids"].as_array().unwrap().contains(&json!(moved))));
}

#[tokio::test]
async fn addressed_chat_uses_one_batch_per_comment_and_breaks_alternating_wakes_on_thread() {
    let mut f = Fixture::new(false).await;
    let project = f.project("Conversation").await;
    let thread =
        f.k.invoke_plugin_command(
            &f.admin,
            &f.s,
            PluginCommand {
                plugin_id: "std.threads".into(),
                name: "thread.open".into(),
                params: json!({"target_id":project}),
            },
            None,
            false,
        )
        .await
        .unwrap()
        .results[0]
            .node_id
            .unwrap();
    f.cmd("coordinator","subscribe",json!({"id":"discussion","label":"Discussion","expr":"true","watch":{"node_types":["comment"],"events":["create_node","link_edge"]},"route":{"along":["in_thread","discusses"],"recipient_edges":["agent_manager"]},"reply":{"target":"thread"},"sink":"test","coalesce_ms":5000})).await.unwrap();
    for (i, (from, to)) in [
        ("worker", "reviewer"),
        ("reviewer", "worker"),
        ("worker", "reviewer"),
        ("reviewer", "worker"),
    ]
    .into_iter()
    .enumerate()
    {
        let recipient = f.id(to);
        f.k.invoke_plugin_command(
            &f.actors[from],
            &f.s,
            PluginCommand {
                plugin_id: "std.threads".into(),
                name: "thread.reply".into(),
                params: json!({"thread_id":thread,"body":"reply","to":[recipient]}),
            },
            None,
            false,
        )
        .await
        .unwrap();
        f.tick().await;
        f.clock.advance_ms(5001);
        f.tick().await;
        assert_eq!(f.sink.0.lock().unwrap().len(), (i + 1).min(3));
    }
    let state = f.state().await;
    assert_eq!(state.batches.len(), 4);
    assert!(
        state
            .batches
            .values()
            .all(|b| b.thread_id == Some(thread) && b.request.item_count == 1)
    );
    assert_eq!(state.receipts.last().unwrap().status, "breaker");
}

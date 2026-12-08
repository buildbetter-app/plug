use std::sync::Arc;

use async_trait::async_trait;
use plug_kernel::{
    AllowAllAuthorization, InMemoryStorageDriver, Kernel, KernelConfig, QueryRequest,
};
use plug_model::{
    ApiError, ChangeSet, Commit, Endpoint, EndpointInput, ErrorCode, IdempotencyKey, Node, NodeId,
    NodeRef, Op, Revision, SpaceId, TupleValue, encode_tuple,
};
use plug_plugin_api::{
    ActorContext, AuthorizationAction, AuthorizationDecision, AuthorizationPlugin,
    AuthorizationRequest, PluginCommand, SimClock,
};
use plug_std_threads::{ThreadsPlugin, default_ontology_fragment};
use serde_json::{Value, json};
use tokio::sync::Notify;

struct Space {
    kernel: Kernel,
    id: SpaceId,
    actor: ActorContext,
    clock: Arc<SimClock>,
    target: NodeId,
}

impl Space {
    async fn new() -> Self {
        Self::with_auth(Arc::new(AllowAllAuthorization)).await
    }

    async fn with_auth(auth: Arc<dyn AuthorizationPlugin>) -> Self {
        let clock = Arc::new(SimClock::new(1000));
        let kernel = Kernel::with_clock_and_config(
            Arc::new(InMemoryStorageDriver::new()),
            clock.clone(),
            KernelConfig::default(),
            vec![],
            vec![auth],
            vec![Arc::new(ThreadsPlugin)],
            vec![],
        );
        let id = SpaceId::parse("discussion").unwrap();
        let actor = ActorContext::anonymous();
        let mut doc = default_ontology_fragment();
        doc.node_types.insert(
            "task".into(),
            serde_json::from_value(json!({
                "display_name":"Task", "compose":[{"trait":"std.commentable"}]
            }))
            .unwrap(),
        );
        kernel
            .create_space(&actor, id.clone(), doc, None)
            .await
            .unwrap();
        let target = kernel
            .apply_tx(
                &actor,
                &id,
                ChangeSet {
                    ops: vec![Op::CreateNode {
                        temp_key: None,
                        node_type: "task".into(),
                        fields: Default::default(),
                    }],
                    expect: vec![],
                },
                None,
                false,
            )
            .await
            .unwrap()
            .results[0]
            .node_id
            .unwrap();
        Self {
            kernel,
            id,
            actor,
            clock,
            target,
        }
    }

    async fn call(&self, name: &str, params: Value) -> Result<Commit, ApiError> {
        self.kernel
            .invoke_plugin_command(&self.actor, &self.id, command(name, params), None, false)
            .await
    }

    async fn open(&self) -> NodeId {
        self.call("thread.open", json!({ "target_id":self.target }))
            .await
            .unwrap()
            .results[0]
            .node_id
            .unwrap()
    }

    async fn write(&self, op: Op) -> Result<Commit, ApiError> {
        self.kernel
            .apply_tx(
                &self.actor,
                &self.id,
                ChangeSet {
                    ops: vec![op],
                    expect: vec![],
                },
                None,
                false,
            )
            .await
    }

    async fn rev(&self) -> Revision {
        self.kernel
            .get_space_meta(&self.id)
            .await
            .unwrap()
            .unwrap()
            .head_rev
    }

    async fn has_edge(&self, from: NodeId, kind: &str, to: NodeId) -> bool {
        self.kernel
            .storage()
            .snapshot(&self.id)
            .await
            .unwrap()
            .has_edge(from, &kind.into(), &Endpoint::Local(to))
            .await
            .unwrap()
    }

    async fn actions(&self, thread: NodeId) -> Vec<String> {
        let actions = self
            .kernel
            .available_actions(&self.actor, &self.id, thread)
            .await
            .unwrap();
        let mut available = vec![];
        for a in actions {
            assert_eq!(a.plugin_id.as_str(), "std.threads");
            assert_eq!(a.unmet_reasons.is_empty(), a.available);
            if a.available {
                available.push(a.action.to_string());
            }
        }
        available
    }
}

fn command(name: &str, params: Value) -> PluginCommand {
    PluginCommand {
        plugin_id: "std.threads".into(),
        name: name.into(),
        params,
    }
}

fn created<'a>(commit: &'a Commit, key: &str) -> &'a Node {
    commit
        .results
        .iter()
        .find(|r| r.temp_key.as_deref() == Some(key))
        .unwrap()
        .node
        .as_ref()
        .unwrap()
}

#[tokio::test]
async fn open_and_nested_replies_page_chronologically_within_one_thread() {
    let s = Space::new().await;
    let opened = s.call("thread.open", json!({ "target_id":s.target, "title":"Review", "anchor":{"line":5}, "initial_body":"First" })).await.unwrap();
    let thread = created(&opened, "$thread");
    let first = created(&opened, "$comment");
    assert_eq!(thread.rev, first.rev);
    assert_eq!(thread.fields["status"], "open");
    assert_eq!(thread.fields["title"], "Review");
    assert_eq!(thread.fields["anchor"], json!({"line":5}));
    assert_eq!(first.fields["thread_id"], json!(thread.id));
    assert!(s.has_edge(thread.id, "discusses", s.target).await);
    assert!(s.has_edge(first.id, "in_thread", thread.id).await);

    s.clock.advance_ms(10);
    s.call(
        "thread.open",
        json!({ "target_id":s.target, "initial_body":"Other thread" }),
    )
    .await
    .unwrap();
    let second = s
        .call(
            "thread.reply",
            json!({ "thread_id":thread.id, "body":"Second", "reply_to_comment_id":first.id }),
        )
        .await
        .unwrap();
    let second = created(&second, "$comment").id;
    s.clock.advance_ms(10);
    let third = s
        .call(
            "thread.reply",
            json!({ "thread_id":thread.id, "body":"Third", "reply_to_comment_id":second }),
        )
        .await
        .unwrap();
    let third = created(&third, "$comment").id;
    for (child, parent) in [(second, first.id), (third, second)] {
        assert!(s.has_edge(child, "replies_to", parent).await);
        assert!(s.has_edge(child, "in_thread", thread.id).await);
    }

    let req = QueryRequest {
        node_type: Some("comment".into()),
        index_name: Some("by_thread_time".into()),
        index_prefix: encode_tuple(&[TupleValue::Str(&thread.id.to_string())]).unwrap(),
        limit: 2,
        ..Default::default()
    };
    let page = s
        .kernel
        .query_nodes(&s.actor, &s.id, req.clone())
        .await
        .unwrap();
    assert_eq!(
        page.nodes
            .iter()
            .map(|n| (n.id, n.created_at_ms))
            .collect::<Vec<_>>(),
        [(first.id, 1000), (second, 1010)]
    );
    let next = s
        .kernel
        .query_nodes(
            &s.actor,
            &s.id,
            QueryRequest {
                cursor: Some(page.next_cursor.unwrap()),
                ..req
            },
        )
        .await
        .unwrap();
    assert_eq!(
        next.nodes
            .iter()
            .map(|n| (n.id, n.created_at_ms))
            .collect::<Vec<_>>(),
        [(third, 1020)]
    );
    assert!(next.next_cursor.is_none());
}

#[tokio::test]
async fn invalid_target_body_or_parent_leaves_no_partial_commits() {
    let s = Space::new().await;
    let first = s
        .call(
            "thread.open",
            json!({ "target_id":s.target, "initial_body":"parent" }),
        )
        .await
        .unwrap();
    let parent = created(&first, "$comment").id;
    let origin = created(&first, "$thread").id;
    let other = s.open().await;
    let rev = s.rev().await;
    for (name, params, code) in [
        (
            "thread.open",
            json!({"target_id":parent,"initial_body":"bad target"}),
            ErrorCode::EdgeConstraintViolation,
        ),
        (
            "thread.open",
            json!({"target_id":s.target,"initial_body":""}),
            ErrorCode::InvalidRequest,
        ),
        (
            "thread.reply",
            json!({"thread_id":other,"body":""}),
            ErrorCode::InvalidRequest,
        ),
        (
            "thread.reply",
            json!({"thread_id":other,"body":"cross-thread","reply_to_comment_id":parent}),
            ErrorCode::PreconditionFailed,
        ),
        (
            "thread.reply",
            json!({"thread_id":other,"body":"wrong type","reply_to_comment_id":other}),
            ErrorCode::NotFound,
        ),
        (
            "thread.reply",
            json!({"thread_id":NodeId::new(),"body":"missing thread"}),
            ErrorCode::NotFound,
        ),
        (
            "thread.reply",
            json!({"thread_id":s.target,"body":"wrong type"}),
            ErrorCode::NotFound,
        ),
    ] {
        assert_eq!(s.call(name, params).await.unwrap_err().code, code);
    }
    assert_eq!(s.rev().await, rev);

    // A matching denormalized field alone is insufficient evidence of membership.
    s.write(Op::UnlinkEdge {
        from: NodeRef::Id(parent),
        kind: "in_thread".into(),
        to: EndpointInput::Local(NodeRef::Id(origin)),
    })
    .await
    .unwrap();
    let err = s
        .call(
            "thread.reply",
            json!({"thread_id":origin,"body":"detached","reply_to_comment_id":parent}),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PreconditionFailed);
}

#[tokio::test]
async fn status_preconditions_actions_and_idempotent_reply_replay() {
    let s = Space::new().await;
    let thread = s.open().await;
    assert_eq!(s.actions(thread).await, ["reply", "resolve"]);
    assert!(s.actions(s.target).await.is_empty());
    let params = json!({"thread_id":thread});
    assert_eq!(
        s.call("thread.reopen", params.clone())
            .await
            .unwrap_err()
            .code,
        ErrorCode::PreconditionFailed
    );
    let bad = s
        .write(Op::PatchNode {
            target: NodeRef::Id(thread),
            fields: json!({"status":"closed"}).as_object().unwrap().clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(bad.code, ErrorCode::OntologyViolation);

    let reply = command(
        "thread.reply",
        json!({"thread_id":thread,"body":"before resolution"}),
    );
    let key = Some(IdempotencyKey::parse("reply-retry").unwrap());
    let success = s
        .kernel
        .invoke_plugin_command(&s.actor, &s.id, reply.clone(), key.clone(), false)
        .await
        .unwrap();
    let resolved = s
        .call(
            "thread.resolve",
            json!({"thread_id":thread,"reason":"confirmed"}),
        )
        .await
        .unwrap();
    let data = &resolved.results[0].node.as_ref().unwrap().fields;
    assert_eq!(data["status"], "resolved");
    assert_eq!(data["resolution_reason"], "confirmed");
    assert_eq!(s.actions(thread).await, ["reopen"]);
    assert_eq!(
        s.call("thread.resolve", params.clone())
            .await
            .unwrap_err()
            .code,
        ErrorCode::PreconditionFailed
    );
    let err = s
        .call("thread.reply", json!({"thread_id":thread,"body":"late"}))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PreconditionFailed);
    assert!(err.hint.unwrap().contains("thread.reopen"));
    let replay = s
        .kernel
        .invoke_plugin_command(&s.actor, &s.id, reply, key, false)
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.results, success.results);
    assert_eq!(s.rev().await, resolved.revision);

    let reopened = s.call("thread.reopen", params).await.unwrap();
    let data = &reopened.results[0].node.as_ref().unwrap().fields;
    assert_eq!(data["status"], "open");
    assert!(!data.contains_key("resolution_reason"));
    assert_eq!(s.actions(thread).await, ["reply", "resolve"]);
    s.call(
        "thread.reply",
        json!({"thread_id":thread,"body":"now allowed"}),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn target_deletion_cascades_through_threads_comments_edges_and_index() {
    let s = Space::new().await;
    let mut ids = vec![s.target];
    for _ in 0..2 {
        let opened = s
            .call(
                "thread.open",
                json!({"target_id":s.target,"initial_body":"first"}),
            )
            .await
            .unwrap();
        let thread = created(&opened, "$thread").id;
        let parent = created(&opened, "$comment").id;
        let reply = s
            .call(
                "thread.reply",
                json!({"thread_id":thread,"reply_to_comment_id":parent,"body":"nested"}),
            )
            .await
            .unwrap();
        ids.extend([thread, parent, created(&reply, "$comment").id]);
    }
    let untouched = s
        .write(Op::CreateNode {
            temp_key: None,
            node_type: "task".into(),
            fields: Default::default(),
        })
        .await
        .unwrap()
        .results[0]
        .node_id
        .unwrap();
    let survivor = s
        .call(
            "thread.open",
            json!({"target_id":untouched,"initial_body":"keep"}),
        )
        .await
        .unwrap();
    s.write(Op::DeleteNode {
        target: NodeRef::Id(s.target),
    })
    .await
    .unwrap();
    let reader = s.kernel.storage().snapshot(&s.id).await.unwrap();
    for id in ids {
        assert!(reader.get_node(id).await.unwrap().is_none());
        assert!(reader.list_edges_out(id, None).await.unwrap().is_empty());
        assert!(
            reader
                .list_edges_in(&Endpoint::Local(id), None)
                .await
                .unwrap()
                .is_empty()
        );
    }
    let index = reader
        .scan_index("by_thread_time", &[], None, 100)
        .await
        .unwrap();
    assert_eq!(
        index.iter().map(|(_, id)| *id).collect::<Vec<_>>(),
        [created(&survivor, "$comment").id]
    );
    assert!(
        s.has_edge(created(&survivor, "$thread").id, "discusses", untouched)
            .await
    );
}

// Pause exactly after the reply's planning snapshot has been taken.
#[derive(Default)]
struct PauseReply {
    arrived: Notify,
    resume: Notify,
}

#[async_trait]
impl AuthorizationPlugin for PauseReply {
    fn id(&self) -> &str {
        "pause-reply"
    }
    async fn authorize(
        &self,
        request: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        if matches!(&request.action, AuthorizationAction::PluginCommand { command, .. } if command == "thread.reply")
        {
            self.arrived.notify_one();
            self.resume.notified().await;
        }
        Ok(AuthorizationDecision::Allow)
    }
}

#[tokio::test]
async fn queued_reply_checks_status_and_parent_edge_against_the_committing_snapshot() {
    let gate = Arc::new(PauseReply::default());
    let s = Space::with_auth(gate.clone()).await;
    let opened = s
        .call(
            "thread.open",
            json!({"target_id":s.target,"initial_body":"first"}),
        )
        .await
        .unwrap();
    let thread = created(&opened, "$thread").id;
    let parent = created(&opened, "$comment").id;
    for resolve in [true, false] {
        let params = json!({"thread_id":thread,"reply_to_comment_id":parent,"body":"stale"});
        let (result, last_rev) = tokio::join!(s.call("thread.reply", params), async {
            gate.arrived.notified().await;
            let change = if resolve {
                s.call("thread.resolve", json!({"thread_id":thread}))
                    .await
                    .unwrap()
            } else {
                s.write(Op::UnlinkEdge {
                    from: NodeRef::Id(parent),
                    kind: "in_thread".into(),
                    to: EndpointInput::Local(NodeRef::Id(thread)),
                })
                .await
                .unwrap()
            };
            gate.resume.notify_one();
            change.revision
        });
        let err = result.unwrap_err();
        assert_eq!(err.code, ErrorCode::PreconditionFailed);
        assert!(err.hint.unwrap().contains(if resolve {
            "thread.reopen"
        } else {
            "same thread"
        }));
        assert_eq!(s.rev().await, last_rev);
        if resolve {
            s.call("thread.reopen", json!({"thread_id":thread}))
                .await
                .unwrap();
        }
    }
}

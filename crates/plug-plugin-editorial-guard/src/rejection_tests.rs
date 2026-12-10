use super::*;
use plug_kernel::{AllowAllAuthorization, InMemoryStorageDriver, Kernel};
use plug_model::{ChangeSet, NodeRef, OntologyDocument, Op};
use plug_net::PluginCatalog;
use plug_plugin_api::ActorContext;
use std::{
    future::Future,
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

// The in-memory driver and an uncontended kernel do not suspend on I/O.
fn ready<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("in-memory fixture unexpectedly suspended"),
    }
}

#[test]
fn query_redacts_denials_bounds_history_and_reauthorizes_every_target() {
    ready(async {
        let config = serde_json::from_value(json!({
            "endpoint":{"base_url":"invalid URL","api_key":"","model":"test"},
            "fail_open":false,
            "rubrics":[{"id":"free text with private data","title":"private rubric title","policy_keys":["review"],
                "criteria":["private criterion"],"proactive_guidance":"private feedback"}]
        })).unwrap();
        let plugin = EditorialGuardPlugin::new(config).unwrap();
        let kernel = Kernel::new(
            Arc::new(InMemoryStorageDriver::new()),
            vec![],
            vec![Arc::new(AllowAllAuthorization)],
            vec![],
            vec![],
        );
        let space = SpaceId::parse("editorial-test").unwrap();
        let other = SpaceId::parse("another-space").unwrap();
        let author = ActorContext::system("author");
        let mut doc = OntologyDocument::empty();
        doc.node_types.insert(
            "task".into(),
            serde_json::from_value(json!({"display_name":"Task"})).unwrap(),
        );
        for sid in [&space, &other] {
            kernel
                .create_space(&author, sid.clone(), doc.clone(), None)
                .await
                .unwrap();
        }
        let c = kernel
            .apply_tx(
                &author,
                &space,
                ChangeSet {
                    ops: (0..3)
                        .map(|_| Op::CreateNode {
                            temp_key: None,
                            node_type: "task".into(),
                            fields: Default::default(),
                        })
                        .collect(),
                    ..Default::default()
                },
                None,
                false,
            )
            .await
            .unwrap();
        let ids: Vec<_> = c.results.iter().map(|op| op.node_id.unwrap()).collect();
        let snapshot = kernel.storage().snapshot(&space).await.unwrap();
        let other_snapshot = kernel.storage().snapshot(&other).await.unwrap();
        for i in 0..53 {
            let target = ids[if i <= 49 {
                0
            } else if i == 50 {
                2
            } else {
                1
            }];
            let mut sender = ActorContext::anonymous();
            sender.id = ActorId::new(format!("sender-{i}")).unwrap();
            // Short prompts fail deterministically. A long prompt exercises a fail-closed
            // endpoint error. The invalid URL is rejected locally without network I/O.
            let prompt = if i == 50 {
                "a longer private submitted prompt"
            } else {
                "private brief"
            };
            let params = json!({"target_id":target,"policy_key":"review","prompt":prompt});
            let request = AuthorizationRequest {
                action: AuthorizationAction::PluginCommand {
                    plugin_id: "std.obligations".into(),
                    command: "obligation.open".into(),
                },
                reader: if i == 52 {
                    other_snapshot.as_ref()
                } else {
                    snapshot.as_ref()
                },
                resource: AuthorizationResource::CommandPayload(&params),
                actor: &sender,
                space_id: if i == 52 { &other } else { &space },
            };
            let denied = plugin.authorize(&request).await.unwrap();
            assert!(matches!(denied, AuthorizationDecision::Deny { .. }));
        }
        let catalog = PluginCatalog::default();
        let params = json!({});
        let query = |sid, who| {
            plugin.query(PluginQueryContext {
                space_id: sid,
                actor: who,
                kernel: &kernel,
                catalog: &catalog,
                name: "rejections",
                params: &params,
            })
        };
        let visible = query(&space, &author).await.unwrap();
        let all = visible["rejections"].as_array().unwrap();
        assert!(
            all.iter()
                .any(|row| row["summary"] == "Writing policy service unavailable")
        );
        assert!(!visible.to_string().contains("private"));
        assert_eq!(all.len(), 50); // Activity in the other space cannot evict these rows.
        assert_eq!(all.first().unwrap()["actor_id"], "sender-51");
        assert_eq!(all.last().unwrap()["actor_id"], "sender-2");
        assert!(
            query(&other, &author).await.unwrap()["rejections"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let mut limited = ActorContext::anonymous();
        limited.caveats.allowed_targets = Some(vec![ids[1]]);
        let response = query(&space, &limited).await.unwrap();
        let rows = response["rejections"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        let at = rows[0]["at_ms"].as_i64().unwrap();
        assert!(at > 0);
        assert_eq!(
            rows[0],
            json!({"at_ms":at,"target_id":ids[1],"actor_id":"sender-51","rubric":"custom","summary":"Writing rubric was not met"})
        );
        kernel
            .apply_tx(
                &author,
                &space,
                ChangeSet {
                    ops: vec![Op::DeleteNode {
                        target: NodeRef::Id(ids[1]),
                    }],
                    ..Default::default()
                },
                None,
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            query(&space, &limited).await.unwrap(),
            json!({"rejections":[]})
        );
    });
}

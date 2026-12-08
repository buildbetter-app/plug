use plug_kernel::{AllowAllAuthorization, InMemoryStorageDriver, Kernel};
use plug_model::{
    ApiError, ChangeSet, Commit, Digest, ErrorCode, NodeId, NodeRef, NodeTypeDef, OntologyDocument,
    Op, SpaceId, TraitUse,
};
use plug_plugin_api::{ActorContext, PluginCommand, StorageDriver};
use plug_std_crdt::{CrdtPlugin, CrdtRoom, PLUGIN_ID, RICH_TEXT, room_key};
use serde_json::{Value, json};
use std::sync::Arc;
use yrs::{Doc, ReadTxn, Text, Transact, Update, updates::decoder::Decode};

struct Fixture {
    db: Arc<InMemoryStorageDriver>,
    plugin: Arc<CrdtPlugin>,
    k: Kernel,
    space: SpaceId,
    id: NodeId,
}
impl Fixture {
    async fn new() -> Self {
        let db = Arc::new(InMemoryStorageDriver::new());
        let plugin = Arc::new(CrdtPlugin::new(db.clone()));
        let k = Kernel::new(
            db.clone(),
            vec![],
            vec![Arc::new(AllowAllAuthorization)],
            vec![plugin.clone()],
            vec![],
        );
        let space = SpaceId::parse("crdt-test").unwrap();
        let mut doc = OntologyDocument::empty();
        doc.node_types.insert("note".into(), NodeTypeDef {
            display_name: "Note".into(),
            compose: vec![TraitUse { trait_key: RICH_TEXT.into(), config: json!({"fields":["body","heading"]}) }],
            fields_schema: json!({"type":"object", "properties":{"required_number":{"type":"number"}}}),
            indexes: vec![],
        });
        k.create_space(&ActorContext::anonymous(), space.clone(), doc, None)
            .await
            .unwrap();
        let create = Op::CreateNode {
            temp_key: None,
            node_type: "note".into(),
            fields: json!({"body":"α🍐 cat 終","heading":"title"})
                .as_object()
                .unwrap()
                .clone(),
        };
        let c = k
            .apply_tx(
                &ActorContext::anonymous(),
                &space,
                ChangeSet {
                    ops: vec![create],
                    expect: vec![],
                },
                None,
                false,
            )
            .await
            .unwrap();
        Self {
            db,
            plugin,
            k,
            space,
            id: c.results[0].node_id.unwrap(),
        }
    }
    async fn tx(&self, ops: Vec<Op>) -> Result<Commit, ApiError> {
        self.k
            .apply_tx(
                &ActorContext::anonymous(),
                &self.space,
                ChangeSet {
                    ops,
                    expect: vec![],
                },
                None,
                false,
            )
            .await
    }
    fn patch(&self, fields: Value) -> Op {
        Op::PatchNode {
            target: NodeRef::Id(self.id),
            fields: fields.as_object().unwrap().clone(),
        }
    }
    async fn snapshot(&self) -> Vec<u8> {
        self.plugin
            .export_snapshot(&self.space, self.id, "body", 0)
            .await
            .unwrap()
    }
    async fn digest(&self, field: &str) -> Option<Digest> {
        self.db
            .snapshot(&self.space)
            .await
            .unwrap()
            .get_plugin_state(&PLUGIN_ID.into(), &room_key(self.id, field), 0)
            .await
            .unwrap()
            .map(|b| Digest(b.try_into().unwrap()))
    }
    async fn update(&self, field: &str, update: Vec<u8>) -> Result<Commit, ApiError> {
        self.k
            .invoke_plugin_command(
                &ActorContext::anonymous(),
                &self.space,
                PluginCommand {
                    plugin_id: PLUGIN_ID.into(),
                    name: "crdt.apply_update".into(),
                    params: json!({"node_id":self.id,"field":field,"update":update}),
                },
                None,
                false,
            )
            .await
    }
}

#[tokio::test]
async fn offline_update_retains_anchors_across_agent_splice_and_reopen() {
    let f = Fixture::new().await;
    let heading = f.digest("heading").await.unwrap();
    let peer = Doc::new();
    let text = peer.get_or_insert_text("text");
    peer.transact_mut()
        .apply_update(Update::decode_v1(&f.snapshot().await).unwrap())
        .unwrap();
    let base = peer.transact().state_vector();
    // Anchor the offline edit *inside* the suffix. Wholesale text replacement loses this position.
    text.insert(&mut peer.transact_mut(), "α🍐 cat ".len() as u32, "blue ");
    let update = peer.transact().encode_diff_v1(&base);
    f.tx(vec![f.patch(json!({"body":"α🍐 🐕 終"}))])
        .await
        .unwrap();
    let commit = f.update("body", update.clone()).await.unwrap();
    let expected = "α🍐 🐕 blue 終";
    assert_eq!(
        commit.results[0].node.as_ref().unwrap().fields["body"],
        expected
    );
    f.update("body", update).await.unwrap();
    assert_eq!(f.digest("heading").await, Some(heading));

    let digest = f.digest("body").await.unwrap();
    f.db.sweep_unpinned_blobs(&f.space, i64::MAX).await.unwrap();
    let bytes = f.db.get_blob(&f.space, digest).await.unwrap().unwrap();
    assert_eq!(Digest::of_bytes(&bytes), digest);
    let reopened = CrdtPlugin::new(f.db.clone())
        .export_snapshot(&f.space, f.id, "body", 0)
        .await
        .unwrap();
    assert_eq!(
        CrdtRoom::from_snapshot(&reopened).unwrap().plain_text(),
        expected
    );
}

#[tokio::test]
async fn failures_do_not_publish_pointers_pins_or_mirrors() {
    let f = Fixture::new().await;
    let original = f.digest("body").await;
    assert!(f.update("body", vec![255]).await.is_err());
    assert!(f.update("unmanaged", f.snapshot().await).await.is_err());
    assert!(f.tx(vec![f.patch(json!({"body":17}))]).await.is_err());
    let err = f
        .tx(vec![
            f.patch(json!({"body":"abandoned","required_number":"bad"})),
        ])
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::OntologyViolation);
    assert_eq!(f.digest("body").await, original);
    assert_eq!(
        f.db.sweep_unpinned_blobs(&f.space, i64::MAX).await.unwrap(),
        1
    );
    assert_eq!(
        CrdtRoom::from_snapshot(&f.snapshot().await)
            .unwrap()
            .plain_text(),
        "α🍐 cat 終"
    );
    f.tx(vec![f.patch(json!({"body":null}))]).await.unwrap();
    assert_eq!(
        CrdtRoom::from_snapshot(&f.snapshot().await)
            .unwrap()
            .plain_text(),
        ""
    );
    f.tx(vec![Op::DeleteNode {
        target: NodeRef::Id(f.id),
    }])
    .await
    .unwrap();
    assert!(f.digest("body").await.is_none());
    assert!(f.digest("heading").await.is_none());
}

#[test]
fn unicode_splice_handles_prefix_suffix_empty_and_combining_marks() {
    let mut room = CrdtRoom::default();
    for new in [
        "é🐕",
        "é🐕🍐",
        "🐕🍐",
        "e\u{301}🍐",
        "e\u{301}🍐",
        "",
        "世界",
        "世間",
    ] {
        room.reconcile_plain_text(new).unwrap();
        assert_eq!(room.plain_text(), new);
    }
}

#[tokio::test]
async fn human_first_stale_agent_can_detect_a_conflict_or_merge_from_its_base() {
    let f = Fixture::new().await;
    let base = f.snapshot().await;
    let revision =
        f.db.snapshot(&f.space)
            .await
            .unwrap()
            .get_node(f.id)
            .await
            .unwrap()
            .unwrap()
            .rev;

    let mut human = CrdtRoom::from_snapshot(&base).unwrap();
    human.reconcile_plain_text("α🍐 cat blue 終").unwrap();
    f.update("body", human.export_snapshot()).await.unwrap();

    let stale = ChangeSet {
        ops: vec![f.patch(json!({"body":"α🍐 🐕 終"}))],
        expect: vec![plug_model::Precondition {
            target: Some(NodeRef::Id(f.id)),
            rev: Some(revision),
            ontology_rev: None,
            field: None,
            value_hash: None,
        }],
    };
    let err =
        f.k.apply_tx(&ActorContext::anonymous(), &f.space, stale, None, false)
            .await
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::PreconditionFailed);

    let mut agent = CrdtRoom::from_snapshot(&base).unwrap();
    agent.reconcile_plain_text("α🍐 🐕 終").unwrap();
    let commit = f.update("body", agent.export_snapshot()).await.unwrap();
    assert_eq!(
        commit.results[0].node.as_ref().unwrap().fields["body"],
        "α🍐 🐕 blue 終"
    );
}

#[test]
fn missing_dependencies_can_be_retried_without_partial_state() {
    let peer = Doc::new();
    let text = peer.get_or_insert_text("text");
    text.insert(&mut peer.transact_mut(), 0, "one");
    let state = peer.transact().state_vector();
    let base = peer
        .transact()
        .encode_state_as_update_v1(&Default::default());
    text.insert(&mut peer.transact_mut(), 3, " two");
    let second = peer.transact().encode_diff_v1(&state);
    let mut room = CrdtRoom::default();
    assert!(room.apply_update(&second).is_err());
    assert_eq!(room.plain_text(), "");
    room.apply_update(&base).unwrap();
    room.apply_update(&second).unwrap();
    assert_eq!(room.plain_text(), "one two");
}

#[tokio::test]
async fn formatting_only_update_is_pinned_and_survives_an_agent_splice() {
    let f = Fixture::new().await;
    let old_digest = f.digest("body").await;
    let peer = Doc::new();
    let text = peer.get_or_insert_text("text");
    peer.transact_mut()
        .apply_update(Update::decode_v1(&f.snapshot().await).unwrap())
        .unwrap();
    let base = peer.transact().state_vector();
    text.format(
        &mut peer.transact_mut(),
        0,
        "α".len() as u32,
        yrs::types::Attrs::from([("bold".into(), true.into())]),
    );
    let c = f
        .update("body", peer.transact().encode_diff_v1(&base))
        .await
        .unwrap();
    assert_eq!(
        c.results[0].node.as_ref().unwrap().fields["body"],
        "α🍐 cat 終"
    );
    assert_ne!(f.digest("body").await, old_digest);
    f.tx(vec![f.patch(json!({"body":"α🍐 dog 終"}))])
        .await
        .unwrap();
    let fresh = Doc::new();
    let text = fresh.get_or_insert_text("text");
    fresh
        .transact_mut()
        .apply_update(Update::decode_v1(&f.snapshot().await).unwrap())
        .unwrap();
    let spans = text.diff(&fresh.transact(), |_| ());
    assert_eq!(
        spans[0].attributes.as_ref().unwrap().get("bold"),
        Some(&true.into())
    );
}

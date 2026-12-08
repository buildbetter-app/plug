use std::sync::Arc;

use plug_kernel::{AllowAllAuthorization, InMemoryStorageDriver, Kernel, QueryRequest};
use plug_model::{
    ApiError, ChangeSet, Commit, Digest, Endpoint, ErrorCode, NodeId, NodeRef, Op, SpaceId,
};
use plug_plugin_api::{ActorContext, GraphPlugin, PluginCommand};
use plug_std_artifacts::{ArtifactsPlugin, default_ontology_fragment};
use serde_json::{Value, json};

struct Space {
    kernel: Kernel,
    id: SpaceId,
    actor: ActorContext,
}

impl Space {
    async fn new() -> Self {
        let kernel = Kernel::new(
            Arc::new(InMemoryStorageDriver::new()),
            vec![],
            vec![Arc::new(AllowAllAuthorization)],
            vec![Arc::new(ArtifactsPlugin)],
            vec![],
        );
        let space = Self {
            kernel,
            id: SpaceId::parse("attachments").unwrap(),
            actor: ActorContext::anonymous(),
        };
        let mut ontology = default_ontology_fragment();
        for (name, traits) in [
            ("task", json!([{ "trait": "std.attachable" }])),
            ("plain", json!([])),
            ("upload", json!([{ "trait": "std.blob_backed" }])),
            (
                "document",
                json!([
                    { "trait": "std.blob_backed", "config": { "digest_field": "content_hash" } },
                    { "trait": "std.immutable", "config": { "lock_fields": ["record"] } }
                ]),
            ),
        ] {
            ontology.node_types.insert(
                name.into(),
                serde_json::from_value(json!({ "display_name": name, "compose": traits })).unwrap(),
            );
        }
        space
            .kernel
            .create_space(&space.actor, space.id.clone(), ontology, None)
            .await
            .unwrap();
        space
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

    async fn create(&self, ty: &str, fields: Value) -> Result<NodeId, ApiError> {
        let commit = self
            .write(Op::CreateNode {
                temp_key: None,
                node_type: ty.into(),
                fields: fields.as_object().unwrap().clone(),
            })
            .await?;
        Ok(commit.results[0].node_id.unwrap())
    }

    async fn patch(&self, id: NodeId, fields: Value) -> Result<Commit, ApiError> {
        self.write(Op::PatchNode {
            target: NodeRef::Id(id),
            fields: fields.as_object().unwrap().clone(),
        })
        .await
    }

    async fn attach(&self, params: Value) -> Result<Commit, ApiError> {
        self.kernel
            .invoke_plugin_command(&self.actor, &self.id, attach_command(params), None, false)
            .await
    }

    async fn upload(&self, bytes: &'static [u8]) -> Digest {
        self.kernel
            .put_blob(&self.actor, &self.id, bytes.into())
            .await
            .unwrap()
    }

    async fn sweep(&self) -> u64 {
        self.kernel
            .sweep_unpinned_blobs(&self.actor, &self.id, i64::MAX)
            .await
            .unwrap()
    }
}

fn attach_command(params: Value) -> PluginCommand {
    PluginCommand {
        plugin_id: "std.artifacts".into(),
        name: "artifact.attach".into(),
        params,
    }
}

#[tokio::test]
async fn attach_commits_metadata_edge_and_blob_pin_together() {
    let s = Space::new().await;
    let target = s.create("task", json!({})).await.unwrap();
    let blob = s.upload(b"hello").await;
    let orphan = s.upload(b"never attached").await;
    let params = json!({
        "target_id": target, "kind": "source", "media_type": "text/plain",
        "blob_digest": blob.to_hex().to_uppercase(), "size_bytes": 5,
        "uri": "https://example.org/source", "summary": "before", "edge_props": { "page": 1 }
    });
    let reader = s.kernel.storage().snapshot(&s.id).await.unwrap();
    let plan = ArtifactsPlugin
        .handle_command(
            &s.id,
            &s.actor,
            &attach_command(params.clone()),
            reader.as_ref(),
            0,
        )
        .await
        .unwrap();
    assert_eq!(plan.pin_blobs, [blob]);

    let commit = s.attach(params).await.unwrap();
    assert_eq!(commit.results.len(), 2);
    let result = &commit.results[0];
    assert_eq!(result.temp_key.as_deref(), Some("$artifact"));
    let artifact = result.node.as_ref().unwrap();
    assert_eq!(
        artifact.fields,
        *json!({ "kind":"source", "media_type":"text/plain", "blob_digest":blob,
        "uri":"https://example.org/source", "size_bytes":5, "summary":"before" })
        .as_object()
        .unwrap()
    );
    let edge = s
        .kernel
        .list_edges_out(&s.actor, &s.id, artifact.id, Some(&"attached_to".into()))
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(edge.to, Endpoint::Local(target));
    assert_eq!(edge.props["page"], 1);
    assert_eq!(edge.rev, artifact.rev);

    assert_eq!(s.sweep().await, 1);
    assert_eq!(
        s.kernel
            .get_blob(&s.actor, &s.id, blob)
            .await
            .unwrap()
            .as_ref(),
        b"hello"
    );
    assert_eq!(
        s.kernel
            .get_blob(&s.actor, &s.id, orphan)
            .await
            .unwrap_err()
            .code,
        ErrorCode::BlobNotFound
    );

    // Detaching through target deletion preserves the independently addressable artifact.
    s.write(Op::DeleteNode {
        target: NodeRef::Id(target),
    })
    .await
    .unwrap();
    assert!(
        s.kernel
            .get_node(&s.actor, &s.id, artifact.id)
            .await
            .is_ok()
    );
    assert!(
        s.kernel
            .list_edges_out(&s.actor, &s.id, artifact.id, None)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn missing_space_local_blob_or_ineligible_target_rolls_back_the_whole_attach() {
    let s = Space::new().await;
    let target = s.create("task", json!({})).await.unwrap();
    let plain = s.create("plain", json!({})).await.unwrap();
    let other = SpaceId::parse("other-space").unwrap();
    s.kernel
        .create_space(&s.actor, other.clone(), default_ontology_fragment(), None)
        .await
        .unwrap();
    let foreign = s
        .kernel
        .put_blob(&s.actor, &other, b"only there".as_slice().into())
        .await
        .unwrap();
    let local = s.upload(b"wrong target").await;
    let initial = s
        .kernel
        .get_space_meta(&s.id)
        .await
        .unwrap()
        .unwrap()
        .head_rev;

    for (to, digest, code) in [
        (target, foreign, ErrorCode::BlobNotFound),
        (target, Digest::of_bytes(b"absent"), ErrorCode::BlobNotFound),
        (plain, local, ErrorCode::EdgeConstraintViolation),
    ] {
        let err = s.attach(json!({ "target_id": to, "kind": "log", "media_type": "text/plain", "blob_digest": digest })).await.unwrap_err();
        assert_eq!(err.code, code);
    }
    assert_eq!(
        s.kernel
            .get_space_meta(&s.id)
            .await
            .unwrap()
            .unwrap()
            .head_rev,
        initial
    );
    let artifacts = s
        .kernel
        .query_nodes(
            &s.actor,
            &s.id,
            QueryRequest {
                node_type: Some("artifact".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(artifacts.nodes.is_empty());
    assert_eq!(s.sweep().await, 1);
}

#[tokio::test]
async fn locked_fields_reject_changes_removals_and_late_additions() {
    let s = Space::new().await;
    let target = s.create("task", json!({})).await.unwrap();
    let blob = s.upload(b"original").await;
    let replacement = s.upload(b"replacement").await;
    let id = s.attach(json!({ "target_id":target, "kind":"photo", "media_type":"image/png", "blob_digest":blob })).await.unwrap().results[0].node_id.unwrap();
    for (field, value) in [
        ("kind", json!("clip")),
        ("kind", Value::Null),
        ("media_type", json!("image/jpeg")),
        ("blob_digest", json!(replacement)),
        ("blob_digest", Value::Null),
        ("uri", json!("https://example.org")),
    ] {
        let err = s.patch(id, json!({ (field): value })).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::OntologyViolation);
        assert!(err.hint.unwrap().contains(field));
    }
    s.patch(id, json!({ "summary":"edited", "kind":"photo" }))
        .await
        .unwrap();
    assert_eq!(
        s.kernel.get_node(&s.actor, &s.id, id).await.unwrap().fields["summary"],
        "edited"
    );
    assert_eq!(s.sweep().await, 1);
    let uri = s.attach(json!({ "target_id":target, "kind":"link", "media_type":"text/html", "uri":"https://example.org" })).await.unwrap();
    assert!(
        !uri.results[0]
            .node
            .as_ref()
            .unwrap()
            .fields
            .contains_key("blob_digest")
    );
}

#[tokio::test]
async fn reusable_traits_apply_to_primitive_creates_and_updates() {
    let s = Space::new().await;
    for (ty, field) in [("upload", "blob_digest"), ("document", "content_hash")] {
        for fields in [
            json!({}),
            json!({ (field): "bad hex" }),
            json!({ (field): 42 }),
        ] {
            let err = s.create(ty, fields).await.unwrap_err();
            assert_eq!(err.code, ErrorCode::OntologyViolation);
            assert!(err.message.contains(field));
        }
    }
    let first = s.upload(b"first").await;
    let next = s.upload(b"next").await;
    s.upload(b"unclaimed").await;
    let id = s
        .create(
            "document",
            json!({ "content_hash":first, "record":{"id":1} }),
        )
        .await
        .unwrap();
    s.patch(id, json!({ "content_hash":next })).await.unwrap();
    assert_eq!(
        s.create(
            "upload",
            json!({ "blob_digest":Digest::of_bytes(b"missing") })
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::BlobNotFound
    );
    assert_eq!(
        s.patch(id, json!({ "record":{"id":2} }))
            .await
            .unwrap_err()
            .code,
        ErrorCode::OntologyViolation
    );
    assert_eq!(s.sweep().await, 1);
    for digest in [first, next] {
        assert!(s.kernel.get_blob(&s.actor, &s.id, digest).await.is_ok());
    }
}

use plug_kernel::{AllowAllAuthorization, InMemoryStorageDriver, Kernel};
use plug_model::{
    ApiError, ChangeSet, Commit, Digest, Endpoint, ErrorCode, NodeId, NodeRef, NodeTypeDef,
    OntologyDocument, Op, SpaceId, TraitDef, TraitUse,
};
use plug_plugin_api::{ActorContext, GraphPlugin, PluginCommand, StorageDriver};
use plug_std_surfaces::{BUNDLE_CSP, PLUGIN_ID, SCOPE_EDGE, SURFACE_TYPE, SurfacesPlugin};
use serde_json::{Value, json};
use std::sync::Arc;

struct Fixture {
    k: Kernel,
    db: Arc<InMemoryStorageDriver>,
    space: SpaceId,
}
impl Fixture {
    async fn new() -> Self {
        let db = Arc::new(InMemoryStorageDriver::new());
        let plugin = Arc::new(SurfacesPlugin::default());
        let m = plugin.manifest();
        let k = Kernel::new(
            db.clone(),
            vec![],
            vec![Arc::new(AllowAllAuthorization)],
            vec![plugin],
            vec![],
        );
        let mut doc = OntologyDocument::empty();
        doc.node_types = m.default_node_types;
        doc.edge_types = m.default_edge_types;
        for key in ["std.scope", "std.stateful"] {
            doc.traits.insert(
                key.into(),
                TraitDef {
                    key: key.into(),
                    owner_plugin: None,
                    config_schema: json!({}),
                    fields_schema: json!({}),
                    owned_fields: vec![],
                    allow_direct_write: false,
                    indexes: vec![],
                },
            );
        }
        for (name, key, config) in [
            ("project", "std.scope", json!({})),
            (
                "issue",
                "std.stateful",
                json!({"transitions":[{"action":"close"}]}),
            ),
        ] {
            doc.node_types.insert(
                name.into(),
                NodeTypeDef {
                    display_name: name.into(),
                    compose: vec![TraitUse {
                        trait_key: key.into(),
                        config,
                    }],
                    fields_schema: json!({"properties":{"title":{"type":"string"}}}),
                    indexes: vec![],
                },
            );
        }
        let space = SpaceId::parse("surface-test").unwrap();
        k.create_space(&ActorContext::anonymous(), space.clone(), doc, None)
            .await
            .unwrap();
        Self { k, db, space }
    }
    async fn command(&self, name: &str, params: Value) -> Result<Commit, ApiError> {
        self.k
            .invoke_plugin_command(
                &ActorContext::anonymous(),
                &self.space,
                PluginCommand {
                    plugin_id: PLUGIN_ID.into(),
                    name: name.into(),
                    params,
                },
                None,
                false,
            )
            .await
    }
    async fn op(&self, op: Op) -> Result<Commit, ApiError> {
        self.k
            .apply_tx(
                &ActorContext::anonymous(),
                &self.space,
                ChangeSet {
                    ops: vec![op],
                    expect: vec![],
                },
                None,
                false,
            )
            .await
    }
    async fn create(&self, ty: &str) -> NodeId {
        self.op(Op::CreateNode {
            temp_key: None,
            node_type: ty.into(),
            fields: Default::default(),
        })
        .await
        .unwrap()
        .results[0]
            .node_id
            .unwrap()
    }
}
fn view(kind: &str) -> Value {
    json!({"surface_kind":"declarative","spec":{"kind":kind,"node_type":"issue","fields":["title"],"actions":["close"]}})
}

#[tokio::test]
async fn views_bind_to_node_fields_actions_and_local_scope() {
    let f = Fixture::new().await;
    let scope = f.create("project").await;
    let other = f.create("issue").await;
    for kind in [
        "table",
        "board",
        "timeline",
        "detail",
        "form",
        "approval_inbox",
        "rail_plan_review",
    ] {
        let mut v = view(kind);
        v["scope_id"] = json!(scope);
        let c = f.command("surface.upsert", v).await.unwrap();
        let id = c.results[0].node_id.unwrap();
        let r = f.db.snapshot(&f.space).await.unwrap();
        assert!(
            r.has_edge(id, &SCOPE_EDGE.into(), &Endpoint::Local(scope))
                .await
                .unwrap()
        );
        assert_eq!(
            r.get_node(id).await.unwrap().unwrap().fields["spec"]["kind"],
            kind
        );
        assert!(
            f.op(Op::DeleteNode {
                target: NodeRef::Id(scope)
            })
            .await
            .is_err()
        );
        f.command("surface.delete", json!({"node_id":id}))
            .await
            .unwrap();
        assert!(
            f.db.snapshot(&f.space)
                .await
                .unwrap()
                .get_node(id)
                .await
                .unwrap()
                .is_none()
        );
    }
    for (field, bad) in [
        ("kind", json!("unknown")),
        ("node_type", json!("absent")),
        ("fields", json!(["bogus"])),
        ("actions", json!(["bogus"])),
    ] {
        let mut v = view("table");
        v["spec"][field] = bad;
        assert!(f.command("surface.upsert", v).await.is_err());
    }
    let mut v = view("detail");
    v["scope_id"] = json!(other);
    assert!(f.command("surface.upsert", v).await.is_err());
    assert!(
        f.command("surface.delete", json!({"node_id":other}))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn bundles_pin_in_space_own_security_fields_and_clear_them_on_replacement() {
    let f = Fixture::new().await;
    let digest = Digest::of_bytes(b"bundle");
    let bundle = json!({"surface_kind":"bundle","blob_digest":digest,"entry_path":"ui/index.html","bridge_methods":["node.get"]});
    assert_eq!(
        f.command("surface.upsert", bundle.clone())
            .await
            .unwrap_err()
            .code,
        ErrorCode::BlobNotFound
    );
    let d =
        f.k.put_blob(
            &ActorContext::anonymous(),
            &f.space,
            b"bundle".as_slice().into(),
        )
        .await
        .unwrap();
    assert_eq!(d, digest);
    for path in [
        "/main.js",
        "../main.js",
        "a//b",
        "a/%2e%2e/b",
        "https://example.org",
    ] {
        let mut b = bundle.clone();
        b["entry_path"] = json!(path);
        assert!(f.command("surface.upsert", b).await.is_err());
    }
    for forbidden in ["rail.apply", "history.redact", "*"] {
        for mut b in [bundle.clone(), view("table")] {
            b["bridge_methods"] = json!(["node.get", forbidden]);
            assert!(f.command("surface.upsert", b).await.is_err());
        }
    }
    let c = f.command("surface.upsert", bundle).await.unwrap();
    let node = c.results[0].node.as_ref().unwrap();
    assert_eq!(node.fields["csp_policy"], BUNDLE_CSP);
    assert_eq!(
        f.db.sweep_unpinned_blobs(&f.space, i64::MAX).await.unwrap(),
        0
    );
    for field in [
        "surface_kind",
        "spec",
        "blob_digest",
        "entry_path",
        "bridge_methods",
        "csp_policy",
    ] {
        let op = Op::PatchNode {
            target: NodeRef::Id(node.id),
            fields: [(field.into(), Value::Null)].into_iter().collect(),
        };
        assert_eq!(
            f.op(op).await.unwrap_err().code,
            ErrorCode::OwnedFieldProtected
        );
    }
    let create = Op::CreateNode {
        temp_key: None,
        node_type: SURFACE_TYPE.into(),
        fields: [("spec".into(), json!({}))].into_iter().collect(),
    };
    assert_eq!(
        f.op(create).await.unwrap_err().code,
        ErrorCode::OwnedFieldProtected
    );
    let mut v = view("form");
    v["node_id"] = json!(node.id);
    let c = f.command("surface.upsert", v).await.unwrap();
    let fields = &c.results[0].node.as_ref().unwrap().fields;
    assert_eq!(fields.len(), 2);
    assert_eq!(fields["surface_kind"], "declarative");
}

#[tokio::test]
async fn rail_cannot_remove_owned_field_protection_or_break_a_live_binding() {
    let f = Fixture::new().await;
    f.command("surface.upsert", view("board")).await.unwrap();
    let r = f.db.snapshot(&f.space).await.unwrap();
    let ontology = r.get_ontology(1).await.unwrap().unwrap();
    let mut shadow = ontology.clone();
    shadow
        .node_types
        .get_mut(&SURFACE_TYPE.into())
        .unwrap()
        .compose
        .clear();
    assert_eq!(
        f.k.rail_plan(&ActorContext::anonymous(), &f.space, shadow)
            .await
            .unwrap_err()
            .code,
        ErrorCode::OntologyViolation
    );
    let mut candidate = ontology;
    candidate
        .node_types
        .get_mut(&"issue".into())
        .unwrap()
        .fields_schema = json!({"type":"object"});
    let plan =
        f.k.rail_plan(&ActorContext::anonymous(), &f.space, candidate)
            .await
            .unwrap();
    assert!(
        f.k.rail_apply(&ActorContext::anonymous(), &f.space, &plan, None)
            .await
            .is_err()
    );
    assert_eq!(
        f.k.get_space_meta(&f.space)
            .await
            .unwrap()
            .unwrap()
            .ontology_rev,
        1
    );
}

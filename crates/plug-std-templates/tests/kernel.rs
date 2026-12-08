use std::{fmt::Display, sync::Arc};

use async_trait::async_trait;
use plug_kernel::{AllowAllAuthorization, InMemoryStorageDriver, Kernel, KernelConfig};
use plug_model::{ApiError, ErrorCode, OntologyDocument, SpaceId};
use plug_plugin_api::{ActorContext, ExprEvalCtx, ExprEvaluator, PluginCommand, SimClock};
use serde_json::{Value, json};

struct Cel;

fn cel_error(e: impl Display) -> ApiError {
    ApiError::new(ErrorCode::OntologyViolation, e.to_string())
}

#[async_trait]
impl ExprEvaluator for Cel {
    fn validate_expr(&self, expr: &str) -> Result<(), ApiError> {
        cel::Program::compile(expr).map(|_| ()).map_err(cel_error)
    }

    async fn eval_value(&self, expr: &str, ctx: &ExprEvalCtx<'_>) -> Result<Value, ApiError> {
        let program = cel::Program::compile(expr).map_err(cel_error)?;
        let mut cel = cel::Context::default();
        cel.add_variable("actor", ctx.actor).unwrap();
        cel.add_variable("now_ms", ctx.now_ms).unwrap();
        for (key, val) in &ctx.vars {
            cel.add_variable(key, val).unwrap();
        }
        program
            .execute(&cel)
            .map_err(cel_error)?
            .json()
            .map_err(cel_error)
    }
}

use plug_model::{Commit, Endpoint, IdempotencyKey, Revision};
use plug_plugin_api::{
    AuthorizationAction, AuthorizationDecision, AuthorizationPlugin, AuthorizationRequest,
    StorageDriver, StorageReader,
};
use plug_std_templates::{PLUGIN_ID, TemplatesPlugin};

fn template() -> Value {
    json!({
        "id":"release","display_name":"Release","description":"Release with a gate for every enabled team",
        "params_schema":{"type":"object","required":["gates","url"],"properties":{
            "gates":{"type":"array","items":{"type":"object","required":["name","enabled"]}},"url":{"type":"string"}
        }},
        "nodes":[
            {"temp_key":"$release","node_type":"work","fields_exprs":{"title":"'Release'","actor":"actor.id"}},
            {"temp_key":"$gate_{{item.name}}","node_type":"work","for_each":"params.gates","when":"item.enabled",
                "fields_exprs":{"title":"item.name","position":"index"}}
        ],
        "edges":[
            {"from":"$release","kind":"requires","to":"$gate_{item.name}","for_each":"params.gates","when":"item.enabled",
             "props_exprs":{"position":"index"}},
            {"from":"$release","kind":"requires","to":"params.url"}
        ]
    })
}

fn params() -> Value {
    json!({"gates":[{"name":"QA","enabled":true},{"name":"Skip","enabled":false},{"name":"Ops","enabled":true}],"url":"https://example.invalid/ticket/42"})
}

struct Fixture {
    kernel: Kernel,
    store: Arc<InMemoryStorageDriver>,
    clock: Arc<SimClock>,
    space: SpaceId,
    actor: ActorContext,
}

impl Fixture {
    async fn new(template: Value) -> Result<Self, ApiError> {
        Self::with_authorization(template, Arc::new(AllowAllAuthorization)).await
    }

    async fn with_authorization(
        template: Value,
        auth: Arc<dyn AuthorizationPlugin>,
    ) -> Result<Self, ApiError> {
        let store = Arc::new(InMemoryStorageDriver::new());
        let clock = Arc::new(SimClock::new(8000));
        let kernel = Kernel::with_clock_and_config(
            store.clone(),
            clock.clone(),
            KernelConfig::default(),
            vec![],
            vec![auth],
            vec![Arc::new(TemplatesPlugin::new(Some(Arc::new(Cel))))],
            vec![],
        );
        let mut doc = OntologyDocument::empty();
        doc.node_types.insert(
            "work".into(),
            serde_json::from_value(json!({"display_name":"Work","fields_schema":{
                "type":"object","required":["title"],"properties":{"title":{"type":"string"}}
            }}))
            .unwrap(),
        );
        doc.edge_types.insert(
            "requires".into(),
            serde_json::from_value(json!({"allow_external":true,"external_pattern":"^https://"}))
                .unwrap(),
        );
        doc.plugins
            .insert(PLUGIN_ID.into(), json!({"templates":{"release":template}}));
        let actor = ActorContext::anonymous();
        let space = SpaceId::parse("templates-test").unwrap();
        kernel
            .create_space(&actor, space.clone(), doc, None)
            .await?;
        Ok(Self {
            kernel,
            store,
            clock,
            space,
            actor,
        })
    }

    async fn snapshot(&self) -> Box<dyn StorageReader> {
        self.store.snapshot(&self.space).await.unwrap()
    }

    async fn apply(&self, params: Value, key: Option<&str>, dry: bool) -> Result<Commit, ApiError> {
        self.kernel
            .invoke_plugin_command(
                &self.actor,
                &self.space,
                PluginCommand {
                    plugin_id: PLUGIN_ID.into(),
                    name: "template.apply".into(),
                    params: json!({"template_id":"release","params":params}),
                },
                key.map(|s| IdempotencyKey::parse(s).unwrap()),
                dry,
            )
            .await
    }

    async fn assert_empty(&self) {
        let reader = self.snapshot().await;
        assert!(reader.scan_nodes(None, None, 10).await.unwrap().is_empty());
        assert_eq!(reader.space_meta().await.unwrap().head_rev, Revision::ZERO);
        assert!(
            reader
                .scan_revisions(Revision::ZERO, 10)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn conditional_subgraph_dry_run_external_edge_and_idempotent_replay() {
    let f = Fixture::new(template()).await.unwrap();
    let preview = f.apply(params(), Some("release-42"), true).await.unwrap();
    assert_eq!(preview.results.len(), 6);
    f.assert_empty().await;
    let commit = f.apply(params(), Some("release-42"), false).await.unwrap();
    let keys: Vec<_> = commit
        .results
        .iter()
        .filter_map(|op| op.temp_key.as_deref())
        .collect();
    assert_eq!(keys, ["$release", "$gate_QA", "$gate_Ops"]);
    let release = commit.results[0].node_id.unwrap();
    let ops = commit.results[2].node_id.unwrap();
    let reader = f.snapshot().await;
    assert_eq!(reader.scan_nodes(None, None, 10).await.unwrap().len(), 3);
    assert_eq!(
        reader.get_node(release).await.unwrap().unwrap().fields["actor"],
        f.actor.id.as_str()
    );
    assert_eq!(
        reader.get_node(ops).await.unwrap().unwrap().fields["position"],
        2
    );
    let edges = reader.list_edges_out(release, None).await.unwrap();
    assert_eq!(edges.len(), 3);
    assert!(
        edges
            .iter()
            .any(|e| e.to == Endpoint::Local(ops) && e.props["position"] == 2)
    );
    assert!(
        edges
            .iter()
            .any(|e| e.to == Endpoint::External("https://example.invalid/ticket/42".into()))
    );
    f.clock.advance_ms(99);
    let replay = f.apply(params(), Some("release-42"), false).await.unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.revision, commit.revision);
    assert_eq!(replay.results, commit.results);
    assert_eq!(
        f.snapshot().await.space_meta().await.unwrap().head_rev,
        commit.revision
    );
    let mut changed = params();
    changed["url"] = json!("https://example.invalid/other");
    assert_eq!(
        f.apply(changed, Some("release-42"), false)
            .await
            .unwrap_err()
            .code,
        ErrorCode::IdempotencyKeyReused
    );
}

#[tokio::test]
async fn params_must_satisfy_draft_2020_12_schema_before_expansion() {
    let mut t = template();
    t["params_schema"]["unevaluatedProperties"] = json!(false);
    let f = Fixture::new(t).await.unwrap();
    for p in [
        json!({}),
        json!({"gates":false,"url":"ok"}),
        json!({"gates":[],"url":"ok","extra":true}),
    ] {
        let err = f.apply(p, None, false).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
        assert!(err.message.contains("release.params"));
    }
    f.assert_empty().await;
}

#[tokio::test]
async fn kernel_schema_and_edge_checks_roll_back_the_whole_expansion() {
    let f = Fixture::new(template()).await.unwrap();
    let mut bad_node = params();
    bad_node["gates"][2]["name"] = json!(17);
    assert_eq!(
        f.apply(bad_node, None, false).await.unwrap_err().code,
        ErrorCode::OntologyViolation
    );
    f.assert_empty().await;
    let mut bad_edge = params();
    bad_edge["url"] = json!("ftp://disallowed.invalid");
    assert_eq!(
        f.apply(bad_edge, None, false).await.unwrap_err().code,
        ErrorCode::EdgeConstraintViolation
    );
    f.assert_empty().await;
}

#[tokio::test]
async fn validates_types_keys_schemas_and_expressions_in_every_spec_position() {
    for (path, bad) in [
        ("/nodes/0/node_type", json!("missing")),
        ("/edges/0/kind", json!("missing")),
        ("/nodes/0/temp_key", json!("release")),
        ("/nodes/0/temp_key", json!("$")),
        ("/nodes/0/temp_key", json!("$gate_{{item.}}")),
        ("/nodes/0/temp_key", json!("$gate_{item.name")),
        ("/params_schema", json!({"type": 12})),
        ("/nodes/0/fields_exprs/title", json!("params.")),
        ("/nodes/1/for_each", json!("params.")),
        ("/nodes/1/when", json!("item.")),
        ("/edges/0/props_exprs/position", json!("item.")),
        ("/edges/0/from", json!("params.")),
        ("/edges/1/to", json!("params.")),
        ("/edges/0/for_each", json!("params.")),
        ("/edges/0/when", json!("item.")),
    ] {
        let mut t = template();
        *t.pointer_mut(path).unwrap() = bad;
        assert!(Fixture::new(t).await.is_err(), "{path}");
    }
}

#[tokio::test]
async fn runtime_expression_failures_identify_the_key_and_field() {
    let mut t = template();
    t["nodes"][1]["fields_exprs"]["title"] = json!("item.missing");
    let f = Fixture::new(t).await.unwrap();
    let err = f.apply(params(), None, false).await.unwrap_err();
    assert!(err.message.contains("$gate_QA.title"), "{}", err.message);
    f.assert_empty().await;
    let mut t = template();
    t["edges"][0]["props_exprs"]["position"] = json!("item.missing");
    let f = Fixture::new(t).await.unwrap();
    let err = f.apply(params(), None, false).await.unwrap_err();
    assert!(err.message.contains("$gate_QA.position"), "{}", err.message);
    f.assert_empty().await;
    let mut t = template();
    t["edges"][0]["when"] = json!("'not a boolean'");
    let f = Fixture::new(t).await.unwrap();
    let err = f.apply(params(), None, false).await.unwrap_err();
    assert!(err.message.contains("$gate_{item.name}.when"));
    f.assert_empty().await;
}

#[tokio::test]
async fn enforce_both_expansion_limits_at_the_boundary() {
    let mut t = template();
    t["params_schema"] = json!({});
    t["nodes"] = json!([{"temp_key":"$n_{index}","for_each":"params","node_type":"work","fields_exprs":{"title":"'n'"}}]);
    t["edges"] = json!([]);
    let f = Fixture::new(t).await.unwrap();
    assert_eq!(
        f.apply(json!(vec![0; 200]), None, true)
            .await
            .unwrap()
            .results
            .len(),
        200
    );
    assert_eq!(
        f.apply(json!(vec![0; 201]), None, false)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PayloadTooLarge
    );
    f.assert_empty().await;

    let mut t = template();
    t["params_schema"] = json!({});
    t["nodes"].as_array_mut().unwrap().truncate(1);
    t["edges"] = json!([{"from":"$release","kind":"requires","to":"item","for_each":"params"}]);
    let f = Fixture::new(t).await.unwrap();
    let endpoints: Vec<_> = (0..1000)
        .map(|i| format!("https://example.invalid/{i}"))
        .collect();
    assert_eq!(
        f.apply(json!(&endpoints[..999]), None, true)
            .await
            .unwrap()
            .results
            .len(),
        1000
    );
    assert_eq!(
        f.apply(json!(endpoints), None, false)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PayloadTooLarge
    );
    f.assert_empty().await;
}

#[tokio::test]
async fn expressions_can_link_existing_local_ids_and_tagged_external_endpoints() {
    let mut t = template();
    t["params_schema"] = json!({"type":"object"});
    t["nodes"].as_array_mut().unwrap().truncate(1);
    t["edges"] = json!([
        {"from":"params.existing","kind":"requires","to":"$release","when":"has(params.existing)"},
        {"from":"$release","kind":"requires","to":"{'kind':'external','value':'https://example.invalid'}","props_exprs":{"seen":"now_ms"}}
    ]);
    let f = Fixture::new(t).await.unwrap();
    let existing = f.apply(json!({}), None, false).await.unwrap().results[0]
        .node_id
        .unwrap();
    let new = f
        .apply(json!({"existing":existing}), None, false)
        .await
        .unwrap()
        .results[0]
        .node_id
        .unwrap();
    let snapshot = f.snapshot().await;
    assert!(
        snapshot
            .has_edge(existing, &"requires".into(), &Endpoint::Local(new))
            .await
            .unwrap()
    );
    assert_eq!(
        snapshot.list_edges_out(new, None).await.unwrap()[0].props["seen"],
        8000
    );
}

struct DenyLinks;

#[async_trait]
impl AuthorizationPlugin for DenyLinks {
    fn id(&self) -> &str {
        "test.deny_links"
    }
    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        Ok(if req.action == AuthorizationAction::LinkEdge {
            AuthorizationDecision::Deny {
                reason: "links disabled".into(),
                policy_id: None,
            }
        } else {
            AuthorizationDecision::Allow
        })
    }
}

#[tokio::test]
async fn command_authorization_still_requires_primitive_link_permission() {
    let f = Fixture::with_authorization(template(), Arc::new(DenyLinks))
        .await
        .unwrap();
    assert_eq!(
        f.apply(params(), None, false).await.unwrap_err().code,
        ErrorCode::Forbidden
    );
    f.assert_empty().await;
}

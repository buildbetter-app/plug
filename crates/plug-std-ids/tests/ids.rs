use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use plug_kernel::{AllowAllAuthorization, Kernel, StaticAuthentication};
use plug_model::{
    ApiError, ChangeSet, NodeId, NodeTypeDef, OntologyDocument, Op, PluginId, SpaceId, TypeKey,
};
use plug_plugin_api::{
    ActorContext, ExprEvaluator, GraphPlugin, NodeIdAllocationCtx, StorageDriver,
};
use plug_std_cel::CelEvaluator;
use plug_std_ids::{IdScheme, IdsPlugin, format_prefixed_id};
use plug_store_sqlite::SqliteStorageDriver;
use serde_json::{Value, json};

fn sample_ontology(ids_config: Value) -> OntologyDocument {
    let mut node_types = BTreeMap::new();
    for ty in ["task", "project", "milestone", "release", "_comment"] {
        node_types.insert(
            TypeKey::from(ty),
            NodeTypeDef {
                display_name: ty.into(),
                fields_schema: json!({
                    "type": "object",
                    "properties": {
                        "title": { "type": "string" },
                        "code": { "type": "string" }
                    },
                    "additionalProperties": false
                }),
                compose: Vec::new(),
                indexes: Vec::new(),
            },
        );
    }
    let mut plugins = BTreeMap::new();
    if !ids_config.is_null() {
        plugins.insert(PluginId::from(plug_std_ids::PLUGIN_ID), ids_config);
    }
    OntologyDocument {
        format: "plug.ontology/2".into(),
        version: 1,
        traits: BTreeMap::new(),
        node_types,
        edge_types: BTreeMap::new(),
        plugins,
    }
}

async fn make_kernel(ids_plugin: IdsPlugin) -> (Kernel, ActorContext, SpaceId) {
    let store: Arc<dyn StorageDriver> = Arc::new(SqliteStorageDriver::open_in_memory().await.unwrap());
    let actor = ActorContext::system("test");
    let kernel = Kernel::new(
        store,
        vec![Arc::new(StaticAuthentication {
            actor: actor.clone(),
        })],
        vec![Arc::new(AllowAllAuthorization)],
        vec![Arc::new(ids_plugin) as Arc<dyn GraphPlugin>],
        Vec::new(),
    );
    (kernel, actor, SpaceId::parse("bb-space").unwrap())
}

#[tokio::test]
async fn auto_increment_per_space_and_per_type_prefixes_with_batch_and_dry_run_safety() {
    let eval: Arc<dyn ExprEvaluator> = Arc::new(CelEvaluator);
    let (kernel, actor, space) = make_kernel(IdsPlugin::new(Some(eval))).await;
    let ont = sample_ontology(json!({
        "space_prefix": "bb",
        "separator": "-",
        "types": {
            "task":      { "prefix": "task", "scheme": "auto_increment" },
            "project":   { "prefix": "proj", "scheme": "auto_increment" },
            "milestone": { "prefix": "mile", "scheme": "auto_increment" }
        }
    }));
    kernel.create_space(&actor, space.clone(), ont, None).await.unwrap();

    // Dry-run must NOT advance persisted sequence counters.
    let dry = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: Some("$t".into()),
                    node_type: "task".into(),
                    fields: json!({"title": "dry"}).as_object().unwrap().clone(),
                }],
                expect: vec![],
            },
            None,
            true,
        )
        .await
        .unwrap();
    assert_eq!(dry.results[0].node_id.unwrap().as_str(), "bb-task-1");

    // Batch creating multiple nodes of different types in ONE ChangeSet must increment cleanly.
    let commit = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: Some("$p1".into()),
                        node_type: "project".into(),
                        fields: json!({"title": "Ops"}).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$m1".into()),
                        node_type: "milestone".into(),
                        fields: json!({"title": "M1"}).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$t1".into()),
                        node_type: "task".into(),
                        fields: json!({"title": "First"}).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$t2".into()),
                        node_type: "task".into(),
                        fields: json!({"title": "Second"}).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: Some("$c1".into()),
                        node_type: "_comment".into(),
                        fields: json!({"title": "System"}).as_object().unwrap().clone(),
                    },
                ],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();

    assert_eq!(commit.results[0].node_id.unwrap().as_str(), "bb-proj-1");
    assert_eq!(commit.results[1].node_id.unwrap().as_str(), "bb-mile-1");
    assert_eq!(commit.results[2].node_id.unwrap().as_str(), "bb-task-1");
    assert_eq!(commit.results[3].node_id.unwrap().as_str(), "bb-task-2");
    // Unlisted system type falls back to 26-char ULID.
    let comment_id = commit.results[4].node_id.unwrap();
    assert_eq!(comment_id.as_str().len(), 26);

    // Next transaction continues right where the counters left off.
    let next = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![Op::CreateNode {
                    temp_key: None,
                    node_type: "task".into(),
                    fields: json!({"title": "Third"}).as_object().unwrap().clone(),
                }],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(next.results[0].node_id.unwrap().as_str(), "bb-task-3");
}

#[tokio::test]
async fn random_hex_and_custom_cel_and_custom_rust_scheme_plugins() {
    struct StaticRustScheme;

    #[async_trait]
    impl IdScheme for StaticRustScheme {
        fn name(&self) -> &str {
            "org_slug"
        }

        async fn generate(
            &self,
            prefix: &str,
            separator: &str,
            _config: &Value,
            ctx: &mut NodeIdAllocationCtx<'_>,
        ) -> Result<NodeId, ApiError> {
            let code = ctx
                .fields
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("x");
            format_prefixed_id(prefix, separator, code)
        }
    }

    let eval: Arc<dyn ExprEvaluator> = Arc::new(CelEvaluator);
    let plugin = IdsPlugin::new(Some(eval)).with_scheme(Arc::new(StaticRustScheme));
    let (kernel, actor, space) = make_kernel(plugin).await;

    let ont = sample_ontology(json!({
        "space_prefix": "bb",
        "separator": "-",
        "types": {
            "task": {
                "prefix": "task",
                "scheme": "random_hex",
                "config": { "length": 8 }
            },
            "project": {
                "prefix": "proj",
                "scheme": "org_slug"
            },
            "release": {
                "prefix": "rel",
                "scheme": "custom",
                "config": {
                    "use_sequence": true,
                    "expr": "prefix + separator + 'v' + string(seq)"
                }
            }
        }
    }));
    kernel.create_space(&actor, space.clone(), ont, None).await.unwrap();

    let commit = kernel
        .apply_tx(
            &actor,
            &space,
            ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: None,
                        node_type: "task".into(),
                        fields: json!({"title": "Hex"}).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: None,
                        node_type: "project".into(),
                        fields: json!({"title": "Core", "code": "core"}).as_object().unwrap().clone(),
                    },
                    Op::CreateNode {
                        temp_key: None,
                        node_type: "release".into(),
                        fields: json!({"title": "R1"}).as_object().unwrap().clone(),
                    },
                ],
                expect: vec![],
            },
            None,
            false,
        )
        .await
        .unwrap();

    let task_id = commit.results[0].node_id.unwrap();
    assert!(task_id.as_str().starts_with("bb-task-"));
    let suffix = task_id.as_str().strip_prefix("bb-task-").unwrap();
    assert_eq!(suffix.len(), 8);
    assert!(suffix.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    assert_eq!(commit.results[1].node_id.unwrap().as_str(), "bb-proj-core");
    assert_eq!(commit.results[2].node_id.unwrap().as_str(), "bb-rel-v1");
}

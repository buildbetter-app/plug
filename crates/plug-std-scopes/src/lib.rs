//! Scope hierarchy edges point from a child scope to a parent scope. Each
//! child type selects its own edge kind. Multiple parents form a bounded DAG.
mod authorization;
mod hierarchy;
pub use authorization::ScopesOverlayAuthorizationPlugin;

use async_trait::async_trait;
use hierarchy::ScopeView;
use plug_model::*;
use plug_plugin_api::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub const PLUGIN_ID: &str = "std.scopes";
const SCOPE: &str = "std.scope";
const SCOPED: &str = "std.scoped";
const MAX_DEPTH: usize = 32;

fn violation(msg: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::OntologyViolation, msg)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ScopeConfig {
    active_when: Option<String>,
    allow_overlay: bool,
    allow_nesting: bool,
    hierarchy_edge: Option<EdgeKindKey>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScopeOverlay {
    pub additional_fields_schema: BTreeMap<TypeKey, Value>,
    pub forbid_rules: Vec<OverlayForbidRule>,
}

/// A predicate returning true forbids the action. Empty actions applies to all.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayForbidRule {
    pub when: String,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub effect: ForbidEffect,
}

#[derive(Default, Serialize, Deserialize)]
pub enum ForbidEffect {
    #[default]
    #[serde(rename = "forbid", alias = "deny", alias = "Deny", alias = "Forbid")]
    Forbid,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    overlays: BTreeMap<NodeId, ScopeOverlay>,
}

struct LocalSchemas;
impl jsonschema::Retrieve for LocalSchemas {
    fn retrieve(
        &self,
        _: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err("scope overlay schemas must be self-contained".into())
    }
}

struct Policy {
    scopes: BTreeMap<TypeKey, ScopeConfig>,
    scoped: BTreeSet<TypeKey>,
    overlays: BTreeMap<NodeId, ScopeOverlay>,
    validators: BTreeMap<(NodeId, TypeKey), jsonschema::Validator>,
}

impl Policy {
    fn compile(doc: &OntologyDocument, eval: Option<&dyn ExprEvaluator>) -> Result<Self, ApiError> {
        let config: Settings = doc
            .plugins
            .get(&PLUGIN_ID.into())
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()
            .map_err(|e| violation(format!("invalid scope overlays: {e}")))?
            .unwrap_or_default();
        let validate_expr = |s: &str| {
            eval.ok_or_else(|| violation("scope predicate requires an ExprEvaluator"))?
                .validate_expr(s)
        };
        let mut scopes = BTreeMap::new();
        let mut scoped = BTreeSet::new();
        for (ty, def) in &doc.node_types {
            for usage in &def.compose {
                match usage.trait_key.as_str() {
                    SCOPE => {
                        let cfg: ScopeConfig = if usage.config.is_null() {
                            ScopeConfig::default()
                        } else {
                            serde_json::from_value(usage.config.clone())
                                .map_err(|e| violation(e.to_string()))?
                        };
                        if let Some(edge) = &cfg.hierarchy_edge
                            && !doc.edge_types.contains_key(edge)
                        {
                            return Err(violation(format!("unknown scope hierarchy edge {edge}")));
                        }
                        if let Some(expr) = &cfg.active_when {
                            validate_expr(expr)?;
                        }
                        scopes.insert(ty.clone(), cfg);
                    }
                    SCOPED => {
                        scoped.insert(ty.clone());
                    }
                    _ => {}
                }
            }
        }
        let mut validators = BTreeMap::new();
        for (scope, overlay) in &config.overlays {
            for (ty, schema) in &overlay.additional_fields_schema {
                if !doc.node_types.contains_key(ty) {
                    return Err(violation(format!("unknown overlay node type {ty}")));
                }
                // The kernel already enforces the base schema. Validating the
                // additional schema independently is exactly their conjunction.
                let validator = jsonschema::draft202012::options()
                    .with_retriever(LocalSchemas)
                    .build(schema)
                    .map_err(|e| violation(format!("invalid overlay schema: {e}")))?;
                validators.insert((*scope, ty.clone()), validator);
            }
            for rule in &overlay.forbid_rules {
                validate_expr(&rule.when)?;
            }
        }
        Ok(Self {
            scopes,
            scoped,
            overlays: config.overlays,
            validators,
        })
    }
}

/// The document is immutable for a commit. Cache one compiled version so
/// query authorization and writes reuse the same schema validators.
#[derive(Clone, Default)]
pub struct ScopesPlugin {
    evaluator: Option<Arc<dyn ExprEvaluator>>,
    cache: Arc<std::sync::Mutex<Option<CachedPolicy>>>,
}
struct CachedPolicy {
    doc: OntologyDocument,
    policy: Arc<Policy>,
}

impl ScopesPlugin {
    pub fn new(evaluator: Option<Arc<dyn ExprEvaluator>>) -> Self {
        Self {
            evaluator,
            ..Default::default()
        }
    }
    fn policy(&self, doc: &OntologyDocument) -> Result<Arc<Policy>, ApiError> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| violation("scope policy cache unavailable"))?;
        if let Some(hit) = cache.as_ref()
            && &hit.doc == doc
        {
            return Ok(hit.policy.clone());
        }
        let policy = Arc::new(Policy::compile(doc, self.evaluator.as_deref())?);
        *cache = Some(CachedPolicy {
            doc: doc.clone(),
            policy: policy.clone(),
        });
        Ok(policy)
    }

    pub fn authorization(
        &self,
        store: Arc<dyn StorageDriver>,
        clock: Arc<dyn Clock>,
    ) -> ScopesOverlayAuthorizationPlugin {
        ScopesOverlayAuthorizationPlugin::new(self.clone(), store, clock)
    }
}

#[async_trait]
impl GraphPlugin for ScopesPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        let plain = TraitDef {
            key: SCOPE.into(),
            owner_plugin: Some(PLUGIN_ID.into()),
            config_schema: json!({"type":["object","null"],"properties":{
            "active_when":{"type":"string"},"allow_nesting":{"type":"boolean"},"hierarchy_edge":{"type":"string"},"allow_overlay":{"type":"boolean"}},"additionalProperties":false}),
            fields_schema: json!({"type":"object"}),
            owned_fields: vec![],
            allow_direct_write: false,
            indexes: vec![],
        };
        let scoped = TraitDef {
            key: SCOPED.into(),
            config_schema: json!({"type":["object","null"],"additionalProperties":false}),
            fields_schema: json!({"type":"object","properties":{"scope_id":{"type":["string","null"]}}}),
            indexes: vec![IndexDef {
                name: "std_scope_by_type".into(),
                keys: vec!["fields.scope_id".into(), "$node_type".into()],
                sparse: true,
                unique: false,
            }],
            ..plain.clone()
        };
        GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: PLUGIN_ID.into(),
            traits: vec![plain, scoped],
            commands: vec![],
            default_node_types: Default::default(),
            default_edge_types: Default::default(),
        }
    }
    fn validate_ontology(&self, ctx: &OntologyCompileView<'_>) -> Result<(), ApiError> {
        self.policy(ctx.ontology).map(|_| ())
    }

    async fn before_commit_validate(&self, ctx: &ValidationPhaseCtx<'_>) -> Result<(), ApiError> {
        let policy = self.policy(ctx.ontology)?;
        let view = ScopeView {
            policy: &policy,
            reader: ctx.reader,
            doc: ctx.ontology,
            actor: ctx.actor,
            space: ctx.space_id,
            now: ctx.now_ms,
            eval: self.evaluator.as_deref(),
        };
        let mut roots = BTreeSet::new();
        for diff in ctx.node_diffs {
            if let Some(node) = &diff.after {
                view.validate(node).await?;
            }
            if diff.before.is_some()
                && policy
                    .scopes
                    .get(&diff.node_type)
                    .is_some_and(|cfg| diff.after.is_none() || cfg.active_when.is_some())
            {
                roots.insert(diff.node_id);
            }
        }
        for edge in ctx.added_edges.iter().chain(ctx.removed_edges) {
            if policy
                .scopes
                .values()
                .any(|cfg| cfg.hierarchy_edge.as_ref() == Some(&edge.kind))
                && let Some(child) = ctx.reader.get_node(edge.from).await?
                && policy
                    .scopes
                    .get(&child.node_type)
                    .and_then(|cfg| cfg.hierarchy_edge.as_ref())
                    == Some(&edge.kind)
            {
                roots.insert(child.id);
            }
        }
        if !roots.is_empty() {
            view.validate_subtrees(roots).await?;
        }
        Ok(())
    }

    async fn before_rail_apply(
        &self,
        space: &SpaceId,
        actor: &ActorContext,
        doc: &OntologyDocument,
        reader: &dyn StorageReader,
        now: i64,
    ) -> Result<(), ApiError> {
        let policy = self.policy(doc)?;
        ScopeView {
            policy: &policy,
            reader,
            doc,
            actor,
            space,
            now,
            eval: self.evaluator.as_deref(),
        }
        .validate_all()
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_schemas_support_draft_2020_12_and_local_references() {
        let id = NodeId::new();
        let mut doc: OntologyDocument = serde_json::from_value(json!({
            "format": "plug.ontology/2", "version": 1, "node_types": {"t": {"display_name":"T"}}
        }))
        .unwrap();
        doc.plugins.insert(PLUGIN_ID.into(), json!({"overlays": {id.to_string(): {
            "additional_fields_schema": {"t": {
                "$defs": {"first": {"type":"integer"}},
                "properties": {"items": {"type":"array","prefixItems":[{"$ref":"#/$defs/first"}],"items":false}}
            }}
        }}}));
        let policy = Policy::compile(&doc, None).unwrap();
        let schema = &policy.validators[&(id, "t".into())];
        assert!(schema.is_valid(&json!({"items":[2]})));
        assert!(!schema.is_valid(&json!({"items":[2,3]})));
        assert!(!schema.is_valid(&json!({"items":["2"]})));
        doc.plugins.get_mut(&PLUGIN_ID.into()).unwrap()["overlays"][id.to_string()]["additional_fields_schema"]
            ["t"] = json!({"$ref":"urn:missing:external"});
        assert!(Policy::compile(&doc, None).is_err());
    }
}

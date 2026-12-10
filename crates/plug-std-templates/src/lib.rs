//! Atomic expansion of ontology-defined templates into kernel graph operations.
mod spec;

use std::{collections::BTreeMap, fmt::Display, sync::Arc};

use async_trait::async_trait;
use plug_model::graph::JsonMap;
use plug_model::{
    ApiError, ChangeSet, EndpointInput, ErrorCode, NodeId, NodeRef, Op, Precondition, SpaceId,
};
use plug_plugin_api::{
    ActorContext, ExprEvalCtx, ExprEvaluator, GraphPlugin, GraphPluginManifest,
    OntologyCompileView, PluginCommand, PluginCommandPlan, PluginCommandSpec, StorageReader,
};
use serde::Deserialize;
use serde_json::{Value, json};
use spec::{Part, Spec, key_parts, templates};
pub use spec::{TemplateDef, TemplateEdgeSpec, TemplateNodeSpec};

pub const PLUGIN_ID: &str = "std.templates";
const MAX_NODES: usize = 200;
const MAX_OPS: usize = 1_000;

#[derive(Default)]
pub struct TemplatesPlugin {
    evaluator: Option<Arc<dyn ExprEvaluator>>,
}

fn invalid(msg: impl Display) -> ApiError {
    ApiError::new(ErrorCode::InvalidRequest, msg.to_string())
}
fn ontology_error(msg: impl Display) -> ApiError {
    ApiError::new(ErrorCode::OntologyViolation, msg.to_string())
}
fn at(mut err: ApiError, location: &str) -> ApiError {
    err.message = format!("{location}: {}", err.message);
    err
}

impl TemplatesPlugin {
    pub fn new(evaluator: Option<Arc<dyn ExprEvaluator>>) -> Self {
        Self { evaluator }
    }

    fn evaluator(&self) -> Result<&dyn ExprEvaluator, ApiError> {
        self.evaluator
            .as_deref()
            .ok_or_else(|| ontology_error("template expressions require an ExprEvaluator"))
    }

    fn check_expr(&self, expr: &str, location: &str) -> Result<(), ApiError> {
        self.evaluator()
            .and_then(|e| e.validate_expr(expr))
            .map_err(|e| at(e, location))
    }

    fn check_key(&self, key: &str) -> Result<(), ApiError> {
        for part in key_parts(key).map_err(ontology_error)? {
            if let Part::Expression(expr) = part {
                self.check_expr(expr, key)?;
            }
        }
        Ok(())
    }

    async fn eval(
        &self,
        expr: &str,
        ctx: &ExprEvalCtx<'_>,
        label: &str,
    ) -> Result<Value, ApiError> {
        self.evaluator()?
            .eval_value(expr, ctx)
            .await
            .map_err(|e| at(e, label))
    }

    async fn render_key(&self, key: &str, ctx: &ExprEvalCtx<'_>) -> Result<String, ApiError> {
        let mut result = String::new();
        for part in key_parts(key)? {
            match part {
                Part::Literal(s) => result.push_str(s),
                Part::Expression(expr) => match self.eval(expr, ctx, key).await? {
                    Value::String(s) => result.push_str(&s),
                    Value::Number(n) => result.push_str(&n.to_string()),
                    Value::Bool(b) => result.push_str(if b { "true" } else { "false" }),
                    _ => {
                        return Err(invalid(format!(
                            "{key}: interpolation requires a non-null scalar"
                        )));
                    }
                },
            }
        }
        if result[1..].trim().is_empty() {
            return Err(invalid(format!("{key}: empty expanded key")));
        }
        NodeRef::temp_key(result.as_str()).map_err(|e| at(e, key))?;
        Ok(result)
    }

    async fn properties(
        &self,
        spec: Spec<'_>,
        ctx: &ExprEvalCtx<'_>,
        label: &str,
    ) -> Result<JsonMap, ApiError> {
        let mut props = JsonMap::new();
        for (name, expr) in spec.properties() {
            props.insert(
                name.clone(),
                self.eval(expr, ctx, &format!("{label}.{name}")).await?,
            );
        }
        Ok(props)
    }

    async fn endpoint(
        &self,
        source: &str,
        ctx: &ExprEvalCtx<'_>,
        label: &str,
        allow_external: bool,
    ) -> Result<EndpointInput, ApiError> {
        if source.starts_with('$') {
            let key = self.render_key(source, ctx).await?;
            return Ok(EndpointInput::Local(NodeRef::TempKey(key.into())));
        }
        let value = self.eval(source, ctx, label).await?;
        let endpoint = match value {
            Value::String(s) if s.starts_with('$') => {
                EndpointInput::Local(NodeRef::temp_key(s).map_err(|e| at(e, label))?)
            }
            Value::String(s) => match s.parse::<NodeId>() {
                Ok(id) => EndpointInput::Local(NodeRef::Id(id)),
                Err(_) if allow_external => EndpointInput::External(s.into()),
                Err(e) => return Err(at(e, label)),
            },
            other => serde_json::from_value(other)
                .map_err(|e| invalid(format!("{label}: invalid endpoint: {e}")))?,
        };
        if let EndpointInput::Local(NodeRef::TempKey(key)) = &endpoint {
            NodeRef::temp_key(key.clone()).map_err(|e| at(e, label))?;
        }
        Ok(endpoint)
    }

    async fn expand(
        &self,
        template: &TemplateDef,
        ctx: &mut ExprEvalCtx<'_>,
    ) -> Result<Vec<Op>, ApiError> {
        let mut ops = Vec::new();
        let mut node_count = 0;
        for spec in template.specs() {
            let label = spec.label();
            let (for_each, when) = spec.iteration();
            ctx.vars.insert("item".into(), Value::Null);
            ctx.vars.insert("index".into(), json!(0));
            let items = if let Some(expr) = for_each {
                match self.eval(expr, ctx, &format!("{label}.for_each")).await? {
                    Value::Array(items) => items,
                    _ => return Err(invalid(format!("{label}.for_each must evaluate to a list"))),
                }
            } else {
                vec![Value::Null]
            };
            for (index, item) in items.into_iter().enumerate() {
                ctx.vars.insert("item".into(), item);
                ctx.vars.insert("index".into(), json!(index));
                if let Some(expr) = when
                    && !self
                        .evaluator()?
                        .eval_bool(expr, ctx)
                        .await
                        .map_err(|e| at(e, &format!("{label}.when")))?
                {
                    continue;
                }
                if ops.len() == MAX_OPS {
                    return Err(ApiError::new(
                        ErrorCode::PayloadTooLarge,
                        format!("{label}: template exceeds {MAX_OPS} operations"),
                    ));
                }
                ops.push(match spec {
                    Spec::Node(n) => {
                        if node_count == MAX_NODES {
                            return Err(ApiError::new(
                                ErrorCode::PayloadTooLarge,
                                format!("{label}: template exceeds {MAX_NODES} nodes"),
                            ));
                        }
                        node_count += 1;
                        let key = self.render_key(&n.temp_key, ctx).await?;
                        Op::CreateNode {
                            fields: self.properties(spec, ctx, &key).await?,
                            temp_key: Some(key.into()),
                            node_type: n.node_type.clone(),
                        }
                    }
                    Spec::Edge(e) => {
                        let EndpointInput::Local(from) = self
                            .endpoint(&e.from, ctx, &format!("{label}.from"), false)
                            .await?
                        else {
                            return Err(invalid(format!(
                                "{label}.from must identify a local node"
                            )));
                        };
                        let to = self
                            .endpoint(&e.to, ctx, &format!("{label}.to"), true)
                            .await?;
                        let property_key = match (&from, &to) {
                            (_, EndpointInput::Local(NodeRef::TempKey(key)))
                            | (NodeRef::TempKey(key), _) => key.as_str(),
                            _ => &label,
                        };
                        let props = self
                            .properties(spec, ctx, property_key)
                            .await
                            .map_err(|e| at(e, &label))?;
                        Op::LinkEdge {
                            from,
                            kind: e.kind.clone(),
                            to,
                            props,
                        }
                    }
                });
            }
        }
        Ok(ops)
    }
}

#[derive(Deserialize)]
struct Apply {
    template_id: String,
    params: Value,
}

#[async_trait]
impl GraphPlugin for TemplatesPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: PLUGIN_ID.into(),
            traits: vec![],
            default_node_types: BTreeMap::new(),
            default_edge_types: BTreeMap::new(),
            commands: vec![PluginCommandSpec {
                name: "template.apply".into(),
                description: "Instantiate a parameterized graph template.".into(),
                params_schema: json!({"type":"object","required":["template_id","params"],"properties":{
                    "template_id":{"type":"string"},"params":{}
                }}),
            }],
        }
    }

    fn validate_ontology(&self, ctx: &OntologyCompileView<'_>) -> Result<(), ApiError> {
        let Some(all) = templates(ctx.ontology)? else {
            return Ok(());
        };
        for (id, raw) in all {
            let template: TemplateDef = TemplateDef::deserialize(raw)
                .map_err(|e| ontology_error(format!("template '{id}': {e}")))?;
            if id != &template.id || id.is_empty() {
                return Err(ontology_error(format!(
                    "template id '{}' must match key '{id}'",
                    template.id
                )));
            }
            if let Some(dialect) = template.params_schema.get("$schema")
                && dialect.as_str().is_none_or(|s| {
                    s.trim_end_matches('#') != "https://json-schema.org/draft/2020-12/schema"
                })
            {
                return Err(ontology_error(format!(
                    "{id}.params_schema must use Draft 2020-12"
                )));
            }
            jsonschema::draft202012::meta::validate(&template.params_schema)
                .map_err(|e| ontology_error(format!("{id}.params_schema: {e}")))?;
            jsonschema::validator_for(&template.params_schema)
                .map_err(|e| ontology_error(format!("{id}.params_schema: {e}")))?;
            for spec in template.specs() {
                let label = spec.label();
                match spec {
                    Spec::Node(n) => {
                        if !ctx.ontology.node_types.contains_key(&n.node_type) {
                            return Err(ontology_error(format!(
                                "{label}: unknown node_type '{}'",
                                n.node_type
                            )));
                        }
                        self.check_key(&n.temp_key)?;
                    }
                    Spec::Edge(e) => {
                        if !ctx.ontology.edge_types.contains_key(&e.kind) {
                            return Err(ontology_error(format!(
                                "{label}: unknown edge kind '{}'",
                                e.kind
                            )));
                        }
                        for (field, endpoint) in [("from", &e.from), ("to", &e.to)] {
                            if endpoint.starts_with('$') {
                                self.check_key(endpoint)?;
                            } else {
                                self.check_expr(endpoint, &format!("{label}.{field}"))?;
                            }
                        }
                    }
                }
                let (each, when) = spec.iteration();
                for (field, expr) in [("for_each", each), ("when", when)] {
                    if let Some(expr) = expr {
                        self.check_expr(expr, &format!("{label}.{field}"))?;
                    }
                }
                for (field, expr) in spec.properties() {
                    self.check_expr(expr, &format!("{label}.{field}"))?;
                }
            }
        }
        Ok(())
    }

    async fn handle_command(
        &self,
        space_id: &SpaceId,
        actor: &ActorContext,
        cmd: &PluginCommand,
        reader: &dyn StorageReader,
        now_ms: i64,
    ) -> Result<PluginCommandPlan, ApiError> {
        if cmd.name != "template.apply" {
            return Err(invalid(format!("unknown command '{}'", cmd.name)));
        }
        let p: Apply = Apply::deserialize(&cmd.params).map_err(invalid)?;
        let rev = reader.space_meta().await?.ontology_rev;
        let doc = reader
            .get_ontology(rev)
            .await?
            .ok_or_else(|| ontology_error("missing current ontology"))?;
        let raw = templates(&doc)?
            .and_then(|all| all.get(&p.template_id))
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("unknown template '{}'", p.template_id),
                )
            })?;
        let template: TemplateDef = TemplateDef::deserialize(raw).map_err(ontology_error)?;
        jsonschema::draft202012::new(&template.params_schema)
            .map_err(ontology_error)?
            .validate(&p.params)
            .map_err(|e| invalid(format!("{}.params: {e}", p.template_id)))?;
        let mut ctx = ExprEvalCtx {
            space_id,
            actor,
            now_ms,
            ontology: Some(&doc),
            reader,
            vars: BTreeMap::from([
                ("params".into(), p.params),
                ("actor".into(), json!(actor)),
                ("now_ms".into(), json!(now_ms)),
            ]),
        };
        let ops = self.expand(&template, &mut ctx).await?;
        Ok(PluginCommandPlan {
            changeset: ChangeSet {
                ops,
                expect: vec![Precondition {
                    target: None,
                    rev: None,
                    ontology_rev: Some(rev),
                    field: None,
                    value_hash: None,
                }],
            },
            ..Default::default()
        })
    }
}

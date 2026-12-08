use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use plug_model::{ApiError, ErrorCode, OntologyDocument};
use plug_plugin_api::{
    AuthorizationAction, AuthorizationDecision, AuthorizationPlugin, AuthorizationRequest,
    AuthorizationResource, Clock, ExprEvalCtx, ExprEvaluator, SystemClock,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{CelEvaluator, PLUGIN_ID, config_field, node_value, violation};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEffect {
    #[serde(alias = "Permit")]
    Permit,
    #[serde(alias = "Forbid")]
    Forbid,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CelPolicyDef {
    pub id: String,
    pub effect: PolicyEffect,
    pub when: String,
}

pub(crate) fn policies(doc: &OntologyDocument) -> Result<Option<Vec<CelPolicyDef>>, ApiError> {
    config_field(doc, "policies")?
        .map(Vec::deserialize)
        .transpose()
        .map_err(violation)
}

/// Uses the active ontology in the supplied snapshot, including rail-plan overlays.
/// A configured policies list (even an empty one) supersedes the static fallback.
/// A matching or failing forbid returns `Deny` with its policy ID. At least one
/// matching permit gives `Allow` when all forbids evaluate to false. Otherwise
/// the plugin abstains and the kernel applies its default-deny chain.
///
/// `action` uses the API's snake-case action name. A patch exposes
/// `changed_fields`, `before`, and `after`. `node` is the current resource
/// (the prior version for deletes). A command exposes `plugin_id`, `name` and
/// `params` on `command`. Unavailable resources are null.
pub struct CelAuthorizationPlugin {
    fallback: Vec<CelPolicyDef>,
    clock: Arc<dyn Clock>,
}

impl Default for CelAuthorizationPlugin {
    fn default() -> Self {
        Self {
            fallback: Vec::new(),
            clock: Arc::new(SystemClock),
        }
    }
}

impl CelAuthorizationPlugin {
    /// Validate static rules up front. The default constructor uses no fallback rules.
    pub fn with_fallback(policies: Vec<CelPolicyDef>) -> Result<Self, ApiError> {
        for policy in &policies {
            CelEvaluator.validate_expr(&policy.when)?;
        }
        Ok(Self {
            fallback: policies,
            ..Self::default()
        })
    }

    /// Share the kernel clock when using a custom time source.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

fn bindings(req: &AuthorizationRequest<'_>) -> BTreeMap<String, Value> {
    let (mut node, mut before, mut after, mut edge, mut command) = (
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
    );
    match &req.resource {
        AuthorizationResource::Node(n) => node = node_value(n),
        AuthorizationResource::NodeMutation {
            before: old,
            after: new,
        } => {
            node = new.or(*old).map(node_value).unwrap_or_default();
            before = old.map(node_value).unwrap_or_default();
            after = new.map(node_value).unwrap_or_default();
        }
        AuthorizationResource::Edge(e) => edge = json!(e),
        AuthorizationResource::CommandPayload(params) => {
            if let AuthorizationAction::PluginCommand {
                plugin_id,
                command: name,
            } = &req.action
            {
                command = json!({"plugin_id": plugin_id, "name": name, "params": params});
            }
        }
        AuthorizationResource::Space | AuthorizationResource::Blob(_) => {}
    }
    let fields = match &req.action {
        AuthorizationAction::PatchNode { changed_fields } => json!(changed_fields),
        _ => json!([]),
    };
    BTreeMap::from([
        ("action".into(), json!(req.action.action_name())),
        ("changed_fields".into(), fields),
        ("node".into(), node),
        ("old_node".into(), before.clone()),
        ("new_node".into(), after.clone()),
        ("before".into(), before),
        ("after".into(), after),
        ("edge".into(), edge),
        ("command".into(), command),
    ])
}

#[async_trait]
impl AuthorizationPlugin for CelAuthorizationPlugin {
    fn id(&self) -> &str {
        PLUGIN_ID
    }

    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        let meta = req.reader.space_meta().await?;
        let ontology = req
            .reader
            .get_ontology(meta.ontology_rev)
            .await?
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::AuthorizationUnavailable,
                    "active ontology missing from snapshot",
                )
            })?;
        let active = policies(&ontology)?;
        let rules = active.as_deref().unwrap_or(&self.fallback);
        let ctx = ExprEvalCtx {
            space_id: req.space_id,
            actor: req.actor,
            now_ms: self.clock.now_ms(),
            ontology: Some(&ontology),
            reader: req.reader,
            vars: bindings(req),
        };
        let mut decision = AuthorizationDecision::Abstain;
        for rule in rules {
            let matches = CelEvaluator.eval_bool(&rule.when, &ctx).await;
            match (rule.effect, matches) {
                (PolicyEffect::Forbid, Ok(true) | Err(_)) => {
                    return Ok(AuthorizationDecision::Deny {
                        reason: format!("access denied by policy '{}'", rule.id),
                        policy_id: Some(rule.id.as_str().into()),
                    });
                }
                (PolicyEffect::Permit, Ok(true)) => decision = AuthorizationDecision::Allow,
                _ => {}
            }
        }
        Ok(decision)
    }
}

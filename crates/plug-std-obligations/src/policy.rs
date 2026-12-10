use super::{PLUGIN_ID, node_by_id, policy_key, record_target};
use plug_model::{
    ApiError, EdgeKindKey, Endpoint, ErrorCode, Node, NodeId, OntologyDocument, TraitKey, TypeKey,
};
use plug_plugin_api::{ActorContext, StorageReader};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

fn default_depth() -> u32 {
    8
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObligationPolicyDef {
    #[serde(default)]
    pub eligible_node_types: Vec<TypeKey>,
    #[serde(default)]
    pub eligible_traits: Vec<TraitKey>,
    pub min_approvals: u32,
    #[serde(default)]
    pub dedupe_root_edge: Option<EdgeKindKey>,
    #[serde(default = "default_depth")]
    pub dedupe_max_depth: u32,
    #[serde(default)]
    pub require_human_presence: bool,
    #[serde(default)]
    pub veto_on_any_reject: bool,
    #[serde(default)]
    pub exclude_creator: bool,
    #[serde(default)]
    pub response_schema: Option<Value>,
    #[serde(default)]
    pub allow_custom_response_schema: bool,
    #[serde(default)]
    pub require_matching_response: bool,
}

// Keep the public policy struct usable by callers constructing it with a struct literal.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfiguredPolicy {
    #[serde(flatten)]
    definition: ObligationPolicyDef,
    #[serde(default = "default_dismiss_reasons")]
    pub dismiss_reasons: Vec<String>,
}

impl std::ops::Deref for ConfiguredPolicy {
    type Target = ObligationPolicyDef;
    fn deref(&self) -> &Self::Target {
        &self.definition
    }
}

fn default_dismiss_reasons() -> Vec<String> {
    [
        "proceeded_without_answer",
        "no_longer_needed",
        "superseded",
        "duplicate",
    ]
    .map(String::from)
    .into()
}

struct LocalSchemas;
impl jsonschema::Retrieve for LocalSchemas {
    fn retrieve(
        &self,
        _: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err("obligation response_schema must be self-contained".into())
    }
}

pub(super) fn compile_response_schema(schema: &Value) -> Result<jsonschema::Validator, ApiError> {
    if !schema.is_object() {
        return Err(ApiError::new(
            ErrorCode::OntologyViolation,
            "obligation response_schema must be a JSON Schema object",
        ));
    }
    jsonschema::draft202012::meta::validate(schema).map_err(|e| {
        ApiError::new(
            ErrorCode::OntologyViolation,
            format!("invalid obligation response_schema: {e}"),
        )
    })?;
    jsonschema::draft202012::options()
        .with_retriever(LocalSchemas)
        .build(schema)
        .map_err(|e| {
            ApiError::new(
                ErrorCode::OntologyViolation,
                format!("invalid obligation response_schema: {e}"),
            )
        })
}

pub(super) fn effective_response_schema<'a>(
    obligation: &'a Node,
    policy: &'a ObligationPolicyDef,
) -> Option<&'a Value> {
    obligation
        .fields
        .get("response_schema")
        .or(policy.response_schema.as_ref())
}

pub(super) fn validate_response_value(
    obligation: &Node,
    policy: &ObligationPolicyDef,
    is_approve: bool,
    response: Option<&Value>,
) -> Result<(), ApiError> {
    let Some(schema) = effective_response_schema(obligation, policy) else {
        if response.is_some() {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "obligation has no response_schema; use note for freeform comments",
            ));
        }
        return Ok(());
    };
    let Some(value) = response else {
        if is_approve {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "attestation requires a response matching the obligation's response_schema",
            ));
        }
        return Ok(());
    };
    let validator = compile_response_schema(schema)?;
    validator.validate(value).map_err(|e| {
        ApiError::new(
            ErrorCode::InvalidRequest,
            format!("attestation response failed schema validation: {e}"),
        )
    })
}

pub(super) fn policy(ontology: &OntologyDocument, key: &str) -> Result<ConfiguredPolicy, ApiError> {
    let value = ontology
        .plugins
        .get(&PLUGIN_ID.into())
        .and_then(|v| v.get("policies"))
        .and_then(|v| v.get(key))
        .ok_or_else(|| {
            ApiError::new(
                ErrorCode::OntologyViolation,
                format!("unknown obligation policy '{key}'"),
            )
        })?;
    serde_json::from_value(value.clone()).map_err(|e| {
        ApiError::new(
            ErrorCode::OntologyViolation,
            format!("invalid obligation policy '{key}': {e}"),
        )
    })
}

pub(super) fn principal(actor: &ActorContext) -> Result<NodeId, ApiError> {
    let raw = match actor.claims.get("principal_node_id") {
        Some(value) => value.as_str(),
        None => actor.id.as_str().strip_prefix("node:"),
    };
    raw.and_then(|s| s.parse().ok()).ok_or_else(|| {
        ApiError::new(
            ErrorCode::Forbidden,
            "attestation requires a valid principal node",
        )
    })
}

pub(super) fn presence(actor: &ActorContext) -> bool {
    actor
        .claims
        .get("human_presence_verified")
        .and_then(Value::as_bool)
        == Some(true)
}

/// Reject ambiguous or truncated chains. Treating the last visited node as a root
/// would let a long chain contribute multiple identities to the same quorum.
async fn root(
    reader: &dyn StorageReader,
    start: NodeId,
    policy: &ObligationPolicyDef,
) -> Result<NodeId, ApiError> {
    let Some(kind) = &policy.dedupe_root_edge else {
        return Ok(start);
    };
    let mut current = start;
    let mut visited = BTreeSet::new();
    for depth in 0..=policy.dedupe_max_depth {
        if !visited.insert(current) {
            return Err(ApiError::new(
                ErrorCode::CycleDetected,
                "cycle in counted identity chain",
            ));
        }
        let edges = reader.list_edges_out(current, Some(kind)).await?;
        match edges.as_slice() {
            [] => return Ok(current),
            [edge] => match edge.to {
                Endpoint::Local(next) => current = next,
                Endpoint::External(_) => {
                    return Err(ApiError::new(
                        ErrorCode::EdgeConstraintViolation,
                        "counted identity requires a local root",
                    ));
                }
            },
            _ => {
                return Err(ApiError::new(
                    ErrorCode::EdgeConstraintViolation,
                    "counted identity has multiple parents",
                ));
            }
        }
        if depth == policy.dedupe_max_depth {
            break;
        }
    }
    Err(ApiError::new(
        ErrorCode::ClosureTooLarge,
        "counted identity exceeds dedupe_max_depth",
    ))
}

pub(super) async fn counted_identity(
    reader: &dyn StorageReader,
    ontology: &OntologyDocument,
    actor: &ActorContext,
    obligation: &Node,
) -> Result<NodeId, ApiError> {
    let p = policy(ontology, policy_key(obligation)?)?;
    eligible_identity(reader, ontology, actor, &p, record_target(obligation)?).await
}

pub(super) async fn eligible_identity(
    reader: &dyn StorageReader,
    ontology: &OntologyDocument,
    actor: &ActorContext,
    p: &ObligationPolicyDef,
    target_id: NodeId,
) -> Result<NodeId, ApiError> {
    let who = principal(actor)?;
    let person = node_by_id(reader, who).await?;
    let eligible = p.eligible_node_types.contains(&person.node_type)
        || ontology
            .node_types
            .get(&person.node_type)
            .is_some_and(|ty| {
                ty.compose
                    .iter()
                    .any(|binding| p.eligible_traits.contains(&binding.trait_key))
            });
    if !eligible {
        return Err(ApiError::new(
            ErrorCode::Forbidden,
            "principal does not match the policy's eligible types or traits",
        ));
    }
    if p.require_human_presence && !presence(actor) {
        return Err(ApiError::new(
            ErrorCode::Forbidden,
            "verified human presence is required",
        ));
    }
    if p.exclude_creator {
        let target = node_by_id(reader, target_id).await?;
        if target.created_by == actor.id
            || target
                .created_by
                .as_str()
                .strip_prefix("node:")
                .and_then(|s| s.parse::<NodeId>().ok())
                == Some(who)
        {
            return Err(ApiError::new(
                ErrorCode::Forbidden,
                "the target creator cannot attest",
            ));
        }
    }
    root(reader, who, p).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn no_identity_edge_is_assumed_and_depth_defaults_to_eight() {
        let p: ObligationPolicyDef = serde_json::from_value(json!({"min_approvals":2})).unwrap();
        assert_eq!(p.dedupe_root_edge, None);
        assert_eq!(p.dedupe_max_depth, 8);
        assert!(
            serde_json::from_value::<ObligationPolicyDef>(json!({"min_approvals":-1})).is_err()
        );
    }

    #[test]
    fn policy_extensions_keep_the_existing_unknown_field_check() {
        assert!(
            serde_json::from_value::<ConfiguredPolicy>(
                json!({"min_approvals":1,"exclude_creatr":true})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<ConfiguredPolicy>(
                json!({"min_approvals":1,"dismiss_reasons":["withdrawn"]})
            )
            .is_ok()
        );
    }

    #[test]
    fn invalid_explicit_identity_is_rejected_even_with_a_valid_actor_id() {
        let id = NodeId::new();
        let mut actor = ActorContext::anonymous();
        actor.id = plug_model::ActorId::new(format!("node:{id}")).unwrap();
        assert_eq!(principal(&actor).unwrap(), id);
        actor
            .claims
            .insert("principal_node_id".into(), json!("bad/id"));
        assert_eq!(principal(&actor).unwrap_err().code, ErrorCode::Forbidden);
    }
}

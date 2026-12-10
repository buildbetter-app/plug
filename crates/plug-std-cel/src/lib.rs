//! Common Expression Language bindings for Plug's graph and authorization plugins.
//!
//! Configure both plugins under `ontology.plugins["std.cel"]`. Use
//! [`computed_trait`] to declare the protected fields of each computed node type.
//! CEL nodes expose `id`, `type`, `fields`, `created_by`, and `rev`. All graph
//! lookups use the supplied phase or authorization snapshot.

mod authorization;
mod dependencies;
mod evaluator;
mod graph;
mod helpers;
mod placement;

pub use authorization::{CelAuthorizationPlugin, CelPolicyDef, PolicyEffect};
pub use evaluator::{CelEvaluator, NodePredicateEvaluator};
pub use graph::{CelGraphPlugin, computed_trait};

use plug_model::{ApiError, ErrorCode, Node, OntologyDocument};
use serde_json::{Value, json};

pub const PLUGIN_ID: &str = "std.cel";

fn violation(message: impl std::fmt::Display) -> ApiError {
    ApiError::new(ErrorCode::OntologyViolation, format!("std.cel: {message}"))
}

fn config_field<'a>(doc: &'a OntologyDocument, key: &str) -> Result<Option<&'a Value>, ApiError> {
    let Some(config) = doc.plugins.get(&PLUGIN_ID.into()) else {
        return Ok(None);
    };
    let object = config
        .as_object()
        .ok_or_else(|| violation("plugin config must be an object"))?;
    Ok(object.get(key))
}

/// Standard CEL bindings for an individual graph node.
pub fn node_value(node: &Node) -> Value {
    json!({"id": node.id, "type": node.node_type, "fields": node.fields,
           "created_by": node.created_by, "rev": node.rev})
}

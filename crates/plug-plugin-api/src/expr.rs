use std::collections::BTreeMap;

use async_trait::async_trait;
use plug_model::{ApiError, OntologyDocument, SpaceId};

use crate::authentication::ActorContext;
use crate::storage::StorageReader;

/// Context passed into expression evaluation (guards, `active_when`, template expressions,
/// overlay deny rules, and `before_commit` mutators).
pub struct ExprEvalCtx<'a> {
    pub space_id: &'a SpaceId,
    pub actor: &'a ActorContext,
    pub now_ms: i64,
    pub ontology: Option<&'a OntologyDocument>,
    pub reader: &'a dyn StorageReader,
    /// Arbitrary typed JSON bindings (`node`, `before`, `scope`, `params`, `item`, `action`, `changed_fields`, etc.).
    pub vars: BTreeMap<String, serde_json::Value>,
}

/// Pluggable expression evaluator implemented by `std.cel` (and mockable in unit tests
/// for other `plug-std` crates without circular crate dependencies).
#[async_trait]
pub trait ExprEvaluator: Send + Sync {
    /// Validates expression syntax (and optionally static type rules) at ontology compile time.
    fn validate_expr(&self, expr: &str) -> Result<(), ApiError>;

    /// Evaluates an expression to an arbitrary JSON value.
    async fn eval_value(
        &self,
        expr: &str,
        ctx: &ExprEvalCtx<'_>,
    ) -> Result<serde_json::Value, ApiError>;

    /// Evaluates an expression and requires a boolean result.
    async fn eval_bool(&self, expr: &str, ctx: &ExprEvalCtx<'_>) -> Result<bool, ApiError> {
        let val = self.eval_value(expr, ctx).await?;
        val.as_bool().ok_or_else(|| {
            ApiError::new(
                plug_model::ErrorCode::OntologyViolation,
                format!("expression '{expr}' expected bool result, got {val}"),
            )
        })
    }
}

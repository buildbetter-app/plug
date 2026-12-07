use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    Unauthenticated,
    TokenExpired,
    AuthenticationUnavailable,
    Forbidden,
    AuthorizationUnavailable,
    NotFound,
    AlreadyExists,
    PreconditionFailed,
    WriteConflict,
    IdempotencyKeyReused,
    OntologyViolation,
    OwnedFieldProtected,
    EdgeAlreadyExists,
    EdgeConstraintViolation,
    CycleDetected,
    ClosureTooLarge,
    PlanStale,
    MigrationTooLarge,
    LockoutRefused,
    HistoryGone,
    Fenced,
    BlobNotFound,
    PayloadTooLarge,
    InternalError,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Error)]
#[error("{code:?}: {message}")]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    pub retry_after_ms: Option<u64>,
    pub hint: Option<String>,
    pub details: Option<serde_json::Value>,
}

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let retryable = matches!(
            code,
            ErrorCode::WriteConflict
                | ErrorCode::PreconditionFailed
                | ErrorCode::AuthenticationUnavailable
                | ErrorCode::AuthorizationUnavailable
        );
        Self {
            code,
            message: message.into(),
            retryable,
            retry_after_ms: None,
            hint: None,
            details: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }
}

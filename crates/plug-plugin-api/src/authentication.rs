use std::collections::BTreeMap;

use async_trait::async_trait;
use compact_str::CompactString;
use plug_model::{ActionKey, ActorId, ApiError, NodeId, SpaceId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    Http,
    Mcp,
    UnixSocket,
    Stdio,
    Embedded,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationRequest {
    pub space_id: SpaceId,
    pub transport: TransportKind,
    pub bearer_token: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub client_cert_subject: Option<String>,
    pub remote_addr: Option<String>,
}

/// Hard narrowing ceiling enforced by the kernel before AuthorizationPlugin runs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenCaveats {
    pub allowed_spaces: Option<Vec<SpaceId>>,
    pub allowed_actions: Option<Vec<ActionKey>>,
    pub allowed_targets: Option<Vec<NodeId>>,
    pub expires_at_ms: Option<i64>,
}

/// Opaque caller identity produced by an AuthenticationPlugin.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActorContext {
    pub id: ActorId,
    pub authentication_plugin: CompactString,
    #[serde(default)]
    pub caveats: TokenCaveats,
    #[serde(default)]
    pub claims: serde_json::Map<String, serde_json::Value>,
}

impl ActorContext {
    pub fn anonymous() -> Self {
        Self {
            id: ActorId::anonymous(),
            authentication_plugin: CompactString::const_new("builtin.anonymous_loopback"),
            caveats: TokenCaveats::default(),
            claims: serde_json::Map::new(),
        }
    }

    pub fn system(name: &str) -> Self {
        Self {
            id: ActorId::system(name),
            authentication_plugin: CompactString::const_new("kernel.system"),
            caveats: TokenCaveats::default(),
            claims: serde_json::Map::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum AuthenticationOutcome {
    /// Plugin does not handle these credentials; try the next configured plugin.
    Abstain,
    /// Credentials verified and resolved to an ActorContext.
    Authenticated(ActorContext),
    /// Credentials targeted this plugin's scheme but failed verification (fail closed).
    Rejected(ApiError),
}

#[async_trait]
pub trait AuthenticationPlugin: Send + Sync {
    fn id(&self) -> &str;

    async fn authenticate(
        &self,
        req: &AuthenticationRequest,
    ) -> Result<AuthenticationOutcome, ApiError>;
}

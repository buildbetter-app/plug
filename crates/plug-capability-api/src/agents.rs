use crate::notify::Acceptance;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

// Validate deserialization as strictly as construction, including CLI option prefixes.
macro_rules! identifier {
    ($name:ident) => {
        #[non_exhaustive]
        #[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);
        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
                value.into().try_into()
            }
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl TryFrom<String> for $name {
            type Error = &'static str;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                let bytes = value.as_bytes();
                if bytes.len() > 128
                    || !bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                    || !bytes
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
                {
                    return Err("invalid provider or runtime ID");
                }
                Ok(Self(value))
            }
        }
    };
}
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendMode {
    Queue,
    Interrupt,
}
identifier!(ProviderId);
identifier!(RuntimeAgentId);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Presence {
    Idle,
    Working,
    Starting,
    Offline,
    Archived,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub struct RuntimeAgent {
    pub id: RuntimeAgentId,
    pub provider: ProviderId,
    pub name: String,
    pub presence: Presence,
    pub workspace: Option<WorkspaceRef>,
    pub observed_at_ms: i64,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub struct WorkspaceRef {
    pub id: String,
    pub title: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub struct OutboundMessage {
    pub text: String,
    pub idempotency_key: String, // providers that cannot dedupe say so in capabilities
    pub mode: SendMode,          // Queue | Interrupt
    pub correlation: Option<String>, // the Plug delivery id; echoed by message_status when supported
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub struct SendReceipt {
    pub accepted: Acceptance,
    pub provider_message_id: Option<String>,
    pub at_ms: i64,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MessageStatus {
    Queued,
    Started,
    Completed,
    Unknown,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AgentError {
    Unsupported,
    NotFound,
    Unreachable,
    Timeout,
    Rejected,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
#[derive(Default)]
pub struct MessagingCaps {
    pub queue: bool,
    pub interrupt: bool,
    pub idempotent_send: bool,
    pub message_status: bool,
}

#[async_trait]
pub trait AgentMessaging: Send + Sync {
    fn provider_id(&self) -> &ProviderId;
    fn display_name(&self) -> &str {
        self.provider_id().as_str()
    }
    fn capabilities(&self) -> MessagingCaps;
    async fn send(
        &self,
        to: &RuntimeAgentId,
        msg: &OutboundMessage,
    ) -> Result<SendReceipt, AgentError>;
    async fn presence(
        &self,
        ids: &[RuntimeAgentId],
    ) -> Result<Vec<(RuntimeAgentId, Presence)>, AgentError>;
    async fn message_status(
        &self,
        _to: &RuntimeAgentId,
        _r: &SendReceipt,
    ) -> Result<MessageStatus, AgentError> {
        Err(AgentError::Unsupported) // reserved
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
#[derive(Default)]
pub struct ManagementCaps {
    pub list: bool,
    pub inspect: bool,
    pub workspaces: bool,
    pub spawn: bool,
    pub stop: bool,
    pub archive: bool,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
#[derive(Default)]
pub struct AgentFilter {
    pub include_archived: bool,
    pub workspace: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub struct SpawnSpec {
    pub name: String,
    pub workspace: Option<String>,
    pub initial_message: Option<OutboundMessage>,
    pub options: BTreeMap<String, Value>,
}

#[async_trait]
pub trait AgentManagement: Send + Sync {
    fn provider_id(&self) -> &ProviderId;
    fn display_name(&self) -> &str {
        self.provider_id().as_str()
    }
    fn capabilities(&self) -> ManagementCaps;
    async fn list(&self, filter: &AgentFilter) -> Result<Vec<RuntimeAgent>, AgentError>;
    async fn inspect(&self, id: &RuntimeAgentId) -> Result<RuntimeAgent, AgentError>;
    async fn list_workspaces(&self) -> Result<Vec<WorkspaceRef>, AgentError> {
        Err(AgentError::Unsupported)
    }
    async fn spawn(&self, _spec: &SpawnSpec) -> Result<RuntimeAgent, AgentError> {
        Err(AgentError::Unsupported)
    }
    async fn stop(&self, _id: &RuntimeAgentId) -> Result<(), AgentError> {
        Err(AgentError::Unsupported)
    }
    async fn archive(&self, _id: &RuntimeAgentId) -> Result<(), AgentError> {
        Err(AgentError::Unsupported)
    }
}

impl RuntimeAgent {
    pub fn new(
        id: RuntimeAgentId,
        provider: ProviderId,
        name: String,
        presence: Presence,
        observed_at_ms: i64,
    ) -> Self {
        Self {
            id,
            provider,
            name,
            presence,
            observed_at_ms,
            workspace: None,
        }
    }
}
impl WorkspaceRef {
    pub fn new(id: String, title: Option<String>) -> Self {
        Self { id, title }
    }
}
impl OutboundMessage {
    pub fn queued(text: String, key: String) -> Self {
        Self {
            text,
            correlation: Some(key.clone()),
            idempotency_key: key,
            mode: SendMode::Queue,
        }
    }
}
impl SendReceipt {
    pub fn new(accepted: Acceptance, at_ms: i64) -> Self {
        Self {
            accepted,
            at_ms,
            provider_message_id: None,
        }
    }
}
impl SpawnSpec {
    pub fn new(name: String) -> Self {
        Self {
            name,
            workspace: None,
            initial_message: None,
            options: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wire_ids_cannot_bypass_validation() {
        for bad in ["", "--help", "x/y", "a b", "a\nb", &"x".repeat(129)] {
            assert!(RuntimeAgentId::new(bad).is_err());
            assert!(serde_json::from_value::<ProviderId>(serde_json::json!(bad)).is_err());
        }
        let id = RuntimeAgentId::new("agent-1.test").unwrap();
        assert_eq!(serde_json::json!(id), "agent-1.test");
    }
}

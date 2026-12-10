use async_trait::async_trait;
use plug_model::{NodeId, SpaceId};
use plug_plugin_api::StorageReader;
use serde::{Deserialize, Serialize};

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReplyTarget {
    pub node_id: NodeId,
    pub target: String,
}
impl ReplyTarget {
    pub fn new(node_id: NodeId, target: &str) -> Self {
        Self {
            node_id,
            target: target.into(),
        }
    }
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Notification {
    pub delivery_id: String,
    pub space_id: SpaceId,
    pub subscription_id: String,
    pub rule_label: String,
    #[serde(default)]
    pub anchor: Option<NodeId>,
    #[serde(default)]
    pub reply: Option<ReplyTarget>,
    #[serde(default)]
    pub trigger_actor: Option<String>,
    pub node_ids: Vec<NodeId>,
    pub item_count: usize,
    #[serde(default)]
    pub event_rev: u64,
    pub instruction: String,
}
impl Notification {
    pub fn new(
        delivery_id: String,
        space_id: SpaceId,
        subscription_id: String,
        rule_label: String,
    ) -> Self {
        Self {
            delivery_id,
            space_id,
            subscription_id,
            rule_label,
            anchor: None,
            reply: None,
            trigger_actor: None,
            node_ids: vec![],
            item_count: 0,
            event_rev: 0,
            instruction: String::new(),
        }
    }
}
#[non_exhaustive]
pub struct DeliveryRequest<'a> {
    pub notification: &'a Notification,
    pub subscriber_id: NodeId,
    pub reader: &'a dyn StorageReader,
}
impl<'a> DeliveryRequest<'a> {
    pub fn new(
        notification: &'a Notification,
        subscriber_id: NodeId,
        reader: &'a dyn StorageReader,
    ) -> Self {
        Self {
            notification,
            subscriber_id,
            reader,
        }
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Acceptance {
    Queued,
    Started,
}
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SkipReason {
    RecipientUnbound,
    ProviderMissing,
}
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryError {
    Unreachable,
    Timeout,
    Rejected,
    Unavailable,
}
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryOutcome {
    Accepted(Acceptance),
    Skipped(SkipReason),
}

#[async_trait]
pub trait NotificationSink: Send + Sync {
    fn ids(&self) -> &[&str];
    /// Optional read-only diagnostic used by subscription previews.
    async fn binding(
        &self,
        _reader: &dyn StorageReader,
        _subscriber: NodeId,
    ) -> Result<Option<bool>, DeliveryError> {
        Ok(None)
    }
    async fn deliver(&self, req: &DeliveryRequest<'_>) -> Result<DeliveryOutcome, DeliveryError>;
}

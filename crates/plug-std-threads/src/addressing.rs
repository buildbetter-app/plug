//! Read permission for explicit comment addresses is evaluated with the writer's
//! actual credential, including when the comment is created through a raw changeset.
use async_trait::async_trait;
use plug_model::{ApiError, NodeId, SpaceId};
use plug_plugin_api::{
    ActorContext, AuthorizationDecision, AuthorizationPlugin, AuthorizationRequest,
    AuthorizationResource, StorageReader,
};
use std::future::Future;

pub struct RecipientReadPolicy<F>(F);
impl<F> RecipientReadPolicy<F> {
    pub fn new(reader: F) -> Self {
        Self(reader)
    }
}

#[async_trait]
impl<F, Fut, R> AuthorizationPlugin for RecipientReadPolicy<F>
where
    F: Fn(ActorContext, SpaceId) -> Fut + Send + Sync,
    Fut: Future<Output = Result<R, ApiError>> + Send,
    R: StorageReader,
{
    fn id(&self) -> &str {
        "std.threads.recipient_read"
    }
    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError> {
        let AuthorizationResource::NodeMutation {
            before,
            after: Some(node),
        } = &req.resource
        else {
            return Ok(AuthorizationDecision::Abstain);
        };
        if node.node_type.as_str() != "comment" {
            return Ok(AuthorizationDecision::Abstain);
        }
        let Some(to) = node.fields.get("addressed_to") else {
            return Ok(AuthorizationDecision::Abstain);
        };
        if Some(to) == before.and_then(|n| n.fields.get("addressed_to")) {
            return Ok(AuthorizationDecision::Abstain);
        }
        let deny = || AuthorizationDecision::Deny {
            reason: "unavailable comment recipient".into(),
            policy_id: None,
        };
        let Ok(ids) = serde_json::from_value::<Vec<NodeId>>(to.clone()) else {
            return Ok(deny());
        };
        if ids.len() > 16 {
            return Ok(deny());
        }
        if !ids.is_empty() {
            let view = (self.0)(req.actor.clone(), req.space_id.clone()).await?;
            for id in ids {
                if view.get_node(id).await?.is_none() {
                    return Ok(deny());
                }
            }
        }
        Ok(AuthorizationDecision::Abstain)
    }
}

use async_trait::async_trait;
use plug_model::{ApiError, CommittedEntry, SpaceId};

#[async_trait]
pub trait HookPlugin: Send + Sync {
    fn id(&self) -> &str;

    /// Async notification fired after a commit has been durably persisted.
    /// Receives only public `CommittedEntry` (never `plugin_state`).
    async fn on_after_commit(
        &self,
        space_id: &SpaceId,
        entry: &CommittedEntry,
    ) -> Result<(), ApiError>;
}

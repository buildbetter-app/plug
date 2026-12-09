use async_trait::async_trait;
use compact_str::CompactString;
use plug_model::{ApiError, Digest, Edge, Node, PluginId, SpaceId, TypeKey};
use serde::{Deserialize, Serialize};

use crate::authentication::ActorContext;
use crate::storage::StorageReader;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AuthorizationAction {
    ReadNode,
    ReadEdge,
    ReadBlob,
    CreateNode,
    PatchNode { changed_fields: Vec<CompactString> },
    DeleteNode,
    LinkEdge,
    PatchEdge,
    UnlinkEdge,
    PluginCommand { plugin_id: PluginId, command: CompactString },
    RailPlan,
    RailApply,
    HistoryRedact,
    SpaceAdmin,
}

impl AuthorizationAction {
    pub fn action_name(&self) -> &'static str {
        match self {
            Self::ReadNode => "read_node",
            Self::ReadEdge => "read_edge",
            Self::ReadBlob => "read_blob",
            Self::CreateNode => "create_node",
            Self::PatchNode { .. } => "patch_node",
            Self::DeleteNode => "delete_node",
            Self::LinkEdge => "link_edge",
            Self::PatchEdge => "patch_edge",
            Self::UnlinkEdge => "unlink_edge",
            Self::PluginCommand { .. } => "plugin_command",
            Self::RailPlan => "rail_plan",
            Self::RailApply => "rail_apply",
            Self::HistoryRedact => "history_redact",
            Self::SpaceAdmin => "space_admin",
        }
    }
}

pub enum AuthorizationResource<'a> {
    Space,
    Node(&'a Node),
    NodeMutation {
        before: Option<&'a Node>,
        after: Option<&'a Node>,
    },
    Edge(&'a Edge),
    Blob(Digest),
    CommandPayload(&'a serde_json::Value),
}

pub struct AuthorizationRequest<'a> {
    pub space_id: &'a SpaceId,
    pub actor: &'a ActorContext,
    pub action: AuthorizationAction,
    pub resource: AuthorizationResource<'a>,
    pub reader: &'a dyn StorageReader,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorizationDecision {
    Allow,
    Deny {
        reason: String,
        policy_id: Option<CompactString>,
    },
    Abstain,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryPredicate {
    NodeTypes(Vec<TypeKey>),
    IndexPrefix {
        index_name: CompactString,
        prefix: Vec<u8>,
    },
}

#[async_trait]
pub trait AuthorizationPlugin: Send + Sync {
    fn id(&self) -> &str;

    /// True for Tier 1 Rust and Tier 3 WASM plugins that are safe to re-check inside
    /// the Commit Sequencer. False for Tier 2 HTTP/stdio plugins (which use snapshot + CAS).
    fn is_in_process_safe(&self) -> bool {
        true
    }

    async fn authorize(
        &self,
        req: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationDecision, ApiError>;

    /// Batch authorization for `ReadNode` queries on a single snapshot.
    /// Defaults to calling `authorize` per node.
    async fn authorize_read_nodes_batch(
        &self,
        space_id: &SpaceId,
        actor: &ActorContext,
        nodes: &[Node],
        reader: &dyn StorageReader,
    ) -> Result<Vec<AuthorizationDecision>, ApiError> {
        let mut out = Vec::with_capacity(nodes.len());
        for node in nodes {
            let req = AuthorizationRequest {
                space_id,
                actor,
                action: AuthorizationAction::ReadNode,
                resource: AuthorizationResource::Node(node),
                reader,
            };
            out.push(self.authorize(&req).await?);
        }
        Ok(out)
    }

    /// Batch authorization for `ReadEdge` listings on a single snapshot.
    /// Defaults to calling `authorize` per edge.
    async fn authorize_read_edges_batch(
        &self,
        space_id: &SpaceId,
        actor: &ActorContext,
        edges: &[Edge],
        reader: &dyn StorageReader,
    ) -> Result<Vec<AuthorizationDecision>, ApiError> {
        let mut out = Vec::with_capacity(edges.len());
        for edge in edges {
            let req = AuthorizationRequest {
                space_id,
                actor,
                action: AuthorizationAction::ReadEdge,
                resource: AuthorizationResource::Edge(edge),
                reader,
            };
            out.push(self.authorize(&req).await?);
        }
        Ok(out)
    }

    fn query_filter_pushdown(&self, _actor: &ActorContext) -> Option<QueryPredicate> {
        None
    }
}

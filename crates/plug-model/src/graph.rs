use compact_str::CompactString;
use serde::{Deserialize, Serialize};

use crate::ids::{ActorId, EdgeKindKey, Epoch, Incarnation, NodeId, NodeRef, Revision, SpaceId, TypeKey};

pub type JsonMap = serde_json::Map<String, serde_json::Value>;

/// Bare graph vertex — zero hardcoded domain fields.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub id: NodeId,
    pub space_id: SpaceId,
    pub node_type: TypeKey,
    pub fields: JsonMap,
    pub rev: Revision,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub created_by: ActorId,
}

/// Directed edge target: either a local NodeId inside the same Space or an opaque external URI.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Endpoint {
    Local(NodeId),
    External(CompactString),
}

impl Endpoint {
    pub fn to_kind_tag(&self) -> &'static str {
        match self {
            Endpoint::Local(_) => "local",
            Endpoint::External(_) => "external",
        }
    }

    pub fn to_id_string(&self) -> String {
        match self {
            Endpoint::Local(id) => id.to_string(),
            Endpoint::External(ext) => ext.to_string(),
        }
    }

    pub fn from_parts(to_kind: &str, to_id: &str) -> Result<Self, crate::ApiError> {
        match to_kind {
            "local" => Ok(Endpoint::Local(to_id.parse()?)),
            "external" => Ok(Endpoint::External(CompactString::from(to_id))),
            other => Err(crate::ApiError::new(
                crate::ErrorCode::InternalError,
                format!("unknown endpoint kind '{other}'"),
            )),
        }
    }
}

/// Edge target inside a ChangeSet, allowing `$temp_key` references for local nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum EndpointInput {
    Local(NodeRef),
    External(CompactString),
}

/// Directed property edge with natural composite primary key `(space_id, from, kind, to)`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Edge {
    pub space_id: SpaceId,
    pub from: NodeId,
    pub kind: EdgeKindKey,
    pub to: Endpoint,
    pub props: JsonMap,
    pub rev: Revision,
    pub created_at_ms: i64,
}

/// Per-Space metadata persisted in the `spaces` table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceMeta {
    pub space_id: SpaceId,
    pub incarnation: Incarnation,
    pub head_rev: Revision,
    pub history_floor: Revision,
    pub ontology_rev: u64,
    pub last_commit_ts_ms: i64,
    pub writer_epoch: Epoch,
    pub writer_holder: Option<CompactString>,
    pub lease_expires_at_ms: i64,
}

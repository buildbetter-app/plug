use std::collections::BTreeMap;

use async_trait::async_trait;
use compact_str::CompactString;
use plug_model::{
    ApiError, ChangeSet, Digest, Edge, EdgeDiff, EdgeKindKey, EdgeTypeDef, Node, NodeId, NodeTypeDef,
    OntologyDocument, PluginId, SpaceId, TraitDef, TypeKey,
};
use serde::{Deserialize, Serialize};

use crate::authentication::ActorContext;
use crate::storage::{PluginStateOp, StorageReader};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PluginCommandSpec {
    pub name: CompactString,
    pub description: String,
    pub params_schema: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GraphPluginManifest {
    pub plugin_id: PluginId,
    #[serde(default)]
    pub traits: Vec<TraitDef>,
    #[serde(default)]
    pub default_node_types: BTreeMap<TypeKey, NodeTypeDef>,
    #[serde(default)]
    pub default_edge_types: BTreeMap<EdgeKindKey, EdgeTypeDef>,
    #[serde(default)]
    pub commands: Vec<PluginCommandSpec>,
    #[serde(default)]
    pub skills: Vec<crate::SkillFragment>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PluginCommand {
    pub plugin_id: PluginId,
    pub name: CompactString,
    pub params: serde_json::Value,
}

/// Typed intent produced by `GraphPlugin::handle_command` and passed to its own
/// `before_commit_mutate` phase inside the Commit Sequencer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PluginIntent {
    pub plugin_id: PluginId,
    pub kind: CompactString,
    pub target: Option<NodeId>,
    pub payload: serde_json::Value,
}

#[derive(Clone, Debug, Default)]
pub struct PluginCommandPlan {
    pub changeset: ChangeSet,
    pub plugin_state_ops: Vec<PluginStateOp>,
    pub pin_blobs: Vec<Digest>,
    pub intents: Vec<PluginIntent>,
}

#[derive(Clone, Debug)]
pub struct NodeMutationDiff {
    pub node_id: NodeId,
    pub node_type: TypeKey,
    pub before: Option<Node>,
    pub after: Option<Node>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionAvailability {
    pub plugin_id: PluginId,
    pub action: CompactString,
    pub available: bool,
    pub unmet_reasons: Vec<String>,
}

pub struct OntologyCompileView<'a> {
    pub space_id: &'a SpaceId,
    pub ontology: &'a OntologyDocument,
}

/// Context passed to `GraphPlugin::allocate_node_id` inside the Commit Sequencer
/// before a new node is staged into the transaction overlay.
pub struct NodeIdAllocationCtx<'a> {
    pub space_id: &'a SpaceId,
    pub actor: &'a ActorContext,
    pub now_ms: i64,
    pub ontology: &'a OntologyDocument,
    pub reader: &'a dyn StorageReader,
    pub plugin_id: PluginId,
    pub node_type: &'a TypeKey,
    pub fields: &'a serde_json::Map<String, serde_json::Value>,
    pub plugin_state_ops: &'a mut Vec<PluginStateOp>,
}

impl<'a> NodeIdAllocationCtx<'a> {
    /// Reads plugin-private state, seeing any writes staged earlier in the same
    /// transaction before falling back to committed storage.
    pub async fn get_plugin_state(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ApiError> {
        for op in self.plugin_state_ops.iter().rev() {
            match op {
                PluginStateOp::Set {
                    plugin_id,
                    key: op_key,
                    value,
                    expires_at_ms,
                } if plugin_id == &self.plugin_id && op_key.as_slice() == key => {
                    if expires_at_ms.is_some_and(|exp| exp <= self.now_ms) {
                        return Ok(None);
                    }
                    return Ok(Some(value.clone()));
                }
                PluginStateOp::Delete {
                    plugin_id,
                    key: op_key,
                } if plugin_id == &self.plugin_id && op_key.as_slice() == key => {
                    return Ok(None);
                }
                _ => {}
            }
        }
        self.reader
            .get_plugin_state(&self.plugin_id, key, self.now_ms)
            .await
            .map_err(Into::into)
    }

    pub fn set_plugin_state(
        &mut self,
        key: Vec<u8>,
        value: Vec<u8>,
        expires_at_ms: Option<i64>,
    ) {
        self.plugin_state_ops.push(PluginStateOp::Set {
            plugin_id: self.plugin_id.clone(),
            key,
            value,
            expires_at_ms,
        });
    }

    pub fn delete_plugin_state(&mut self, key: Vec<u8>) {
        self.plugin_state_ops.push(PluginStateOp::Delete {
            plugin_id: self.plugin_id.clone(),
            key,
        });
    }

    /// Checks whether a candidate `NodeId` already exists in committed storage
    /// or was created earlier in the current transaction overlay.
    pub async fn node_exists(&self, id: NodeId) -> Result<bool, ApiError> {
        Ok(self.reader.get_node(id).await?.is_some())
    }
}

/// Phase 1 (`before_commit_mutate`) context: plugins may write ONLY their own `owned_fields`
/// and stage plugin-private `plugin_state_ops` / `pin_blobs`.
pub struct MutationPhaseCtx<'a> {
    pub space_id: &'a SpaceId,
    pub actor: &'a ActorContext,
    pub now_ms: i64,
    pub ontology: &'a OntologyDocument,
    pub reader: &'a dyn StorageReader,
    pub plugin_id: PluginId,
    pub owned_fields_by_node: BTreeMap<NodeId, Vec<CompactString>>,
    pub nodes: &'a mut BTreeMap<NodeId, Node>,
    pub before_nodes: &'a BTreeMap<NodeId, Node>,
    pub intents: &'a [PluginIntent],
    pub plugin_state_ops: &'a mut Vec<PluginStateOp>,
    pub pin_blobs: &'a mut Vec<Digest>,
}

impl<'a> MutationPhaseCtx<'a> {
    pub fn set_owned_field(
        &mut self,
        node_id: NodeId,
        field: &str,
        value: serde_json::Value,
    ) -> Result<(), ApiError> {
        let allowed = self
            .owned_fields_by_node
            .get(&node_id)
            .map(|fields| fields.iter().any(|f| f.as_str() == field))
            .unwrap_or(false);
        if !allowed {
            return Err(ApiError::new(
                plug_model::ErrorCode::OwnedFieldProtected,
                format!(
                    "plugin '{}' attempted to write unowned field '{}' on node {}",
                    self.plugin_id, field, node_id
                ),
            ));
        }
        let node = self.nodes.get_mut(&node_id).ok_or_else(|| {
            ApiError::new(
                plug_model::ErrorCode::NotFound,
                format!("node {node_id} not present in mutation batch"),
            )
        })?;
        if value.is_null() {
            node.fields.remove(field);
        } else {
            node.fields.insert(field.to_string(), value);
        }
        Ok(())
    }

    pub fn set_plugin_state(
        &mut self,
        key: Vec<u8>,
        value: Vec<u8>,
        expires_at_ms: Option<i64>,
    ) {
        self.plugin_state_ops.push(PluginStateOp::Set {
            plugin_id: self.plugin_id.clone(),
            key,
            value,
            expires_at_ms,
        });
    }

    pub fn delete_plugin_state(&mut self, key: Vec<u8>) {
        self.plugin_state_ops.push(PluginStateOp::Delete {
            plugin_id: self.plugin_id.clone(),
            key,
        });
    }

    pub fn pin_blob(&mut self, digest: Digest) {
        self.pin_blobs.push(digest);
    }
}

/// Phase 2 (`before_commit_validate`) context: read-only invariant check on final diffs.
pub struct ValidationPhaseCtx<'a> {
    pub space_id: &'a SpaceId,
    pub actor: &'a ActorContext,
    pub now_ms: i64,
    pub ontology: &'a OntologyDocument,
    pub reader: &'a dyn StorageReader,
    pub plugin_id: PluginId,
    pub node_diffs: &'a [NodeMutationDiff],
    /// Committed before-images and proposed after-images of changed edges.
    pub edge_diffs: &'a [EdgeDiff],
    pub added_edges: &'a [Edge],
    pub removed_edges: &'a [Edge],
}

impl<'a> ValidationPhaseCtx<'a> {
    pub async fn get_plugin_state(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ApiError> {
        self.reader
            .get_plugin_state(&self.plugin_id, key, self.now_ms)
            .await
            .map_err(Into::into)
    }

    pub async fn has_blob(&self, digest: Digest) -> Result<bool, ApiError> {
        self.reader.has_blob(digest).await.map_err(Into::into)
    }
}

#[async_trait]
pub trait GraphPlugin: Send + Sync {
    fn manifest(&self) -> GraphPluginManifest;

    fn validate_ontology(&self, _ctx: &OntologyCompileView<'_>) -> Result<(), ApiError> {
        Ok(())
    }

    /// Optional hook called inside the Commit Sequencer during `Op::CreateNode`
    /// to allocate a `NodeId` for the new node. Return `Ok(None)` to abstain and
    /// let the next plugin (or the kernel's ULID fallback) allocate the ID.
    async fn allocate_node_id(
        &self,
        _ctx: &mut NodeIdAllocationCtx<'_>,
    ) -> Result<Option<NodeId>, ApiError> {
        Ok(None)
    }

    /// Phase 1: mutate only disjoint `owned_fields` and stage plugin-private `plugin_state` ops.
    async fn before_commit_mutate(
        &self,
        _ctx: &mut MutationPhaseCtx<'_>,
    ) -> Result<(), ApiError> {
        Ok(())
    }

    /// Phase 2: validate final post-schema `(old_node, new_node)` diffs and edge mutations.
    async fn before_commit_validate(
        &self,
        _ctx: &ValidationPhaseCtx<'_>,
    ) -> Result<(), ApiError> {
        Ok(())
    }

    /// Optional gate executed atomically during `rail.apply`.
    async fn before_rail_apply(
        &self,
        _space_id: &SpaceId,
        _actor: &ActorContext,
        _candidate: &OntologyDocument,
        _reader: &dyn StorageReader,
        _now_ms: i64,
    ) -> Result<(), ApiError> {
        Ok(())
    }

    /// Lowers a custom command into primitive `ChangeSet` ops + optional `plugin_state` ops.
    async fn handle_command(
        &self,
        _space_id: &SpaceId,
        _actor: &ActorContext,
        _cmd: &PluginCommand,
        _reader: &dyn StorageReader,
        _now_ms: i64,
    ) -> Result<PluginCommandPlan, ApiError> {
        Err(ApiError::new(
            plug_model::ErrorCode::InvalidRequest,
            format!("plugin '{}' does not implement custom commands", self.manifest().plugin_id),
        ))
    }

    /// Reports available actions and unmet preconditions for `AvailableActions` / MCP reflection.
    async fn introspect_actions(
        &self,
        _space_id: &SpaceId,
        _actor: &ActorContext,
        _node: &Node,
        _reader: &dyn StorageReader,
        _now_ms: i64,
    ) -> Result<Vec<ActionAvailability>, ApiError> {
        Ok(Vec::new())
    }
}

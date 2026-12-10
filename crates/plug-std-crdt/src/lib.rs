//! Yjs v1 rooms for fields configured with `std.rich_text`. Construct the plugin with
//! the same storage driver as the kernel. Browser updates are Yjs v1 binary data,
//! encoded as byte arrays in JSON commands. Use `CrdtPlugin::export_snapshot`
//! from the authorized read path. The graph command interface only returns commits.
//! Agent patches splice against the current mirror. An agent replacing a value read
//! at an earlier revision can attach a node-revision precondition to detect staleness.
mod room;
pub use room::CrdtRoom;

use async_trait::async_trait;
use plug_model::{
    ApiError, ChangeSet, Digest, ErrorCode, Node, NodeId, NodeRef, OntologyDocument, Op, PluginId,
    Precondition, SpaceId, TraitDef, TraitKey, TypeKey,
};
use plug_plugin_api::{
    ActorContext, GraphPlugin, GraphPluginManifest, MutationPhaseCtx, PluginCommand,
    PluginCommandPlan, PluginCommandSpec, PluginStateOp, StorageDriver, StorageReader,
    ValidationPhaseCtx,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fmt::Display, sync::Arc};

pub const PLUGIN_ID: &str = "std.crdt";
pub const RICH_TEXT: &str = "std.rich_text";
const APPLY: &str = "crdt.apply_update";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    node_id: NodeId,
    field: String,
    update: Vec<u8>,
}

fn invalid(err: impl Display) -> ApiError {
    ApiError::new(ErrorCode::InvalidRequest, err.to_string())
}
fn missing(err: impl Display) -> ApiError {
    ApiError::new(ErrorCode::NotFound, err.to_string())
}

pub fn room_key(id: NodeId, field: &str) -> Vec<u8> {
    format!("crdt/{id}/{field}").into_bytes()
}

fn fields<'a>(doc: &'a OntologyDocument, ty: &TypeKey) -> impl Iterator<Item = &'a str> {
    doc.node_types
        .get(ty)
        .into_iter()
        .flat_map(|t| &t.compose)
        .filter(|t| t.trait_key.as_str() == RICH_TEXT)
        .flat_map(|t| t.config["fields"].as_array())
        .flatten()
        .filter_map(Value::as_str)
}

fn mirror<'a>(node: Option<&'a Node>, field: &str) -> Result<Option<&'a str>, ApiError> {
    node.and_then(|n| n.fields.get(field))
        .map(|v| {
            v.as_str()
                .ok_or_else(|| invalid(format!("rich text field '{field}' must be a string")))
        })
        .transpose()
}

pub struct CrdtPlugin {
    storage: Arc<dyn StorageDriver>,
}

impl CrdtPlugin {
    pub fn new(storage: Arc<dyn StorageDriver>) -> Self {
        Self { storage }
    }

    async fn stored_snapshot(
        &self,
        reader: &dyn StorageReader,
        space: &SpaceId,
        key: &[u8],
        now_ms: i64,
    ) -> Result<Option<Vec<u8>>, ApiError> {
        let Some(raw) = reader
            .get_plugin_state(&PLUGIN_ID.into(), key, now_ms)
            .await?
        else {
            return Ok(None);
        };
        let digest = Digest(
            raw.try_into()
                .map_err(|_| ApiError::new(ErrorCode::InternalError, "corrupt CRDT digest"))?,
        );
        let bytes = self
            .storage
            .get_blob(space, digest)
            .await?
            .ok_or_else(|| missing("CRDT snapshot blob missing"))?;
        if Digest::of_bytes(&bytes) != digest {
            return Err(ApiError::new(
                ErrorCode::InternalError,
                "CRDT snapshot digest mismatch",
            ));
        }
        Ok(Some(bytes.to_vec()))
    }

    async fn room(
        &self,
        reader: &dyn StorageReader,
        space: &SpaceId,
        key: &[u8],
        now_ms: i64,
        initial: Option<&str>,
    ) -> Result<CrdtRoom, ApiError> {
        match self.stored_snapshot(reader, space, key, now_ms).await? {
            Some(bytes) => CrdtRoom::from_snapshot(&bytes),
            None => CrdtRoom::from_plain_text(initial.unwrap_or_default()),
        }
    }

    /// Read-only implementation of crdt.export_snapshot. The caller authorizes read access
    /// to this node/field before returning the binary snapshot to a client.
    pub async fn export_snapshot(
        &self,
        space: &SpaceId,
        id: NodeId,
        field: &str,
        now_ms: i64,
    ) -> Result<Vec<u8>, ApiError> {
        let reader = self.storage.snapshot(space).await?;
        let (node, _) = configured_node(reader.as_ref(), id, field).await?;
        match self
            .stored_snapshot(reader.as_ref(), space, &room_key(id, field), now_ms)
            .await?
        {
            Some(bytes) => Ok(bytes),
            None => Ok(
                CrdtRoom::from_plain_text(mirror(Some(&node), field)?.unwrap_or_default())?
                    .export_snapshot(),
            ),
        }
    }

    async fn stage_blob(
        &self,
        space: &SpaceId,
        now_ms: i64,
        room: &CrdtRoom,
    ) -> Result<Digest, ApiError> {
        let bytes = room.export_snapshot();
        let digest = Digest::of_bytes(&bytes);
        // Only the graph commit publishes the pointer and pin. A rejected plan's
        // staging blob can be collected by the storage driver's usual sweep.
        self.storage
            .put_blob(space, digest, bytes.into(), now_ms)
            .await?;
        Ok(digest)
    }
}

async fn configured_node(
    reader: &dyn StorageReader,
    id: NodeId,
    field: &str,
) -> Result<(Node, u64), ApiError> {
    let node = reader
        .get_node(id)
        .await?
        .ok_or_else(|| missing(format!("node {id} missing")))?;
    let version = reader.space_meta().await?.ontology_rev;
    let doc = reader
        .get_ontology(version)
        .await?
        .ok_or_else(|| missing("ontology missing"))?;
    if !fields(&doc, &node.node_type).any(|f| f == field) {
        return Err(invalid(format!(
            "field '{field}' is not configured for rich text"
        )));
    }
    Ok((node, version))
}

#[async_trait]
impl GraphPlugin for CrdtPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: PLUGIN_ID.into(),
            traits: vec![TraitDef {
                key: TraitKey::from(RICH_TEXT),
                owner_plugin: Some(PluginId::from(PLUGIN_ID)),
                config_schema: json!({"type":"object","required":["fields"],"additionalProperties":false,
                   "properties":{"fields":{"type":"array","minItems":1,"uniqueItems":true,"items":{"type":"string","minLength":1}}}}),
                fields_schema: json!({"type":"object"}),
                owned_fields: vec![],
                allow_direct_write: true,
                indexes: vec![],
            }],
            default_node_types: Default::default(),
            default_edge_types: Default::default(),
            commands: vec![PluginCommandSpec {
                name: APPLY.into(),
                description: "Merge a Yjs v1 update into a configured text field".into(),
                params_schema: json!({"type":"object","required":["node_id","field","update"],"additionalProperties":false,"properties":{
               "node_id":{"type":"string"},"field":{"type":"string"},"update":{"type":"array","items":{"type":"integer","minimum":0,"maximum":255}}}}),
            }],
        }
    }

    async fn handle_command(
        &self,
        space: &SpaceId,
        _actor: &ActorContext,
        cmd: &PluginCommand,
        reader: &dyn StorageReader,
        now_ms: i64,
    ) -> Result<PluginCommandPlan, ApiError> {
        if cmd.name.as_str() != APPLY {
            return Err(invalid("unknown CRDT write command"));
        }
        let u: Update = serde_json::from_value(cmd.params.clone()).map_err(invalid)?;
        let (node, version) = configured_node(reader, u.node_id, &u.field).await?;
        let mut room = self
            .room(
                reader,
                space,
                &room_key(node.id, &u.field),
                now_ms,
                mirror(Some(&node), &u.field)?,
            )
            .await?;
        room.apply_update(&u.update)?;
        // Lower through PatchNode so field-level authorization and ownership apply.
        // CAS binds the computed mirror and snapshot to the same node and schema.
        let digest = self.stage_blob(space, now_ms, &room).await?;
        let target = NodeRef::Id(node.id);
        Ok(PluginCommandPlan {
            changeset: ChangeSet {
                ops: vec![Op::PatchNode {
                    target: target.clone(),
                    fields: [(u.field.clone(), json!(room.plain_text()))]
                        .into_iter()
                        .collect(),
                }],
                expect: vec![Precondition {
                    target: Some(target),
                    rev: Some(node.rev),
                    ontology_rev: Some(version),
                    field: None,
                    value_hash: None,
                }],
            },
            plugin_state_ops: vec![PluginStateOp::Set {
                plugin_id: PLUGIN_ID.into(),
                key: room_key(node.id, &u.field),
                value: digest.0.to_vec(),
                expires_at_ms: None,
            }],
            pin_blobs: vec![digest],
            ..Default::default()
        })
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        // Node deletion retires the private pointer. Old pinned blobs remain available
        // under the storage driver's existing retention policy.
        for (id, node) in ctx.before_nodes {
            if !ctx.nodes.contains_key(id) {
                for field in fields(ctx.ontology, &node.node_type) {
                    ctx.delete_plugin_state(room_key(*id, field));
                }
            }
        }
        let ids: Vec<_> = ctx.nodes.keys().copied().collect();
        for id in ids {
            let node_type = ctx.nodes[&id].node_type.clone();
            for field in fields(ctx.ontology, &node_type) {
                let before = mirror(ctx.before_nodes.get(&id), field)?;
                let after = mirror(ctx.nodes.get(&id), field)?;
                if before == after {
                    continue;
                }
                let key = room_key(id, field);
                // An update command already staged its causally merged snapshot.
                let staged = ctx.plugin_state_ops.iter().any(|op| {
                    matches!(op, PluginStateOp::Set { plugin_id, key: staged_key, .. }
                        if plugin_id == &ctx.plugin_id && staged_key == &key)
                });
                if staged {
                    continue;
                }
                let mut room = self
                    .room(ctx.reader, ctx.space_id, &key, ctx.now_ms, before)
                    .await?;
                room.reconcile_plain_text(after.unwrap_or_default())?;
                let digest = self.stage_blob(ctx.space_id, ctx.now_ms, &room).await?;
                ctx.set_plugin_state(key, digest.0.to_vec(), None);
                ctx.pin_blob(digest);
            }
        }
        Ok(())
    }

    // Check the final values after every graph plugin has run its mutation hook.
    async fn before_commit_validate(&self, ctx: &ValidationPhaseCtx<'_>) -> Result<(), ApiError> {
        for diff in ctx.node_diffs {
            let Some(after) = &diff.after else {
                continue;
            };
            for field in fields(ctx.ontology, &after.node_type) {
                let before = mirror(diff.before.as_ref(), field)?;
                let value = mirror(Some(after), field)?;
                if before == value {
                    continue;
                }
                let bytes = self
                    .stored_snapshot(
                        ctx.reader,
                        ctx.space_id,
                        &room_key(after.id, field),
                        ctx.now_ms,
                    )
                    .await?
                    .ok_or_else(|| {
                        invalid("changed rich text field is missing its CRDT snapshot")
                    })?;
                if CrdtRoom::from_snapshot(&bytes)?.plain_text() != value.unwrap_or_default() {
                    return Err(invalid(
                        "rich text mirror differs from its staged CRDT snapshot",
                    ));
                }
            }
        }
        Ok(())
    }
}

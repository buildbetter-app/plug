//! Artifact attachments and reusable blob, immutability, and attachment traits.
//!
//! When a plugin computes a blob digest field, register it before `ArtifactsPlugin`
//! so the mutation hook can stage a pin for the computed digest.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use async_trait::async_trait;
use plug_model::graph::JsonMap;
use plug_model::{
    ApiError, ChangeSet, Digest, EndpointInput, ErrorCode, Node, NodeId, NodeRef, NodeTypeDef,
    OntologyDocument, Op, SpaceId,
};
use plug_plugin_api::{
    ActorContext, GraphPlugin, GraphPluginManifest, MutationPhaseCtx, PluginCommand,
    PluginCommandPlan, StorageReader, ValidationPhaseCtx,
};
use serde::Deserialize;
use serde_json::{Value, json};

static MANIFEST: LazyLock<GraphPluginManifest> = LazyLock::new(|| {
    serde_json::from_str(include_str!("manifest.json")).expect("valid std.artifacts manifest")
});

/// Default artifact node and edge definitions for a Space using `ArtifactsPlugin`.
/// Register the plugin to supply the trait definitions to the ontology compiler.
pub fn default_ontology_fragment() -> OntologyDocument {
    let mut doc = OntologyDocument::empty();
    doc.plugins.insert(MANIFEST.plugin_id.clone(), json!({}));
    doc.node_types = MANIFEST.default_node_types.clone();
    doc.edge_types = MANIFEST.default_edge_types.clone();
    doc
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ArtifactsPlugin;

fn config<'a>(ty: &'a NodeTypeDef, key: &str) -> Option<&'a Value> {
    ty.compose
        .iter()
        .find(|t| t.trait_key.as_str() == key)
        .map(|t| &t.config)
}

fn digest_field(config: &Value) -> &str {
    config["digest_field"].as_str().unwrap_or("blob_digest")
}

fn blob_digest(node: &Node, field: &str) -> Result<Option<Digest>, ApiError> {
    let Some(value) = node.fields.get(field) else {
        return Ok(None);
    };
    value
        .as_str()
        .and_then(|s| Digest::from_hex(s).ok())
        .map(Some)
        .ok_or_else(|| {
            ApiError::new(
                ErrorCode::OntologyViolation,
                format!(
                    "field '{field}' on {} must contain a 64-character hex BLAKE3 digest",
                    node.id
                ),
            )
        })
}

fn check_immutable(ty: &NodeTypeDef, before: Option<&Node>, after: &Node) -> Result<(), ApiError> {
    if let (Some(before), Some(cfg)) = (before, config(ty, "std.immutable")) {
        // The ontology compiler has validated the lock_fields array.
        for field in cfg["lock_fields"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if before.fields.get(field) != after.fields.get(field) {
                return Err(ApiError::new(
                    ErrorCode::OntologyViolation,
                    format!("immutable field '{field}' changed on {}", after.id),
                )
                .with_hint(format!(
                    "Set '{field}' when creating the node. It is immutable after creation."
                )));
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attach {
    target_id: NodeId,
    kind: String,
    media_type: String,
    blob_digest: Option<Digest>,
    uri: Option<String>,
    size_bytes: Option<u64>,
    summary: Option<String>,
    #[serde(default)]
    edge_props: JsonMap,
}

impl Attach {
    fn parse(value: &Value) -> Result<Self, ApiError> {
        let object = value.as_object().ok_or_else(|| {
            ApiError::new(
                ErrorCode::InvalidRequest,
                "artifact.attach expects a parameter object",
            )
        })?;
        if let Some((key, _)) = object.iter().find(|(_, v)| v.is_null()) {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("artifact.attach parameter '{key}' cannot be null"),
            ));
        }
        serde_json::from_value(value.clone()).map_err(|e| {
            ApiError::new(
                ErrorCode::InvalidRequest,
                format!("invalid artifact.attach parameters: {e}"),
            )
        })
    }
}

#[async_trait]
impl GraphPlugin for ArtifactsPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        MANIFEST.clone()
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        let mut pins = BTreeSet::new();
        for node in ctx.nodes.values() {
            let ty = &ctx.ontology.node_types[&node.node_type];
            // Preserve the field-specific hint even for removal of a schema-required field.
            check_immutable(ty, ctx.before_nodes.get(&node.id), node)?;
            if let Some(cfg) = config(ty, "std.blob_backed")
                && let Some(digest) = blob_digest(node, digest_field(cfg))?
            {
                pins.insert(digest);
            }
        }
        for existing in ctx.pin_blobs.iter() {
            pins.remove(existing);
        }
        for digest in pins {
            ctx.pin_blob(digest);
        }
        Ok(())
    }

    async fn before_commit_validate(&self, ctx: &ValidationPhaseCtx<'_>) -> Result<(), ApiError> {
        for diff in ctx.node_diffs {
            let Some(after) = &diff.after else { continue };
            let ty = &ctx.ontology.node_types[&after.node_type];
            check_immutable(ty, diff.before.as_ref(), after)?;
            let Some(cfg) = config(ty, "std.blob_backed") else {
                continue;
            };
            let field = digest_field(cfg);
            match blob_digest(after, field)? {
                None if cfg["optional"].as_bool() != Some(true) => {
                    return Err(ApiError::new(
                        ErrorCode::OntologyViolation,
                        format!(
                            "missing required blob digest field '{field}' on {}",
                            after.id
                        ),
                    ));
                }
                Some(digest) if !ctx.has_blob(digest).await? => {
                    return Err(ApiError::new(
                        ErrorCode::BlobNotFound,
                        format!("blob {digest} does not exist in Space '{}'", ctx.space_id),
                    )
                    .with_hint("Upload the blob to this Space before referencing it."));
                }
                _ => {}
            }
        }
        Ok(())
    }

    async fn handle_command(
        &self,
        _space: &SpaceId,
        _actor: &ActorContext,
        cmd: &PluginCommand,
        _reader: &dyn StorageReader,
        _now_ms: i64,
    ) -> Result<PluginCommandPlan, ApiError> {
        if cmd.name != "artifact.attach" {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("unknown artifact command '{}'", cmd.name),
            ));
        }
        let p = Attach::parse(&cmd.params)?;
        let mut fields = JsonMap::from_iter([
            ("kind".into(), p.kind.into()),
            ("media_type".into(), p.media_type.into()),
        ]);
        if let Some(digest) = p.blob_digest {
            fields.insert("blob_digest".into(), digest.to_hex().into());
        }
        if let Some(uri) = p.uri {
            fields.insert("uri".into(), uri.into());
        }
        if let Some(size) = p.size_bytes {
            fields.insert("size_bytes".into(), size.into());
        }
        if let Some(summary) = p.summary {
            fields.insert("summary".into(), summary.into());
        }
        Ok(PluginCommandPlan {
            changeset: ChangeSet {
                ops: vec![
                    Op::CreateNode {
                        temp_key: Some("$artifact".into()),
                        node_type: "artifact".into(),
                        fields,
                    },
                    Op::LinkEdge {
                        from: NodeRef::TempKey("$artifact".into()),
                        kind: "attached_to".into(),
                        to: EndpointInput::Local(NodeRef::Id(p.target_id)),
                        props: p.edge_props,
                    },
                ],
                expect: vec![],
            },
            pin_blobs: p.blob_digest.into_iter().collect(),
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plug_kernel::CompiledOntology;
    use std::sync::Arc;

    #[test]
    fn compile_rejects_mistyped_or_misspelled_trait_configuration() {
        let space = SpaceId::parse("test").unwrap();
        for (key, cfg) in [
            ("std.blob_backed", json!({"digest_field":""})),
            ("std.blob_backed", json!({"optional":"yes"})),
            ("std.blob_backed", json!({"optionl":true})),
            ("std.immutable", json!({})),
            ("std.immutable", json!({"lock_fields":[1]})),
        ] {
            let mut doc = default_ontology_fragment();
            doc.node_types.insert(
                "custom".into(),
                serde_json::from_value(json!({
                    "display_name":"Custom", "compose":[{"trait":key,"config":cfg}]
                }))
                .unwrap(),
            );
            let error = CompiledOntology::compile(&space, &doc, &[Arc::new(ArtifactsPlugin)])
                .err()
                .unwrap();
            assert_eq!(error.code, ErrorCode::OntologyViolation);
            assert!(error.message.contains(key));
        }
    }

    #[test]
    fn attach_parameters_reject_malformed_or_null_digest_and_negative_size() {
        let base = json!({"target_id":NodeId::new(), "kind":"log", "media_type":"text/plain"});
        for (key, value) in [
            ("blob_digest", Value::Null),
            ("blob_digest", json!("00")),
            ("size_bytes", json!(-1)),
            ("edge_props", json!([])),
            ("unexpected", json!(true)),
        ] {
            let mut p = base.clone();
            p[key] = value;
            assert_eq!(
                Attach::parse(&p).err().unwrap().code,
                ErrorCode::InvalidRequest
            );
        }
    }
}

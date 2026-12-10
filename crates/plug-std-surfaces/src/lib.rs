//! Declarative views and opaque-origin UI bundles. Merge the manifest's default
//! node and edge types into the Space ontology. Upsert replaces a surface's
//! definition. Omit node_id to create one. Optional scope_id is a local
//! surface_scope edge to any local node. When a type composes std.scope, only scope nodes qualify.
mod spec;
use spec::Upsert;
pub use spec::{DeclarativeSpec, SurfaceKind, ViewKind};

use async_trait::async_trait;
use plug_model::{
    ApiError, ChangeSet, EdgeTypeDef, Endpoint, EndpointInput, ErrorCode, NodeId, NodeRef,
    NodeTypeDef, OnDeletePolicy, OntologyDocument, Op, Precondition, SpaceId, TraitDef, TraitUse,
    TypeKey,
};
use plug_plugin_api::{
    ActorContext, GraphPlugin, GraphPluginManifest, MutationPhaseCtx, OntologyCompileView,
    PluginCommand, PluginCommandPlan, PluginCommandSpec, PluginIntent, StorageReader,
    ValidationPhaseCtx,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fmt::Display;

pub const PLUGIN_ID: &str = "std.surfaces";
pub const SURFACE_RECORD: &str = "std.surface_record";
pub const SURFACE_TYPE: &str = "_surface";
pub const SCOPE_EDGE: &str = "surface_scope";
pub const BUNDLE_CSP: &str = "sandbox allow-scripts; default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'none'; form-action 'none'";
const OWNED: [&str; 6] = [
    "surface_kind",
    "spec",
    "blob_digest",
    "entry_path",
    "bridge_methods",
    "csp_policy",
];

#[derive(Default)]
pub struct SurfacesPlugin {
    manifests: Vec<GraphPluginManifest>,
}

impl SurfacesPlugin {
    /// Include installed plugins' manifests to bind contributed fields and command
    /// names in declarative views. Ontology fields and state transitions work directly.
    pub fn with_manifests(manifests: Vec<GraphPluginManifest>) -> Self {
        Self { manifests }
    }
}
fn invalid(e: impl Display) -> ApiError {
    ApiError::new(ErrorCode::InvalidRequest, e.to_string())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delete {
    node_id: NodeId,
}

async fn require_surface(reader: &dyn StorageReader, id: NodeId) -> Result<(), ApiError> {
    let node = reader
        .get_node(id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, format!("surface {id} not found")))?;
    if node.node_type.as_str() != SURFACE_TYPE {
        return Err(invalid("target must be a _surface node"));
    }
    Ok(())
}

async fn validate_scope(
    target: &Endpoint,
    doc: &OntologyDocument,
    reader: &dyn StorageReader,
) -> Result<(), ApiError> {
    let Endpoint::Local(id) = target else {
        return Err(invalid("scope must be a local node"));
    };
    let scope = reader
        .get_node(*id)
        .await?
        .ok_or_else(|| invalid("scope missing"))?;
    let composes_scope = |ty: &NodeTypeDef| {
        ty.compose
            .iter()
            .any(|u| u.trait_key.as_str() == "std.scope")
    };
    if doc.node_types.values().any(composes_scope)
        && !doc
            .node_types
            .get(&scope.node_type)
            .is_some_and(composes_scope)
    {
        return Err(invalid("surface scope must compose std.scope"));
    }
    Ok(())
}

#[async_trait]
impl GraphPlugin for SurfacesPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        GraphPluginManifest {
            skills: Vec::new(),
            plugin_id: PLUGIN_ID.into(),
            traits: vec![TraitDef {
                key: SURFACE_RECORD.into(),
                owner_plugin: Some(PLUGIN_ID.into()),
                config_schema: json!({"type":"object"}),
                fields_schema: json!({"type":"object","required":["surface_kind"],
                    "properties":{"surface_kind":{"enum":["bundle","declarative"]},"spec":{"type":"object"},
                    "blob_digest":{"type":"string"},"entry_path":{"type":"string"},"bridge_methods":{"type":"array","items":{"type":"string"}},
                    "csp_policy":{"const":BUNDLE_CSP}}}),
                owned_fields: OWNED.iter().map(|f| (*f).into()).collect(),
                allow_direct_write: false,
                indexes: vec![],
            }],
            default_node_types: [(
                TypeKey::from(SURFACE_TYPE),
                NodeTypeDef {
                    display_name: "Surface".into(),
                    compose: vec![TraitUse {
                        trait_key: SURFACE_RECORD.into(),
                        config: json!({}),
                    }],
                    fields_schema: json!({"type":"object"}),
                    indexes: vec![],
                },
            )]
            .into(),
            default_edge_types: [(
                SCOPE_EDGE.into(),
                EdgeTypeDef {
                    from_types: vec![SURFACE_TYPE.into()],
                    max_out: Some(1),
                    on_delete_to: OnDeletePolicy::Restrict,
                    ..Default::default()
                },
            )]
            .into(),
            commands: vec![
                PluginCommandSpec {
                    name: "surface.upsert".into(),
                    description: "Create or replace a surface definition and optional scope".into(),
                    params_schema: Upsert::schema(),
                },
                PluginCommandSpec {
                    name: "surface.delete".into(),
                    description: "Delete a surface".into(),
                    params_schema: json!({"type":"object","required":["node_id"],"additionalProperties":false,"properties":{"node_id":{"type":"string"}}}),
                },
            ],
        }
    }

    fn validate_ontology(&self, ctx: &OntologyCompileView<'_>) -> Result<(), ApiError> {
        if let Some(ty) = ctx.ontology.node_types.get(&SURFACE_TYPE.into())
            && !ty
                .compose
                .iter()
                .any(|u| u.trait_key.as_str() == SURFACE_RECORD)
        {
            return Err(ApiError::new(
                ErrorCode::OntologyViolation,
                "_surface must compose std.surface_record",
            ));
        }
        Ok(())
    }

    async fn handle_command(
        &self,
        _space: &SpaceId,
        _actor: &ActorContext,
        cmd: &PluginCommand,
        reader: &dyn StorageReader,
        _now: i64,
    ) -> Result<PluginCommandPlan, ApiError> {
        if cmd.name.as_str() == "surface.delete" {
            let d: Delete = serde_json::from_value(cmd.params.clone()).map_err(invalid)?;
            require_surface(reader, d.node_id).await?;
            return Ok(PluginCommandPlan {
                changeset: ChangeSet {
                    ops: vec![Op::DeleteNode {
                        target: NodeRef::Id(d.node_id),
                    }],
                    expect: vec![],
                },
                ..Default::default()
            });
        }
        if cmd.name.as_str() != "surface.upsert" {
            return Err(invalid("unknown surface command"));
        }
        let u: Upsert = serde_json::from_value(cmd.params.clone()).map_err(invalid)?;
        let mut plan = PluginCommandPlan::default();
        let version = reader.space_meta().await?.ontology_rev;
        let ontology = reader
            .get_ontology(version)
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "surface ontology missing"))?;
        let record = u.record(&ontology, &self.manifests)?;
        if let Some(digest) = u.blob_digest {
            if !reader.has_blob(digest).await? {
                return Err(ApiError::new(
                    ErrorCode::BlobNotFound,
                    format!("bundle {digest} missing in this space"),
                ));
            }
            plan.pin_blobs.push(digest);
        }
        plan.changeset.expect.push(Precondition {
            target: None,
            rev: None,
            ontology_rev: Some(version),
            field: None,
            value_hash: None,
        });
        let source;
        let mut old_scope = None;
        if let Some(id) = u.node_id {
            require_surface(reader, id).await?;
            source = NodeRef::Id(id);
            plan.changeset.ops.push(Op::PatchNode {
                target: source.clone(),
                fields: Default::default(),
            });
            for e in reader.list_edges_out(id, Some(&SCOPE_EDGE.into())).await? {
                let Endpoint::Local(old) = e.to else {
                    return Err(invalid("invalid external scope"));
                };
                old_scope = Some(old);
                if Some(old) != u.scope_id {
                    plan.changeset.ops.push(Op::UnlinkEdge {
                        from: source.clone(),
                        kind: SCOPE_EDGE.into(),
                        to: EndpointInput::Local(NodeRef::Id(old)),
                    });
                }
            }
        } else {
            source = NodeRef::temp_key("$surface")?;
            plan.changeset.ops.push(Op::CreateNode {
                temp_key: Some("$surface".into()),
                node_type: SURFACE_TYPE.into(),
                fields: Default::default(),
            });
        }
        if let Some(scope) = u.scope_id
            && Some(scope) != old_scope
        {
            plan.changeset.ops.push(Op::LinkEdge {
                from: source,
                kind: SCOPE_EDGE.into(),
                to: EndpointInput::Local(NodeRef::Id(scope)),
                props: Default::default(),
            });
        }
        plan.intents.push(PluginIntent {
            plugin_id: PLUGIN_ID.into(),
            kind: "surface.upsert".into(),
            target: u.node_id,
            payload: json!({"record":record, "previous_scope":old_scope}),
        });
        Ok(plan)
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        for intent in ctx.intents {
            if intent.kind.as_str() != "surface.upsert" {
                return Err(invalid("unknown surface intent"));
            }
            // A create command lowers to exactly one fresh _surface and optional scope edge.
            let id = intent
                .target
                .or_else(|| {
                    ctx.nodes
                        .values()
                        .find(|n| {
                            n.node_type.as_str() == SURFACE_TYPE
                                && !ctx.before_nodes.contains_key(&n.id)
                        })
                        .map(|n| n.id)
                })
                .ok_or_else(|| invalid("surface upsert missing target"))?;
            if intent.target.is_some() {
                // A scope edge can change without changing the source node's revision.
                let expected: Option<NodeId> =
                    serde_json::from_value(intent.payload["previous_scope"].clone())
                        .map_err(invalid)?;
                let current = ctx
                    .reader
                    .list_edges_out(id, Some(&SCOPE_EDGE.into()))
                    .await?;
                if !current
                    .iter()
                    .map(|edge| &edge.to)
                    .eq(expected.map(Endpoint::Local).iter())
                {
                    return Err(ApiError::new(
                        ErrorCode::PreconditionFailed,
                        "surface scope changed during upsert",
                    ));
                }
            }
            let record = &intent.payload["record"];
            for field in OWNED {
                ctx.set_owned_field(id, field, record.get(field).cloned().unwrap_or(Value::Null))?;
            }
        }
        Ok(())
    }

    async fn before_commit_validate(&self, ctx: &ValidationPhaseCtx<'_>) -> Result<(), ApiError> {
        for e in ctx
            .added_edges
            .iter()
            .filter(|e| e.kind.as_str() == SCOPE_EDGE)
        {
            validate_scope(&e.to, ctx.ontology, ctx.reader).await?;
        }
        Ok(())
    }

    // Surface references are data, so compiling the candidate schema alone
    // cannot detect a removed field, transition, or scope trait.
    async fn before_rail_apply(
        &self,
        _space: &SpaceId,
        _actor: &ActorContext,
        candidate: &OntologyDocument,
        reader: &dyn StorageReader,
        _now: i64,
    ) -> Result<(), ApiError> {
        let ty = TypeKey::from(SURFACE_TYPE);
        let mut after = None;
        loop {
            let page = reader.scan_nodes(Some(&ty), after, 256).await?;
            let Some(last) = page.last() else {
                return Ok(());
            };
            after = Some(last.id);
            for node in page {
                if node.fields.get("surface_kind").and_then(Value::as_str) == Some("declarative") {
                    let spec: DeclarativeSpec = serde_json::from_value(
                        node.fields.get("spec").cloned().unwrap_or(Value::Null),
                    )
                    .map_err(invalid)?;
                    spec.validate(candidate, &self.manifests)?;
                }
                for edge in reader
                    .list_edges_out(node.id, Some(&SCOPE_EDGE.into()))
                    .await?
                {
                    validate_scope(&edge.to, candidate, reader).await?;
                }
            }
        }
    }
}

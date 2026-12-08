use plug_model::{ApiError, Digest, NodeId, OntologyDocument, TypeKey};
use plug_plugin_api::GraphPluginManifest;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{BUNDLE_CSP, invalid};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceKind {
    Declarative,
    Bundle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewKind {
    Table,
    Board,
    Timeline,
    Detail,
    Form,
    ApprovalInbox,
    RailPlanReview,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclarativeSpec {
    pub kind: ViewKind,
    pub node_type: TypeKey,
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub actions: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Upsert {
    pub node_id: Option<NodeId>,
    pub scope_id: Option<NodeId>,
    pub surface_kind: SurfaceKind,
    pub spec: Option<DeclarativeSpec>,
    pub blob_digest: Option<Digest>,
    pub entry_path: Option<String>,
    #[serde(default)]
    pub bridge_methods: Vec<String>,
}

fn has_property(schema: &Value, name: &str) -> bool {
    schema.get("properties").and_then(|p| p.get(name)).is_some()
        || schema["allOf"]
            .as_array()
            .is_some_and(|parts| parts.iter().any(|p| has_property(p, name)))
}

impl DeclarativeSpec {
    pub(crate) fn validate(
        &self,
        doc: &OntologyDocument,
        manifests: &[GraphPluginManifest],
    ) -> Result<(), ApiError> {
        let ty = doc
            .node_types
            .get(&self.node_type)
            .ok_or_else(|| invalid(format!("unknown surface node type '{}'", self.node_type)))?;
        for field in &self.fields {
            let contributed = ty.compose.iter().any(|usage| {
                doc.traits
                    .get(&usage.trait_key)
                    .or_else(|| {
                        manifests
                            .iter()
                            .flat_map(|m| &m.traits)
                            .find(|t| t.key == usage.trait_key)
                    })
                    .is_some_and(|t| has_property(&t.fields_schema, field))
            });
            if !has_property(&ty.fields_schema, field) && !contributed {
                return Err(invalid(format!(
                    "unknown surface field '{}.{field}'",
                    self.node_type
                )));
            }
        }
        for action in &self.actions {
            let transition = ty.compose.iter().any(|t| {
                t.trait_key.as_str() == "std.stateful"
                    && t.config["transitions"]
                        .as_array()
                        .is_some_and(|ts| ts.iter().any(|v| v["action"].as_str() == Some(action)))
            });
            let command = manifests.iter().any(|m| {
                ty.compose
                    .iter()
                    .any(|u| m.traits.iter().any(|t| t.key == u.trait_key))
                    && m.commands.iter().any(|c| c.name.as_str() == action)
            });
            if !transition && !command {
                return Err(invalid(format!(
                    "unknown surface action '{}.{action}'",
                    self.node_type
                )));
            }
        }
        Ok(())
    }
}

impl Upsert {
    pub fn record(
        &self,
        doc: &OntologyDocument,
        manifests: &[GraphPluginManifest],
    ) -> Result<Value, ApiError> {
        for method in &self.bridge_methods {
            let valid = method.split('.').all(|s| {
                s.starts_with(|c: char| c.is_ascii_lowercase())
                    && s.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            });
            if !valid
                || matches!(
                    method.as_str(),
                    "rail.apply" | "history.redact" | "rail_apply" | "history_redact"
                )
            {
                return Err(invalid(format!("forbidden bridge method '{method}'")));
            }
        }
        match self.surface_kind {
            SurfaceKind::Declarative => {
                if self.blob_digest.is_some()
                    || self.entry_path.is_some()
                    || !self.bridge_methods.is_empty()
                {
                    return Err(invalid("bundle fields are only allowed on bundle surfaces"));
                }
                let spec = self
                    .spec
                    .as_ref()
                    .ok_or_else(|| invalid("missing declarative spec"))?;
                spec.validate(doc, manifests)?;
                Ok(json!({"surface_kind":self.surface_kind,"spec":spec}))
            }
            SurfaceKind::Bundle => {
                if self.spec.is_some() {
                    return Err(invalid("bundle cannot contain a declarative spec"));
                }
                let digest = self
                    .blob_digest
                    .ok_or_else(|| invalid("missing bundle digest"))?;
                let entry = self
                    .entry_path
                    .as_ref()
                    .ok_or_else(|| invalid("missing entry_path"))?;
                if !entry.split('/').all(|part| {
                    !matches!(part, "" | "." | "..")
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                }) {
                    return Err(invalid(
                        "entry_path must be a relative path inside the bundle",
                    ));
                }
                Ok(
                    json!({"surface_kind":self.surface_kind,"blob_digest":digest,"entry_path":entry,
                    "bridge_methods":self.bridge_methods,"csp_policy":BUNDLE_CSP}),
                )
            }
        }
    }

    pub fn schema() -> Value {
        json!({"type":"object","additionalProperties":false,"required":["surface_kind"],
            "properties":{
                "node_id":{"type":"string"},"scope_id":{"type":"string"},
                "surface_kind":{"enum":["declarative","bundle"]},
                "spec":{"type":"object","required":["kind","node_type"],"additionalProperties":false,
                    "properties":{"kind":{"enum":["table","board","timeline","detail","form","approval_inbox","rail_plan_review"]},
                        "node_type":{"type":"string"},"fields":{"type":"array","items":{"type":"string"}},
                        "actions":{"type":"array","items":{"type":"string"}}}},
                "blob_digest":{"type":"string","pattern":"^[A-Fa-f0-9]{64}$"},
                "entry_path":{"type":"string"},"bridge_methods":{"type":"array","items":{"type":"string"}}},
            "oneOf":[{"properties":{"surface_kind":{"const":"declarative"}},"required":["spec"]},
                {"properties":{"surface_kind":{"const":"bundle"}},"required":["blob_digest","entry_path"]}]})
    }
}

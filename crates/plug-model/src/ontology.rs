use std::collections::BTreeMap;

use compact_str::CompactString;
use serde::{Deserialize, Serialize};

use crate::ids::{EdgeKindKey, PluginId, TraitKey, TypeKey};

pub const ONTOLOGY_FORMAT_V2: &str = "plug.ontology/2";

fn default_true() -> bool {
    true
}

fn default_object_schema() -> serde_json::Value {
    serde_json::json!({ "type": "object" })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OntologyDocument {
    pub format: CompactString,
    pub version: u64,
    #[serde(default)]
    pub traits: BTreeMap<TraitKey, TraitDef>,
    #[serde(default)]
    pub node_types: BTreeMap<TypeKey, NodeTypeDef>,
    #[serde(default)]
    pub edge_types: BTreeMap<EdgeKindKey, EdgeTypeDef>,
    #[serde(default)]
    pub plugins: BTreeMap<PluginId, serde_json::Value>,
}

impl OntologyDocument {
    pub fn empty() -> Self {
        Self {
            format: CompactString::from(ONTOLOGY_FORMAT_V2),
            version: 1,
            traits: BTreeMap::new(),
            node_types: BTreeMap::new(),
            edge_types: BTreeMap::new(),
            plugins: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TraitDef {
    pub key: TraitKey,
    #[serde(default)]
    pub owner_plugin: Option<PluginId>,
    #[serde(default = "default_object_schema")]
    pub config_schema: serde_json::Value,
    #[serde(default = "default_object_schema")]
    pub fields_schema: serde_json::Value,
    #[serde(default)]
    pub owned_fields: Vec<CompactString>,
    /// When false (default), direct `ApplyTx` cannot write `owned_fields`.
    #[serde(default)]
    pub allow_direct_write: bool,
    #[serde(default)]
    pub indexes: Vec<IndexDef>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TraitUse {
    #[serde(rename = "trait")]
    pub trait_key: TraitKey,
    #[serde(default)]
    pub config: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NodeTypeDef {
    pub display_name: String,
    #[serde(default)]
    pub compose: Vec<TraitUse>,
    #[serde(default = "default_object_schema")]
    pub fields_schema: serde_json::Value,
    #[serde(default)]
    pub indexes: Vec<IndexDef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexDef {
    pub name: CompactString,
    /// Ordered key paths: `fields.<dotted.path>` and/or system metadata
    /// (`$created_at_ms`, `$updated_at_ms`, `$created_by`, `$node_type`).
    pub keys: Vec<CompactString>,
    #[serde(default)]
    pub unique: bool,
    #[serde(default = "default_true")]
    pub sparse: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnDeletePolicy {
    Restrict,
    #[default]
    Detach,
    Cascade,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EdgeTypeDef {
    #[serde(default)]
    pub from_types: Vec<TypeKey>,
    #[serde(default)]
    pub from_traits: Vec<TraitKey>,
    #[serde(default)]
    pub to_types: Vec<TypeKey>,
    #[serde(default)]
    pub to_traits: Vec<TraitKey>,
    #[serde(default)]
    pub allow_external: bool,
    #[serde(default)]
    pub external_pattern: Option<String>,
    #[serde(default)]
    pub acyclic: bool,
    #[serde(default)]
    pub max_out: Option<u32>,
    #[serde(default)]
    pub max_in: Option<u32>,
    #[serde(default)]
    pub on_delete_from: OnDeletePolicy,
    #[serde(default)]
    pub on_delete_to: OnDeletePolicy,
    #[serde(default = "default_object_schema")]
    pub props_schema: serde_json::Value,
}

impl Default for EdgeTypeDef {
    fn default() -> Self {
        Self {
            from_types: Vec::new(),
            from_traits: Vec::new(),
            to_types: Vec::new(),
            to_traits: Vec::new(),
            allow_external: false,
            external_pattern: None,
            acyclic: false,
            max_out: None,
            max_in: None,
            on_delete_from: OnDeletePolicy::Detach,
            on_delete_to: OnDeletePolicy::Detach,
            props_schema: default_object_schema(),
        }
    }
}

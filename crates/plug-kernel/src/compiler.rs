use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use compact_str::CompactString;
use jsonschema::Validator;
use plug_model::{
    ApiError, EdgeKindKey, EdgeTypeDef, ErrorCode, IndexDef, NodeTypeDef, OntologyDocument,
    PluginId, SpaceId, TraitDef, TraitKey, TypeKey, ONTOLOGY_FORMAT_V2,
};
use plug_plugin_api::{GraphPlugin, OntologyCompileView};
use regex::Regex;

pub struct OwnedFieldSpec {
    pub owner_plugin: Option<PluginId>,
    pub trait_key: TraitKey,
    pub allow_direct_write: bool,
}

pub struct CompiledNodeType {
    pub key: TypeKey,
    pub def: NodeTypeDef,
    pub traits: BTreeSet<TraitKey>,
    pub owned_fields: BTreeMap<CompactString, OwnedFieldSpec>,
    pub indexes: Vec<IndexDef>,
    pub fields_validator: Validator,
}

pub struct CompiledEdgeType {
    pub key: EdgeKindKey,
    pub def: EdgeTypeDef,
    pub props_validator: Validator,
    pub external_regex: Option<Regex>,
}

pub struct CompiledOntology {
    pub doc: OntologyDocument,
    pub node_types: BTreeMap<TypeKey, CompiledNodeType>,
    pub edge_types: BTreeMap<EdgeKindKey, CompiledEdgeType>,
    pub all_indexes: BTreeMap<CompactString, IndexDef>,
}

impl CompiledOntology {
    pub fn compile(
        space_id: &SpaceId,
        doc: &OntologyDocument,
        plugins: &[Arc<dyn GraphPlugin>],
    ) -> Result<Self, ApiError> {
        if doc.format.as_str() != ONTOLOGY_FORMAT_V2 {
            return Err(ApiError::new(
                ErrorCode::OntologyViolation,
                format!(
                    "unsupported ontology format '{}'; expected '{}'",
                    doc.format, ONTOLOGY_FORMAT_V2
                ),
            ));
        }

        // Gather available traits from plugins first, then ontology-declared pure traits.
        let mut trait_catalog: BTreeMap<TraitKey, TraitDef> = BTreeMap::new();
        for plugin in plugins {
            let manifest = plugin.manifest();
            for mut t in manifest.traits {
                if t.owner_plugin.is_none() {
                    t.owner_plugin = Some(manifest.plugin_id.clone());
                }
                if trait_catalog.contains_key(&t.key) {
                    return Err(ApiError::new(
                        ErrorCode::OntologyViolation,
                        format!("duplicate trait '{}' exported by plugins", t.key),
                    ));
                }
                trait_catalog.insert(t.key.clone(), t);
            }
        }
        for (k, t) in &doc.traits {
            if trait_catalog.contains_key(k) {
                return Err(ApiError::new(
                    ErrorCode::OntologyViolation,
                    format!("ontology trait '{}' collides with a plugin-owned trait", k),
                ));
            }
            trait_catalog.insert(k.clone(), t.clone());
        }

        let mut compiled_nodes = BTreeMap::new();
        let mut all_indexes: BTreeMap<CompactString, IndexDef> = BTreeMap::new();

        for (type_key, def) in &doc.node_types {
            let mut composed_traits = BTreeSet::new();
            let mut owned_fields: BTreeMap<CompactString, OwnedFieldSpec> = BTreeMap::new();
            let mut all_of_schemas: Vec<serde_json::Value> = Vec::new();
            let mut type_indexes: BTreeMap<CompactString, IndexDef> = BTreeMap::new();

            for trait_use in &def.compose {
                if !composed_traits.insert(trait_use.trait_key.clone()) {
                    return Err(ApiError::new(
                        ErrorCode::OntologyViolation,
                        format!(
                            "node_type '{}' composes duplicate trait '{}'",
                            type_key, trait_use.trait_key
                        ),
                    ));
                }

                let tdef = trait_catalog.get(&trait_use.trait_key).ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::OntologyViolation,
                        format!(
                            "node_type '{}' references unknown trait '{}'",
                            type_key, trait_use.trait_key
                        ),
                    )
                })?;

                // Validate TraitUse.config against TraitDef.config_schema
                let cfg_validator = jsonschema::validator_for(&tdef.config_schema).map_err(|e| {
                    ApiError::new(
                        ErrorCode::OntologyViolation,
                        format!("invalid config_schema on trait '{}': {e}", tdef.key),
                    )
                })?;
                if let Err(err) = cfg_validator.validate(&trait_use.config) {
                    return Err(ApiError::new(
                        ErrorCode::OntologyViolation,
                        format!(
                            "invalid config for trait '{}' on node_type '{}': {err}",
                            tdef.key, type_key
                        ),
                    ));
                }

                // Disjoint owned_fields check (no shadowing/collisions)
                for field in &tdef.owned_fields {
                    if let Some(prev) = owned_fields.get(field) {
                        return Err(ApiError::new(
                            ErrorCode::OntologyViolation,
                            format!(
                                "owned_field collision on node_type '{}' for field '{}': claimed by both '{}' and '{}'",
                                type_key, field, prev.trait_key, tdef.key
                            ),
                        ));
                    }
                    owned_fields.insert(
                        field.clone(),
                        OwnedFieldSpec {
                            owner_plugin: tdef.owner_plugin.clone(),
                            trait_key: tdef.key.clone(),
                            allow_direct_write: tdef.allow_direct_write,
                        },
                    );
                }

                all_of_schemas.push(tdef.fields_schema.clone());
                for idx in &tdef.indexes {
                    register_index(&mut type_indexes, &mut all_indexes, idx)?;
                }
            }

            all_of_schemas.push(def.fields_schema.clone());
            for idx in &def.indexes {
                register_index(&mut type_indexes, &mut all_indexes, idx)?;
            }

            let merged_schema = serde_json::json!({ "allOf": all_of_schemas });
            let fields_validator = jsonschema::validator_for(&merged_schema).map_err(|e| {
                ApiError::new(
                    ErrorCode::OntologyViolation,
                    format!("invalid composed fields_schema for node_type '{}': {e}", type_key),
                )
            })?;

            compiled_nodes.insert(
                type_key.clone(),
                CompiledNodeType {
                    key: type_key.clone(),
                    def: def.clone(),
                    traits: composed_traits,
                    owned_fields,
                    indexes: type_indexes.into_values().collect(),
                    fields_validator,
                },
            );
        }

        let mut compiled_edges = BTreeMap::new();
        for (edge_key, def) in &doc.edge_types {
            for t in &def.from_types {
                if !compiled_nodes.contains_key(t) {
                    return Err(ApiError::new(
                        ErrorCode::OntologyViolation,
                        format!("edge_type '{}' references unknown from_type '{}'", edge_key, t),
                    ));
                }
            }
            for t in &def.to_types {
                if !compiled_nodes.contains_key(t) {
                    return Err(ApiError::new(
                        ErrorCode::OntologyViolation,
                        format!("edge_type '{}' references unknown to_type '{}'", edge_key, t),
                    ));
                }
            }
            for tr in def.from_traits.iter().chain(def.to_traits.iter()) {
                if !trait_catalog.contains_key(tr) {
                    return Err(ApiError::new(
                        ErrorCode::OntologyViolation,
                        format!("edge_type '{}' references unknown trait '{}'", edge_key, tr),
                    ));
                }
            }
            let props_validator = jsonschema::validator_for(&def.props_schema).map_err(|e| {
                ApiError::new(
                    ErrorCode::OntologyViolation,
                    format!("invalid props_schema for edge_type '{}': {e}", edge_key),
                )
            })?;
            let external_regex = match &def.external_pattern {
                Some(pat) => Some(Regex::new(pat).map_err(|e| {
                    ApiError::new(
                        ErrorCode::OntologyViolation,
                        format!("invalid external_pattern on edge_type '{}': {e}", edge_key),
                    )
                })?),
                None => None,
            };
            compiled_edges.insert(
                edge_key.clone(),
                CompiledEdgeType {
                    key: edge_key.clone(),
                    def: def.clone(),
                    props_validator,
                    external_regex,
                },
            );
        }

        let view = OntologyCompileView {
            space_id,
            ontology: doc,
        };
        for plugin in plugins {
            plugin.validate_ontology(&view)?;
        }

        Ok(Self {
            doc: doc.clone(),
            node_types: compiled_nodes,
            edge_types: compiled_edges,
            all_indexes,
        })
    }

    pub fn node_matches_from(&self, edge: &CompiledEdgeType, node_type: &TypeKey) -> bool {
        if edge.def.from_types.is_empty() && edge.def.from_traits.is_empty() {
            return true;
        }
        if edge.def.from_types.contains(node_type) {
            return true;
        }
        self.node_types
            .get(node_type)
            .is_some_and(|nt| edge.def.from_traits.iter().any(|t| nt.traits.contains(t)))
    }

    pub fn node_matches_to(&self, edge: &CompiledEdgeType, node_type: &TypeKey) -> bool {
        if edge.def.to_types.is_empty() && edge.def.to_traits.is_empty() {
            return true;
        }
        if edge.def.to_types.contains(node_type) {
            return true;
        }
        self.node_types
            .get(node_type)
            .is_some_and(|nt| edge.def.to_traits.iter().any(|t| nt.traits.contains(t)))
    }
}

fn register_index(
    type_indexes: &mut BTreeMap<CompactString, IndexDef>,
    all_indexes: &mut BTreeMap<CompactString, IndexDef>,
    idx: &IndexDef,
) -> Result<(), ApiError> {
    if idx.keys.is_empty() {
        return Err(ApiError::new(
            ErrorCode::OntologyViolation,
            format!("index '{}' must declare at least one key", idx.name),
        ));
    }
    if let Some(existing) = all_indexes.get(&idx.name)
        && existing != idx
    {
        return Err(ApiError::new(
            ErrorCode::OntologyViolation,
            format!(
                "index '{}' has conflicting definitions across node types/traits",
                idx.name
            ),
        ));
    }
    all_indexes.insert(idx.name.clone(), idx.clone());
    type_indexes.insert(idx.name.clone(), idx.clone());
    Ok(())
}

use plug_model::OntologyDocument;
use plug_plugin_api::GraphPluginManifest;
use std::sync::LazyLock;

static MANIFEST: LazyLock<GraphPluginManifest> = LazyLock::new(|| {
    let mut manifest: GraphPluginManifest =
        serde_json::from_str(include_str!("manifest.json")).expect("valid obligation manifest");
    manifest
        .skills
        .push(serde_json::from_str(include_str!("skill.json")).expect("valid built-in skill"));
    manifest
});

/// Extend a space's node_types and edge_types with this fragment before compiling it.
/// The plugin itself supplies the std.obligation_record trait.
pub fn default_ontology_fragment() -> OntologyDocument {
    OntologyDocument {
        node_types: MANIFEST.default_node_types.clone(),
        edge_types: MANIFEST.default_edge_types.clone(),
        ..OntologyDocument::empty()
    }
}

pub(super) fn manifest() -> GraphPluginManifest {
    MANIFEST.clone()
}

use super::{ATTESTS, PLUGIN_ID, RECORD, RECORD_TRAIT, REQUIRES};
use plug_model::{EdgeTypeDef, NodeTypeDef, OnDeletePolicy, OntologyDocument, TraitDef, TraitUse};
use plug_plugin_api::{GraphPluginManifest, PluginCommandSpec};
use serde_json::{Value, json};

/// Extend a space's node_types and edge_types with this fragment before compiling it.
/// The plugin itself supplies the std.obligation_record trait.
pub fn default_ontology_fragment() -> OntologyDocument {
    let mut doc = OntologyDocument::empty();
    let text = json!({"type":"string"});
    let epoch = json!({"type":"integer","minimum":1,"maximum":u64::MAX});
    doc.node_types.insert(
        RECORD.into(),
        NodeTypeDef {
            display_name: "Obligation".into(),
            compose: vec![TraitUse {
                trait_key: RECORD_TRAIT.into(),
                config: json!({}),
            }],
            fields_schema: json!({"type":"object","properties":{
            "policy_key":text,"epoch":epoch,"status":{"enum":["pending","satisfied","vetoed"]},
            "sealed_digest":text,"target_node_id":text,
            "prompt":text,"response_schema":{"type":"object"},"resolved_response":{}
        },"required":["policy_key","epoch","status","target_node_id"]}),
            indexes: vec![],
        },
    );
    doc.edge_types.insert(
        REQUIRES.into(),
        EdgeTypeDef {
            to_types: vec![RECORD.into()],
            on_delete_from: OnDeletePolicy::Cascade,
            on_delete_to: OnDeletePolicy::Detach,
            ..Default::default()
        },
    );
    doc.edge_types.insert(ATTESTS.into(),EdgeTypeDef {
        to_types:vec![RECORD.into()],props_schema:json!({"type":"object","properties":{
            "epoch":epoch,"outcome":{"enum":["approve","veto"]},"counted_identity":text,
            "human_presence_verified":{"type":"boolean"},"evidence_uri":text,
            "response":{},"note":text,"attested_at_ms":{"type":"integer"}
        },"required":["epoch","outcome","counted_identity","human_presence_verified","attested_at_ms"],"additionalProperties":false}),
        ..Default::default()
    });
    doc
}

fn command(
    name: &str,
    description: &str,
    required: &[&str],
    properties: Value,
) -> PluginCommandSpec {
    PluginCommandSpec {
        name: name.into(),
        description: description.into(),
        params_schema: json!({
            "type":"object","properties":properties,"required":required,"additionalProperties":false
        }),
    }
}

pub(super) fn manifest() -> GraphPluginManifest {
    let fragment = default_ontology_fragment();
    let text = json!({"type":"string"});
    GraphPluginManifest {
        skills: vec![
            serde_json::from_str(include_str!("skill.json")).expect("valid built-in skill"),
        ],
        plugin_id: PLUGIN_ID.into(),
        traits: vec![TraitDef {
            key: RECORD_TRAIT.into(),
            owner_plugin: Some(PLUGIN_ID.into()),
            config_schema: json!({"type":["object","null"]}),
            fields_schema: json!({"type":"object"}),
            owned_fields: vec!["status".into(), "epoch".into(), "resolved_response".into()],
            allow_direct_write: false,
            indexes: vec![],
        }],
        default_node_types: fragment.node_types,
        default_edge_types: fragment.edge_types,
        commands: vec![
            command(
                "obligation.open",
                "Open a pending obligation",
                &["target_id", "policy_key"],
                json!({"target_id":text,"policy_key":text,"sealed_digest":text,"prompt":text,"response_schema":{"type":"object"}}),
            ),
            command(
                "obligation.attest",
                "Record a principal's attestation for an epoch",
                &["obligation_id", "expected_epoch", "outcome"],
                json!({"obligation_id":text,"expected_epoch":{"type":"integer","minimum":1},"outcome":{"enum":["approve","veto"]},"evidence_uri":text,"response":{},"note":text}),
            ),
            command(
                "obligation.new_epoch",
                "Start a new epoch with no counted attestations",
                &["obligation_id"],
                json!({"obligation_id":text,"sealed_digest":text,"prompt":text,"response_schema":{"type":"object"}}),
            ),
        ],
    }
}

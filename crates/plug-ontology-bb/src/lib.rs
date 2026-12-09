//! The canonical BuildBetter Space ontology and its initial principals and views.
use plug_model::{
    BootstrapBatch, Digest, EndpointInput, NodeId, NodeRef, OntologyDocument, Op, SpaceId,
};
use plug_std_surfaces::{DeclarativeSpec, ViewKind};
use serde_json::json;

/// Load the same document distributed to clients and migration tools.
pub fn buildbetter_v2_ontology() -> OntologyDocument {
    serde_json::from_str(include_str!("../../../ontologies/buildbetter-v2.json"))
        .expect("embedded BuildBetter ontology must be valid")
}

/// Digest signed by a passkey for one obligation, epoch and outcome in one Space.
pub fn obligation_attest_target_digest(
    space_id: &SpaceId,
    obligation_id: NodeId,
    expected_epoch: u64,
    outcome: &str,
) -> Digest {
    Digest::of_bytes(format!("plug.webauthn.obligation.attest/v1\0{space_id}\0{obligation_id}\0{expected_epoch}\0{outcome}").as_bytes())
}

/// Atomic genesis batch. Creates Nikhil and one initial agent of each role, all
/// sponsored by Nikhil. Clients bind credentials separately after enrollment.
pub fn bootstrap_principals() -> BootstrapBatch {
    let mut batch = BootstrapBatch::default();
    batch.changeset.ops.push(Op::CreateNode {
        temp_key: Some("$nikhil".into()),
        node_type: "human".into(),
        fields: [
            ("name".into(), json!("Nikhil")),
            ("handle".into(), json!("nikhil")),
            ("role".into(), json!("admin")),
            ("active".into(), json!(true)),
        ]
        .into_iter()
        .collect(),
    });
    for role in ["coordinator", "worker", "reviewer", "observer"] {
        let key = format!("${role}");
        batch.changeset.ops.push(Op::CreateNode {
            temp_key: Some(key.as_str().into()),
            node_type: "agent".into(),
            fields: [
                ("name".into(), json!(role)),
                ("role".into(), json!(role)),
                ("active".into(), json!(true)),
            ]
            .into_iter()
            .collect(),
        });
        batch.changeset.ops.push(Op::LinkEdge {
            from: NodeRef::TempKey(key.into()),
            kind: "delegated_by".into(),
            to: EndpointInput::Local(NodeRef::TempKey("$nikhil".into())),
            props: Default::default(),
        });
    }
    batch
}

/// Task Board, Task Table, Release Timeline, Nikhil's Approval Inbox and Rail
/// Plan Review. Pass each spec to surface.upsert, optionally with a scope_id.
pub fn default_surfaces() -> Vec<DeclarativeSpec> {
    use ViewKind::*;
    fn spec(kind: ViewKind, ty: &str, fields: &[&str], actions: &[&str]) -> DeclarativeSpec {
        DeclarativeSpec {
            kind,
            node_type: ty.into(),
            fields: fields.iter().map(|s| s.to_string()).collect(),
            actions: actions.iter().map(|s| s.to_string()).collect(),
        }
    }
    vec![
        spec(
            Board,
            "task",
            &["title", "state", "priority", "labels"],
            &["start", "submit_review", "complete"],
        ),
        spec(
            Table,
            "task",
            &["legacy_id", "title", "kind", "priority", "labels", "state"],
            &["start", "block", "defer"],
        ),
        spec(
            Timeline,
            "release",
            &["version", "environment", "state", "git_sha"],
            &["deploy", "go_live", "rollback"],
        ),
        spec(
            ApprovalInbox,
            "_obligation",
            &["policy_key", "status", "epoch", "target_node_id"],
            &["obligation.attest"],
        ),
        spec(RailPlanReview, "project", &["key", "name"], &[]),
    ]
}

use compact_str::CompactString;
use serde::{Deserialize, Serialize};

use crate::error::ErrorCode;
use crate::graph::{Edge, EndpointInput, JsonMap, Node};
use crate::ids::{ActorId, Digest, EdgeKindKey, Incarnation, NodeId, NodeRef, PluginId, Revision, TypeKey};
use crate::ontology::OntologyDocument;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ChangeSet {
    pub ops: Vec<Op>,
    #[serde(default)]
    pub expect: Vec<Precondition>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Precondition {
    #[serde(default)]
    pub target: Option<NodeRef>,
    #[serde(default)]
    pub rev: Option<Revision>,
    #[serde(default)]
    pub ontology_rev: Option<u64>,
    #[serde(default)]
    pub field: Option<CompactString>,
    #[serde(default)]
    pub value_hash: Option<Digest>,
}

/// Six primitive graph operations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    CreateNode {
        #[serde(default)]
        temp_key: Option<CompactString>,
        node_type: TypeKey,
        #[serde(default)]
        fields: JsonMap,
    },
    PatchNode {
        target: NodeRef,
        #[serde(default)]
        fields: JsonMap,
    },
    DeleteNode {
        target: NodeRef,
    },
    LinkEdge {
        from: NodeRef,
        kind: EdgeKindKey,
        to: EndpointInput,
        #[serde(default)]
        props: JsonMap,
    },
    PatchEdge {
        from: NodeRef,
        kind: EdgeKindKey,
        to: EndpointInput,
        #[serde(default)]
        props: JsonMap,
    },
    UnlinkEdge {
        from: NodeRef,
        kind: EdgeKindKey,
        to: EndpointInput,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Commit {
    pub revision: Revision,
    pub incarnation: Incarnation,
    pub results: Vec<OpResult>,
    pub warnings: Vec<Warning>,
    pub replayed: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OpResult {
    pub node_id: Option<NodeId>,
    pub temp_key: Option<CompactString>,
    pub rev: Revision,
    pub node: Option<Node>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Warning {
    pub code: ErrorCode,
    pub message: String,
    pub details: Option<serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NodeDiff {
    pub node_id: NodeId,
    pub before: Option<Node>,
    pub after: Option<Node>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EdgeDiff {
    pub before: Option<Edge>,
    pub after: Option<Edge>,
}

/// Public revision log entry (never contains plugin_state).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CommittedEntry {
    pub rev: Revision,
    pub actor_id: ActorId,
    pub timestamp_ms: i64,
    pub ontology_rev: u64,
    pub node_diffs: Vec<NodeDiff>,
    pub edge_diffs: Vec<EdgeDiff>,
    #[serde(default)]
    pub redacted: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BootstrapPluginState {
    pub plugin_id: PluginId,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub expires_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BootstrapBatch {
    pub changeset: ChangeSet,
    #[serde(default)]
    pub plugin_state: Vec<BootstrapPluginState>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RailPlanResult {
    pub plan_digest: Digest,
    pub plan_rev: Revision,
    pub base_ontology_rev: u64,
    pub candidate_ontology: OntologyDocument,
    pub affected_nodes: usize,
    pub affected_edges: usize,
    pub warnings: Vec<Warning>,
    pub valid: bool,
}

//! Atomic discussion threads and indexed, chronological comments.
//!
//! Thread status is local to the thread type, so the default fragment works
//! independently of the state machine plugin. `std.threads.membership` grants
//! this plugin ownership of the indexed `thread_id` field on comments.

mod addressing;
pub use addressing::RecipientReadPolicy;

use std::sync::LazyLock;

use async_trait::async_trait;
use plug_model::graph::JsonMap;
use plug_model::{
    ApiError, Digest, Endpoint, EndpointInput, ErrorCode, Node, NodeId, NodeRef, OntologyDocument,
    Op, Precondition, SpaceId,
};
use plug_plugin_api::{
    ActionAvailability, ActorContext, GraphPlugin, GraphPluginManifest, MutationPhaseCtx,
    PluginCommand, PluginCommandPlan, PluginIntent, StorageReader, ValidationPhaseCtx,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

static MANIFEST: LazyLock<GraphPluginManifest> = LazyLock::new(|| {
    serde_json::from_str(include_str!("manifest.json")).expect("valid std.threads manifest")
});

/// Default thread and comment types, their time index, and the three discussion edges.
/// Register `ThreadsPlugin` to supply the trait definitions to the ontology compiler.
pub fn default_ontology_fragment() -> OntologyDocument {
    let mut doc = OntologyDocument::empty();
    doc.plugins.insert(MANIFEST.plugin_id.clone(), json!({}));
    doc.node_types = MANIFEST.default_node_types.clone();
    doc.edge_types = MANIFEST.default_edge_types.clone();
    doc
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ThreadsPlugin;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    to: Option<Vec<NodeId>>,
    target_id: NodeId,
    title: Option<String>,
    anchor: Option<JsonMap>,
    initial_body: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    to: Option<Vec<NodeId>>,
    thread_id: NodeId,
    body: String,
    reply_to_comment_id: Option<NodeId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resolve {
    thread_id: NodeId,
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reopen {
    thread_id: NodeId,
}

fn params<T: DeserializeOwned>(cmd: &PluginCommand) -> Result<T, ApiError> {
    let object = cmd.params.as_object().ok_or_else(|| {
        ApiError::new(
            ErrorCode::InvalidRequest,
            format!("{} expects a parameter object", cmd.name),
        )
    })?;
    if let Some((key, _)) = object.iter().find(|(_, v)| v.is_null()) {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            format!("{} parameter '{key}' cannot be null", cmd.name),
        ));
    }
    serde_json::from_value(cmd.params.clone()).map_err(|e| {
        ApiError::new(
            ErrorCode::InvalidRequest,
            format!("invalid {} parameters: {e}", cmd.name),
        )
    })
}

fn link(key: &str, kind: &str, to: NodeRef) -> Op {
    Op::LinkEdge {
        from: NodeRef::TempKey(key.into()),
        kind: kind.into(),
        to: EndpointInput::Local(to),
        props: JsonMap::new(),
    }
}

fn add_comment(
    ops: &mut Vec<Op>,
    thread: NodeRef,
    body: String,
    to: Option<Vec<NodeId>>,
) -> Result<(), ApiError> {
    if body.is_empty() {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            "comment body must contain at least one character",
        ));
    }
    let mut fields = JsonMap::from_iter([("body".into(), body.into())]);
    if let Some(ids) = to {
        if ids.len() > 16 {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "at most 16 recipients",
            ));
        }
        fields.insert("addressed_to".into(), json!(ids));
    }
    if let NodeRef::Id(id) = thread {
        fields.insert("thread_id".into(), id.to_string().into());
    }
    ops.push(Op::CreateNode {
        temp_key: Some("$comment".into()),
        node_type: "comment".into(),
        fields,
    });
    ops.push(link("$comment", "in_thread", thread));
    Ok(())
}

fn open(p: Open) -> Result<PluginCommandPlan, ApiError> {
    if p.to.is_some() && p.initial_body.is_none() {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            "to requires an initial comment",
        ));
    }
    let mut plan = PluginCommandPlan::default();
    let mut fields = JsonMap::from_iter([("status".into(), "open".into())]);
    if let Some(title) = p.title {
        fields.insert("title".into(), title.into());
    }
    if let Some(anchor) = p.anchor {
        fields.insert("anchor".into(), anchor.into());
    }
    plan.changeset.ops.push(Op::CreateNode {
        temp_key: Some("$thread".into()),
        node_type: "thread".into(),
        fields,
    });
    plan.changeset
        .ops
        .push(link("$thread", "discusses", NodeRef::Id(p.target_id)));
    if let Some(body) = p.initial_body {
        add_comment(
            &mut plan.changeset.ops,
            NodeRef::TempKey("$thread".into()),
            body,
            p.to,
        )?;
        plan.intents.push(PluginIntent {
            plugin_id: MANIFEST.plugin_id.clone(),
            kind: "bind_initial_comment".into(),
            target: None,
            payload: Value::Null,
        });
    }
    Ok(plan)
}

async fn typed_node(reader: &dyn StorageReader, id: NodeId, ty: &str) -> Result<Node, ApiError> {
    reader
        .get_node(id)
        .await?
        .filter(|n| n.node_type.as_str() == ty)
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, format!("{ty} {id} not found")))
}

fn expect_status(thread_id: NodeId, expected: &str) -> Precondition {
    // The kernel hashes the JSON encoding of the field at commit time.
    let encoded = serde_json::to_vec(expected).expect("serializable status string");
    Precondition {
        target: Some(NodeRef::Id(thread_id)),
        field: Some("status".into()),
        value_hash: Some(Digest::of_bytes(&encoded)),
        rev: None,
        ontology_rev: None,
    }
}

async fn check_parent(
    reader: &dyn StorageReader,
    parent: NodeId,
    thread: NodeId,
) -> Result<(), ApiError> {
    let comment = typed_node(reader, parent, "comment").await?;
    if comment.fields.get("thread_id") != Some(&json!(thread))
        || !reader
            .has_edge(parent, &"in_thread".into(), &Endpoint::Local(thread))
            .await?
    {
        return Err(ApiError::new(
            ErrorCode::PreconditionFailed,
            format!("comment {parent} does not belong to thread {thread}"),
        )
        .with_hint("Choose a parent comment from the same thread."));
    }
    Ok(())
}

fn reply(p: Reply) -> Result<PluginCommandPlan, ApiError> {
    let mut plan = PluginCommandPlan::default();
    add_comment(
        &mut plan.changeset.ops,
        NodeRef::Id(p.thread_id),
        p.body,
        p.to,
    )?;
    if let Some(parent) = p.reply_to_comment_id {
        plan.changeset
            .ops
            .push(link("$comment", "replies_to", NodeRef::Id(parent)));
    }
    // Check the thread and parent in the sequencer, after idempotency replay
    // and before any write. An edge-only move need not change a node revision.
    plan.intents.push(PluginIntent {
        plugin_id: MANIFEST.plugin_id.clone(),
        kind: "check_reply".into(),
        target: Some(p.thread_id),
        payload: json!(p.reply_to_comment_id),
    });
    Ok(plan)
}

fn transition(
    thread_id: NodeId,
    from: &str,
    to: &str,
    reason: Option<String>,
) -> PluginCommandPlan {
    let fields = JsonMap::from_iter([
        ("status".into(), to.into()),
        ("resolution_reason".into(), json!(reason)),
    ]);
    let mut plan = PluginCommandPlan::default();
    plan.changeset.expect.push(expect_status(thread_id, from));
    plan.changeset.ops.push(Op::PatchNode {
        target: NodeRef::Id(thread_id),
        fields,
    });
    plan.intents.push(PluginIntent {
        plugin_id: MANIFEST.plugin_id.clone(),
        kind: "check_thread_type".into(),
        target: Some(thread_id),
        payload: Value::Null,
    });
    plan
}

fn new_node_id(ctx: &MutationPhaseCtx<'_>, ty: &str) -> Result<NodeId, ApiError> {
    let mut ids = ctx
        .nodes
        .values()
        .filter(|n| n.node_type.as_str() == ty && !ctx.before_nodes.contains_key(&n.id))
        .map(|n| n.id);
    match (ids.next(), ids.next()) {
        (Some(id), None) => Ok(id),
        _ => Err(ApiError::new(
            ErrorCode::InternalError,
            format!("thread.open expected exactly one new {ty}"),
        )),
    }
}

#[async_trait]
impl GraphPlugin for ThreadsPlugin {
    fn manifest(&self) -> GraphPluginManifest {
        MANIFEST.clone()
    }

    async fn handle_command(
        &self,
        _space: &SpaceId,
        _actor: &ActorContext,
        cmd: &PluginCommand,
        _reader: &dyn StorageReader,
        _now_ms: i64,
    ) -> Result<PluginCommandPlan, ApiError> {
        match cmd.name.as_str() {
            "thread.open" => open(params(cmd)?),
            "thread.reply" => reply(params(cmd)?),
            "thread.resolve" => {
                let p: Resolve = params(cmd)?;
                Ok(transition(p.thread_id, "open", "resolved", p.reason))
            }
            "thread.reopen" => {
                let p: Reopen = params(cmd)?;
                Ok(transition(p.thread_id, "resolved", "open", None))
            }
            name => Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("unknown thread command '{name}'"),
            )),
        }
    }

    async fn before_commit_mutate(&self, ctx: &mut MutationPhaseCtx<'_>) -> Result<(), ApiError> {
        for intent in ctx.intents {
            match intent.kind.as_str() {
                "bind_initial_comment" => {
                    // Temporary keys resolve only in graph endpoints. This command creates
                    // exactly one thread/comment pair, whose IDs the kernel has now assigned.
                    let thread = new_node_id(ctx, "thread")?;
                    let comment = new_node_id(ctx, "comment")?;
                    ctx.set_owned_field(comment, "thread_id", json!(thread))?;
                }
                "check_thread_type" | "check_reply" => {
                    let thread_id = intent.target.ok_or_else(|| {
                        ApiError::new(ErrorCode::InternalError, "missing thread target")
                    })?;
                    let thread = typed_node(ctx.reader, thread_id, "thread").await?;
                    if intent.kind == "check_reply" {
                        if thread.fields.get("status").and_then(Value::as_str) != Some("open") {
                            return Err(ApiError::new(
                                ErrorCode::PreconditionFailed,
                                format!("thread {thread_id} is not open"),
                            )
                            .with_hint("Use thread.reopen before replying to a resolved thread."));
                        }
                        let parent: Option<NodeId> = serde_json::from_value(intent.payload.clone())
                            .map_err(|e| {
                                ApiError::new(
                                    ErrorCode::InternalError,
                                    format!("invalid reply parent: {e}"),
                                )
                            })?;
                        if let Some(parent) = parent {
                            check_parent(ctx.reader, parent, thread_id).await?;
                        }
                    }
                }
                kind => {
                    return Err(ApiError::new(
                        ErrorCode::InvalidRequest,
                        format!("unknown thread intent '{kind}'"),
                    ));
                }
            }
        }
        Ok(())
    }

    async fn before_commit_validate(&self, ctx: &ValidationPhaseCtx<'_>) -> Result<(), ApiError> {
        for diff in ctx.node_diffs {
            let Some(n) = &diff.after else { continue };
            if n.node_type.as_str() != "comment" {
                continue;
            }
            let Some(to) = n.fields.get("addressed_to") else {
                continue;
            };
            if diff
                .before
                .as_ref()
                .and_then(|n| n.fields.get("addressed_to"))
                == Some(to)
            {
                continue;
            }
            let ids: Vec<NodeId> = serde_json::from_value(to.clone()).map_err(|_| {
                ApiError::new(ErrorCode::InvalidRequest, "invalid comment recipients")
            })?;
            if ids.len() > 16 {
                return Err(ApiError::new(
                    ErrorCode::InvalidRequest,
                    "at most 16 recipients",
                ));
            }
            for id in ids {
                let principal = ctx
                    .reader
                    .get_node(id)
                    .await?
                    .and_then(|n| ctx.ontology.node_types.get(&n.node_type))
                    .is_some_and(|ty| {
                        ty.compose
                            .iter()
                            .any(|t| t.trait_key.as_str() == "std.principal")
                    });
                if !principal {
                    return Err(ApiError::new(
                        ErrorCode::Forbidden,
                        "unavailable comment recipient",
                    ));
                }
            }
        }
        Ok(())
    }

    async fn introspect_actions(
        &self,
        _space: &SpaceId,
        _actor: &ActorContext,
        node: &Node,
        _reader: &dyn StorageReader,
        _now_ms: i64,
    ) -> Result<Vec<ActionAvailability>, ApiError> {
        if node.node_type.as_str() != "thread" {
            return Ok(Vec::new());
        }
        let status = node.fields.get("status").and_then(Value::as_str);
        Ok([
            ("reply", "open"),
            ("resolve", "open"),
            ("reopen", "resolved"),
        ]
        .into_iter()
        .map(|(action, required)| {
            let available = status == Some(required);
            ActionAvailability {
                plugin_id: MANIFEST.plugin_id.clone(),
                action: action.into(),
                available,
                unmet_reasons: if available {
                    vec![]
                } else {
                    vec![format!("Thread must be {required} to {action}.")]
                },
            }
        })
        .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_only_stages_membership_binding_when_creating_a_comment() {
        for (initial_body, ops, bindings) in [(None, 2, 0), (Some("first".to_owned()), 4, 1)] {
            let plan = open(Open {
                to: None,
                target_id: NodeId::new(),
                title: None,
                anchor: None,
                initial_body,
            })
            .unwrap();
            assert_eq!(plan.changeset.ops.len(), ops);
            assert_eq!(plan.intents.len(), bindings);
            if bindings == 1 {
                assert_eq!(plan.intents[0].kind, "bind_initial_comment");
                let Op::LinkEdge { kind, to, .. } = &plan.changeset.ops[3] else {
                    panic!("missing initial membership edge")
                };
                assert_eq!(kind.as_str(), "in_thread");
                assert_eq!(
                    to,
                    &EndpointInput::Local(NodeRef::TempKey("$thread".into()))
                );
            }
        }
    }

    #[test]
    fn explicit_addressing_is_bounded_and_atomic() {
        let target = NodeId::new();
        for count in [0, 1, 16, 17] {
            let ids = vec![NodeId::new(); count];
            let plan = reply(Reply {
                thread_id: target,
                body: "reply".into(),
                to: Some(ids.clone()),
                reply_to_comment_id: None,
            });
            if count > 16 {
                assert!(plan.is_err());
                continue;
            }
            let plan = plan.unwrap();
            let Op::CreateNode { fields, .. } = &plan.changeset.ops[0] else {
                panic!("missing comment")
            };
            assert_eq!(fields["addressed_to"], json!(ids));
        }
        assert!(
            open(Open {
                target_id: target,
                to: Some(vec![]),
                anchor: None,
                title: None,
                initial_body: None
            })
            .is_err()
        );
    }
    #[test]
    fn thread_parameter_types_match_the_manifest_for_optional_inputs() {
        let id = NodeId::new();
        for value in [
            json!([id]),
            json!({"target_id":id,"to":null}),
            json!({"target_id":id,"to":"not-an-array"}),
            json!({"target_id":id,"to":["another-space/ref"]}),
            json!({"target_id":id,"initial_body":null}),
            json!({"target_id":id,"anchor":"a string"}),
            json!({"target_id":id,"initial_comment":"wrong key"}),
        ] {
            let cmd = PluginCommand {
                plugin_id: MANIFEST.plugin_id.clone(),
                name: "thread.open".into(),
                params: value,
            };
            assert_eq!(
                params::<Open>(&cmd).err().unwrap().code,
                ErrorCode::InvalidRequest
            );
        }
    }
}

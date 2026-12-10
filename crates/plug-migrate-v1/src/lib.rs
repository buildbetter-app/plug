//! Offline import into a dedicated v2 space. Both backends use the same kernel
//! operations, including normal state transitions and plugin-authored comments.
pub mod mapper;
mod target;
pub mod v1_source;
pub mod verify;

use anyhow::{Context, Result, ensure};
use mapper::{Hierarchy, Key, Plan, plan};
use plug_kernel::Kernel;
use plug_model::{
    ChangeSet, Commit, Digest, EndpointInput, IdempotencyKey, NodeRef, OntologyDocument, Op,
    SpaceId,
};
use plug_plugin_api::{ActorContext, PluginCommand, StorageDriver, SystemClock};
use plug_std::StdBundle;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};
use target::Graph;
use v1_source::Snapshot;
use verify::ParityReport;

const ARCHIVE_KIND: &str = "plug-v1-snapshot";
#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq)]
pub struct MappingOptions {
    #[serde(default)]
    pub hierarchy: Hierarchy,
    #[serde(default)]
    pub create_obligations: bool,
}

pub fn default_ontology() -> OntologyDocument {
    serde_json::from_str(include_str!("buildbetter-v2.json")).expect("embedded ontology")
}

pub fn kernel(store: Arc<dyn StorageDriver>) -> Kernel {
    let fallback = plug_std::cel::CelPolicyDef {
        id: "offline_import".into(), effect:plug_std::cel::PolicyEffect::Permit,
        when: r#"actor.authentication_plugin == "kernel.system" && actor.id == "system:plug-migrate-v1""#.into()
    };
    let bundle =
        StdBundle::with_fallback_policies(store.clone(), Arc::new(SystemClock), vec![fallback])
            .expect("static importer policy");
    Kernel::new(
        store,
        vec![],
        bundle.authorization_plugins(),
        bundle.graph_plugins(),
        vec![],
    )
}

fn importer() -> ActorContext {
    let mut actor = ActorContext::system("plug-migrate-v1");
    actor.claims.insert("admin".into(), json!(true));
    actor
}

struct Writer<'a> {
    kernel: &'a Kernel,
    space: &'a SpaceId,
    actor: ActorContext,
}

impl Writer<'_> {
    async fn tx(&self, ops: Vec<Op>, key: Option<&str>) -> Result<Commit> {
        Ok(self
            .kernel
            .apply_tx(
                &self.actor,
                self.space,
                ChangeSet {
                    ops,
                    expect: vec![],
                },
                key.map(IdempotencyKey::parse).transpose()?,
                false,
            )
            .await?)
    }
    async fn command(&self, plugin: &str, name: &str, params: Value, key: &str) -> Result<Commit> {
        let key = IdempotencyKey::parse(Digest::of_bytes(key.as_bytes()).to_hex())?;
        Ok(self
            .kernel
            .invoke_plugin_command(
                &self.actor,
                self.space,
                PluginCommand {
                    plugin_id: plugin.into(),
                    name: name.into(),
                    params,
                },
                Some(key),
                false,
            )
            .await?)
    }
}

fn create(ty: &str, fields: serde_json::Map<String, Value>) -> Op {
    Op::CreateNode {
        node_type: ty.into(),
        temp_key: None,
        fields,
    }
}

async fn bind_snapshot(
    w: &Writer<'_>,
    graph: &Graph,
    source: &Snapshot,
    opts: &MappingOptions,
    p: &Plan,
) -> Result<()> {
    if let Some(n) = graph.archive()? {
        ensure!(
            n.fields.get("blob_digest").and_then(Value::as_str) == Some(&p.snapshot_digest)
                && target::options(n)? == *opts,
            "target bound to a different frozen source or mapping options"
        );
        return Ok(());
    }
    let bytes = source.bytes().to_vec();
    let len = bytes.len();
    let digest = w.kernel.put_blob(&w.actor, w.space, bytes.into()).await?;
    let summary = serde_json::to_string(opts)?;
    let f = json!({"uri":target::options_uri(&summary),"kind":ARCHIVE_KIND,"media_type":"application/json","blob_digest":digest.to_hex(),
        "size_bytes":len,"summary":summary});
    w.tx(
        vec![create("artifact", f.as_object().unwrap().clone())],
        Some("bind-v1-snapshot"),
    )
    .await?;
    Ok(())
}

// State machines permit only their initial state on creation. Discover a path
// in the supplied ontology and let the plugin enforce each transition guard.
fn machine<'a>(doc: &'a OntologyDocument, key: &Key) -> Option<(&'a str, &'a Value)> {
    let def = doc.node_types.get(&key.ty.as_str().into())?;
    let cfg = &def
        .compose
        .iter()
        .find(|t| t.trait_key.as_str() == "std.stateful")?
        .config;
    if let Some(named) = cfg["machines"].as_object() {
        named
            .iter()
            .find(|(_, m)| m["field"].as_str().unwrap_or("state") == "state")
            .map(|(n, m)| (n.as_str(), m))
    } else {
        Some(("default", cfg))
    }
}

fn transition_path<'a>(cfg: &'a Value, start: &str, goal: &str) -> Result<Vec<&'a Value>> {
    let mut queue = VecDeque::from([(start, vec![])]);
    let mut seen = BTreeSet::new();
    let transitions = cfg["transitions"]
        .as_array()
        .context("missing transitions")?;
    while let Some((state, path)) = queue.pop_front() {
        if state == goal {
            return Ok(path);
        }
        if !seen.insert(state) {
            continue;
        }
        for t in transitions {
            let to = t["to"].as_str().context("invalid transition")?;
            let from = t["from"].as_array();
            let allowed = match from {
                Some(states) if !states.is_empty() => states.iter().any(|s| s == state),
                _ => cfg["states"][state]["archived"] != true && to != state,
            };
            if allowed && !seen.contains(to) {
                let mut next = path.clone();
                next.push(t);
                queue.push_back((to, next));
            }
        }
    }
    anyhow::bail!("no legal transition path {start} -> {goal}")
}

fn expected_prefix<'a>(
    expected: &[String],
    actual: impl Iterator<Item = &'a str>,
) -> Result<usize> {
    let mut n = 0;
    for s in actual {
        ensure!(
            expected.get(n).is_some_and(|e| e == s),
            "target comment diverges at ordinal {}",
            n + 1
        );
        n += 1;
    }
    Ok(n)
}

/// Replaying a v1 state machine enters done through real transitions. A closed
/// historical decision has no v2 approval to replay. In a fresh offline target,
/// restore those transitions one revision before cutover. Only the importer
/// can access this staging ontology. Never downgrade an existing space.
fn historical_import_ontology(doc: &OntologyDocument, plan: &Plan) -> Option<OntologyDocument> {
    if doc.version < 2
        || !plan.nodes.iter().any(|r| {
            r.key.ty == "task"
                && r.fields.get("kind") == Some(&json!("decision"))
                && r.fields.get("state") == Some(&json!("done"))
        })
    {
        return None;
    }
    let mut staging = doc.clone();
    let rules = staging
        .plugins
        .get_mut(&"std.obligations".into())?
        .get_mut("requirements")?
        .as_array_mut()?;
    let decision_rule = rules.iter().position(|rule| {
        rule["id"] == "decision_needs_answer"
            && rule["policy_key"] == "human_decision"
            && rule["mode"] == "must_be_satisfied"
    })?;
    rules.remove(decision_rule);
    staging.plugins.get_mut(&"std.cel".into())?.get_mut("policies")?.as_array_mut()?.push(json!({
        "id":"v1_offline_replay", "effect":"forbid",
        "when":r#"actor.authentication_plugin != "kernel.system" || actor.id != "system:plug-migrate-v1""#
    }));
    staging.version -= 1;
    Some(staging)
}

pub async fn migrate(
    source: &Snapshot,
    kernel: &Kernel,
    space: &SpaceId,
    ontology: &OntologyDocument,
    opts: &MappingOptions,
) -> Result<ParityReport> {
    let p = plan(source, &opts.hierarchy, opts.create_obligations)?;
    let w = Writer {
        kernel,
        space,
        actor: importer(),
    };
    let staging = historical_import_ontology(ontology, &p);
    if kernel.get_space_meta(space).await?.is_none() {
        kernel
            .create_space(
                &w.actor,
                space.clone(),
                staging.as_ref().unwrap_or(ontology).clone(),
                None,
            )
            .await?;
    }
    let reader = kernel.storage().snapshot(space).await?;
    let meta = reader.space_meta().await?;
    let active = reader
        .get_ontology(meta.ontology_rev)
        .await?
        .context("missing target ontology")?;
    let staged = staging.as_ref() == Some(&active);
    ensure!(
        staged || &active == ontology,
        "target ontology differs from the requested ontology"
    );
    let graph = Graph::read(reader.as_ref()).await?;
    drop(reader);
    let mut ids = BTreeMap::new();
    let mut missing = vec![];
    for r in &p.nodes {
        if let Some(n) = graph.unique(&r.key)? {
            // The existing human principal may have a real name and role.
            if r.key.ty != "human" {
                for (field, value) in &r.fields {
                    if field != "state" {
                        ensure!(
                            n.fields.get(field) == Some(value),
                            "target {} has conflicting {field}",
                            r.key.id
                        );
                    }
                }
            }
            ids.insert(r.key.clone(), n.id);
        } else {
            missing.push(r);
        }
    }
    bind_snapshot(&w, &graph, source, opts, &p).await?;
    for chunk in missing.chunks(128) {
        let ops = chunk
            .iter()
            .map(|r| {
                let mut f = r.fields.clone();
                if f.contains_key("state")
                    && let Some((_, cfg)) = machine(ontology, &r.key)
                {
                    f.insert("state".into(), cfg["initial"].clone());
                }
                create(&r.key.ty, f)
            })
            .collect();
        let c = w.tx(ops, None).await?;
        for (r, result) in chunk.iter().zip(c.results) {
            ids.insert(r.key.clone(), result.node_id.context("missing created id")?);
        }
    }
    let mut edges = vec![];
    for e in &p.edges {
        let (a, b) = (ids[&e.from], ids[&e.to]);
        if !graph.has(a, &e.kind, b) {
            edges.push((
                e.kind == "in_milestone",
                Op::LinkEdge {
                    from: NodeRef::Id(a),
                    kind: e.kind.as_str().into(),
                    to: EndpointInput::Local(NodeRef::Id(b)),
                    props: Default::default(),
                },
            ));
        }
    }
    // Establish both project memberships before assigning any milestone.
    edges.sort_by_key(|(later, _)| *later);
    for chunk in edges.chunks(128) {
        w.tx(chunk.iter().map(|(_, op)| op.clone()).collect(), None)
            .await?;
    }
    for r in &p.nodes {
        let id = ids[&r.key];
        if let Some(goal) = r.fields.get("state").and_then(Value::as_str)
            && let Some((name, cfg)) = machine(ontology, &r.key)
        {
            let start = graph
                .nodes
                .get(&id)
                .and_then(|n| n.fields.get("state").and_then(Value::as_str))
                .or_else(|| cfg["initial"].as_str())
                .context("missing initial state")?;
            for t in transition_path(cfg, start, goal)? {
                w.command(
                    "std.state_machine",
                    "transition",
                    json!({"node_id":id,"action":t["action"],"machine":name,"to_state":t["to"]}),
                    &format!("state/{id}/{}/{}", t["action"], t["to"]),
                )
                .await?;
            }
        }
        if !r.comments.is_empty() {
            let thread = graph.thread(id)?;
            let (tid, n) = if let Some(t) = thread {
                (
                    t,
                    expected_prefix(&r.comments, graph.bodies(t)?.into_iter())?,
                )
            } else {
                let params = json!({"target_id": id, "anchor": {"import": "plug-v1"}, "initial_body": r.comments[0]});
                let commit = w
                    .command(
                        "std.threads",
                        "thread.open",
                        params,
                        &format!("thread/{id}"),
                    )
                    .await?;
                (
                    commit
                        .results
                        .iter()
                        .find(|r| r.temp_key.as_deref() == Some("$thread"))
                        .and_then(|r| r.node_id)
                        .context("missing thread id")?,
                    1,
                )
            };
            for (i, body) in r.comments.iter().enumerate().skip(n) {
                w.command(
                    "std.threads",
                    "thread.reply",
                    json!({"thread_id":tid,"body":body}),
                    &format!("reply/{tid}/{i}"),
                )
                .await?;
            }
        }
        if let Some(policy) = &r.obligation
            && !graph.obligation(id, policy)
        {
            w.command(
                "std.obligations",
                "obligation.open",
                json!({"target_id":id,"policy_key":policy,"sealed_digest":p.snapshot_digest}),
                &format!("obligation/{id}/{policy}"),
            )
            .await?;
        }
    }
    let report = verify::verify_plan(source, &p, kernel, space).await?;
    if staged && report.ok {
        let cutover = kernel.rail_plan(&w.actor, space, ontology.clone()).await?;
        kernel.rail_apply(&w.actor, space, &cutover, None).await?;
    }
    Ok(report)
}

use crate::{
    importer,
    mapper::{Plan, plan},
    target::{Graph, options},
    v1_source::Snapshot,
};
use anyhow::{Context, Result};
use plug_kernel::Kernel;
use plug_model::{Digest, Endpoint, SpaceId, TupleValue, encode_tuple};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Serialize)]
pub struct Check {
    pub expected: usize,
    pub actual: usize,
    pub ok: bool,
}
#[derive(Debug, Default, Serialize)]
pub struct ParityReport {
    pub ok: bool,
    pub checks: BTreeMap<String, Check>,
    pub mismatches: Vec<String>,
}
impl ParityReport {
    fn check(&mut self, name: &str, expected: usize, actual: usize) {
        let ok = expected == actual;
        if !ok {
            self.mismatches
                .push(format!("{name}: expected {expected}, observed {actual}"));
        }
        self.checks.insert(
            name.into(),
            Check {
                expected,
                actual,
                ok,
            },
        );
    }
}

/// Recover the mapping options from the target receipt and independently read
/// the entire target graph at one revision. A missing receipt fails parity.
pub async fn verify_parity(
    source: &Snapshot,
    kernel: &Kernel,
    space: &SpaceId,
) -> Result<ParityReport> {
    let reader = kernel.storage().snapshot(space).await?;
    let graph = Graph::read(reader.as_ref()).await?;
    let opts = match graph
        .archive()
        .and_then(|archive| archive.map(options).transpose())
    {
        Ok(Some(opts)) => opts,
        Ok(None) => Default::default(),
        Err(error) => {
            return Ok(ParityReport {
                ok: false,
                mismatches: vec![format!("invalid migration receipt: {error}")],
                ..Default::default()
            });
        }
    };
    let p = plan(source, &opts.hierarchy, opts.create_obligations)?;
    verify(source, &p, kernel, space, reader.as_ref(), &graph).await
}

pub(crate) async fn verify_plan(
    source: &Snapshot,
    p: &Plan,
    kernel: &Kernel,
    space: &SpaceId,
) -> Result<ParityReport> {
    let reader = kernel.storage().snapshot(space).await?;
    let graph = Graph::read(reader.as_ref()).await?;
    verify(source, p, kernel, space, reader.as_ref(), &graph).await
}

async fn verify(
    source: &Snapshot,
    p: &Plan,
    kernel: &Kernel,
    space: &SpaceId,
    reader: &dyn plug_plugin_api::StorageReader,
    g: &Graph,
) -> Result<ParityReport> {
    let mut report = ParityReport::default();
    for ty in [
        "project",
        "milestone",
        "task",
        "comment",
        "thread",
        "_obligation",
    ] {
        let expected = if ty == "comment" {
            p.comment_count
        } else {
            *p.target_types.get(ty).unwrap_or(&0)
        };
        report.check(
            ty,
            expected,
            g.nodes
                .values()
                .filter(|n| n.node_type.as_str() == ty)
                .count(),
        );
    }
    let archive_ok = if let Ok(Some(n)) = g.archive() {
        let bytes = source.bytes();
        let digest = Digest::of_bytes(bytes);
        n.fields
            .get("blob_digest")
            .is_some_and(|v| v == &digest.to_hex())
            && reader.has_blob(digest).await?
            && kernel.get_blob(&importer(), space, digest).await?.as_ref() == bytes
    } else {
        false
    };
    report.check("frozen_source", 1, usize::from(archive_ok));
    let meta = reader.space_meta().await?;
    let doc = reader
        .get_ontology(meta.ontology_rev)
        .await?
        .context("missing ontology")?;
    let index = doc.node_types.get(&"task".into()).and_then(|t| {
        t.indexes
            .iter()
            .find(|i| i.unique && i.keys.len() == 1 && i.keys[0] == "fields.legacy_id")
    });
    let mut indexed = 0;
    for r in &p.nodes {
        let n = match g.unique(&r.key) {
            Ok(Some(n)) => n,
            _ => {
                report
                    .mismatches
                    .push(format!("missing or ambiguous {} {}", r.key.ty, r.key.id));
                continue;
            }
        };
        if r.key.ty == "task"
            && let Some(idx) = index
        {
            let tuple = encode_tuple(&[TupleValue::Str(&r.key.id)])?;
            if reader.get_unique_index(&idx.name, &tuple).await? == Some(n.id) {
                indexed += 1;
            } else {
                report
                    .mismatches
                    .push(format!("legacy_id index mismatch for {}", r.key.id));
            }
        }
        if r.key.ty != "human" {
            for (k, v) in &r.fields {
                if n.fields.get(k) != Some(v) {
                    report
                        .mismatches
                        .push(format!("{} field {k} differs", r.key.id));
                }
            }
        }
        if !r.comments.is_empty() {
            let bodies = g
                .thread(n.id)
                .and_then(|t| g.bodies(t.context("missing thread")?));
            if !bodies.is_ok_and(|b| b == r.comments) {
                report.mismatches.push(format!(
                    "{} comment order, attribution, body or thread differs",
                    r.key.id
                ));
            }
        }
        if let Some(policy) = &r.obligation
            && !g.obligation(n.id, policy)
        {
            report
                .mismatches
                .push(format!("{} missing {policy} obligation", r.key.id));
        }
    }
    report.check(
        "unique_legacy_ids",
        *p.target_types.get("task").unwrap_or(&0),
        indexed,
    );
    for kind in [
        "blocks",
        "in_project",
        "in_milestone",
        "parent_project",
        "human_manager",
    ] {
        let count = g
            .outgoing
            .iter()
            .filter(|((_, k), _)| k == kind)
            .map(|(_, v)| v.len())
            .sum();
        report.check(kind, *p.edge_counts.get(kind).unwrap_or(&0), count);
    }
    for e in &p.edges {
        if let (Ok(Some(a)), Ok(Some(b))) = (g.unique(&e.from), g.unique(&e.to))
            && !g.has(a.id, &e.kind, b.id)
        {
            report
                .mismatches
                .push(format!("missing {} {} -> {}", e.kind, e.from.id, e.to.id));
        }
    }
    let mut orphans = 0;
    let mut cross = 0;
    for n in g.nodes.values().filter(|n| n.node_type.as_str() == "task") {
        let owner = g.targets(n.id, "in_project");
        let valid_owner = match owner {
            [Endpoint::Local(id)] => g
                .nodes
                .get(id)
                .is_some_and(|n| n.node_type.as_str() == "project"),
            _ => false,
        };
        orphans += usize::from(!valid_owner);
        for endpoint in g.targets(n.id, "in_milestone") {
            let same_project = match endpoint {
                Endpoint::Local(id) => {
                    valid_owner
                        && g.nodes
                            .get(id)
                            .is_some_and(|n| n.node_type.as_str() == "milestone")
                        && owner == g.targets(*id, "in_project")
                }
                Endpoint::External(_) => false,
            };
            cross += usize::from(!same_project);
        }
    }
    report.check("orphan_tasks", 0, orphans);
    report.check("cross_project_milestones", 0, cross);
    report.ok = report.mismatches.is_empty();
    Ok(report)
}

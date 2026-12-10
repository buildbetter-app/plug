use crate::v1_source::{Item, Snapshot, project_key, project_scope};
use anyhow::{Context, Result, bail, ensure};
use chrono::DateTime;
use plug_model::Digest;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub type Hierarchy = BTreeMap<String, String>;
type Counts = BTreeMap<String, usize>;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub struct Key {
    pub ty: String,
    pub id: String,
}
impl Key {
    pub(crate) fn new(ty: &str, id: &str) -> Self {
        Self {
            ty: ty.into(),
            id: id.into(),
        }
    }
    pub(crate) fn field(&self) -> &'static str {
        match self.ty.as_str() {
            "human" => "handle",
            _ => "legacy_id",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Record {
    pub key: Key,
    pub fields: serde_json::Map<String, Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub comments: Vec<String>,
    pub obligation: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub struct Relation {
    pub from: Key,
    pub kind: String,
    pub to: Key,
}
impl Relation {
    pub(crate) fn new(from: &Key, kind: &str, to: &Key) -> Self {
        Self {
            from: from.clone(),
            kind: kind.into(),
            to: to.clone(),
        }
    }
}

#[derive(Default, Debug, Serialize)]
pub struct Plan {
    pub snapshot_digest: String,
    pub source_types: Counts,
    pub source_statuses: Counts,
    pub items_by_project: Counts,
    pub target_types: Counts,
    pub edge_counts: Counts,
    pub comment_count: usize,
    pub obligation_count: usize,
    pub warnings: Vec<String>,
    pub cycle_breaks: Vec<Relation>,
    /// Counts of fields retained in the frozen source without a direct graph mapping.
    pub unmapped_fields: Counts,
    pub nodes: Vec<Record>,
    pub edges: BTreeSet<Relation>,
}

fn count(counts: &mut Counts, name: &str) {
    *counts.entry(name.into()).or_default() += 1;
}

fn node(key: Key, fields: Value) -> Record {
    Record {
        key,
        fields: fields.as_object().expect("record fields object").clone(),
        comments: vec![],
        obligation: None,
    }
}

fn reaches(graph: &BTreeMap<Key, Vec<Key>>, start: &Key, goal: &Key) -> bool {
    let mut todo = vec![start];
    let mut seen = BTreeSet::new();
    while let Some(next) = todo.pop() {
        if next == goal {
            return true;
        }
        if seen.insert(next)
            && let Some(children) = graph.get(next)
        {
            todo.extend(children);
        }
    }
    false
}

fn state(ty: &str, status: &str) -> Result<&'static str> {
    if ty == "milestone" {
        return Ok(match status {
            "open" | "planned" | "deferred" | "pinned" => "planned",
            "in_progress" | "hooked" | "blocked" | "active" => "active",
            "closed" | "done" | "completed" => "completed",
            "cancelled" | "canceled" => "cancelled",
            _ => bail!("unmapped milestone status {status:?}"),
        });
    }
    Ok(match status {
        "open" => "open",
        "in_progress" | "hooked" => "in_progress",
        "blocked" => "blocked",
        "deferred" | "pinned" => "deferred",
        "closed" | "done" => "done",
        "cancelled" | "canceled" => "cancelled",
        _ => bail!("unmapped task status {status:?}"),
    })
}

fn comment(c: &Value, ordinal: usize) -> Result<(Option<(i64, u32)>, String)> {
    let body = c
        .as_str()
        .or_else(|| c["body"].as_str())
        .or_else(|| c["text"].as_str())
        .context("comment missing body")?;
    let author = ["sourceAuthor", "author", "who"]
        .iter()
        .find_map(|k| {
            c.get(k)
                .and_then(|a| a.as_str().or_else(|| a["id"].as_str()))
        })
        .or_else(|| c["principal"]["id"].as_str())
        .unwrap_or("unknown author");
    let timestamp = [
        "sourceTime",
        "created_at_ms",
        "created_at",
        "createdAt",
        "time",
        "timestamp",
    ]
    .iter()
    .find_map(|k| c.get(k).filter(|v| !v.is_null()));
    let instant = timestamp
        .map(|t| -> Result<_> {
            if let Some(ms) = t.as_i64() {
                return Ok((ms.div_euclid(1000), ms.rem_euclid(1000) as u32 * 1_000_000));
            }
            let parsed = DateTime::parse_from_rfc3339(t.as_str().context("invalid comment time")?)?;
            Ok((parsed.timestamp(), parsed.timestamp_subsec_nanos()))
        })
        .transpose()?;
    let when = timestamp
        .map(|t| {
            t.as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| t.to_string())
        })
        .unwrap_or_else(|| "undated".into());
    Ok((
        instant,
        format!("{author} · {when} · v1 #{}\n\n{body}", ordinal + 1),
    ))
}

fn flag(item: &Item, descriptor: Option<&Value>) -> Option<String> {
    let policy = descriptor
        .and_then(|d| d.get("policy_key"))
        .or_else(|| item.extra.get("policy_key"))
        .or_else(|| item.metadata.get("policy_key"))
        .and_then(Value::as_str);
    let human = [
        "human_approval",
        "requires_human_approval",
        "human_approval_required",
    ]
    .iter()
    .any(|k| {
        item.metadata.get(k) == Some(&Value::Bool(true))
            || item.extra.get(*k) == Some(&Value::Bool(true))
    }) || item.labels.iter().any(|l| {
        matches!(
            l.as_str(),
            "human-approval" | "human_approval" | "human_decision"
        )
    });
    if descriptor.is_some()
        || item.title.starts_with("GATE [")
        || item.kind == "gate"
        || (item.kind == "decision" && (human || policy.is_some()))
    {
        let release = policy == Some("prod_release_go")
            || item.labels.iter().any(|l| l == "prod_release_go")
            || item.title.to_lowercase().contains("prod_release_go")
            || item.title.to_lowercase().contains("prod release");
        Some(
            if release {
                "prod_release_go"
            } else {
                "human_decision"
            }
            .into(),
        )
    } else {
        None
    }
}

fn audit_fields(plan: &mut Plan, prefix: &str, v: &Value, mapped: &[&str]) {
    if let Some(map) = v.as_object() {
        for (k, v) in map {
            if !v.is_null() && !mapped.contains(&k.as_str()) {
                count(&mut plan.unmapped_fields, &format!("{prefix}.{k}"));
            }
        }
    }
}

pub fn plan(snapshot: &Snapshot, hierarchy: &Hierarchy, obligations: bool) -> Result<Plan> {
    let mut p = Plan {
        snapshot_digest: Digest::of_bytes(snapshot.bytes()).to_hex(),
        ..Default::default()
    };
    audit_fields(
        &mut p,
        "snapshot",
        snapshot.json(),
        &["projects", "items", "gates"],
    );
    let manager = Key::new("human", "nikhil");
    p.nodes.push(node(
        manager.clone(),
        json!({"name":"Nikhil","handle":"nikhil","active":true,"role":"admin"}),
    ));
    let mut projects = BTreeSet::new();
    for proj in &snapshot.data.projects {
        let key = Key::new("project", project_key(project_scope(proj)?)?);
        ensure!(projects.insert(key.clone()), "duplicate project {}", key.id);
        let mut fields = json!({"legacy_id":key.id,"name":proj["name"].as_str().unwrap_or(&key.id),"archived":false});
        if let Some(d) = proj["description"].as_str() {
            fields["description"] = json!(d);
        }
        audit_fields(
            &mut p,
            "project",
            proj,
            &["scope", "project_scope", "key", "id", "name", "description"],
        );
        p.items_by_project.insert(key.id.clone(), 0);
        p.edges
            .insert(Relation::new(&key, "human_manager", &manager));
        p.nodes.push(node(key, fields));
    }
    let mut parents = BTreeMap::new();
    for key in &projects {
        let mut matches = vec![];
        for (pattern, parent) in hierarchy {
            let pattern = project_key(pattern)?;
            if pattern == key.id
                || pattern
                    .strip_suffix('*')
                    .is_some_and(|s| key.id.starts_with(s))
            {
                matches.push(Key::new("project", project_key(parent)?));
            }
        }
        matches.sort();
        matches.dedup();
        ensure!(
            matches.len() <= 1,
            "conflicting parent rules for {}",
            key.id
        );
        if let Some(parent) = matches.pop() {
            ensure!(
                projects.contains(&parent),
                "missing parent project {}",
                parent.id
            );
            ensure!(
                !reaches(&parents, &parent, key),
                "project hierarchy cycle at {}",
                key.id
            );
            p.edges
                .insert(Relation::new(key, "parent_project", &parent));
            parents.insert(key.clone(), vec![parent]);
        }
    }
    let mut standalone_gates: Vec<Item> = vec![];
    let listed: BTreeSet<_> = snapshot.data.items.iter().map(|i| i.id.clone()).collect();
    let mut gates = BTreeMap::new();
    for g in &snapshot.data.gates {
        let id = g
            .as_str()
            .or_else(|| g["item_id"].as_str())
            .or_else(|| g["id"].as_str())
            .context("gate needs an item id")?;
        ensure!(gates.insert(id, g).is_none(), "duplicate gate {id}");
        if !listed.contains(id) {
            let mut item = g.clone();
            ensure!(item.is_object(), "gate refers to missing item {id}");
            item["type"] = json!("gate");
            standalone_gates.push(
                serde_json::from_value(item)
                    .with_context(|| format!("invalid standalone gate {id}"))?,
            );
        }
    }
    let mut owners = BTreeMap::new();
    let mut links = BTreeSet::new();
    for raw in snapshot.raw["items"].as_array().unwrap() {
        audit_fields(
            &mut p,
            "item",
            raw,
            &[
                "id",
                "type",
                "project_scope",
                "title",
                "status",
                "priority",
                "description",
                "labels",
                "links",
                "comments",
            ],
        );
        if let Some(ls) = raw["unmapped_links"].as_array()
            && !ls.is_empty()
        {
            p.warnings.push(format!(
                "{} external or opaque links on {} retained in archive",
                ls.len(),
                raw["id"]
            ));
        }
    }
    for item in snapshot.data.items.iter().chain(&standalone_gates) {
        let project = Key::new("project", project_key(&item.project_scope)?);
        ensure!(
            projects.contains(&project),
            "unknown project for {}",
            item.id
        );
        let milestone = item.kind == "milestone";
        let key = Key::new(if milestone { "milestone" } else { "task" }, &item.id);
        ensure!(
            !item.id.is_empty()
                && owners
                    .insert(&item.id, (key.clone(), project.clone()))
                    .is_none(),
            "duplicate or empty item id {:?}",
            item.id
        );
        count(&mut p.source_types, &item.kind);
        count(&mut p.source_statuses, &item.status);
        count(&mut p.items_by_project, &project.id);
        let mut f = if milestone {
            json!({"legacy_id":item.id,"name":item.title})
        } else {
            let mut labels = item.labels.clone();
            let kind = match item.kind.as_str() {
                "molecule" | "epic" => {
                    if item.kind == "molecule" && !labels.iter().any(|l| l == "molecule") {
                        labels.push("molecule".into());
                    }
                    if !labels.iter().any(|l| l == "epic") {
                        labels.push("epic".into());
                    }
                    "task"
                }
                "gate" => "decision",
                "issue" | "chore" => "task",
                k @ ("task" | "bug" | "decision" | "spike") => k,
                other => {
                    p.warnings
                        .push(format!("{}: type {other} mapped to task", item.id));
                    "task"
                }
            };
            let priority = item.priority.unwrap_or(2);
            if priority != priority.clamp(0, 4) {
                p.warnings
                    .push(format!("{}: priority {priority} clamped", item.id));
            }
            json!({"legacy_id":item.id,"title":item.title,"kind":kind,"priority":priority.clamp(0,4),"labels":labels})
        };
        if let Some(d) = &item.description {
            f["description"] = json!(d);
        }
        f["state"] = json!(state(&key.ty, &item.status).with_context(|| item.id.clone())?);
        p.edges.insert(Relation::new(&key, "in_project", &project));
        let mut r = node(key, f);
        let mut comments: Vec<_> = item
            .comments
            .iter()
            .enumerate()
            .map(|(i, c)| comment(c, i))
            .collect::<Result<_>>()?;
        comments.sort_by_key(|(ts, _)| (ts.is_none(), *ts));
        r.comments = comments.into_iter().map(|(_, body)| body).collect();
        p.comment_count += r.comments.len();
        if obligations {
            r.obligation = flag(item, gates.get(item.id.as_str()).copied());
        }
        p.obligation_count += usize::from(r.obligation.is_some());
        p.nodes.push(r);
        for l in &item.links {
            if l.attrs.get("external") == Some(&Value::Bool(true))
                || l.attrs.get("targetKind").is_some_and(|k| k != "local")
            {
                p.warnings.push(format!(
                    "skipped external {} {} -> {}",
                    l.kind, l.from, l.to
                ));
            } else {
                links.insert((l.kind.clone(), l.from.clone(), l.to.clone()));
            }
            for k in l.attrs.keys() {
                count(&mut p.unmapped_fields, &format!("link.{k}"));
            }
        }
    }
    let mut blocks = BTreeMap::new();
    let mut milestones = BTreeMap::new();
    for (kind, from, to) in links {
        let (Some((a, pa)), Some((b, pb))) = (owners.get(&from), owners.get(&to)) else {
            p.warnings.push(format!("unresolved {kind} {from} -> {to}"));
            continue;
        };
        if kind == "blocks" && a.ty == "task" && b.ty == "task" {
            let edge = Relation::new(a, "blocks", b);
            if reaches(&blocks, b, a) {
                p.warnings
                    .push(format!("BLOCKS CYCLE: skipped {from} -> {to}"));
                p.cycle_breaks.push(edge);
            } else {
                blocks.entry(a.clone()).or_default().push(b.clone());
                p.edges.insert(edge);
            }
        } else if a.ty != b.ty {
            let (task, mile) = if a.ty == "task" { (a, b) } else { (b, a) };
            if pa != pb {
                p.warnings.push(format!(
                    "cross-project in_milestone skipped: {} -> {}",
                    task.id, mile.id
                ));
            } else if milestones.get(task).is_some_and(|m| m != mile) {
                p.warnings.push(format!(
                    "additional milestone {} for {} skipped",
                    mile.id, task.id
                ));
            } else {
                milestones.insert(task.clone(), mile.clone());
                p.edges.insert(Relation::new(task, "in_milestone", mile));
            }
        } else {
            p.warnings.push(format!("unmapped {kind} {from} -> {to}"));
        }
    }
    p.nodes.sort_by(|a, b| a.key.cmp(&b.key));
    for r in &p.nodes {
        count(&mut p.target_types, &r.key.ty);
    }
    for e in &p.edges {
        count(&mut p.edge_counts, &e.kind);
    }
    let threads = p.nodes.iter().filter(|n| !n.comments.is_empty()).count();
    for (ty, n) in [
        ("artifact", 1),
        ("thread", threads),
        ("comment", p.comment_count),
        ("_obligation", p.obligation_count),
    ] {
        p.target_types.insert(ty.into(), n);
    }
    for (kind, n) in [
        ("discusses", threads),
        ("in_thread", p.comment_count),
        ("_requires", p.obligation_count),
    ] {
        p.edge_counts.insert(kind.into(), n);
    }
    p.warnings.sort();
    Ok(p)
}

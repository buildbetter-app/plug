use plug_model::{ApiError, ErrorCode, OntologyDocument};
use plug_plugin_api::{GraphPluginManifest, SkillFragment};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::InvalidRequest, message)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    meta: Meta,
    fragments: Vec<SkillFragment>,
    disable: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(default)]
struct Meta {
    name: String,
    description: String,
}
impl Default for Meta {
    fn default() -> Self {
        Self {
            name: "plug".into(),
            description: "Work with this Plug space.".into(),
        }
    }
}

#[derive(Serialize)]
pub struct RenderedSkill {
    pub skill_digest: String,
    pub markdown: String,
    pub fragments: Vec<SkillFragment>,
}

type Fragments = BTreeMap<String, SkillFragment>;

fn insert(all: &mut Fragments, f: SkillFragment) -> Result<(), ApiError> {
    if !f.id.split_once('/').is_some_and(|(owner, slug)| {
        [owner, slug].iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        })
    }) {
        return Err(invalid(format!("invalid skill fragment id '{}'", f.id)));
    }
    let id = f.id.to_string();
    if all.contains_key(&id) {
        return Err(invalid(format!("duplicate skill fragment '{id}'")));
    }
    all.insert(id, f);
    Ok(())
}

/// Find each fragment's path from its root. A missing parent prunes the entire branch.
fn paths(all: &Fragments) -> Result<BTreeMap<&str, Vec<&str>>, ApiError> {
    let mut paths = BTreeMap::new();
    for id in all.keys() {
        let mut path = vec![];
        let mut seen = BTreeSet::new();
        let mut next = Some(id.as_str());
        while let Some(key) = next {
            let Some(f) = all.get(key) else { break };
            if !seen.insert(key) {
                return Err(invalid(format!("skill extends cycle at '{key}'")));
            }
            path.push(key);
            next = f.extends.as_deref();
        }
        if next.is_none() {
            path.reverse();
            paths.insert(id.as_str(), path);
        }
    }
    Ok(paths)
}

/// Project dependencies onto the first differing siblings. This keeps every
/// subsection contiguous while respecting dependencies across different roots.
fn ordered(all: &Fragments) -> Result<Vec<(usize, &SkillFragment)>, ApiError> {
    let paths = paths(all)?;
    let mut children = BTreeMap::<Option<&str>, Vec<&str>>::new();
    let mut deps = BTreeMap::<&str, BTreeSet<&str>>::new();
    for (&id, path) in &paths {
        children
            .entry(all[id].extends.as_deref())
            .or_default()
            .push(id);
        for dep in &all[id].after {
            let Some(other) = paths.get(dep.as_str()) else {
                continue;
            };
            let shared = path.iter().zip(other).take_while(|(a, b)| a == b).count();
            if shared == path.len() {
                return Err(invalid(format!(
                    "skill ordering cycle: '{id}' after '{dep}'"
                )));
            }
            if shared < other.len() {
                deps.entry(path[shared]).or_default().insert(other[shared]);
            }
        }
    }
    for siblings in children.values_mut() {
        let mut remaining = siblings
            .iter()
            .map(|&id| (all[id].order, id))
            .collect::<BTreeSet<_>>();
        siblings.clear();
        let mut emitted = BTreeSet::new();
        while !remaining.is_empty() {
            let Some(item) = remaining
                .iter()
                .copied()
                .find(|(_, id)| deps.get(id).is_none_or(|d| d.is_subset(&emitted)))
            else {
                return Err(invalid(format!(
                    "skill ordering cycle among {:?}",
                    remaining.iter().map(|(_, id)| *id).collect::<Vec<_>>()
                )));
            };
            remaining.remove(&item);
            emitted.insert(item.1);
            siblings.push(item.1);
        }
    }
    let mut pending = vec![(0, None)];
    let mut out = vec![];
    while let Some((depth, parent)) = pending.pop() {
        if let Some(id) = parent {
            out.push((depth, &all[id]));
        }
        if let Some(children) = children.get(&parent) {
            pending.extend(children.iter().rev().map(|id| (depth + 1, Some(*id))));
        }
    }
    Ok(out)
}

pub fn compose(
    space: &str,
    ontology_rev: u64,
    doc: &OntologyDocument,
    manifests: &[GraphPluginManifest],
    extensions: Vec<(&str, Vec<SkillFragment>)>,
    audience: Option<&str>,
) -> Result<RenderedSkill, ApiError> {
    let settings: Settings = doc
        .plugins
        .get(&"plug.skills".into())
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| invalid(format!("invalid plug.skills configuration: {e}")))?
        .unwrap_or_default();
    let mut installed = BTreeSet::new();
    let mut commands = BTreeMap::new();
    let mut all = Fragments::new();
    for m in manifests {
        installed.insert(m.plugin_id.as_str());
        for cmd in &m.commands {
            commands.insert((m.plugin_id.as_str(), cmd.name.as_str()), cmd);
        }
    }
    for (owner, fragments) in manifests
        .iter()
        .map(|m| (m.plugin_id.as_str(), m.skills.clone()))
        .chain(extensions)
    {
        installed.insert(owner);
        for f in fragments {
            if f.replaces.is_some() {
                return Err(invalid(format!(
                    "only ontology fragments may replace another fragment: '{}'",
                    f.id
                )));
            }
            insert(&mut all, f)?;
        }
    }
    let matches = |f: &SkillFragment| {
        let r = &f.requires;
        let has_trait = |t: &str| {
            doc.traits.keys().any(|k| k.as_str() == t)
                || doc
                    .node_types
                    .values()
                    .any(|n| n.compose.iter().any(|u| u.trait_key.as_str() == t))
        };
        (f.audience.is_empty() || audience.is_none_or(|a| f.audience.iter().any(|v| v == a)))
            && r.plugins.iter().all(|p| installed.contains(p.as_str()))
            && r.commands
                .iter()
                .all(|(p, c)| commands.contains_key(&(p.as_str(), c.as_str())))
            && r.node_types
                .iter()
                .all(|k| doc.node_types.contains_key(&k.as_str().into()))
            && r.traits.iter().all(|t| has_trait(t))
            && r.type_traits.iter().all(|(k, t)| {
                doc.node_types
                    .get(&k.as_str().into())
                    .is_some_and(|n| n.compose.iter().any(|u| u.trait_key.as_str() == t.as_str()))
            })
            && !settings.disable.contains(f.id.as_str())
    };
    all.retain(|_, f| matches(f));
    let mut aliases = BTreeMap::new();
    let mut ontology_ids = BTreeSet::new();
    let mut additions = vec![];
    for f in settings.fragments {
        if !ontology_ids.insert(f.id.clone()) {
            return Err(invalid(format!("duplicate ontology fragment '{}'", f.id)));
        }
        if !matches(&f) {
            continue;
        }
        if let Some(target) = &f.replaces {
            if !all.contains_key(target.as_str()) && !aliases.contains_key(target) {
                continue;
            }
            if aliases.insert(target.clone(), f.id.clone()).is_some() {
                return Err(invalid(format!("multiple replacements for '{target}'")));
            }
            if all.remove(target.as_str()).is_none() {
                continue;
            }
        }
        additions.push(f);
    }
    for f in additions {
        insert(&mut all, f)?;
    }
    for f in all.values_mut() {
        for key in f.extends.iter_mut().chain(&mut f.after) {
            if let Some(new) = aliases.get(key) {
                *key = new.clone();
            }
        }
    }
    let ordered = ordered(&all)?;
    let hashes: BTreeMap<_, _> = ordered
        .iter()
        .map(|(_, f)| {
            (
                f.id.as_str(),
                (f.version, hex::encode(Sha256::digest(f.body_md.as_bytes()))),
            )
        })
        .collect();
    let tuples: Vec<_> = hashes.into_iter().map(|(id, (v, h))| (id, v, h)).collect();
    let bytes = serde_json::to_vec(&(tuples, ontology_rev)).expect("serializable digest input");
    let skill_digest = hex::encode(Sha256::digest(bytes));
    let quote = |s: &str| serde_json::to_string(s).expect("string serialization");
    let mut md = format!(
        "---\nname: {}\ndescription: {}\nplug_skill_digest: {}\nspace: {}\nontology_rev: {ontology_rev}\n",
        quote(&settings.meta.name),
        quote(&settings.meta.description),
        quote(&skill_digest),
        quote(space)
    );
    if let Some(a) = audience {
        writeln!(md, "audience: {}", quote(a)).unwrap();
    }
    writeln!(md, "---\n\n# {}\n", settings.meta.name).unwrap();
    for (depth, f) in &ordered {
        writeln!(md, "{} {}\n", "#".repeat((*depth + 1).min(6)), f.title).unwrap();
        if !f.summary.is_empty() {
            writeln!(md, "{}\n", f.summary.trim()).unwrap();
        }
        writeln!(md, "{}\n", f.body_md.trim()).unwrap();
    }
    if !commands.is_empty() {
        md.push_str("## Command reference\n\nRun \u{60}plug cmd PLUGIN COMMAND --params '{}'\u{60} with the required JSON fields.\n\n| Plugin | Command | Required fields | Description |\n| --- | --- | --- | --- |\n");
        let cell = |s: &str| s.replace('|', "\\|").replace(['\r', '\n'], " ");
        for ((id, name), cmd) in commands {
            let required = cmd.params_schema["required"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(
                md,
                "| {} | {} | {} | {} |",
                cell(id),
                cell(name),
                cell(&required),
                cell(&cmd.description)
            )
            .unwrap();
        }
    }
    if md.ends_with("\n\n") {
        md.pop();
    }
    Ok(RenderedSkill {
        skill_digest,
        markdown: md,
        fragments: ordered.into_iter().map(|(_, f)| f.clone()).collect(),
    })
}

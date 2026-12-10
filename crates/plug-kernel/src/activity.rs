//! Value-free activity derived from the authorized revision journal.
use crate::{AuthorizedReader, authorized_reader::VisibleRevision};
use plug_model::{graph::JsonMap, *};
use plug_plugin_api::StorageReader;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::{self, Write};

const MAX_SCAN: usize = 512;
const MAX_BYTES: usize = 256 * 1024;
const MAX_CHANGES: usize = 200;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct HistoryQuery {
    pub before_rev: Option<Revision>,
    pub limit: usize,
    pub kinds: Vec<String>,
    pub node_ids: Vec<NodeId>,
    pub within: Option<HistoryScope>,
    pub actor_ids: Vec<ActorId>,
    pub include_empty: bool,
}

impl Default for HistoryQuery {
    fn default() -> Self {
        Self {
            before_rev: None,
            limit: 50,
            kinds: vec![],
            node_ids: vec![],
            within: None,
            actor_ids: vec![],
            include_empty: false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryScope {
    pub root: NodeId,
    pub edges: Vec<EdgeKindKey>,
    pub max_depth: u8,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HistoryQueryResult {
    pub incarnation: Incarnation,
    pub head_rev: Revision,
    pub entries: Vec<ActivityEntry>,
    pub next_before_rev: Option<Revision>,
    pub scan_limit_reached: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ActivityEntry {
    pub rev: Revision,
    pub actor_id: ActorId,
    pub timestamp_ms: i64,
    pub ontology_rev: u64,
    pub changes: Vec<ActivityChange>,
    pub changes_truncated: usize,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityOp {
    Created,
    Updated,
    Deleted,
    Linked,
    Unlinked,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ActivityChange {
    Node {
        kind: String,
        op: ActivityOp,
        node_id: NodeId,
        node_type: TypeKey,
        changed_fields: Vec<String>,
    },
    Edge {
        kind: String,
        op: ActivityOp,
        from: NodeId,
        edge_kind: EdgeKindKey,
        to: Endpoint,
        changed_props: Vec<String>,
    },
}

type Depths = HashMap<NodeId, u8>;

// Extend shortest paths from the supplied seeds along current incoming edges.
// For a removal, the entry's authorized before edges supplement current links.
// The baseline is shared across revisions; only new or shorter paths are stored.
async fn expand(
    reader: &AuthorizedReader,
    scope: &HistoryScope,
    baseline: &Depths,
    before: &HashMap<NodeId, Vec<NodeId>>,
    mut queue: VecDeque<(NodeId, u8)>,
) -> Result<Depths, ApiError> {
    let max = scope.max_depth.min(16);
    let mut found = Depths::new();
    while let Some((id, depth)) = queue.pop_front() {
        if depth > max
            || baseline.get(&id).is_some_and(|d| *d <= depth)
            || found.get(&id).is_some_and(|d| *d <= depth)
        {
            continue;
        }
        found.insert(id, depth);
        if depth == max {
            continue;
        }
        for kind in &scope.edges {
            for edge in reader
                .list_edges_in(&Endpoint::Local(id), Some(kind))
                .await?
            {
                queue.push_back((edge.from, depth + 1));
            }
        }
        if let Some(children) = before.get(&id) {
            queue.extend(children.iter().map(|&child| (child, depth + 1)));
        }
    }
    Ok(found)
}

async fn removed_members(
    reader: &AuthorizedReader,
    scope: &HistoryScope,
    current: &Depths,
    row: &CommittedEntry,
) -> Result<Depths, ApiError> {
    let mut before = HashMap::<NodeId, Vec<NodeId>>::new();
    let mut seeds = VecDeque::new();
    if !current.contains_key(&scope.root)
        && row
            .node_diffs
            .iter()
            .any(|d| d.node_id == scope.root && d.after.is_none() && d.before.is_some())
    {
        seeds.push_back((scope.root, 0));
    }
    for diff in &row.edge_diffs {
        let Some(edge) = &diff.before else { continue };
        if diff.after.is_some() || !scope.edges.contains(&edge.kind) {
            continue;
        }
        if let Endpoint::Local(parent) = edge.to {
            before.entry(parent).or_default().push(edge.from);
            if let Some(depth) = current.get(&parent) {
                seeds.push_back((edge.from, depth + 1));
            }
        }
    }
    expand(reader, scope, current, &before, seeds).await
}

// Measure compact JSON with its actual escaping, without buffering a second copy.
#[derive(Default)]
struct ByteCount(usize);
impl Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn json_size(value: &impl Serialize) -> usize {
    let mut count = ByteCount::default();
    serde_json::to_writer(&mut count, value).expect("activity contains only JSON data");
    count.0
}

#[derive(Clone, Copy)]
enum Primitive<'a> {
    Node(&'a Node),
    Edge(&'a Edge),
}

impl Primitive<'_> {
    fn matches(self, contains: impl Fn(NodeId) -> bool) -> bool {
        match self {
            Self::Node(n) => contains(n.id),
            Self::Edge(e) => {
                contains(e.from) || matches!(e.to, Endpoint::Local(to) if contains(to))
            }
        }
    }
}

struct Projector<'a> {
    filters: &'a HistoryQuery,
    current: &'a Depths,
    removed: &'a Depths,
    entry: ActivityEntry,
    bytes_left: usize,
    byte_limited: bool,
}

impl Projector<'_> {
    fn diff(
        &mut self,
        item: Primitive<'_>,
        before: Option<&JsonMap>,
        after: Option<&JsonMap>,
        hidden_before: bool,
    ) {
        let deleted = after.is_none();
        if !self.filters.node_ids.is_empty()
            && !item.matches(|id| self.filters.node_ids.contains(&id))
        {
            return;
        }
        if self.filters.within.is_some()
            && !item.matches(|id| {
                self.current.contains_key(&id) || (deleted && self.removed.contains_key(&id))
            })
        {
            return;
        }
        match (before, after) {
            (Some(old), Some(new)) => {
                let mut changed: Vec<_> = old
                    .keys()
                    .filter(|k| old.get(*k) != new.get(*k))
                    .chain(new.keys().filter(|k| !old.contains_key(*k)))
                    .collect();
                changed.sort_unstable();
                if changed.is_empty() {
                    self.emit(item, ActivityOp::Updated, None);
                } else {
                    for name in changed {
                        self.emit(item, ActivityOp::Updated, Some(name));
                    }
                }
            }
            (None, Some(_)) if hidden_before => self.emit(item, ActivityOp::Updated, None),
            (None, Some(_)) => self.emit(
                item,
                match item {
                    Primitive::Node(_) => ActivityOp::Created,
                    Primitive::Edge(_) => ActivityOp::Linked,
                },
                None,
            ),
            (Some(_), None) => self.emit(
                item,
                match item {
                    Primitive::Node(_) => ActivityOp::Deleted,
                    Primitive::Edge(_) => ActivityOp::Unlinked,
                },
                None,
            ),
            (None, None) => {}
        }
    }

    fn emit(&mut self, item: Primitive<'_>, op: ActivityOp, name: Option<&str>) {
        let (family, ty, component) = match item {
            Primitive::Node(n) => ("node", n.node_type.as_str(), "field"),
            Primitive::Edge(e) => ("edge", e.kind.as_str(), "prop"),
        };
        let kind = match name {
            Some(name) => format!("{family}:{ty}:{component}:{name}"),
            None => {
                let suffix = match op {
                    ActivityOp::Created => "created",
                    ActivityOp::Updated => "updated",
                    ActivityOp::Deleted => "deleted",
                    ActivityOp::Linked => "linked",
                    ActivityOp::Unlinked => "unlinked",
                };
                format!("{family}:{ty}:{suffix}")
            }
        };
        if !self.filters.kinds.is_empty()
            && !self.filters.kinds.iter().any(|k| {
                kind == *k
                    || kind
                        .strip_prefix(k)
                        .is_some_and(|suffix| suffix.starts_with(':') || k.ends_with(':'))
            })
        {
            return;
        }
        if self.entry.changes.len() == MAX_CHANGES || self.byte_limited {
            self.entry.changes_truncated += 1;
            return;
        }
        let names = name.map(str::to_owned).into_iter().collect();
        let change = match item {
            Primitive::Node(n) => ActivityChange::Node {
                kind,
                op,
                node_id: n.id,
                node_type: n.node_type.clone(),
                changed_fields: names,
            },
            Primitive::Edge(e) => ActivityChange::Edge {
                kind,
                op,
                from: e.from,
                edge_kind: e.kind.clone(),
                to: e.to.clone(),
                changed_props: names,
            },
        };
        let size = json_size(&change) + usize::from(!self.entry.changes.is_empty());
        if size > self.bytes_left {
            self.byte_limited = true;
            self.entry.changes_truncated += 1;
        } else {
            self.bytes_left -= size;
            self.entry.changes.push(change);
        }
    }
}

enum Projected {
    Skip,
    Defer,
    Entry(ActivityEntry, bool),
}

async fn project(
    reader: &AuthorizedReader,
    query: &HistoryQuery,
    current: &Depths,
    visible: VisibleRevision,
    available: usize,
    first: bool,
) -> Result<Projected, ApiError> {
    let row = visible.entry;
    if row.redacted || (!query.actor_ids.is_empty() && !query.actor_ids.contains(&row.actor_id)) {
        return Ok(Projected::Skip);
    }
    let empty = row.node_diffs.is_empty() && row.edge_diffs.is_empty();
    if empty
        && (!query.include_empty
            || !query.kinds.is_empty()
            || !query.node_ids.is_empty()
            || query.within.is_some())
    {
        return Ok(Projected::Skip);
    }
    let removed = match &query.within {
        Some(scope) => removed_members(reader, scope, current, &row).await?,
        None => Depths::new(),
    };
    let mut entry = ActivityEntry {
        rev: row.rev,
        actor_id: row.actor_id,
        timestamp_ms: row.timestamp_ms,
        ontology_rev: row.ontology_rev,
        changes: vec![],
        changes_truncated: usize::MAX,
    };
    let header = json_size(&entry); // Reserve enough digits for the final truncated count.
    entry.changes_truncated = 0;
    let mut p = Projector {
        filters: query,
        current,
        removed: &removed,
        entry,
        bytes_left: available.saturating_sub(header),
        byte_limited: false,
    };
    for (i, d) in row.node_diffs.iter().enumerate() {
        if let Some(n) = d.after.as_ref().or(d.before.as_ref()) {
            p.diff(
                Primitive::Node(n),
                d.before.as_ref().map(|n| &n.fields),
                d.after.as_ref().map(|n| &n.fields),
                visible.hidden_node_befores.contains(&i) || n.created_at_ms != row.timestamp_ms,
            );
        }
    }
    for (i, d) in row.edge_diffs.iter().enumerate() {
        if let Some(e) = d.after.as_ref().or(d.before.as_ref()) {
            p.diff(
                Primitive::Edge(e),
                d.before.as_ref().map(|e| &e.props),
                d.after.as_ref().map(|e| &e.props),
                visible.hidden_edge_befores.contains(&i) || e.created_at_ms != row.timestamp_ms,
            );
        }
    }
    if !empty && p.entry.changes.is_empty() && p.entry.changes_truncated == 0 {
        return Ok(Projected::Skip);
    }
    if !first && (p.byte_limited || header > available) {
        return Ok(Projected::Defer);
    }
    if header > available {
        return Err(ApiError::new(
            ErrorCode::PayloadTooLarge,
            "activity entry metadata exceeds page budget",
        ));
    }
    Ok(Projected::Entry(p.entry, p.byte_limited))
}

pub(crate) async fn query(
    reader: &AuthorizedReader,
    query: &HistoryQuery,
) -> Result<HistoryQueryResult, ApiError> {
    if query.node_ids.len() > 200 {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            "at most 200 node_ids are supported",
        ));
    }
    let current = match &query.within {
        Some(scope) if reader.get_node(scope.root).await?.is_some() => {
            expand(
                reader,
                scope,
                &Depths::new(),
                &HashMap::new(),
                [(scope.root, 0)].into(),
            )
            .await?
        }
        _ => Depths::new(),
    };
    let meta = reader.space_meta().await?;
    let mut result = HistoryQueryResult {
        incarnation: meta.incarnation,
        head_rev: meta.head_rev,
        entries: vec![],
        next_before_rev: Some(Revision(u64::MAX)),
        scan_limit_reached: false,
    };
    let mut available = MAX_BYTES - json_size(&result);
    let mut before = query.before_rev;
    let mut scanned = 0;
    let limit = query.limit.clamp(1, 100);
    let oldest = meta.history_floor.0.max(1);
    result.next_before_rev = None;
    'pages: while scanned < MAX_SCAN {
        // Limit read-ahead for large stored images and short pages.
        let batch = if scanned == 0 { limit.min(8) } else { 8 }.min(MAX_SCAN - scanned);
        let window = reader.history_window(before, batch).await?;
        if window.is_empty() {
            result.next_before_rev = None;
            break;
        }
        for (rev, visible) in window {
            if rev.0 < oldest {
                result.next_before_rev = None;
                break 'pages;
            }
            let mut bytes_full = false;
            if let Some(visible) = visible {
                let first = result.entries.is_empty();
                let comma = usize::from(!first);
                match project(
                    reader,
                    query,
                    &current,
                    visible,
                    available.saturating_sub(comma),
                    first,
                )
                .await?
                {
                    Projected::Skip => {}
                    Projected::Defer => {
                        result.scan_limit_reached = true;
                        break 'pages;
                    }
                    Projected::Entry(entry, limited) => {
                        available -= json_size(&entry) + comma;
                        result.entries.push(entry);
                        bytes_full = limited;
                    }
                }
            }
            scanned += 1;
            before = Some(rev);
            result.next_before_rev = (rev.0 > oldest).then_some(rev);
            let budget = bytes_full || scanned == MAX_SCAN;
            if budget || result.entries.len() == limit || result.next_before_rev.is_none() {
                result.scan_limit_reached = budget && result.next_before_rev.is_some();
                break 'pages;
            }
        }
    }
    reader.space_meta().await?;
    Ok(result)
}

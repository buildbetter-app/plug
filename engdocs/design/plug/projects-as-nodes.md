# Projects as ordinary graph nodes

Projects and the items they contain are ordinary nodes. A directed edge
records membership. The ontology declares which types can serve as scopes,
which edges express membership, and how those edges select a workflow
overlay. In the default ontology, each scopeable item has exactly one active
membership, and its home project's overlay governs its workflow. Existing
IDs remain immutable.

## The cutover boundary

| | Before migration revision `R` | From `R` (slice 9) |
| --- | --- | --- |
| Membership authority | The stored `body.project` string | Edges interpreted under the pinned ontology |
| RPC and CLI | Today's public API, including `_meta.project` and `--project` | Those forms are removed and return `scope_selector_removed`; use `_meta.scope: {"type":…, "id":…}` and `--scope <type>/<id>` |
| Discovery and results | Today's response shapes | Typed scope references. A published default is `defaultScope: {type,id}` only. |

Slice 9 switches the public contract once. An operator can stage and rehearse
the new server and clients while the live service continues serving the old
contract. The durable migration marker selects the contract on restart.

Design anchors are A3, A5 and A6, the October decision record and the repaired
authorization benchmark. The impact census is at
`/tmp/plug-swarm/reports/projects-as-nodes/INVENTORY.md`.
[Design](design.md) · [Decisions](review-2026-10-27.md) · [Benchmark](spike-authz-results.md)

## Ontology shape

The current ontology document keeps `statuses`, `workflows`, `types`, and
`gate_kinds`. The following example shows the planned default after index
certification. The default ontology in slices 1 and 2 declares no property
index. It may declare `membership-by-source` once slice 3 supplies certified
coverage.
The ontology decoder rejects unknown members.

```json
{
  "scope_types": {
    "project": {
      "node_type": "project",
      "active": {
        "status_categories": ["triage", "backlog", "unstarted", "started", "active"]
      }
    }
  },
  "scope_relations": {
    "scope": {
      "source_types": ["issue"],
      "target_scope_types": ["project"],
      "directed": true,
      "edge_kind": "scope",
      "indexes": [
        {
          "name": "membership-by-source",
          "key": ["source_ref"],
          "predicate": {"active": true, "properties.home": true},
          "include": ["target_ref"]
        }
      ],
      "membership": {
        "active": {"min": 1, "max": 1},
        "predicates": [
          {"property": "home", "equals": true, "min": 1, "max": 1}
        ],
        "overlay": {"mode": "from_predicate", "property": "home", "equals": true},
        "allow_nested_scopes": false
      }
    }
  },
  "edge_kinds": {
    "scope": {
      "properties": {
        "home": {"type": "boolean", "required": true}
      }
    }
  },
  "allocator": {
    "default_prefix": null,
    "id_shape": "hex-counter",
    "id_min_length": 10,
    "prefix_resolver": "global-default"
  }
}
```

The default allocator has no prefix. With no trusted hook or plugin decision,
a new ID encodes the store's monotonic allocator counter in lowercase
hexadecimal (`0–9`, `a–f`), left-padded with zeros to at least ten characters.
Counter 26 produces `000000001a`. After `ffffffffff` the next token is
`10000000000`. Prefix hooks prepend a validated prefix to the same suffix.
All IDs and slugs share one uniqueness registry, including archived
records and slug tombstones. A candidate that equals any ID or slug is refused
and the allocator advances before publication.

`scope_types` refers to ordinary entries in `types`. A selector resolves a
node by immutable ID, checks its declared type and evaluates the declared
activity predicate. A rename changes the display name. The node keeps the same
identity in edges, grants and cursors.

`edge_kinds` maps ontology-owned keys to property schemas.
`scope_relations` binds a declared kind to eligible source and target types
and the rules for membership, overlay selection and nesting. The map keys
`scope` and `project` and the property key `home` are values chosen by the
default document. Membership comes from the relation binding. Other uses of
an edge kind acquire membership semantics only through such a binding.
For each eligible source/target type pair, compilation must yield unambiguous
membership and overlay rules or report the conflicting declarations at plan
time. The wire selector only needs the target type and ID.

The compiler evaluates these rules on each eligible source's final active
edge set, partitioned by relation.

- `active.min` and `active.max` bound the total. Each `predicates` entry
  bounds the count matching a typed property equality. The default counts
  both all active edges and the subset with `home == true`. Each count must
  equal one. Archived edges do not contribute.
- `from_predicate` selects the matching target's effective overlay. The
  compiler requires a matching exactly-one bound. Other supported policies
  can require all active targets to agree, or use the explicitly selected
  target. Each policy defines how unscoped writes resolve or refuse ambiguity.
- `allow_nested_scopes` permits a declared scope type to act as a source
  when it is also eligible for that relation. The default is direct membership.
  Nested relations require bounded, acyclic closure.

The sample shows the default `issue` source and `project` target. The base
ontology supplies the ordinary project type and its workflow. A protected
ontology plan can change these declarations, including the property schemas
and indexes. It enumerates affected live rows and refuses unresolved
violations. Apply records explicit reassignment, patch or archive directives
alongside the ontology digest and revision.

## Node core versus type fields

Every node has a small fixed core that the ontology cannot remove. The core is
`id`, `type`, required canonical `name`, nullable `slug`, workflow-driven
`status`, and system bookkeeping `createdAt`, `updatedAt`, `createdBy`, and
image `revision`. `id` is immutable and comes from the global allocator or the
trusted creation hook. `type` selects the ontology type. `status` accepts the values and named
transitions of that type's workflow. Bookkeeping is read-only and is stamped by
the store. It is not a user-defined field and does not participate in typed
field defaults.

`title` is a compatibility alias for `name`. Beads-imported types may retain a
read projection of `title`, but a create or update that supplies both `name`
and `title` must resolve to the same value. New writes store `name` as the one
authority. At cutover and on subsequent ontology edits, any declared `title`
must be a string in the base and each effective overlay. Its existing ownership
and validation rules apply to either spelling. On migrated nodes a
`fields.title` precondition hashes the core name at the point the precondition
observes. Historical diffs report the stored path, `/fields/title` on legacy
images and `/name` on migrated ones. Until slice 5 supplies the current member
scope to the writer, an edit to an existing name returns `unsupported` when
the certified type gives `title` different owners in different overlays.
This check includes mutator edits and ordered close batches. Historical
scope-only receipts retain the field contract they certified before node
identity was introduced.

The core portion of a node image is shaped like this. `fields` contains only
the compiled per-type fields.

```json
{
  "id": "0000000001",
  "type": "project",
  "name": "Payments",
  "slug": "payments",
  "status": "active",
  "createdAt": "2026-11-28T00:00:00Z",
  "updatedAt": "2026-11-28T00:00:00Z",
  "createdBy": {"id": "agent-01"},
  "revision": 812,
  "fields": {}
}
```

A slug is nullable at creation, but when present it matches
`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$` and is at most 64 ASCII bytes. The
canonicalizer lowercases ASCII letters, turns each run of non-alphanumeric
input into one dash, trims dashes at both ends, and rejects a result that is
empty or longer than 64 bytes. Explicit API values must already satisfy the
regular expression. The default plugin applies the canonicalizer to names.
The store reserves every ID and slug in one namespace, including archived
records and slug tombstones.

A slug may be changed by an authorized update. The former value becomes a
non-reusable tombstone with its node ID and retirement revision. A historical
read at a revision where that slug was live may resolve it. A current lookup
by an authorized reader returns `slug_retired` with the immutable ID. Its destination is the ID URI when the ID fits one flat
segment, or the verified current slug URI when the ID contains a slash.
Clearing the current slug or deleting a node with such an ID leaves an
authorized tombstone without a destination. Denied readers receive the same
response as for an unknown spelling.

Every RPC and CLI command that accepts a node reference accepts either the
canonical union `{ "id": "..." }` or `{ "slug": "..." }`, and rejects a
structured reference that provides neither or both. Scalar CLI and URI forms
resolve the exact ID namespace first and then the current slug namespace. The
node's active incarnation and visibility are checked after resolution. Cursors,
grants, edge endpoints, and changeset references always carry the immutable ID
even when a caller entered a slug. Pre-`R` adapters retain their legacy
project-string decoder until cutover.

Everything else, including description and labels, belongs to the type's
ontology fields. The default project type therefore has real typed properties
in addition to the fixed core.

```json
{
  "types": {
    "project": {
      "name": "Project",
      "workflow": "project",
      "fields": {
        "description": {"type": "string"},
        "abbreviation": {
          "type": "string",
          "pattern": "^[A-Z][A-Z0-9]{0,7}$",
          "owner": "plugin:default"
        },
        "owner": {"type": "node_ref", "target_types": ["person"]},
        "lead": {"type": "node_ref", "target_types": ["person"]},
        "target_date": {"type": "date"},
        "health": {
          "type": "enum",
          "values": ["on_track", "at_risk", "off_track"]
        }
      }
    }
  }
}
```

`person` is an example installed node type. A deployment can bind `owner` and
`lead` to another declared principal or team type through the same
`target_types` constraint. `node_ref` values use the canonical `Ref` shape,
are checked for target type and current visibility, and are versioned with the
node image. They do not create a graph edge or participate in scope closure.
Scope membership, parentage, dependencies, and any relation that needs edge
cardinality or reverse traversal remain edges explicitly.

The field vocabulary adds `date`, with canonical `YYYY-MM-DD` values, and
`timestamp`, with canonical RFC3339 UTC instants. Both are strict typed values
with normal required/default/owner behavior and are preserved in history.
System timestamps use `timestamp` semantics even though they are fixed core
bookkeeping. A `node_ref` field is a scalar reference unless the field schema
declares `many`, in which case it is a deterministically ordered array of
references. A missing referenced node is rejected on writes that require an
active target, while historical reads retain the old reference and report the
same missing-target behavior as other historical links.

Priority and `template` are optional per-type fields. The type compiler keeps
these names available to a type declaration but does not put them in the fixed
node core. The default ontology declares them on issue-like types as follows.

```json
{
  "priority": {"type": "integer", "minimum": 0, "maximum": 4, "default": 2},
  "template": {"type": "boolean", "default": false}
}
```

The migration maps each legacy value into the declared field and applies the
explicit compatibility defaults when a value was absent. The ontology digest
records the field declarations. Behavior that depends on these fields is also
an ontology declaration. A default issue-like type may declare this workflow
shape.

```json
{
  "ready_order": [
    {"field": "fields.priority", "direction": "asc"},
    {"field": "createdAt", "direction": "asc"},
    {"field": "id", "direction": "asc"}
  ],
  "guards": [
    {"kind": "field_equals", "field": "fields.template", "value": false}
  ]
}
```

The compiler validates every sort path and guard field against the type's
schema. Ready and claim use the declared ordered list. If a type or workflow
declares no ordering, the generic fallback is `createdAt` then `id`. If it
declares no template guard, no template behavior is applied. Core code does
not recognize the names `priority` or `template`; the default ontology chooses
those field paths and any other ontology may choose different fields or omit
them.

## Generic scope edge

The graph edge image gains the typed scope form below. Existing edge transport
continues to carry ordinary dependency and parent edges.

```json
{
  "source": {"id": "0000000002", "branch": 0},
  "target": {"id": "0000000001", "branch": 0},
  "kind": "scope",
  "relation": "scope",
  "properties": {"home": true},
  "revision": 812,
  "archived": false
}
```

`source` is the scoped item and `target` is the scope node. `relation` is the
ontology key. `properties.home` is an edge fact, not a hard-coded branch in
the storage layer. A relation may use an enum `role` or additional typed
properties after an ontology plan. Edge creation validates source type, target
scope type, active-node state, property schema, cardinality, and the current
ontology digest in one transaction.

D25's built-in dependency kinds retain their existing scheduling behavior and
reserved names. This design extends the ontology with named data edge kinds.
A newly declared kind gains its property schema through plan/apply and gains
scope semantics only if an effective relation binds it. Clients can create
an edge of a declared kind or patch its properties at an expected revision.
The writer checks types, required values, defaults and field ownership under
the pinned schema. History records the before/after edge image and its schema
revision. Unlink archives the last image.

For any declared membership rule, a batch is valid only when its final
transaction image satisfies the compiled active-edge and property predicates.
The validator groups edges by the declared relation and source, applies the
declared min/max bounds, and evaluates the declared property predicate.
A per-source write fence serializes competing assignments. The writer also
checks eligible sources with zero active edges, including newly created items
and items affected by an archived target. An atomic reassignment can
therefore pass without a transient invalid state. A
normal write that would violate the rule refuses. An ontology migration may
archive or assign violating edges only through explicit directives, and the
resulting edge history records the plan and ontology digest.

A scope edge is a graph fact, not parentage. Parent projections, dependency
blocking, and hierarchy closure never infer membership from it. Conversely,
migrating `body.project` creates only scope edges and never rewrites parent or
dependency links.

The event resource for an edge write is the source item. Its `changed` paths
include the typed edge path, relation, and changed edge properties. Before and
after images include the validated property map when the caller is authorized
to see it. Consumers that subscribe to a scope receive edge additions,
property updates, removals, archive transitions, scope-node state changes,
and the resulting `watch.reset` or `derived.updated` marker. An edge write is
visible only after its changeset is committed.

## Wire and selector compatibility

The canonical application selector is `_meta.scope` with a typed object. This
is used for list, ready, claim, view, brief, history, event, watch, and
authorization-aware methods. The mapper normalizes it into one internal
`ScopeSelector` before service dispatch.

```json
{
  "jsonrpc": "2.0",
  "id": 10,
  "method": "bead.ready",
  "params": {
    "limit": 50,
    "_meta": {
      "scope": {"type": "project", "id": "0000000001"}
    }
  }
}
```

After cutover, OpenRPC publishes the typed selector and `defaultScope`. CLI
and query syntax decode the same `{type,id}` value. The query spelling is
`scope=<type>/<id>`. The same type and ID enter the cursor, authorization
read set and result projection. A method may use a typed principal or server
default only where its contract already allowed defaulting.

The proposed error code for removed selector syntax is
`scope_selector_removed`. Parsing returns it before defaulting, dispatch,
cursor handling or writes, even if valid new syntax is present. The
structured details name the input and its replacement.

| Input seen | `details.replacement` |
| --- | --- |
| `--project` | `--scope <type>/<id>` |
| `_meta.project` or a legacy method-level project selector | `_meta.scope` with `{type,id}` |
| A legacy project-name query selector | `scope=<type>/<id>` |

An absent required selector with no default yields `scope_selector_required`.
The cutover removes `defaultProject` and the old scope-name result projection.
Archived Beads source data and historical bodies keep their original spelling.

## Node references and URI scheme

The canonical URI is `plug://<authority>/<id-or-slug>[?rev=<natural>]`.
`<authority>` is an operator-controlled lowercase DNS name for the reachable
ledger endpoint. Moving the ledger preserves its URIs by repointing DNS.
Several ledgers may share a host by running one Plug process per ledger behind
a reverse proxy that routes by hostname. The empty authority form
`plug:///<id-or-slug>` addresses the caller's configured default ledger.
Browsers use `https://<authority>/<id-or-slug>[?rev=<natural>]` with the
same node lookup, revision and authorization rules. Serving the HTTPS mirror
publicly is a separate deployment decision pending Nikhil. The listener may
terminate TLS itself or receive HTTPS through a trusted proxy. The effective
scheme and authority used by node HTTP checks are defined in
[HTTPS transport modes](https-transport-modes.md). The stock CLI uses its
existing loopback transport.

```text
plug://plug.example.com/0000000001
plug://plug.example.com/payments
plug://plug.example.com/0000000001?rev=812
plug:///payments
https://plug.example.com/payments?rev=812
```

The path value is one percent-encoded segment. Resolution authenticates the
authority against the selected ledger, rejects dot segments, encoded slashes,
empty values and noncanonical authority or slug casing, then tries the exact ID
namespace before the current slug namespace. ID matching preserves the prefix
case chosen by its allocator policy. A reference is unambiguous because the store
rejects every ID equal to any current or historical slug and every slug equal
to any current or historical ID. An optional `rev` is a non-negative decimal
revision and selects the retained node image at that revision after the caller
passes historical-read authorization. For a retired slug, RPC returns the
authorized `slug_retired` tombstone with the former node ID and an optional
`canonicalURI`. HTTPS returns `410 Gone` and provides a canonical link to
the ID URI or, for a slash-bearing ID, its current slug URI. When that ID
has no current slug, HTTPS returns the same tombstone status and omits the
link. A caller-supplied URI containing an encoded slash still fails flat URI
validation before any node lookup.

Some retained provider IDs contain a slash, for example
`workflow:item/<hex>`. Their exact scalar spelling resolves over RPC and the
CLI when the current provider generation confirms membership and the caller
has access. The flat URI has no spelling for a slash-bearing ID. A provider
without historical records refuses a revision-pinned lookup. After the migration,
creating a workflow item publishes its checkpoint and permanent spelling in
one transaction. This includes demoting a completed ordinary node, even when
the new item is already retired at publication. The allocation changeset
records the checkpoint namespace, generation, payload hash and hash of the
sorted new IDs. Each spelling retains that commitment after the run and its
private replay receipt expire.

Every RPC command accepts either an ID or a slug through the canonical
reference union `{ "id": "..." }` or `{ "slug": "..." }`. A scalar adapter uses
the same exact-ID-then-current-slug rule. Cursors, grants, edge endpoints,
changesets and replay commitments always carry the immutable ID, even when a
caller entered a slug. The flat URI is a presentation reference and cannot be used as an
authorization token.

## Creation-time prefix hook

The allocator supports one global prefix, which is null by default. Prefix
state is still keyed by prefix for collision checks and continuation, but it is
not selected from a home project by core code. Existing IDs, child suffixes, allocator journals, source IDs,
and historical references never change.

The pipeline composition root receives a trusted `PrefixResolver`.

```go
type PrefixResolver interface {
    ResolvePrefix(context.Context, CreateContext) (PrefixDecision, error)
}

type PrefixDecision struct {
    Prefix       string
    ResolverID   string
    PolicyDigest string
    Source       string // "global-default" or a trusted hook identity
}
```

A non-empty prefix matches `[A-Za-z][A-Za-z0-9-]{0,31}-`, contains no URI
separator or whitespace, and preserves its case. The nil global prefix is the
only prefix-less decision. `ResolvePrefix` runs after the request and ontology
have produced a typed create proposal, and before top-level ID minting,
collision checks, and allocator locking. It sees the item type, proposed fields, canonical scope set, principal,
workflow, and ontology digest. It cannot inspect or modify a generated ID.

Only trusted mode-1 composition or a host-approved creation hook may implement
it. A field mutator is too late for this decision. The decision is copied into
the create operation and changeset audit header. The allocator lock covers the
chosen prefix. Replay uses the recorded prefix, resolver identity, and policy
digest. It never calls a possibly changed hook to reconstruct an old identity.
A missing or mismatched decision fails closed. The default decision is
deterministic and records `source: global-default`.

Child IDs continue to derive from their existing parent prefix and child
counter. Imported Beads allocator data remains source provenance. The target
allocator seeds the global and custom prefix states from the migration or
restore image and rejects collisions before publication.

## Shipped default plugin

Plug ships a default plugin that composes with the trusted prefix and field
hooks. Core storage does not inspect project names, abbreviations or these
fields. The plugin owns an optional `abbreviation` field on the `project` type.
An explicit override is uppercase ASCII matching `[A-Z][A-Z0-9]{0,7}`. When it
is absent, the plugin derives an abbreviation from the project name by taking
its normalized word initials, then fills remaining positions from the first
available alphanumeric characters. The derived value is recorded in the
plugin-owned field on project creation, so later renames do not change ticket
IDs. A duplicate abbreviation is rejected or explicitly overridden before a
project can be a home scope.

For a project node the plugin's prefix decision is `prj-` followed by the
allocator's lowercase hexadecimal suffix. For an issue-like node with exactly one active
home scope, it reads that project's stored abbreviation and chooses the
abbreviation plus `-` as the prefix. If the declared membership rule has no
unique home target, the plugin refuses creation rather than guessing. For
other node types, or for a missing hook decision, the global nil prefix and
adaptive hexadecimal shape apply. The plugin passes its prefix decisions
through the generic `PrefixResolver`.

When a caller leaves `slug` unset, the plugin derives it from `name` using the
slug canonicalizer. It reserves the base candidate in the same transaction as
node creation. On collision it appends `-2`, `-3`, and so on, trimming the base
to keep each candidate within 64 bytes. The reservation lock makes the first
available suffix deterministic under concurrency. Names with no alphanumeric
characters use `node-` plus the first 16 lowercase hexadecimal characters of
SHA-256 of the original name. An explicit slug is validated and never
silently replaced.

## Scope resolution and read semantics

A read first resolves the typed selector to a scope node and ontology relation.
It then performs these steps in order.

1. Check that the scope node exists, is active under the compiled declaration,
   and is authorized for the principal.
2. Expand direct or nested scope edges according to the relation's closure
   policy. The expansion has an explicit row and depth budget.
3. Intersect the resulting item references with the operation's ready, status,
   type, history, view, or event predicate.
4. Apply authorization facts and non-disclosure filtering.
5. Sort, page, or claim using the existing deterministic order.

A scope edge may be archived between a ready read and claim. `claimNext` keeps
the existing write lock and rechecks the scope node, edge image, closure
coverage, ontology digest, authorization read set, and ready facts before it
writes the lease. It retries only within the existing bounded write budget.

The compiled membership rule controls lifecycle and overlay. A future
equal-scope rule must make overlay selection explicit. No read path may use a
project string as its final authority. Historical reads select membership at their pinned revision. Use the legacy
field before `R` and the pinned relation and edge history from `R` onward.

### Point authorization and receipt replay

A reader who can read a child receives its full canonical ID. Legacy
parent-counter IDs such as `FOO.1` reveal the creation parent's ID spelling,
including after reparenting. This disclosure is accepted. New ordinary
hexadecimal IDs and project-abbreviation prefixes do not embed a parent ID.
The actual parent, links and `PrefixDecision.Parent` each require the
corresponding endpoint's current read grant.

A committed write returns success even if a subsequent read check fails.
Project graph data in the reply with the caller's current read permissions.
For a same-caller replay with unchanged permissions, the returned result
bytes are identical. If permissions change, project the replay under the
current grants and leave the stored receipt intact. Apply the same disclosure
rules to dry-run results and validation diagnostics.

## Cursor and scope commitments

Every opaque list, view, history, event, and watch cursor carries a signed
scope commitment. The decoded commitment contains the following values.

```json
{
  "scope": {"type": "project", "id": "0000000001"},
  "relation": "scope",
  "ontologyRevision": 42,
  "ontologyDigest": "sha256:...",
  "closureRevision": 913,
  "membershipDigest": "sha256:...",
  "authorizationDigest": "sha256:...",
  "incarnation": "store-incarnation-ulid"
}
```

`membershipDigest` covers the canonical active edge and scope-node image set
that the caller is allowed to observe. `authorizationDigest` covers the
principal-bound authorization facts used to produce that set. Both values are
inside the authenticated opaque cursor and are not exposed as a membership
listing. `closureRevision` identifies the materialized closure snapshot used
for nested scope expansion. The method, filter digest, principal digest, and
sort continuation remain existing cursor fields.

A scope-node update, membership edge write including a property change,
ontology apply, authorization projection update, closure rebuild, restore, or
incarnation change invalidates the commitment. The service returns
`cursor_invalid` with a typed reason such as `scope_changed` or
`ontology_changed`. An event or watch consumer receives `watch.reset` and a
fresh snapshot cursor. Ordinary item writes keep the existing moving-list
behavior unless they change one of these commitments.

A cursor binds the canonical typed scope reference. It never binds a display
name or legacy project string.

## Index and closure design

Every edge has two transactional access paths within its incarnation and
branch. Both carry the edge revision and typed endpoints.

```text
(edge_kind, relation, source_ref, target_ref)
(edge_kind, relation, target_ref, source_ref)
```

The incoming index pages members of a selected target. The outgoing index
loads the final group for a source, including the empty group. Fields on a
node type and properties on a relation can opt into additional indexes using
`indexes`. The compiler validates each key, predicate and included value
against the relevant schema. A node declaration can key a declared field such
as `fields.health`. A relation declaration can key an endpoint and filter
on a declared property.

In the default document above, `membership-by-source` keys by source,
filters active edges on `properties.home == true` and includes the target.
Its name is descriptive. The planner selects it by matching its compiled
key and predicate. Each index is partitioned by the owning type or relation
and ontology generation. Writers publish index changes with the underlying
images. Ontology apply certifies a new index before making it available and
retires removed definitions with their generation. Historical queries use
revisioned images or indexes with verified coverage at that revision.

Slices 1 and 2 expose the declaration schema and stage property-index keys
within a transaction. A protected ontology plan that requests an active
property index returns `unsupported` without a plan digest. Apply revalidates
the stored candidate and returns `ontology_plan_stale` if it requests an
uncertified index.
Endpoint coverage cannot prove that an index added by an ontology edit covers
edges created under an earlier definition. Slice 3 enables activation after
its builder scans existing source images, records the definition and ontology
generation, and atomically publishes the index and its certified revision
interval. Its acceptance tests cover old rows, concurrent edits, deletion,
historical lookup, and SQL reopen. Until that scan also covers workflow
checkpoints, protected ontology plan and apply refuse changes to an effective
edge schema, including a newly declared relation without an index. An
installed index-free schema continues to validate writes, stored graph rows,
and workflow checkpoint reads. Slice 3 must certify existing relations in
both stores before enabling these edits.

Removing all optional indexes changes the execution cost. The outgoing edge
index still supports the same cardinality, overlay and authorization results.
A budget exhaustion returns the operation's bounded refusal before exposing
a partial result.

For a relation that permits nested scopes, a derived closure index stores

```text
(edge_kind, relation, ancestor_ref, member_ref, depth, closure_revision)
```

Closure maintenance is part of the same atomic write for bounded changes. A
large rewrite uses the existing migration-class budget and records a derived
changeset. Cycles, depth overflow, stale coverage, and row-budget overflow
refuse with the existing closure or scope admission errors. A closure rebuild
publishes its coverage revision before readers may use it. A reader never
mixes rows from two closure revisions.

The query planner supports two bounded shapes.

- Scope-first materializes authorized scope members from the direct or closure
  index, then intersects the ready or view order index.
- Order-first walks the ready or view order index and probes the scope index
  until it has a page or reaches its candidate budget.

The planner uses measured selectivity and available indexes. It records
the chosen plan in the query trace. A broad scope must not materialize unbounded IDs. A sparse scope
must not scan an unbounded ready prefix. Grouped counts use a covering declared index or a
bounded aggregate and refuse when their candidate budget is
exceeded.

The required benchmark covers SQLite and PostgreSQL with direct and nested
scopes, one and many memberships, dense and sparse visibility, edge churn,
closure rebuild, grouped counts, and claim lock/recheck. It reports page p95
against `<50 ms` and grouped-count p95 against `<250 ms`. The prior authz
spike did not meet those targets across both engines, so its numbers are a
baseline and not qualification. A slice cannot claim performance readiness
without named artifacts, measured candidate counts, and exit-code-bearing
runs.

## Migration and replay boundary

The migration preserves every historical byte before the cutover revision. It
does not rewrite old versions or old changeset payloads that contain
`body.project`.

Let `R` be the committed migration revision and let `M` be the migration
changeset digest.

1. Quiesce writers while retaining the existing active lease. Build a shadow
   copy and scan current and historical records for distinct project names,
   projectless scopeable items, malformed names, registry conflicts, and edge
   counts.
2. Seal the map from each distinct legacy project name to a minted ID of the
   target type specified by the migration plan. Create those ordinary nodes.
   The map supports exact historical selection across a later rename.
3. Create one relation edge for each current item with a project assignment.
   Use the sealed plan’s relation and explicit property values, validated
   against the compiled membership declaration.
   Under the current default document this sets `properties.home=true`.
   Preserve edge provenance, source revision, typed properties, and the legacy
   name in the migration report. Parent and dependency links are not changed.
4. Apply one migration changeset that creates nodes and edges and removes the
   current `body.project` authority. The old field may remain in the explicit
   migration audit payload. Map a current legacy `title` value to the core
   `name` value, refusing a missing name or conflicting explicit name. The
   default rule refuses unresolved projectless scopeable items unless the plan
   supplies an archive or assignment action.
5. Verify the installed provider mapping and checkpoint identity as described
   below. Certify endpoint indexes, declared indexes and any declared closure.
   Compare counts and replay from before and after `R` on the rehearsal copy.
6. Complete the slice 9 consumer switch in the same window. Reopen service
   after index, replay, authorization, claim and consumer readbacks pass.

The migration plan records `fromRevision`, `toRevision: R`, source image digest,
ontology revision and digest, node and edge counts, index coverage, and the
migration class `projects-as-nodes/v1`. Applying the same plan twice is an
idempotency error. A changed source image or ontology digest requires a new
plan.

The decoder has an explicit boundary. For revisions before `R`, a legacy
body's nonempty `project` field supplies the compatibility scope. At `R`, the
migration changeset's node and edge operations establish the new authority.
For revisions after `R`, active relation edges supply the scope. A history query
that spans `R` uses the old decoder before that boundary and the edge decoder
after it. A replay beginning after `R` never calls the legacy string a
membership source.

The publisher records a digest of the complete cutover commitment in the
migration changeset at `R`. Cold readers verify the marker bytes against that
receipt and verify the mapping, archived ontology and membership edges at
`R`. Native restore must preserve these records, the migration changeset and
a history floor of at most `R - 1`, the cursor used to read the receipt.
Bindings fail with a truncated-history error once the floor reaches `R`.
Any future compactor that advances beyond this point must first publish a
separately authenticated successor snapshot and teach readers to verify it.

The provider inventory sealed at cutover supports historical reads at `R`.
Later reads pair the requested graph revision with an authenticated inventory
from the same graph and checkpoint observation. A checkpoint-only mutation
therefore permits recertification at the same graph head with the new provider
generation. A historical revision without its matching retained checkpoint
cannot certify provider membership.

This dual decoder keeps byte-identical historical replay. A requirement to
remove the field from every retained historical byte would instead require a
new incarnation and a rebuilt revision stream. That is a separate offline
history rewrite and is outside this live cutover.

The live migration must be rehearsed on a copied store. The rehearsal records
scan, node/edge creation, index build, commit, reopen, replay, and readback
wall times, along with exact source and output hashes. The 740 MB size and
reported revision count are not a downtime estimate. The coordinator owns the
rehearsal. Nikhil’s go through the coordinator is required for a live switch.

### Running the slice 3 shadow rehearsal

Build the `//tools/rehearsal/cmd/scope-rehearsal` binary. Pass an existing
SQLite backup, the migration specification, and a new output directory.

```sh
scope-rehearsal -sqlite-backup scratch/received.db -spec scratch/migration.json -out scratch/trial-01
```

The JSON specification has three members. `ontologyId` identifies the installed
protected source. `candidate` contains the proposed ontology document.
`membership` supplies the timestamp, principal, relation, edge kind, source
types, target type, optional edge properties, and the target ID for each exact
legacy name. An explicit `assignments` map can place an eligible item that
has no legacy assignment.

The command opens the input read-only and uses Python’s SQLite backup API to
create `shadow.sqlite`. It commits to that copy, closes it, then reopens it
and checks the retained changesets and versions, membership map, checkpoint
lineage and index roots. A successful run writes `plan.json` and `report.json`
in the output directory. The report counts scopes and memberships and gives
timings for copying, scanning, planning, indexing, committing and cold
verification. A retry takes a new output directory.

The shadow has no server configuration. Slice 6 must qualify normal node
writes against the migrated envelope, including typed labels and scope
membership, before slice 9 can serve it. The slice 3 benchmark exercises the
guarded Ready reader and certified membership indexes on 2,048 issues.
See the [slice 6 public query benchmark](#slices-and-ownership-boundaries)
for the cutover requirements.

## Default-specific shortcut audit

| Previous assumption | Revised contract |
| --- | --- |
| Both project and scope selectors resolve at once | The live legacy contract serves through `R-1`. At `R`, removed syntax produces a typed replacement error. |
| A display name identifies a grant, default, overlay or cursor | Current paths resolve typed node IDs. The sealed import and migration maps bind source correspondence, historical lookups and consumer configuration. |
| One edge kind or property name implies membership or a home | The relation, property predicate, cardinality and overlay rule are all compiled declarations. |
| Storage needs a dedicated home lookup | All relations use endpoint indexes. Declared property and field indexes use the same optional index mechanism. |
| Core code can infer ticket or project prefixes and slugs | The shipped default plugin owns abbreviation, prefix and slug derivation through trusted hooks. Other ontologies use the same seams without project-name branches. |
| Migration, import and authorization can fill in default names | The sealed migration/import plan and authorization bindings supply typed relations and targets. |

The `title` spelling on Beads-imported node types remains a display-field
compatibility rule. Priority and `template` are declared type fields, with
legacy values migrated into the default issue-like declarations.

## Installed Beads workflow checkpoint

**Keep the installed checkpoint at `R`.** In namespace
`plugin/workflow/default/durable`, the `workflow/state` value contains
mutable runs, items, receipts and audit alongside an immutable source member
with schema `workflow/source-state/1`. The migration changes the authority for
scope membership. At `R`, preserve the checkpoint bytes, generation and
original import receipt. Subsequent workflow writes can advance the generation.
Even a store with zero active workflow items can still have source routes,
receipts and physical records needed for recovery. [Provider state](../../../plugins/workflow/workflow.go) · [Source schema](../../../plugins/workflow/source_restore.go)

| Data at `R` | Authority after cutover |
| --- | --- |
| Scope of a durable imported bead | The ordinary node and its ontology-declared membership edges. Later moves and archives take effect at the current core head. |
| Scope of a present provider item | The graph names the existing provider-backed item by its typed target ref and attaches membership edges to that identity. The workflow provider still owns its body, run, claims and lifecycle. This creates no duplicate ordinary bead. Publish creation or retirement of its membership together with the provider mutation in one transaction. |
| Source routes, raw records and origins | Keep the admitted physical keys (source project, plane and source ID), active and durable target IDs, origin digest and raw bytes. The sealed import or migration plan binds the source partition to its admitted typed scope. Route correspondence is provider data. A historical or terminal route alone creates no live node or membership edge. |
| Operational routing and close guards | A rebuildable, immutable in-memory projection contains only the route candidates and guard inputs needed by a verified provider binding. Current graph membership, ontology and authorization are evaluated on each request. |

When a terminal close removes the active items of a run, the workflow
publication must retire their live membership edges in the same transaction
as the checkpoint CAS. The workflow writer supplies the authorized edge
changes and locks before coverage is rebuilt. A terminal receipt alone
cannot authorize an edge retirement. The coverage builder refuses a graph
that still contains an active membership with a removed endpoint, leaving
the checkpoint and graph unchanged.

The migration receipt pins the graph head, provider binding, namespace
generation and checkpoint identity used to build the mapping. At publication,
recheck those pins and publish the mapping, edges and migration marker
together. Reject stale, missing or ambiguous bindings before publishing `R`. A typed scope and a source ID
may address an imported item through that sealed correspondence. If the
active candidate is present, including a closed item still in its run, check
its current membership and authorization. A denial ends the lookup. Only
absence selects the declared durable fallback, which gets its own current
checks. A known alias with no remaining target stays absent. A move never
gives its former scope access through an old alias. Legacy project values in
provider items, owner tuples and receipt keys remain private codec inputs.
Use the sealed binding to match retained pre-`R` receipts under their original
principal, request hash, namespace and incarnation rules. [Route resolution](../../../plugins/workflow/source_projection.go)

### Ordinary write path

The measured logical image was **38,622,085 bytes**. One baseline ordinary
`bead.close` decoded it four times at 255–331 ms each. Candidate `c1270996`
shares a read-only decode within one staged close. Four scratch closes then
committed in 1.43–1.56 s. In separate component probes the 281 ms median was
a *partial* routing/guard JSON scan. A full typed decode plus guard took
374 ms median. Reading the SQLite head and generation alone took 0.117 ms
median. These measurements describe the scratch copy. Cross-request latency
is still unmeasured. [Close receipt](/tmp/plug-swarm/control/close-budget-READY.md) · [Component measurements](/tmp/plug-swarm/reports/close-budget/FOLLOWUP.md)

1. Start with named ordinary `bead.close`. In one pinned driver read, obtain
   the **fresh core head and namespace generation**. Within the verified
   runtime binding and lease, key one bounded entry by store ID, incarnation,
   namespace and generation. Validate on every driver that replacing an image
   advances generation or changes incarnation. Where a same-generation
   replacement is possible, add a persisted image identity to both lookup
   and publication checks before enabling reuse.
2. Populate on verified startup or a miss from the matching, validated image.
   Bound entries by bytes and item count. Retain active/durable candidates,
   presence, owners, status, typed and legacy parents, blocker relations and
   `waits-for` metadata. Keep the admitted source IDs in this provider
   projection. Resolve typed membership and any changed topology against the
   same pinned core head, including the compiled ontology and current
   authorization facts. Core-only advances can reuse the provider entry.
   Recompute permission, workflow guards and final child facts for each attempt. Cache hits perform zero checkpoint payload reads, envelope
   scans, hashes or full decodes across preparation **and publication**.
3. Fence publication on the observed core head and namespace generation
   under the current lease. SQLite must compare generation in its immediate
   write transaction without loading the payload. Preserve the absent-key
   check. PostgreSQL already locks the key and selects generation alone. A
   conflict discards the attempt and obtains fresh inputs within the existing
   deadline. A guard-only close has no checkpoint mutation. [SQLite guard](../../../internal/storage/sqlite/checkpoint_guard.go) · [PostgreSQL guard](../../../internal/storage/postgres/checkpoint_guard.go)
4. Active-target writes and mixed batches use ordered staging. Each operation
   sees preceding edits and each successful staged write invalidates its
   earlier observations. Provider-only mutations keep their lease, head and
   generation compare-and-swap. Publish changed workflow and graph state
   together where both participate. On lease rebind, restore or shutdown, discard
   the cache. On a miss, unsupported path or exceeded cache limit, use the
   bounded validated path. An invalid authoritative checkpoint produces a
   refusal. Extend the fast path to another ordinary write only after proving
   it has all the inputs that write needs.

### Recovery and acceptance

Forward import and Plug-native recovery retain the verified import receipt,
immutable origin binding and matching provider checkpoint. On restart verify
the binding and source-origin digest against the admitted archive, including
after the live workflow generation advances. Check the initial image digest
when validating the initial generation. Extract the provenance verifier now
called through `InspectSourceReverseImageContext` before retiring reverse
execution. A native backup or post-`R` replay needs the matching provider
state and typed mapping at its recovery boundary. The core changeset log alone
cannot reconstruct independently advanced workflow state. Rebuild and verify
the projection from the restored checkpoint. [Forward recovery](../../../internal/integration/converterroundtrip/source_planes_recovery.go)

**Completion contract.** On a disposable copy, named ordinary closes must
return the expected outcome within the two-second RPC budget under recorded
representative load. Require zero checkpoint payload reads and full decodes
on warm hits, with the same authorized outcomes and publication fences as
the validated full path. On the exact candidate, compare committed graph
state, checkpoint generation and idempotent replay as well as RPC results.
Measure cold startup, warm ordinary closes, the first close after a generation
change, and publication. Instrument payload bytes
read and decode counts. Report warm p95 against the proposed one-second
target. Exercise active/durable collisions and missing aliases, an active
child or blocker changing before
publication, a core-only membership move, an ordered mixed batch, lease
rebind and native restore into a new incarnation. A refusal must publish
neither graph nor provider changes. If misses still exhaust the budget,
measure a small persisted projection with coverage advanced atomically with
the checkpoint before proposing a format change.

## Beads import and retired reverse path

Beads is one-way. The forward importer remains available only when its
destination scope or workspace uses a workflow inherited from the Beads
ontology and is explicitly marked `beads-import`. The importer creates
ordinary nodes and the membership edges bound by its destination plan. It
preserves imported identities and allocator provenance. Subsequent creations
use the recorded target prefix decision.

Plug-native dump and restore remain independent and continue to rebuild derived
indexes and leases in an empty target. Plug-native data is never sent through
the Beads importer.

The Plug-to-Beads reverse converter, reverse archive and readback,
representability registry, `rollback_window` guard, and reverse `switch_trial`
stage are retired as executable surfaces. Existing receipts may remain inert
historical records until their storage migration is complete. No new write
checks Beads representability, and no supported operation promises a Beads
rollback for a Plug-native state containing scope edges, ontology changes,
custom prefixes, or plugin-owned data.

## Slices and ownership boundaries

The slices are ordered for landability. Every slice keeps legacy reads and the
live server working until the migration boundary.

1. **Contract and ontology declaration.** Add the fixed node core, typed
   project fields, `date`/`timestamp`/`node_ref` field kinds, edge-kind
   property schemas, scope membership validation, typed selector, OpenRPC
   spelling, the property-index declaration format, nullable slugs and the
   ID/slug reference union. Add the optional priority/template fields to the
   default issue-like declarations, generic per-type ready ordering and field guards,
   and keep pre-`R` D25 decoding intact. Start this slice
   in parallel with slice 2.
2. **Additive graph and storage model.** Implement declared edge kinds and
   typed properties, generic endpoint indexes, opt-in field indexes, staged
   property-index keys and final-image validation. Exercise direct reads on
   disposable migrated stores.
3. **Migration planner and replay.** Add the source scan, project-node and
   edge plan, migration changeset, dual decoder, idempotency digest, and shadow
   rehearsal harness. Include provider-backed membership and the admitted
   source-to-scope mapping in the sealed plan and restart readback. Build
   and certify durable property indexes and any declared scope closure over
   existing ordinary and workflow records. The default ontology can add its
   home-lookup declaration with this certification or in a later slice.
   Slice 3 qualifies migration and index correctness. Public `bead.ready`
   returns `invalid_params` before dispatch for a typed scope selector.
   The staged reader scans the whole ready graph before filtering by membership.
   At 2,048 items it missed 16 of 64 latency targets on `c4a5efaa7` and
   20 of 64 on `c28181556`. All 16 cold-service page p95s exceeded 50 ms
   in each run. The four additional misses involved dense grants and nested
   scopes. Warm pages with multiple memberships reached 57.608 ms on SQLite
   and 53.502 ms on PostgreSQL. Cold grouped counts on SQLite reached
   250.754 ms with one membership and 290.872 ms with multiple memberships.
4. **Allocator separation.** Add the nil global default allocator, trusted
   `PrefixResolver`, decision binding, allocator locks, and replay use of the
   recorded decision. Start unprefixed IDs at ten lowercase hexadecimal
   digits and grow them with the counter. Reserve IDs and slug spellings in
   one namespace and resolve flat node URIs at the selected revision.
   A type that permits an empty membership set can use the hook immediately
   after migration. Creating an item whose type requires a scope needs a
   writer that validates and commits its membership in the same transaction.
   Until that writer is available, creation refuses before calling the hook
   or consuming an ID. The default plugin's home-based prefixes depend on
   the atomic membership writer and typed overlay selection in slice 5.
5. **Ontology overlays and authorization.** Generalize effective ontology,
   scope registry, authorization facts and target checks to typed nodes and
   relation bindings. Existing team permissions bind to the migrated node IDs.
   In one changeset, create a scopeable node, publish its declared membership
   edge and bind the creation-time prefix decision to the same verified
   scope. Check the membership and grant again at publication and on replay.
   The migrated catalog accepts `_meta.scope` on server discovery, ontology
   reads and supported graph writes as each handler acquires a pinned scope
   reader. For a named create, `membership` supplies `relation` and
   `properties` and `_meta.scope` supplies the target. Within a transaction,
   a create can supply its own typed `membership.target`. Each committed
   membership binds the immutable target ID to its creation decision. Before
   cutover the deployed ledger continues to use its legacy catalog. Slice 9
   requires the complete public method and consumer inventory to switch.
   A YAML `defaultScope` map has exactly `type` and `id`. Discovery only
   returns that default after checking access to the active scope node.
   Scoped creation publishes the node, allocation, slug and validated membership
   in one revision. Deleting either endpoint of an active membership or moving
   its target to an ineligible status requires retiring or reassigning that edge.
   Slice 5 refuses these requests while the edge is active and allows a proven
   zero-edge retirement. Implement atomic reassignment and edge archival in
   slice 6, and rehearse both before the slice 9 cutover.
   Inventory the public and embedded read paths, including CLI and HTTPS
   adapters, historical records of every kind, cycles, briefs, views, events,
   watches and exports. Exercise each projection with current grants and
   again after revocation.
   At the checkpoint compare-and-swap, carry certified coverage across
   receipt-only or audit-only writes when the observed physical generation
   matches and all scope inputs are identical. A change to a member, field
   or edge invalidates the proof, including when it races a receipt write.
6. **Core reads and writes.** Convert ready, list, history, claim, blocked,
   cycles, gates, brief, compact, and workflow joins to generic scope
   selection. Add cursor commitments, scope budgets and claim rechecks.
   Qualify the generation-pinned ordinary-close path and publication fence.
   Keep certificates current across ordinary and provider writes. A stock
   cold start at the resulting head must pass `CompileStoredOntology` with
   the same point authorization checks. Exercise a receipt-only checkpoint
   write followed by a member edit and cold restart without a manual refresh.
   Measure membership-first queries through the public API at 100,000 items
   on SQLite and PostgreSQL. On each engine, measure ordered pages and
   grouped counts for every combination of cold and warm service, direct and
   nested scopes, sparse and dense grants, and one and multiple memberships.
   Every combination must meet both strict p95 limits, below 50 ms for a page
   and below 250 ms for a grouped count.
7. **Views, events, transports, and UI.** Update view and watch dependencies,
   event projections, HTTP/WebSocket/stdio/MCP adapters, CLI selectors, and
   typed scope results. Stage all client changes for activation in slice 9.
   Exercise them together against the rehearsal server. Qualify event list,
   watch and CLI export across the migration revision using the audit
   representation produced by slice 9.
8. **Beads import restriction.** Gate forward import on `beads-import`, verify
   provenance and typed routing on cold recovery, and separate the forward
   provenance verifier from reverse execution before slice 10.
9. **Measured cutover.** Publishing `R` requires certified property and
   closure indexes, the slice 5 atomic membership writer, and a passing
   slice 6 stock cold start after the marker following ordinary and provider
   writes. Run `CompileStoredOntology` at the reopened head and verify
   allowed and denied point reads there. Every cell of the slice 6 public query benchmark must
   pass on both engines before cutover. On the rehearsal copy, record each
   declared property index and required nested-scope closure, its ontology
   generation and its coverage interval. Verify that every interval covers
   the rehearsed migration revision. After rehearsal and Nikhil's go, root
   quiesces writers, verifies coverage at the live migration revision,
   publishes `R` and switches the server contract. In the same maintenance
   window root switches the **plug-ledger skill**,
   **`~/.agents/AGENTS.md`**, **`plug-list.py`**, **plug-console** and
   **BuildBetter agents via their coordinator**, plus any additional callers
   found in the consumer inventory. The Plug console owner is agent
   `1d306c3d`. Its `plug-console.service` at `/home/dev/plug-console` on port
   `7790` must switch `server.hello`, `view.run`, `history.query`,
   `history.get`, `bead.blocked`, `bead.get`, `ontology.get` and `presence.list`
   from `project`/`_meta.project` to the typed scope selector. Its project
   discovery must use the typed project-node list instead of server defaults,
   ontology overlays, Paseo workspace names or per-name `view.run` probes.
   Notify that owner when the typed scope API merges and again before the live
   cutover. `presence.list` takes a `project` parameter today and must move to
   the typed scope selector in the same window. Stage their per-environment typed IDs
   from the sealed plan before the window. Verify one normal scoped call
   through each consumer, including coordinator confirmation for BuildBetter,
   and both removed-form errors before reopening traffic. Compare ready, list,
   claim, view, event and installed-workflow readbacks against the rehearsed
   expectations, including a cold restart and a warm ordinary close.

   Point-authorization completeness: every read surface that emits record IDs,
   endpoints or edge properties honors point read access, with a per-surface
   denial regression; gated before slice 9 publishes R. Slice 5 owns this gate.

   Full event export from origin across R must succeed for an authorized caller
   on CLI and RPC, with correct per-record redaction for a restricted caller.
   Slice 9 owns the publisher representation and slice 7 owns transport
   consumption. Gate this before publishing R.

   Before publishing R, the slice 9 publisher must emit an audit representation
   that the slice 7 transports can replay. On a rehearsal copy, read events
   from their origin and resume from a pre-R cursor across the migration.
   Check that authorized events arrive in order and that revoking an endpoint
   hides its ID and the edge properties. The current rehearsal publisher records
   a wildcard changed path without event descriptors. CLI export from the
   beginning currently stops at that revision.

   Slice 9 must qualify a Plug-native head backup and restore at live size on
   a copy of the live ledger before publishing `R`. At revision 3080 the head
   archive measured 424,113,664 bytes against the 128 MiB RPC limit. Use
   streaming, archive paging, or an offline admin path that can restore this
   volume. An oversized RPC request must return a typed size refusal. Today
   the RPC returns `internal_error` before sending the first page.

   The native head archive must also carry the mutable workflow provider
   checkpoint. The deployed `e8bb81232` archive omits it. Qualify restore
   through a real presence verifier and check that the active item is
   available, the completed item's ID remains reserved, and the restored
   checkpoint has the original generation.

   Before publishing `R`, qualify a Plug-native head-only backup and restore
   from a rehearsed ledger whose cutover revision is greater than 1. Today
   that restore writes every row at revision 1 in a fresh incarnation. It
   refuses a later migration marker before opening a write transaction.
   Slice 9 must preserve the decoder boundary in the new incarnation and
   verify reads and writes after reopen. The marked native dump includes
   permanent ID and slug reservations, retirement revisions and prefix
   counters. A full dump also checks creation decisions against changesets
   and retained receipts. Qualify restoring the spelling registry and its
   authenticated migration history together. The current head-only restore
   refuses that image before publication, and the public full-history
   restore requires driver support for replaying versions and changesets.
   Check continued allocation and historical slug resolution after recovery.
   Include an active workflow item and a completed item whose receipt has
   expired. Verify that both IDs remain reserved and cannot be reissued,
   that the active item resolves only for its owner, and that the completed
   item has neither a live body nor an ordinary node. Verify the workflow
   checkpoint generation and its allocation changesets after reopen.
10. **Reverse retirement cleanup.** Remove dead reverse code and
    `rollback_window` configuration only after the exact-head dependency and
    caller census shows no supported path remains.

Slices 1–8 can land behind the durable format boundary. Each landed main
serves today's API on an unmigrated store. Slice 3 builds and rehearses the
planner. Slice 9 publishes `R` on the live store. On restart, a server checks
the store marker before selecting its public contract.

## Acceptance evidence

The design is complete when the implementation has, at minimum, the following
receipts.

- Strict ontology and OpenRPC fixtures cover scope types, all membership rule
  combinations, typed edge properties, fixed node-core fields, date/timestamp/
  node_ref values, typed selectors, declared property indexes, and non-project
  scopes.
- Exercise the same create, move, read, claim, view, event and overlay cases
  under a second ontology with source `ticket`, target `workspace`, kind
  `affiliation`, relation `assignment` and enum predicate `role == primary`.
  Allow several memberships and require one matching target. Run with and
  without the optional index, compare results, and reject a missing or
  duplicate match. Test a non-membership edge of the same kind.
- Exercise the old API on `R-1` and typed selection on `R` and after restart.
  Verify legacy-only and mixed-syntax requests fail with the surface-specific
  replacement before any write, including when a default is available.
- Storage tests cover direct and nested edge reads, edge property updates and
  history, archived edges, final-image cardinality, generic source/target
  indexes, declared property indexes, closure revision, historical predicates,
  and claim lock/recheck.
- Prefix and allocator tests prove the nil global default uses lowercase
  hexadecimal monotonic IDs at minimum width ten, grows width at the boundary,
  advances on ID/slug/tombstone collision, and preserves existing IDs. They
  also prove the plugin's `prj-` project prefix and abbreviation-derived ticket
  prefixes run before minting, bind the decision into the changeset, and are
  replayed without invoking a changed hook.
- Slug and URI tests cover the 64-byte grammar, canonicalization, global
  ID/slug uniqueness, deterministic collision suffixes, mutable slug tombstones,
  historical versus current retired-slug behavior, flat DNS and empty-authority
  forms, percent decoding, optional `rev`, exact-ID-then-slug resolution and
  canonical ID links. Cursors and grants remain ID-bound in every case.
- The default issue-like declarations bind `fields.priority` into ready/claim
  order and `fields.template` into the field guard. Tests prove another type
  can omit both, uses the generic `createdAt`/`id` fallback, and receives no
  priority or template behavior from core code.
- Migration tests replay from before `R`, exactly at `R`, and after `R`, with
  byte-identical legacy history and equivalent current projections.
- The benchmark receipt contains the full matrix and literal pass or fail
  results for the `<50 ms` page and `<250 ms` grouped-count targets.
- The installed-checkpoint gate above covers origin verification, typed
  routing, ordered guards, publication fences and measured end-to-end close
  latency. Retain exact RPC timings and zero warm-hit payload/decode counts.
- The Beads importer rejects a non-`beads-import` destination and the retired
  reverse surfaces have no supported call path.
- The live rehearsal receipt contains exact source and output hashes, measured
  timings, index coverage, readback comparisons, and the coordinator's go or
  hold decision.

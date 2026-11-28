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
| RPC and CLI | Today's public API, including `_meta.project` and `--project` | `_meta.scope: {"type":…, "id":…}` and `--scope <type>/<id>` |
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
`gate_kinds`. The following top-level members are added. Unknown members remain
strictly rejected by the ontology decoder.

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
    "default_prefix": "pl",
    "prefix_resolver": "global-default"
  }
}
```

`pl` is an illustrative configured value. The deployment chooses one global
default prefix before the migration plan is sealed.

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
`id`, `type`, required canonical `name`, workflow-driven `status`, and system
bookkeeping `createdAt`, `updatedAt`, `createdBy`, and image `revision`.
`id` is immutable and comes from the global allocator or the trusted creation
hook. `type` selects the ontology type. `status` accepts the values and named
transitions of that type's workflow. Bookkeeping is read-only and is stamped by
the store. It is not a user-defined field and does not participate in typed
field defaults.

`title` is a compatibility alias for `name`. Beads-imported types may retain a
read projection of `title`, but a create or update that supplies both `name`
and `title` must resolve to the same value. New writes store `name` as the one
authority. A migration may add the alias to old projections without changing
historical bytes.

The core portion of a node image is shaped like this. `fields` contains only
the compiled per-type fields.

```json
{
  "id": "pl-project-01",
  "type": "project",
  "name": "Payments",
  "status": "active",
  "createdAt": "2026-11-28T00:00:00Z",
  "updatedAt": "2026-11-28T00:00:00Z",
  "createdBy": {"id": "agent-01"},
  "revision": 812,
  "fields": {}
}
```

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

Priority and `template` remain an open compatibility decision. The type
compiler keeps a `core_options` or `reserved_fields` seam so either outcome
can be selected by a later decision without changing the wire shape.

- If they remain core, every node keeps the existing P0-P4 and template
  behavior, indexes, ready guards, and defaults. An ontology cannot remove or
  redefine them.
- If they become type fields, the default ontology declares equivalent fields
  and defaults on the applicable types. Existing values are migrated into
  those fields, missing values receive explicit compatibility defaults, and
  ready/order/template indexes and guards become type-aware. The selected mode
  is included in the ontology digest and migration plan.

Until Nikhil decides, the implementation uses the current D25 representation
and behavior for each field. The migration planner records each field's
chosen placement before applying a change to it.

## Generic scope edge

The graph edge image gains the typed scope form below. Existing edge transport
continues to carry ordinary dependency and parent edges.

```json
{
  "source": {"id": "pl-item-01", "branch": 0},
  "target": {"id": "pl-project-01", "branch": 0},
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
      "scope": {"type": "project", "id": "pl-project-01"}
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

## Creation-time prefix hook

The default allocator has one global prefix. Prefix state is still keyed by
prefix for collision checks and continuation, but it is no longer selected from
a home project. Existing IDs, child suffixes, allocator journals, source IDs,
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

`ResolvePrefix` runs after the request and ontology have produced a typed create
proposal, and before top-level ID minting, collision checks, and allocator
locking. It sees the item type, proposed fields, canonical scope set, principal,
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

## Cursor and scope commitments

Every opaque list, view, history, event, and watch cursor carries a signed
scope commitment. The decoded commitment contains the following values.

```json
{
  "scope": {"type": "project", "id": "pl-project-01"},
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
5. Certify endpoint indexes, declared indexes and any declared closure.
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

This dual decoder keeps byte-identical historical replay. A requirement to
remove the field from every retained historical byte would instead require a
new incarnation and a rebuilt revision stream. That is a separate offline
history rewrite and is outside this live cutover.

The live migration must be rehearsed on a copied store. The rehearsal records
scan, node/edge creation, index build, commit, reopen, replay, and readback
wall times, along with exact source and output hashes. The 740 MB size and
reported revision count are not a downtime estimate. The coordinator owns the
rehearsal. Nikhil’s go through the coordinator is required for a live switch.

## Default-specific shortcut audit

| Previous assumption | Revised contract |
| --- | --- |
| Both project and scope selectors resolve at once | The live legacy contract serves through `R-1`. At `R`, removed syntax produces a typed replacement error. |
| A display name identifies a grant, default, overlay or cursor | Current paths resolve typed node IDs. The migration map is confined to legacy history and consumer configuration. |
| One edge kind or property name implies membership or a home | The relation, property predicate, cardinality and overlay rule are all compiled declarations. |
| Storage needs a dedicated home lookup | All relations use endpoint indexes. Declared property and field indexes use the same optional index mechanism. |
| Migration, import and authorization can fill in default names | The sealed migration/import plan and authorization bindings supply typed relations and targets. |

The `title` spelling on Beads-imported node types remains a display-field
compatibility rule. Priority and `template` placement are still open.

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
   spelling, and declared generic property indexes. Keep the
   priority/template choice behind the compatibility seam. Start this slice
   in parallel with slice 2.
2. **Additive graph and storage model.** Implement declared edge kinds and
   properties, generic endpoint indexes, opt-in field/property indexes and
   final-image validation. Exercise direct reads on disposable migrated stores.
3. **Migration planner and replay.** Add the source scan, project-node and
   edge plan, migration changeset, dual decoder, idempotency digest, and shadow
   rehearsal harness.
4. **Allocator separation.** Add the global default prefix, trusted
   `PrefixResolver`, decision binding, allocator locks, and replay use of the
   recorded decision.
5. **Ontology overlays and authorization.** Generalize effective ontology,
   scope registry, authorization facts and target checks to typed nodes and
   relation bindings. Existing team permissions bind to the migrated node IDs.
6. **Core reads and writes.** Convert ready, list, history, claim, blocked,
   cycles, gates, brief, compact, and workflow joins to generic scope
   selection. Add cursor commitments, scope budgets, and claim rechecks.
7. **Views, events, transports, and UI.** Update view and watch dependencies,
   event projections, HTTP/WebSocket/stdio/MCP adapters, CLI selectors, and
   typed scope results. Stage all client changes for activation in slice 9.
   Exercise them together against the rehearsal server.
8. **Beads import restriction.** Gate forward import on `beads-import`, verify
   scope-node and edge provenance, and remove reverse execution paths from the
   supported surface.
9. **Measured cutover.** After rehearsal and Nikhil's go, root quiesces
   writers, publishes `R` and switches the server contract. In that same
   maintenance window root switches the **plug-ledger skill**,
   **`~/.agents/AGENTS.md`**, **`plug-list.py`**, **plug-console** and
   **BuildBetter agents via their coordinator**, plus any additional callers
   found in the consumer inventory. Stage their per-environment typed IDs
   from the sealed plan before the window. Verify one normal scoped call
   through each consumer, including coordinator confirmation for BuildBetter,
   and both removed-form errors before reopening traffic. Compare ready, list,
   claim, view and event readbacks against the rehearsed expectations.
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
- Prefix tests prove the hook runs before minting, its decision is bound into
  the changeset, replay does not invoke a changed hook, and existing IDs are
  unchanged.
- The priority/template decision is recorded as either fixed core or typed
  fields, with the selected ontology digest and migration behavior. Neither
  mode may silently reinterpret an existing value.
- Migration tests replay from before `R`, exactly at `R`, and after `R`, with
  byte-identical legacy history and equivalent current projections.
- The benchmark receipt contains the full matrix and literal pass or fail
  results for the `<50 ms` page and `<250 ms` grouped-count targets.
- The Beads importer rejects a non-`beads-import` destination and the retired
  reverse surfaces have no supported call path.
- The live rehearsal receipt contains exact source and output hashes, measured
  timings, index coverage, readback comparisons, and the coordinator's go or
  hold decision.

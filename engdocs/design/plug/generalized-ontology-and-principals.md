# Generalized ontology, principals as nodes and unified gates

## Scope and completion contract

This is the implementation proposal against `b399c38266d1a44269cfe91c931d70084df59c9c`.
The [source census](generalized-ontology-census.md) identifies the current
behavior, including discrepancies between public methods. The existing
[projects-as-nodes contract](projects-as-nodes.md) governs node identity,
scope selectors, provider ownership and its historical cutover. A3–A6 in
[the Plug design](design.md) supply the write ordering, authority and storage
contracts. This proposal extends the finite A5 vocabulary and makes its
one-hop policy available as a compatibility configuration.

Done means an installation can operate a document, a principal, a scope and a
hybrid approval workflow without issue semantics, and an existing Beads store
can retain its observed behavior through migration, restart and authorized
replay. Proof requires paired public-RPC receipts, guarded transaction races,
verified recovery on both SQL engines, workload measurements and the integrated
Bazel suite on the branch head. A source-level preset comparison covers only
the behavior it exercises.

The kernel owns canonical node identity, a type, required name, nullable slug,
workflow state key, version, system times and immutable creation attribution.
It owns typed refs, record namespaces, integrity, atomicity, authorization
enforcement, authentication provenance, disclosure and receipt semantics.
A workflow can have a single state and zero actions. A system timestamp on a
new record does not oblige a queue to use it. Old images keep their real
presence/absence. Comments, attachments, label inheritance, lifecycle stamps,
claim leases and graph views are optional features with versioned codecs.

The [publication and authorization protocol](spec/generalized-ontology-protocol.md)
defines write, replay and disclosure semantics. The [authority contract](spec/generalized-ontology-authority.md) specifies protected routes, assignment ceilings, bounded revocation, presence and decision continuity. The [decision record and installation profiles](spec/generalized-ontology-decisions.md) tie the December 2 directive to earlier decisions and define separate format (G) and identity (I) activations.

## Document selection and compilation

An existing ledger stays on its installed edition until an explicit protected
cutover. A new store selects a versioned preset or supplies a complete document
at initialization. The explicit server-backed Beads initializer requests the Beads preset. Existing unmarked local commands keep the predecessor creation and open behavior. A general initializer requires its document or preset name. Opening a
store, requesting a Beads method, installing a plugin or encountering a
familiar type name cannot change the selection.

The protected source envelope gains `format: "plug.ontology/2"` and an
authenticated publication reference described below. In edition 2 retain
`allocator`, `statuses`, `types`, `workflows`, `edge_kinds`,
`scope_types` and `scope_relations`. Add `guards`, `queues`,
`principal_types`, `principal_relations`, `attestation_policies` and
`validating_pre`. `gate_kinds` on import translates to policy bindings on
node types/instances. Ordinary field ownership remains distinct from a
security-sensitive effect. Definitions replace whole keys in an overlay.
Removed keys archive and never regain a different meaning.

The [edition-2 schema reference](spec/edition-2-schema.md) specifies field names, closed definition shapes, typed bindings, compiler errors, and canonical translation of the stock declarations. The [minimal document](spec/minimal-document.json) runs without tracker fields, slots, leases, or queue eligibility.

Compile the base and **every effective overlay**, including empty scopes.
Produce immutable typed tables, a canonical definition digest and the set of
required capabilities, source populations, indexes, read facts and invalidation
writers for each operation. Compile cross-overlay edge contracts against the
source's selected effective overlay and the actual target's effective overlay.
For predicates on a target state, compile against a declared set in its own
workflow. Ambiguous target dispatch, incomplete coverage of a possible endpoint
type, mutually inconsistent definitions or an absent required capability refuse
publication. Whole-document equality uses lossless typed numbers, distinct
null/absence and sorted map keys. Preserve ordering for rules whose order is
observable. Duplicate JSON keys, unknown options, mismatched types, dangling
references and unbounded recursion are typed plan errors with paths. Validate
active and retained archived definitions where historic records need them.

The installation-wide protected base owns the principal classification,
relations, credential bindings, grant predicate schema, attestation policy
authority and privileges. An overlay may select a pre-authorized policy and restrict positive success leaves if the compiler proves success-set containment. Veto/failure eligibility, precedence and duty/exclusion inputs are protected base definitions. They cannot weaken these definitions. Use structural
subset checks for finite type/status/ref sets and conjunction with an existing
predicate. Refuse a proposed relaxation or an unprovable inclusion. Changing a
workflow/field/edge referenced by a protected definition is itself an
identity-policy change, including under replacement of a whole overlay.

## State machines and transitions

A status has an immutable key, a display name and archival state. Edition 2
requires neither category nor outcome. A workflow lists its statuses, explicit
initial status, named state sets, actions and optional target guards. State
sets are finite lists of keys. Each action names allowed source states, one
destination or a finite permitted destination set with a default, guard IDs,
and a typed effect list. A missing source selector means any different active
state. Identical source/destination is rejected except for a declared
settlement handler with its own guarded no-op/receipt behavior. An archived
state can remain in history and in a satisfaction set. It cannot be newly
entered. State-changing edits from a retained archived state require an
explicit enabled exit or a migration directive. For a translated wildcard legacy rule enumerate retained archived source keys as eligible exits wherever the predecessor evaluator admits them. Target-entry guards that the legacy hierarchy validator rechecks are also maintained state invariants. Changes to children, parentage and blocker observations revalidate those target states on affected parents, including nonterminal ones. Do not rerun unrelated entry effects or stamp dates on the parent.

`node.transition {ref, action, targetStatus?, expect?, _meta}` and the tagged
`transition` operation in `tx.apply` carry explicit intent. A host-stamped
intent binds the principal, method, action, target, old/new state, scope and
policy digest. A target selector must be in the action's destination set.
A noninitial create follows an explicitly declared creation action from the
initial state. A generic patch, including a same-value touch, cannot supply any
of these intents. A type change uses a separate authorized migration/retype
path and checks source and destination policy.

For a chosen action require source membership, its guards, **all** matching
target guards, existing resource/transition permissions and the protected
effect admission. A missing matching allowed transition refuses. Conjoin
overlapping original Beads rules when translating them. Distinct actions to
the same destination do not weaken destination invariants. A protected lease,
gate result, identity or permission-bearing field has a single writer class
enforced on every route, including ordinary create, generic action, ordered
batch, callback, bulk, import, repair and restore. Re-entering a terminal
gate by an alternate action cannot fabricate a decision.

Effects are a closed catalog. Initial entries are stamp/clear a server-owned
instant, set/retain/clear the first settlement reason, append an attributed
comment, acquire/renew/release a work lease and emit a typed event. Each declares
its write paths, execution point and authority class. Duplicate/conflicting
writers refuse compilation. The host supplies the clock, identity, lease epoch
and attributed provenance. Evaluate pure guards on the final post-mutator
proposal, then apply effects under the same transaction and revalidate dependent
invariants. Effects never call a plugin under a write lock. Leasing retains
the existing quiet heartbeat/TTL, holder, expiry and recovery contracts.
A protected storage writer lease is independent of the optional work lease.

Legacy aliases lower to the same action under the **original method** for
authorization, idempotency, ordering, response shape and event labels. Claim
and claimNext need their distinct caller/queue checks. Release verifies holder
and lowers through its reopen action. Repeated close and same-holder claim use
their original guarded settlement paths. Generic invocation requires its own
permit and any sensitive authority needed by the effects. Unsupported aliases
on another type return a typed capability error before mutation. Named provider
writes use their admitted route and checkpoint fences. Activation requires a
certified provider adapter for each selected action.

### Executable default transition example

This stock issue fragment declares the expected compatibility decisions.
`work_item` checks the effective legacy template predicate or the marked
field comparison with its declared default. `clear_direct` checks direct
blockers and the subject's manual blocked field. `clear_claim` also checks
ready ancestors. `children_done` checks direct durable children against their
effective terminal sets. `children_done_close` also checks the observed
provider children. `allowed` requires a positive transition observation
when the authorizer is installed. The no-authorizer lane leaves this guard
inert. Protected actions keep their independent authorization.

<!-- stock-transition-oracle -->
```json
{
  "statuses": ["todo", "in_progress", "done", "failed", "canceled", "backlog"],
  "initial": "todo",
  "actions": {
    "claim":  [{"from": ["todo"], "to": "in_progress", "guards": ["work_item", "clear_claim", "allowed"]}],
    "close":  [{"to": "done", "guards": ["work_item", "children_done_close", "clear_direct", "allowed"]}],
    "reopen": [{"to": "todo", "guards": ["allowed"]}],
    "fail":   [{"to": "failed", "guards": ["children_done", "allowed"]}],
    "cancel": [{"to": "canceled", "guards": ["allowed"]}],
    "defer":  [{"to": "backlog", "guards": ["allowed"]}]
  },
  "create": {
    "todo": [],
    "in_progress": ["work_item", "clear_direct", "allowed"],
    "backlog": ["allowed"]
  }
}
```

Creation into the initial state uses ordinary create admission. An explicit
noninitial target uses all matching initial-to-target rules, with create-specific
facts and no claim lease, start timestamp, or lifecycle close timestamp.
The compatibility inventory binds the named and ordered methods, exact target
selectors, archived source exits, unchanged-parent checks, and repeat and release
effects. It also identifies the owner plane for each query and provider adapter.

A fresh claim stamps a start. Reopen retains the last start. First close
records its settlement, and same-target close retains the first reason and
instant while it can append a comment. Fail/cancel stamp their own
settlement. Reopen/release/defer clear first-close fields.

## Fields, guards and validating subscribers

Use the existing field checker for string, integer, exact number, boolean,
enum and ordered string arrays. Extend it with typed node refs with allowed
target types, UTC instants, durations encoded as signed integer nanoseconds,
bounded lists and closed objects. Retain projects-as-nodes `date`, `timestamp`, `node_ref`, `many` and the bounded RE2-compatible `pattern` constraint on strings. An opaque bounded JSON value is available
only for data storage and exact equality. Validate max Unicode scalars, min/max
inclusive numbers, list length, canonical encoded byte bound, uniqueness when
declared, required/nullable, default-on-absence, explicit null normalization
and create-only/immutable/server-generated ownership. Check request touches
before folding operations so setting a create-only member and setting it back
cannot evade validation. A missing value never silently acquires the meaning
of false. Refs used for authority must be protected edges or protected typed
projections, with existence, visibility and deletion rules. Ordinary strings,
labels and JSON cannot identify a subject for authorization.

In the Beads preset declare await type, ID, timeout and waiters on every
previously accepting type. Retain 32/255 scalar limits, nonnegative int64
duration, create-only type/timeout, ordered whole-value waiters and 65,535
encoded bytes. Declare blocked, labels, priority, template and tracker fields
on their participating types. Keep the named gate/list compatibility projection
including template filtering before limit and await-type filtering after it.
At G without I, the five legacy gate fields keep their predecessor creation, projection and settlement semantics on admitted ordinary routes. At I the fields project protected decisions or supply policy-selected creation inputs. Only the protected gate writer can record counted evidence or resolve a protected obligation. Source fields and extensions retain their exact
historical bytes and ownership during native import.

Legacy `evidence_required(kind)` maps to ordinary attachment presence for that kind when its URI or content ref is nonempty, matching `core/service/ontology.go`. A compatibility attachment confers no authority. A signed-evidence policy uses the protected `evidence` primitive.

The predicate grammar is finite and side-effect free. Every leaf defines its
schema, complete tracked observations, changes that invalidate the result,
migration evaluation and SQL capability. `all_of`, `any_of` and `not` use
three-valued logic. Evaluation errors propagate, even when an optimization
would otherwise discard a corrupt certificate. Unknown never authorizes an
action. An optional default for missing ordinary data must be explicitly typed.
Only a proved empty enumeration makes `all` or `none` vacuously true.

| Primitive | Inputs and result |
|---|---|
| `field_present`, `field_equals`, `field_in`, `field_compare`, `status_in` | Typed path, literal/set or comparable path on the bound subject, edge or target. Define missing, null, empty string and missing-with-default separately. Beads required-field uses present, nonnull and nonempty-string. |
| `edge_quantified` | Declared relation, direction, optional property filter, endpoint type and predicate, `all/any/none/at_least(k)` and bounded traversal. Evaluate with typed endpoint discriminator and certified hit/miss buckets. The compiler enumerates possible subject/endpoint types. |
| `satisfied` | A named satisfaction formula on an edge contract. Composes target state, edge properties and bounded child quantification. No arbitrary calls back into readiness. Reject recursive definition cycles. |
| `evidence` | Attributed typed attachments or protected attestations of named kinds, counted once per stable identity. Bind source and version. Opaque URLs and caller-supplied approval arrays carry no authority. |
| `quorum_met` | Bound policy, target, decision epoch and protected attestation set under the rules below. A public count field cannot discharge it. Reject cycles of dependent gate policies. |
| `permission` | Trusted action/resource/scope/from/to under the current chain. Migration requires an explicit installed-authority observation and a bound candidate simulation. Never turn missing authority observations into a pass. |

A validating-pre binding selects manifest plugin/instance/version, validator,
eligible node types, operations, and an optional **typed** scope relation and
target set. It can narrow the host manifest's reads. It has no write authority.
Match against effective context on the final proposal. For retype/move/delete,
run required validators from the old and new applicable routes, deduplicate by
binding and scoped input, and include all changed batch members. Missing
required plugin, version or manifest refuses. Optional fail-open is limited
to advisory checks and returns its warning. Authority, structure and graph
integrity are always enforced in core. Use the same matching function and
manifest digest in dry-run, live prepare and simulations of ordinary writes. Protected identity, grant, policy publication and offline recovery routes run only host-owned checks. An operator-configured ordinary validator cannot intercept maintenance. Budget at most 16 routed validators, 250 ms each and two seconds total per pre phase. A required timeout refuses the attempt. An advisory timeout is a recorded diagnostic in both live prepare and simulation. Apply rechecks
the digest and read set. Recovery verifies the sealed manifest and decisions.
Validators observe a masked proposal and tracked read-only snapshot outside
the transaction. Fence all observations and the manifest, retry a fresh
attempt on conflict. Prior observations cannot certify a changed proposal.

## Structural and scheduling relations

Extend the existing `edge_kinds` entry in place. Property definitions and
indexes retain their encoding. Optional structural fields are `source_types`,
`target_types`, `target_arms` (local, external, admitted provider),
`hierarchy` (single_parent or dag), `acyclic` (boolean or named union of
relation kinds), `pair_unique` (none, kind or named group), `on_delete`
(restrict, detach), a named satisfaction predicate and a propagation binding.
A declared hierarchy is directed child → parent and acyclic. A DAG permits
several parents. Direction and endpoint identity participate in uniqueness.
Default for newly declared structural relations is restrict. Ordinary
unconstrained descriptive edges may opt into detach. No recursive delete
effect. Detach requires edit rights on every affected source and permission
on protected relations, bounds the whole mutation, publishes history and
invalidates the old and new buckets. Principals, grants, credentials, counted
identities and historical evidence prohibit physical deletion.

Compile group-wide endpoint, pair, mixed-cycle and cross-relation constraints.
A hierarchy can have a named disjoint-ancestry constraint prohibiting an edge
between ancestor and descendant in either direction. Evaluate final post-image
over all participating kinds after ordered operations. Changing a parent
rechecks existing blocking edges, even if that edge itself did not change.
Two concurrent edges can jointly close a cycle. Ordered row locks on their
individual sources alone are insufficient. Use the topology generation fence
below for absence, group enumeration and reachability. Scope and principal
bindings attach to explicit edge definitions. A single protected relation
used by more than one binding must satisfy their intersection. Intersect permitted tagged endpoint/type sets, take the smallest maximum cardinality/depth and apply the union of mandatory uniqueness, acyclicity and old/new scope checks. Reject an empty set, contradictory direction/identity/owner or delete policy, or a cardinality minimum above that maximum. A semantic scope or principal binding cannot silently loosen its underlying edge contract. Keep distinct bindings in the typed index key, including the predecessor `relation` discriminator.

One logical graph reader normalizes ordinary embedded links, canonical Parent,
standalone edges and admitted provider endpoints with versioned provenance.
The parent and a matching retained link represent one logical parent.
Conflicting parents refuse. External arms never bind a local ID. Protected
principal/grant relations accept only local durable branch-zero nodes.
Provider-only items retain their own body and generation. A failure to read
either plane makes completeness unknown. Materialize incoming and outgoing
indexes for all semantically active kinds, plus each declared property/group
bucket. Include owner/plane in the physical key and use globally canonical
typed refs at the logical boundary. Preserve raw import bytes for replay.

The compatibility policy is parameterized by **consumer**. One implementation
can evaluate these declared differences without changing observed answers:

* Plain block is satisfied by a target in the terminal set for its own
  workflow. Conditional block needs the target's original completed/failure
  set. Terminal success does not discharge it. Provider-native closed lacks a
  failure outcome. Preserve the existing condition-unmet event, its before/after
  source revisions and endpoint disclosure.
* Waits-for uses the child quantifiers and terminal-spawner rules in the
  census. Metadata-absent and an explicit empty predicate keep distinct modes.
  The Blocked report has a separate reason projection, subject eligibility and
  propagation policy. Truth, public reason identity, hidden count and ordering
  are separate outputs.
* Preset cycle groups, ancestry exclusions, diagnostic tracks traversal and
  pair groups reproduce their distinct edge sets. Ready optionally propagates
  along its hierarchy. An unresolved external parent, ancestor manual flag,
  terminal ancestor and an imported deferred parent with a direct-child timer
  have explicit cases. The import adapter supplies protected provenance and
  normalized source times. The direct claim guard, close guard and Blocked
  display each select their own predicate. Refer to the census tables for the
  complete legacy truth table. New documents get none of these behaviors until
  they name the relations and bind the policies.

## Queue membership and ordering

A queue binds candidate types and scope, row/status predicates, an optional
edge/ancestor predicate, claim availability, public selection defaults, and
separate list/count/claim consumer policies. The supplied query filters can
narrow membership within those policies. Counts and disclosure use complete
authorization before paging. An empty declared set yields zero. A missing
queue makes the operation unavailable. Dynamic fact requirements and ranked
output are separate compiler products. Gates, principals and documents with
no queue policy incur no ready-row creation-time requirement.

Retain type-over-workflow `ready_order`. For new queues resolve explicit
consumer → type → workflow → queue ordering. Append the canonical ID once
for a total order, with plane tie-breaking only for existing mixed consumers.
Implicit `createdAt` is an explicit compatibility declaration. Supported keys
are canonical core name and ID, existing typed scalar paths, exact numeric literals and one finite
`age_case`. It compares a named authoritative instant against a positive
constant duration at one evaluation clock, selects one of two literal/scalar
key tuples of compatible types, and yields the next validity boundary.
Durations, missing-input behavior, scalar order, nulls-last and stable
collation are compiled. Reject mixed incompatible orders in a shared queue
unless the established typed cross-domain ordering is selected.

| Beads source edition | Compiled order and membership |
|---|---|
| Unmarked historical | `age_case(createdAt >= asOf-48h, [0, fields.priority default 2], [1,999])`, then createdAt/ID ascending. Max validated rank lag 60s inclusive. Strict missing real creation instant on an otherwise eligible visible row. ClaimNext spreads within the historical equal-key group. |
| Marked explicit | Exact existing type/workflow scalar order and fallback createdAt/ID. Preserve the old requirement for creation, typed comparison and SQL key encoding. No implicit 48h bucket or equal-position rotation. |
| Both ordinary Beads editions | Seven default type exclusions on public Ready, alias precedence from the census, explicit type opt-in and separate ClaimNext semantics. Preserve provider-specific ownership, deadline comparisons, typed scope, count and cursor behavior. |
| New minimal document queue | Example `status_in(published)`, order `name asc, id asc`, missing-field refusal only for fields it actually uses. No template, priority, claims or clock implied. |

Extend `DerivedSortKey` with versioned keys including queue, consumer,
definition digest and member ref. Value binds source revision, ordered binary
tuple, evaluated time and next boundary. A ranked cache never authorizes
membership. Recompute from authoritative data at the pinned clock when stale,
missing or across the required boundary. For the legacy allowed-lag mode,
validate the cached classification at rankedAt and preserve its precise
one-minute behavior. Generalized queues default to exact boundary validity.
Publish rank, membership changes, presence/absence buckets and through markers
in the same transaction. A clock crossing or heartbeat can change eligibility
without a graph revision. The query plan binds the clock/deadline or uses a
fresh probe. A partial index cannot prove an empty queue.

Keep the existing cursor modes for migrated methods. New keyset cursors sign
method, query and queue digest, typed scope commitment, subject and caveat
digest, caller-specific direct fact lifetimes, applicable domain certificate and cut epochs, order terms/last ref, incarnation and any
temporal validity horizon. Scope or policy/authorization changes invalidate
the continuation before hydration. On checkpoints include the provider
generation/valid-until. Queue counts apply to the full admitted selection before paging. Named views enforce #20's authorized-input and group limits. A capped/partial scan cannot establish a terminal or zero result. ClaimNext null is a write:
Postgres takes Head then a fresh READ COMMITTED predicate observation. SQLite
uses the IMMEDIATE writer admission. A candidate after Head releases the
attempt and restarts. Seal the provider expectation even for zero candidates.
A durable null receipt at H+1 replays as the same currently authorized result.

## Principal nodes and authenticated callers

A principal's stable identity is (store lineage, installation, durable ref). The durable ref carries the canonical branch-zero local node ID. A live authorization or read handle binds that identity to the currently admitted incarnation, binding and credential generations. A lease takeover preserving the authenticated head/lineage advances fencing and requires fresh context validation. An older restored head requires target-authorized reconciliation before any new live handle is issued. The verified binding records the
declared node type as a checked discriminator. Use injective length-framed
keys for namespace, ref and relation. A display name, issuer subject without
issuer, a scope selector alone or a serialized actor label is insufficient.
Archiving leaves the ID permanently reserved. A principal can also be a scope.
A team may have an active scope and an inactive principal facet if the
declared predicates differ. Evaluate the relevant facet independently.

In this example the field `employment` is protected by the principal's
mutation class. `team` already has an ordinary node type and workflow and can
also be declared in `scope_types`. A `human` may be eligible for a quorum
only after the credential/presence checks for that policy pass.

```yaml
principal_types:
  human:       {authenticatable: true,  active: {status_in: [active]}}
  agent:       {authenticatable: true,  active: {status_in: [enabled]}}
  ci_verifier: {authenticatable: true,  active: {status_in: [enabled]}}
  team:        {authenticatable: false, active: {status_in: [operating]}}
principal_relations:
  membership:
    kind: member_of
    source_types: [human, agent, ci_verifier, team]
    target_types: [team]
    closure: {acyclic: true, max_depth: 8, max_reachable_per_start: 5000}
  sponsorship:
    kind: sponsored_by
    source_types: [agent, ci_verifier]
    target_types: [agent, human]
    cardinality: {max: 1}
    closure: {acyclic: true, max_depth: 8, max_reachable_per_start: 5000}
```

The example uses the same edge schemas, indexes and graph integrity controls
as other relations. Membership expands only across declared active nodes and
edges, directed from member to group. Identity of a group grants neither login
nor an implicit permission. Sponsorship proves attribution/eligibility only
where a policy explicitly uses it. It never supplies the sponsor's session.
Acyclicity applies also to inactive **unarchived** edges and nodes, preventing
reactivation of a hidden cycle. The active closure includes only live paths.
Declaration depth is bounded by 64. The limit on distinct reachable principal targets per start is 5,000; the separate bound on impacted logical pairs per ordinary transaction is also 5,000. Traversal work has a declared fixed
budget no greater than 1,000,000 edge visits. Overflow is a typed refusal,
including overflow while proving equivalence or counting affected pairs.
Per-start cardinality, union groups and transitive fanout are independently
bounded. Legacy membership uses exactly one hop and the old role/installation
binding. A nested membership feature needs an explicit new protected policy.

### Authentication and caveat intersection

1. The configured authn provider verifies credential signature/digest, trusted
   issuer, audience, expiry, token type and applicable session binding. Its
   private host result names a verified Ref or an issuer-scoped stable subject
   resolved through the protected one-to-one external-identity binding. The
   host checks the provider is authorized for that issuer and principal type.
   Subject strings from fields, mutable email/name, source archives, header
   labels and graph edges alone cannot authenticate. Store fingerprints and
   verification receipts, never bearer secrets, private keys or raw tokens.
2. Capture immutable caller input: namespace/incarnation, issuer and binding
   revision, principal ref, verified credential/session ID and generations,
   expiry, canonical token caveats including sponsor caveats, any explicitly
   authenticated delegation path, and the verification receipt. Reject
   unrecognized critical caveats, malformed or conflicting bindings, disabled
   providers, multiple principal targets and an inactive/archived or
   non-authenticatable target. Persistent external ID bindings cannot be
   reassigned by editing a node. Deliberate rebind requires revoking the old
   binding and its existing sessions before acknowledging a new generation.
3. At read time bind that caller to a fresh pinned Slice. At write time
   recheck all binding, credential, session, graph and policy generations in
   the commit guard, plus half-open wall-clock expiry at publication. Effective
   permission is the intersection of the token's verified maximum authority,
   every applicable signed delegation caveat, principal activity and eligible
   live grants under the installed policy. An absent caveat dimension means
   the issuer's configured maximum, an explicit empty set denies that
   dimension. If token provenance limits the sponsor/path, graph traversal may
   only confirm or narrow it. Changing sponsorship cannot silently substitute
   a different user for an already issued delegated token. For unbound
   credentials, live membership may supply grants *within* the issuer's
   ceiling. Never re-stamp a stale session with a fresh generation on replay.
4. Presence is an additional private host capability from an interactive
   verification ceremony. The challenge binds store/incarnation, issuer,
   principal, session and credential generation, exact method, canonical
   sensitive request/policy/target digest, idempotency key and one nonce.
   Lifetime ≤5 minutes and capped by credential/session expiry. Compare-and-
   consume in the same committing transaction. A retry of the same committed
   receipt reauthorizes before returning its projected result, without a
   second consumption. A changed target, actor, key or payload needs a fresh
   proof. Dry run never consumes a real proof. Neither a user-typed API key, a
   sponsor, a plugin, an application field nor collaboration presence can
   produce it. The verifier decides whether a human performed the ceremony.
   A type called human is insufficient evidence.
5. Commit a durable local denial before publishing the independent recovery floor. Return `stop_effective_floor_pending` while independent confirmation is outstanding. Full acknowledgement requires both records. Watch, cursor, current read, receipt replay and delivery validate the relevant live facts under the single serving owner's release fence. Direct credential and session stops fence the addressed key. Preserve original private stored
   attribution and project it under current disclosure. A provider outage
   or missing coverage fails privileged operations closed.

### Bootstrap, administration and grants

* The reserved system identity is host-internal and operation-specific. Its
  capability names exactly which installation initialization, repair or
  recovery it can perform. There is no general `system` credential, no
  user-writable system node and no substitution of system for the executing
  actor on ordinary writes.
* Anonymous mode remains loopback-only and canonicalizes all labels to one
  anonymous actor. Existing pre-cutover ordinary ledgers keep their no-auth
  posture. In a generalized no-auth installation, ordinary non-sensitive
  operations follow that selected policy. Single anonymous legacy approval is
  available only on its explicit compatibility policy with presence disabled.
  Identity administration, login bindings, presence-required gates and new
  privileged attestations are inaccessible to an anonymous caller.
* A new protected identity installation starts from an operator-configured
  trusted issuer and a one-use local bootstrap capability bound to the store,
  installation, seed plan digest and initial **verified** human subject.
  Authenticate that subject and prove presence. In one transaction consume the
  seed, create its principal/binding and initial admin grant, verify the
  resulting maintenance routes and seal the installation. An empty database,
  absence of a plugin, a guessed system ID or a restored marker never
  re-enables bootstrap. Recovery needs an offline, audited, explicitly
  operator-authorized procedure with the same invariants and fresh session
  generation. It cannot cast gate votes.
* Introduce distinct protected actions `identity.admin`, `grant.admin`,
  `policy.apply` and `attest`. The protected installation resource defines the scope for administrative grants. Eligible existing interactive maintainers authorize these operations under the installed policy. The operator seed is usable only for explicit offline adoption. Evaluate
  privileged changes under **pre-existing** authority and simulate the full
  candidate chain for postconditions. A writer cannot grant itself the
  authority to make the current change. Grant/credential records, principal
  create, retype in either direction, archive/reactivation, membership and
  sponsorship, any fields used for qualification, quorum policy attachment
  and security-relevant edge properties need a protected, audited writer.
  Rebinding a type already in use as a principal type counts as retyping its
  entire population. Check *both* edges and endpoints, including incoming
  edges stored in other records and data supplied by a mutator or provider.
  Deny physical delete and downgrade of a historical principal identity.
* Ordinary user-facing edits to a principal profile require an explicit
  per-field whitelist whose transitive use in authorization or gate
  eligibility is statically excluded. Default protection covers the whole
  node. The `guarded_subject_author` duty records the verified creator and any issuing User sponsor at creation. Binding a field as security-relevant
  inventories its existing values and writers, including old grants and
  imports, before admitting the policy. A low-integrity descriptive edge or
  writable value cannot be upgraded into a grant by editing its declaration.
* Direct grants are protected versioned tuples (subject node, typed resource
  scope/installation, validated role, activity). Whether encoded as a record
  or typed edge, each tuple has one canonical authority. Compile role,
  membership and grant projections from that source. Ordinary links with
  the same spelling never confer a role. Keep default policy allowlists,
  project involvement, deny precedence and one-hop group tests exactly.
  Separate audit-only prior creator/comment actors from active login subjects.
  Preserve the old grant role and scope through a sealed mapping, including
  registry misses and empty cohorts.

## Authorization compiler, storage and consistency

Extend `authz.SubjectRef` with typed principal-node identity in the new source
edition. Decode old user/team keys only through the sealed correspondence.
`Groups` becomes a complete bounded relation enumeration, `TeamActive` a
typed activity read, and `CheckContext` verifies the live binding described
above. The same compiled policy supplies point decisions and list/claim
restrictions. Permit AND restrictions AND caveats AND NOT forbid is the
per-resource decision. Preserve the semantics of check-only host links:
uncompilable authority is a typed unsupported route for Q4/Q5/Q6. Never
post-filter a capped SQL page or count it as a complete answer. The legacy
bounded compatibility interfaces can continue under their original edition.

SQL-capable `FilterExpr` remains a closed, host-constructed IR. Add bound
principal type/activity, closure membership with a named relation and
depth bound, grant-exists on a declared typed scope, and an exact indexed
scalar comparison on a protected field. Boolean composition, exact refs,
scope intersection and explicit denial retain their existing semantics.
Parameterize all operands. Compile only operations with equivalent Go
interpreter and SQL/driver conformance for both engines. Materialize closure
and protected qualification facts before selecting the candidate generation.
Represent each result as definite-true and definite-false Boolean arms. Both false denotes Unknown. Certified physical scalar encodings map to those arms explicitly, including a covered miss. SQL NULL cannot stand in for missing coverage. A missing certificate returns unavailable before
the SQL executes. Read the complete policy and scope predicates before
ORDER BY, keyset continuation, LIMIT or GROUP BY.

| Projection and lookup | Required keys and maintenance |
|---|---|
| Nodes/edges | Partition base incidence by stable store lineage, installation and branch. A durable principal key is (store lineage, installation, durable ref). The serving incarnation fences caches, leases, cursors and live read facts. A failover preserves incidence and historical actor identity. Use (edge_kind,relation,source,target) and its reverse with typed arm and archival state. Partition derived policy projections by their binding/effective generation; unchanged incidence never needs rewriting merely because a policy changed. Conditional property indexes use existing declarations and canonical values. Unique keys for pair groups and cardinality buckets. |
| Identity binding | Unique (issuer, external subject, installation) and (credential fingerprint, issuer) within matching namespace. Reverse lookup by principal. Current credential/session generation and revoked state, proof nonce and consumed receipt. Type/activity changes fence cached login results. |
| Closure | (relation, descendant, ancestor), reverse (relation, ancestor, descendant), plus min depth and active/path-generation state. Enforce uniqueness independent of path count. On diamond removal recompute impacted pairs from surviving paths. Inactive intermediate, archive, reparent, relation rebind and status edit invalidate downstream pairs. Pin covered population including empty groups. |
| Permissions | Both (subject,scope,role) and (scope,role,subject), member-to-active-group projection, selected scope member indexes and exact authority generations. Use EXISTS/semi-join for involvement, never multiply a row count by its number of proof paths. Bind both ends of a gate/scoped node for disclosure. |
| Queue and decision | (queue,scope,policy,order_key,member_ref), member-to-bucket, grouped type indexes and rank-through/deadline facts. Attestation keys by (gate,epoch,actor,class,attribution_arm), with a distinct (gate,epoch,leaf,counted_identity) projection. Decision-by-gate/epoch is unique. Bind statement kind and context digest to every attestation. |

Use complete source and derived versions with durable lock identities for
absent records, zero-cardinality groups and tombstones. Initial implementation
may use a broad fence for a rare topology/policy change. Ordinary positive claims use the guarded candidate and its dependencies. A queue-wide write fence on positive claims would serialize unrelated claimants. Prepare all before/after facts, source indexes,
provider checkpoint expectations, identity/ACL/context, attestation set,
quorum, proof, ready buckets and receipt keys. Sort unique strongest lock
modes under the driver's canonical order, record → read fact → sentinel →
derived, and acquire Head last. Use the existing checkpoint admission
protocol for mixed writes. Recheck cached generations, lease, incarnation,
negative enumerations, proof expiry, selected scope and old images at commit.
No late lock expansion or plugin callback under Head. A changed dependency
abandons and prepares a fresh bounded attempt. Do not reuse an earlier allow.

A writer which can alter a predicate must bump its dependency, even on the
first insert into an empty bucket, last removal, change of typed property,
scope/ontology rebind, credential revocation or provider-only generation
advance. Capture old AND new groups when moving. Semantic certificates bind
invariant version, effective definition digest, generation, source
inventories, policy epochs and provider contributions. A legacy graph-validity
v2 certificate cannot certify generalized groups. Publish source versions,
derived changes, inverses, closures, history, audit, decision, proof
consumption and receipt atomically. A failed prepare/commit changes none.
After restore change incarnation and invalidate all process-local permits,
cursors and leases. Readers use a pinned complete generation. Current-authority
historical readback is separately pinned and guarded through delivery.

For a small ordinary edit calculate the union of affected subject/ancestor
pairs, prior and new projections, and downstream membership buckets ahead of
publication. Bound **affected closure rows** at 5,000, inclusive, per operation
and transaction. Independently bound visited unique vertices, depth and work.
An ordinary expansion overflow returns a typed refusal before publication. Direct session and credential stops commit the addressed lifetime and denial in bounded space. They preserve unrelated coverage. Bounded graph/grant deltas publish source and projections together. A structural reduction exceeding the online budget seals the dependent authority domain and enqueues recertification under authority §3. A sealed domain retains its adverse restrictions until a safe publication. The independently durable floor protocol applies to each stop. A full sealed shadow
rebuild may process a larger population offline in bounded chunks and
atomically select its complete generation with writers fenced. Track the
independent source row/event caps in the migration section.

Q4 joins covered, authorized members to ordered keys, Q5 uses the equivalent
eligibility for selection **and** a fresh guarded write, Q6 aggregates before
pagination. Keep separate narrow sparse probes and dense indexed joins as
selected by measured plans. For Q5 account for all retries, preparation,
locks, fresh terminal observation, update and COMMIT. The pinned `FilterTemplate.Match` and the versioned Go evaluator are
a differential oracle. Today's generic SQL selection seam cannot qualify
any of these new plans merely by implementing that interface.

## Attributed attestations and resolution

A declared obligation is installed once by a present policy administrator. An authorized ordinary creation of a new guarded subject then causes the host's protected policy writer to allocate its declared gate, seal the binding and first epoch, and stamp the workload and authenticated creator duty in the **same creation commit**. This initialization requires no per-item administrator ceremony. The caller cannot choose or edit the gate. The self form uses the newly created subject itself. An already published item receives an obligation only through protected migration or administration.

Each protected action instance also binds an immutable gate obligation (guarded subject, action, epoch, policy and workload). Ordinary edit, deletion, reparent, retype and link operations cannot remove or weaken this obligation. See the authority contract for supersession, veto and live eligibility. A gate is a durable node with a protected policy binding and a
monotonic decision epoch. A policy names permitted statement classes/outcomes,
issuer/installation constraints, quorum, success/failure actions, timeout and
evidence disclosure. The input `gate.attest {ref, epoch, statement,
evidence?, expect?, humanPresence?, _meta}` accepts an opaque host-issued proof handle when the leaf requires it. The host derives the counted identity, sponsor, membership, assurance, count and terminal state. Authentication
and installed `attest` authority bind the actor, gate, epoch and statement.
A host-run resolver signs or uses its configured verified service identity.
An operator maps the old resolver identity to this principal and allowed
statement kinds. A plain session or arbitrary plugin cannot claim a verifier
identity by naming it. Preserve old routes as aliases with their original
receipt keys; where an old route accepted unauthenticated resolver claims,
I requires an explicit trusted mapping or retirement of that policy. At G without I, an explicitly admitted predecessor workflow indicator preserves its ordinary method and replay semantics.

The `release` subject's `deploy` action binds one protected `review_gate` edge to a gate with policy `deploy_review`. The author supplies the proposed artifact digest as a required create-only application field. The writer seals that exact digest in the protected workload alongside the original subject author. Deployment checks the artifact against the sealed digest. Supplying a digest confers no entitlement or approval. `authorize_release` and `reject_release` transition the **gate**. Calling `deploy` later needs independent permission and a successful decision on that exact artifact and binding. Every obligated action consumes once per (subject, action instance, gate, epoch). A protected replacement on a new gate at epoch 1 needs a fresh success. Its consumption is distinct from the old gate's, and an authorized identical request replay still identifies its original receipt.
Installation `production` trusts `people_idp` for verified humans and
`build_issuer` for its CI verifier. Type `human` declares the protected
employment enum including `current`. The protected membership relation
targets the branch-zero team with ID `0000000001`. The complete policy
below requires two nonauthor humans and one release-team verifier. A CI
failure can veto a pending release. The example treats a verifier's first final CI result for the epoch as definitive. If the contributing CI credential expires before deployment, a present policy administrator must open a fresh epoch and collect its approvals. Operators can avoid that interruption by choosing a credential whose remaining validity covers the planned attestation-to-deployment interval. A deployment that accepts reruns can declare separate nonexclusive pass/fail classes and allow an eligible fail while pending. Once the gate has settled, reviewing a changed build or replacing a final result requires a protected fresh epoch. The author exclusion uses the credential attribution
sealed when the subject was authored.

The following declarations show the linked subject and gate. The surrounding ontology supplies their state definitions, principal types, and issuer registry.

<!-- deploy-obligation-example -->
```json
{
  "types": {
    "release":{"name":"Release","workflow":"shipment","fields":{"artifact_digest":{"type":"string","required":true,"write":"create_only"}}},
    "review":{"name":"Review","workflow":"assessment","attestation_policy":"deploy_review"}
  },
  "edge_kinds": {
    "review_gate":{"name":"Review gate","source_types":["release"],"target_types":["review"],"target_arms":["local"],"on_delete":"restrict"}
  },
  "workflows": {
    "shipment":{"statuses":["staged","shipped"],"initial":"staged","actions":{
      "deploy":{"from":["staged"],"targets":["shipped"],"default":"shipped","obligation":{"policy":"deploy_review","gate":{"relation":"review_gate"},"workload_fields":["artifact_digest"]}}
    }},
    "assessment":{"statuses":["pending","accepted","declined"],"initial":"pending","actions":{
      "authorize_release":{"from":["pending"],"targets":["accepted"],"default":"accepted"},
      "reject_release":{"from":["pending"],"targets":["declined"],"default":"declined"}
    }}
  }
}
```

<!-- deploy-policy-example -->
```json
{
  "attestation_policies": {
    "deploy_review": {
      "statements": {
        "approve": {"issuers":["people_idp"],"installations":["production"],"evidence_kinds":[],"visibility":"private_audit"},
        "ci_pass": {"issuers":["build_issuer"],"installations":["production"],"evidence_kinds":[],"visibility":"private_audit","exclusive_group":"ci_result"},
        "ci_fail": {"issuers":["build_issuer"],"installations":["production"],"evidence_kinds":[],"visibility":"private_audit","exclusive_group":"ci_result"}
      },
      "success": {"all_of":[
        {"id":"human_approval","min":2,"statement":"approve","eligible":{"principal_types":["human"],"protected_field":{"employment":"current"}},"collapse_via":"self","exclude":[{"duty":"guarded_subject_author","key":"person_or_issuing_user_sponsor"}],"require_presence":true},
        {"id":"verification","min":1,"statement":"ci_pass","eligible":{"principal_types":["ci_verifier"],"member_of":{"id":"0000000001","branch":0}},"collapse_via":"self","require_presence":false}
      ]},
      "failure": {"id":"veto","min":1,"statement":"ci_fail","eligible":{"principal_types":["ci_verifier"],"member_of":{"id":"0000000001","branch":0}},"collapse_via":"self","require_presence":false},
      "on_success":"authorize_release",
      "on_failure":"reject_release",
      "disclosure":"visible_summary"
    }
  }
}
```

* Leaves count **distinct eligible keys** with positive bounded minima. A leaf
  accepts one statement class and bound principal type, membership, protected
  scalar predicates and optional proof. `collapse_via` is self or a bounded
  principal-relation traversal to a specified terminal type, e.g. sponsored_by
  → human or member_of → team. Zero or multiple distinct terminal candidates
  makes the observation ineligible for that leaf. Multiple paths to the same
  key count once. Compare exclusion refs against the actor **and** its counted
  identity. Bind authored-by/other duties to protected refs in the exact gate
  context, including their own declared collapse mapping. A multi-duty
  policy may require distinct counted keys across specified leaves. Default
  all_of/any_of evaluates leaves independently. A shared proof or identity
  cannot satisfy declared distinct duties. The first I profile supports statically disjoint terminal key domains. GX adds a single explicitly shared exclusive domain using bounded bipartite matching (one vertex per required slot and per counted key). Ordered augmenting paths by declaration order then canonical key find a feasible assignment; record the selected edges. Unsupported compound matching or exhausted work refuses, never chooses an arbitrary partial quorum. Bound leaf count 32, depth 8, distinct candidate participants
  5,000 and matcher work 1,000,000. Refuse expensive policies at plan time.
* `require_presence` can only count the executing human with a verified
  interactive proof bound to that gate/epoch/statement/request. Sponsorship
  collapse is available to the stock humans-counting policy with presence
  disabled. A delegate can never transfer its sponsor's presence to its vote.
  A same-name credential from an untrusted issuer cannot satisfy a CI leaf.
* Store each immutable observation with a host-derived attribution key. The observation key is (gate, epoch, actor, statement class, attribution arm). Self is the default arm. For a credential-sponsor-counted policy the arm is the verified issuance sponsor. A separate leaf/count-key uniqueness projection preserves the prior one-per-counted-person behavior, including when different actors share that person. Multiple keys for one actor can have different authorized sponsors and therefore count separately only under the original counting policy. Duplicate credentials for the same counted human cannot increase the count. Use stable idempotency and payload digests. Retrying the same observation
  produces the original result. A conflicting statement from the same actor in the same gate/epoch and exclusive group refuses. Another verifier's eligible negative can still veto a pending gate. Retraction or new evidence requires a new
  epoch/action. Store observed actor, binding and identity-generation evidence,
  eligible counted key(s), statement/policy/context digest, issuance and any
  proof-consumption receipt. Bind proposal/workload digest so a vote cannot
  authorize a different artifact. Never persist bearer credentials.
* For a pending epoch, reevaluate eligibility of each stored observation
  against a fresh guarded live graph **and its originally eligible counted
  identities**. A changed sponsor/team cannot transfer an old vote to a new
  key or retroactively qualify a previously ineligible leaf. Require
  continuous validity via relevant revocation generations so deactivate and
  reactivate cannot resurrect a revoked observation. Validate proof at its
  recorded consumption, and check live subject/credential revocation at
  resolution. A consumed proof survives challenge expiry. The contributing credential must still be live at settlement and deployment. Its hard expiry disqualifies the positive at equality, even if the verifier has a new credential. Ordinary logout, session expiry and proven clean owner turnover preserve the recorded positive for later settlement and execution by default. A `require_live_session:true` leaf also checks the submitting session at use. Verified compromise of that session, including an incident established after logout, disqualifies its positive under either setting. Accept an ineligible statement only as non-counting
  audit evidence where the policy expressly permits. Bound enumeration or
  refuse. Gate context, policy or duty-input changes require an explicit new
  epoch and fresh observations. Old observations never cross epochs.
* Evaluate success/failure under one epoch lock. If both newly hold, the
  explicit failure rule wins. Evaluate timeout at the same authoritative
  instant in all entry points. A due deadline precedes a new vote at equality.
  The policy's `timeout.disposition` chooses failure, escalation or stale handling as permitted by the schema. A `timeout.action`, where required, resolves in the gate workflow. A fenced scheduler submits a typed trusted timer action using
  a deterministic key. Resuming an escalated manual or resolver epoch follows
  its explicitly selected policy. Legacy stale/report semantics retain their
  route. A failed transition guard leaves observation, proof, result and gate
  unchanged unless the policy explicitly selects a separate pending-only
  operation. Return `resolution_guard_failed` with a disclosure-safe guard code on that failure. The compatibility aliases retain their original errors and atomic behavior.
* A later protected action validates the sealed success, exact obligation, workload, current caller permission and the live positive-source lifetimes required by authority §3. A lapsed contributor can hold a future action and require a fresh epoch. The historical resolution and any action already committed remain auditable. A decision saves the immutable policy and artifact digests, source revisions,
  exact observations and counted keys per leaf, matching witnesses, exclusions,
  decision time and resulting transition/receipt. Atomic uniqueness guarantees
  one resolution per epoch. Later revocation, rename, reassignment, archival
  or policy edits cannot rewrite it. Reopening for a new review creates a new
  epoch under protected authority. Pending legacy observations with no proof
  can never qualify for presence. A closed legacy count with incomplete
  identity evidence is retained as an explicitly historical result with its
  available observations and count; never manufacture an identity to fill a
  gap. Snapshots and event views redact hidden principals, nested refs and
  resolver evidence under current permissions while preserving stored bytes.

## Cutover and lockout-safe migration

Call format activation **G** and the optional protected identity seal **I**. Existing stores must publish authenticated scope revision **R** before G. The field epoch, R, G, I and coverage generations each have independent proof. At G without I apply the edition and profile rules in the decision record. Translate ordinary work semantics at G and protected identity authority at I. G may be the genesis publication of a new store. A store with a configured authorizer uses the quiesced offline operator switch for G. It cannot call the predecessor online ontology.apply, which is unbound on that composition. An existing
store first classifies its actual envelope, provider, field and scope editions.
When a predecessor receipt or required coverage proof is missing, return a typed prerequisite result listing that exact prerequisite. An existing store may adopt I through the protocol's offline populated-store route after G. A prerequisite must never be inferred from matching field
names. The scope upgrade and G are separately inspectable revisions, even
when rehearsed in the same maintenance window.

1. At one store/incarnation/head under the active writer lease, inventory
   current and retained ontology sources, base and every overlay, nodes and
   typed edges, parent representations, installed providers and generation
   receipts, credentials and revocations, old typed/scope grants and groups,
   gate observations, clocks, active leases, session bindings and idempotency
   receipts. Enumerate independent counts/digests and compare to the scan.
   Include zero-member scopes, deleted rows referenced from history, projectless
   base context and inactive/retired actors. Declared issuer and old actor
   mappings must be one-to-one with source evidence. Equal display names or
   same ID text across legacy kinds cannot merge identities. Multiple verified
   credentials for one principal need explicit links.
2. Plan from the actual installed effective document and provider, preserving
   custom keys, field defaults, sparse values, rule intersections, aliases and
   per-consumer compatibility matrices. Import native-category and portable
   status editions through their own decoder. Translate authenticated grants
   and credential/sponsor authorities separately from historical attributions.
   Legacy audit-only actors can be archived, non-login principals or sealed
   unresolved historical actors. They provide no live entitlement. Credential
   secrets are outside the migration artifact. Require separately verified
   re-enrollment or revoke sessions whose provenance or caveats cannot be
   faithfully rebound. Show every affected subject and route to authorized
   administrators. Never silently collapse identity or change a ready order.
3. Bind management RPC to an explicit base selector or a verified typed scope
   resolving exactly one effective overlay. Ambiguity or stale overlay refuses.
   Extend the wire directive union with closed versioned map-state/type/field,
   move/rebind/archive-edge, map-actor/binding, revoke-session and gate-policy
   dispositions, plus tightly scoped grandfather for ordinary data drift. Name
   original selector, original digest/revision, intended final identity and
   postcondition. Respect old and new owners. No grandfather or fail-open for
   identity, evidence, missing facts, closure coverage, ACLs or privilege class.
   A type mapping into or out of a principal type requires identity-admin and
   all corresponding protected validation, even in a plan that also changes
   which types are principal types.
4. Simulate the **final** multi-record graph, including canonical Parent,
   embedded and standalone edges, provider facts, absent buckets and concurrent
   source generations. Validate final node fields/refs, structural constraints,
   protected field writers, queue membership/order, delegate and membership
   closures, gate eligibility and bound validating-pre inputs using the same
   compiled engine as the Writer. Produce digest-only/redacted diagnostics
   when current authority cannot expose an endpoint. Require full authorized
   inventory for a plan. Missing observations fail the plan.
5. For I and later protected changes, simulate bootstrap/seed consumption, actual proof issuers, active existing
   admins and reachable login/renew/revoke, identity/grant administration,
   ontology plan/apply and audited recovery routes under the entire resulting
   policy chain. Keep at least one independently verified, usable human
   maintainer with the required protected rights and presence capability,
   who is eligible before and after an ordinary protected change. Require
   explicit two-step handover for replacing the last maintainer. Seed creation
   is the separately sealed bootstrap exception. Reject policies whose required
   quorum is impossible from eligible distinct active identities or unavailable
   proof providers at installation. Check route availability as well as
   abstract Eval results. Disabling the final issuer, changing protected
   type/field definitions, archiving an admin, or narrowing a grant/caveat
   triggers the same check. Session expiry or external credential loss may
   still require operator recovery. No fabricated online fallback.
6. Return exact inventories, proposed source and directive hashes, affected
   row, event, closure and index counts, old/new samples and unmatched effects,
   policy/filter/capability/version pins, actor, exact CAS and applicable
   route. Classify retained pending votes, terminal receipts, token-binding
   changes and resolver admission changes explicitly. Refuse undispositioned
   semantic differences. A protected plan is immutable and process-local until
   publication. An expired/evicted plan requires replanning.
7. For the first G on an existing SQLite store, quiesce the predecessor and build a separate private database and lock root. Verify the target, fence the predecessor, durably select the verified target and then grant the new lease. This also applies to small anonymous stores. On PostgreSQL select a prepared database and restricted runtime role under the same quiesced switch contract. Subsequent ordinary apply enforces ≤5,000 affected migration rows, ≤5,000 changed
   closure rows and the actual changeset/event cap **during plan and apply**.
   A source and N changed rows emitting one event each must satisfy N+1 ≤1,000;
   charge additional events and allocations individually. Never truncate to
   fit. For larger cutovers choose the quiesced shadow route: consistent
   store-aware backup plus provider checkpoints, independently sealed
   inventories, bounded generation build, full validation, frozen lease,
   exact head/epoch/credential and provider CAS, and one authenticated
   generation switch. Prepare large immutable artifacts before switching.
   Publish an atomic manifest referring to content-addressed verified
   sections and their historical base. History/restore readers must understand
   this format before the first switch. No series of publicly visible partial
   authority updates. Failure/crash before G leaves the prior generation
   authoritative. After G recover from the committed manifest and receipt.
8. In the migration changeset bind `migration/generalized-ontology/v1` to
   store/incarnation, parent head, G, predecessor markers/receipts, sealed
   mappings/input digests, inventories, exact candidate digest, event and
   closure counts, checkpoint origins/generations, index certificates, proof
   and operator-approved plan digest. Authenticate marker bytes against the
   independent changeset receipt on cold open. Preserve the earlier mapping
   and checkpoint bytes, including a provider that has no active items.
   Sign/fence all writers, including native restore/import, repair and direct
   shadow-driver paths. Old binaries reject opening a store with an unsupported
   active edition for reads and writes. Use the engine-specific physical namespace and access fences in the
   publication protocol before granting the first G-era writer lease.
9. Before G, historical decode/replay uses the exact original schema, event
   bodies, principal descriptors, request hash and receipt keys. At/after G
   use the authenticated generation, including as-of graph/checkpoint and the
   historical policy/decision reference. Use current authorization for what
   can be delivered. Preserve the old key namespace for replay by the same
   sealed subject; an ambiguous mapping or changed caller refuses. Never run
   old effects during replay. Keep history floor ≤ earliest required marker
   revision minus one, or install a separately authenticated successor proof.
   Changes to policy after G are new revisions. Rolling a binary back requires
   the sealed pre-G backup and a separate incidence/recovery decision. It is
   never an in-place downgrade of successful post-G writes.

For disposable rehearsals run unmarked, field-marked, typed scoped, actual
native-status import with provider, and Plug-native full restore fixtures on
SQLite and PostgreSQL. Include checkpoint-only mutation at a stable graph
head, truly empty initialization, live and tombstoned rows, suppressed
provider branches, interrupted publication and transition across R then G.
Keep authoritative pre/post hashes, before/at/after historical query and
receipt bytes, permitted disclosure deltas, throughput, cold reopen and
transaction traces. A currently unsupported marked source-plane or streaming
restore combination needs a real implementation before that combination can
be admitted. Scope rehearsal and working on this branch do not authorize
switching the production ledger.

## Compatibility example and acceptance evidence

Lower the installed category to explicit sets for ready, started, terminal,
success, failure and backlog where a preset consumer needs them. Preserve
the exact Completed/failure test, native done/success restriction and the
original closed slot domain. Attach the original action names, method-bound
effects and public aliases. For each legacy type that implicitly received
priority/template/await, copy the effective field schema and exposure. For
marked types preserve their real sparse declarations. Keep documented wire
selectors, errors, event and response ordering, timestamps, lease ownership,
cursor modes and permission checks. An unsupported old installed route stays
unavailable unless the operator explicitly installs its new authority.
At G without I, preserve the ordinary indicators mounted in the predecessor profile. At I, adoption holds an unattributed legacy report until the operator verifies its mapping, explicitly retires its authority, or recollects eligible evidence. A G-only report cannot satisfy a protected obligation. New Beads setups may explicitly select
the legacy-hybrid or marked-declared order profile.

The [edition-2 declaration oracle](spec/edition-2-schema.md#edition-execution-and-compatibility-evidence) constructs, lowers, strictly compiles and losslessly reconstructs all declarations in each of the three stock Go constructors. It compares 243 selector cases, 41,472 lifecycle decisions, the original 1,728 strict-slot decisions and 42 effect plans, plus independent scope/principal activity and a minimal renamed document. This proves stock declaration coverage. Actual native/provider conversion, persistence and wire behavior have separate obligations.

The [Beads compatibility inventory](spec/beads-compatibility-inventory.md) binds the method, argument form, effective edition, serving epoch, policy and owner plane. Its second oracle compares the worked fragment with live Go service validation over bounded graph images, exercises in-memory Writer effects and checks the mounted versus unavailable method inventory. Six deliberately corrupted inputs must be rejected. These design tests run with Go 1.26.10. The separate Python `authority-parity.py` is a synthetic model of protected policy and recovery invariants. Its output provides design evidence only. The table below defines the integrated gates.

| ID | Required evidence on the integrated candidate |
|---|---|
| A | Strict decode/compile/get/schema/describe/plan/apply through the normal wire for the complete Beads editions and a renamed generic document. A one-state document and dual-role team keep system bookkeeping and have zero issue fields, slots, work lifecycle stamps or ready rows. Rename all relation/status/type/field keys and repeat. Negative corpus for unknown/cyclic/oversize definitions and index coverage. |
| B | Golden pre-G vs post-G differential for all named and batch operations, two representations of Parent, DAG diamonds, pair and kind replacement, mixed cycle unions, each waits-for form, external collisions, guards and explanation/redaction separately. Include Beads ready vs claim exclusions, timer equality and ±1ns, all rank/declared cross-type tie cases, no creation time, provider-only, unassigned and terminal null cases. Compare the configured threshold-one manual approval and stale nonmanual report before G and at G without I on the same ordinary fixture. Preserve the corresponding fixed-policy refusals. At I test verified mapping, retired indicator and adoption hold. Verify errors, events, count/page order and receipt bytes or named edition projection. |
| C | Authenticated RPC across ordinary, scoped, historical, provider and installed fixed-policy routes. Check point interpreter vs compiled SQL across all pages/counts, empty explicit caveats, multiple issuers, archived/reactivated principals, context revoke, project/team dual roles, hidden endpoints. Test ordinary create/retype/import/restore/callback/plan and cross-scope edits cannot introduce privileges. Public error projections must not enumerate secret membership. |
| D | Attributed manual, resolver, hybrid, veto/timeout, multi-hop and ambiguous collapse, cross-leaf distinctness, authored-by exclusions, request-bound human verification from a qualifying issuer step-up or WebAuthn ceremony, API key without presence, and state changes while pending. Concurrent approval/resolve, old-key replay after archival, policy edit, revocation/inactive intermediates, context digest change and restart. Inspect immutable records, redacted event/watch, proof consumption and terminal decision identity. |
| E | Force concurrent edge insert/insert, deletion of last path in a diamond, revocation vs claim/attest/read, ontology edit vs ordinary mutation, empty bucket vs insert, provider generation change at unchanged head, proof nonce vs two requests and two simultaneous last-admin changes. Assert serializable outcome, exact refusal or reset, and consistent history/index/receipt after injected pre-commit, mid-publication and response-loss failures. Test 4,999/5,000/5,001 closure changes separately from migration affected rows and 999/1,000/1,001 event cases. |
| F | Rehearsal and cold recovery matrix above. Pin real baseline fixtures independently of the new decoder. Include old built-in, marked and native defaults, renamed scopes, removed overlay, active/archived principals, historical missing approvals/creator refs and forbidden resolver calls. Check both engine data and point-in-time history on both sides of G. |
| P | Require P-lite before shared-contract freeze and P-full at the exact integrated head, in the [slice plan and qualification matrix](spec/generalized-ontology-slices.md). Run both SQL engines, Q4 ordered page, Q5 committed positive, contended and terminal claim, Q6 grouped count, independent all-page/count equality, the actual installed fixed provider, both 50,001-target-row rewrite timings and separate ordinary overflow refusals. Keep the inherited workload, latency and contention thresholds, original ordinary-view cap control, and historical REDs. Record one literal outcome per required cell. |

Each receipt records commit/tree/parent/base, clean input, command and exit,
tool/engine/fixture digests, start/end, cells attempted, failed and unsupported.
A failed prerequisite is NOT_RUN. Preserve historical RED and new adverse
cells. The final integrated certification names the exact branch head including
any review fix. HEAD moves invalidate earlier claims about that head.

## Slices, ownership and integration order

The [slice plan](spec/generalized-ontology-slices.md) specifies the dependency graph, package/file owners, first integrated test, freeze boundary and exact performance workloads. Complete the generalized profile as well as the one-hop Beads profile before the epic can close.

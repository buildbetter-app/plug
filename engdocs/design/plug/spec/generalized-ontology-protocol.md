# Generalized ontology publication and authorization protocol

These contracts extend the [design](../generalized-ontology-and-principals.md).
Edition-2 support is advertised per installed capability and storage edition.

See the [authority contract](generalized-ontology-authority.md) for the full protected effect/actor/resource matrix, current-authority checks, proof route and stop protocol. The protected installation is a resource without a credential. Ordinary callbacks and imports cannot invoke these rights indirectly.

[Storage and recovery](generalized-ontology-storage.md) defines the exact driver lock order and producer/consumer pairs for observed facts and misses, a single fenced serving owner for protected response admission, the physical cutover and materialized history. Transport handoff of an authorized, immutable, connection-bound frame under K2 linearizes disclosure. The local stop barrier orders both dependent writes and later frame admissions before external floor confirmation.

## Extension bridge

The host classifies a bound RPC and every resolved alias or nested operation by its protected effects before granting it to a WebUI extension. A frame manifest may grant an ordinary, bridge-admissible method only. Block authentication and enrollment, identity management and stop, grant management, protected source plan/apply, protected attestations and their compatibility aliases, and the verifier callback. Refuse an unknown class. A generic wrapper may forward only an independently admissible inner method. Apply the check during grant construction and again before dispatch. A name change or capability advertisement cannot change the effect class.

The Go bridge and the embedded JavaScript grant validator consume the same generated descriptor restrictions and recursively reject proof and credential carriers in objects and arrays, including case variants of `humanPresence` and `challengeId`. Return only ordinary allowed response fields to the frame. The host renderer owns sensitive confirmation on the trusted verifier surface. An extension cannot request a challenge, receive its handle or present a proof. Keep `presence.list` and other previously granted collaboration routes under their original scoping rules. They supply no operation-bound user verification.

S8 owns `internal/server/webui` including its embedded bridge. B0 freezes the bridge-admission classification in the route catalog. Gates C/D require matched Go and browser tests for allowed collaboration reads, grant denial for every protected effect, recursive proof-field denial before dispatch, and equivalent treatment of aliases on both entry paths. The existing D16 controls in `internal/server/webui/bridge_test.go` pin the predecessor behavior.

## Predicate truth and resource accounting

Validate the complete definition and availability of every required
certificate before evaluating any Boolean shortcut. Data truth is T/F/U;
an unavailable, malformed or stale fact generation is an operation error.
A covered grant lookup with no row is F. A covered quantified group with no
members gives all/none T, any F, at_least(positive) F. An absent optional
field compares U unless an explicit typed default applies. Explicit null
equals null only for an admitted nullable equality. Negation preserves U;
AND uses F before U, OR uses T before U. Build the permit as the union of rule-set permits (or the sole legal terminal-link permit); union rule-set forbids and conjoin link/rule restrictions. The normalized template and illegal-link behavior are specified in the storage contract. Only a true permit, a definitely
false forbid, and all true restrictions/caveats are sufficient to authorize.
Unknown, a missing relation mapping or malformed operand cannot manufacture
a permit. COUNT and LIMIT apply after this decision. Bind opaque inputs as
parameters, never paste field paths, names or role text into SQL.

| IR and binding | Required access path / engine expression |
|---|---|
| Verified actor, type, activity, scope and scalar equals/in/order | Bound canonical ref and captured generations. Join a single-row covered typed projection by (binding,field,type,key). Tagged scalar with explicit presence bit; existing exact decimal storage key, bytewise UTF-8 collation, UTC instant and Boolean ordering match Go. |
| Grant or membership including negative predicate | Correlated indexed EXISTS with principal-first and scope-first indexes. Covered closure pairs and explicit depth allow finite nested groups. Use a distinct resource semijoin for multiple paths to the same grant. No unbounded recursive CTE on the request path. |
| Code-link restrictions and explicit token sets | Intersect permit with every restriction of root/deputy chain and token/sponsor ceilings. Use a single bound typed values relation for finite refs/roles. Empty relation and absent restriction remain distinct. Uncompilable links retain only their explicitly existing compatibility paths. |
| Active typed scope, ready list and count | Pin scope/inventory, authority facts and current temporal bounds before ordering. Covering order index for dense traversal, member probes/values semijoin for sparse choices. Engine plans must produce the same canonical row order including tie ID. |

Per compiled Q expression allow at most 128 IR nodes, depth 16, 32 leaves,
32 bound constants per scalar IN (larger explicit verified refs use one typed
values relation), 256 scalar bind parameters and 5,000 protected subject
refs per closure evaluation. Cap input bytes at 1 MiB and field/index keys
at the existing driver's bounded key size or refuse when unsupported.
Output uses cursor lookahead; do not cap the rows logically eligible for
counts, candidate search or terminal absence. Statement timeout, unsupported
plan, invalid coverage, excessive planning work and incomplete evaluation
return distinct unavailability/budget errors with no partial count or null.
Explain both Plan A/B on each driver and retain measured examined rows,
CPU, full latency and bytes. Case controls include 0, 1, 2,048, 2,049 and
5,000 authorization refs and large resource populations. Actual thresholds
still apply to every required size/visibility cell.

Positive Q5 selection uses SQL and lazy pages outside Head. Guard only the
chosen resource and the precise facts selected eligibility/permission depend
on (scope membership, closure, conditional dependencies, provider checkpoint,
lease/time and credential). An unrelated successful claim in the same queue
cannot invalidate that attempt merely by changing queue membership or order.
After a conflict release and prepare afresh. For terminal null use an uncapped
**EXISTS** probe after Head, with eligibility and authority lowered to
complete indexed relations. This probe includes provider presence and every
source epoch contributing possible matches. The Q5 qualification profile
admits only predicates whose time transitions and quiet lease/provider facts
can be fenced or evaluated as of the guarded decision instant. Otherwise
return typed unsupported for the compiled route; existing exact compatibility
paths retain their stipulated response. Never return durable null from a
time-sensitive SQL approximation. Exercise both 50,001-row rewrite scenarios,
200 agents with a WASM mutator and actual installed authorization, and all
Q4/Q5/Q6 cells on both engines as specified in the main acceptance table.

For ordinary edits a logical closure delta is keyed by (incarnation, policy, relation, start,
end) including its effective minimum depth, activity and any other projected
semantic value. Count insertion, removal or replacement as one changed key,
regardless of physical forward/reverse writes. If an alternate path preserves
the projected value, meter its exploration but charge zero final delta.
Independently charge the union of logical keys touched over **all ordered
prefixes**, even if restored before commit. Enforce bounds on both that union
and final deltas. Count every scanned edge, repeated visit, generated tuple,
matching step and staged bytes. Ordinary principal maintenance allows depth
≤64, 5,000 logical keys, 1,000,000 visits and 32 MiB of staged derived data
per transaction. A separate active scope read and scope publication retain
their incumbent bounds. Compute DAG depth by longest path/topological pass,
not by minimum closure depth. Physical index updates, event count, changed
source rows, affected migration rows and full inventory size each appear as
separate receipt counters.

## Ordered effects, epochs and recovery

For a newly created subject with protected action obligations, the host plans the generated gate elements in canonical action-ID order after authenticating the final subject type and effective scope. It acquires the subject, allocation/collision, scoped incidence, subject/action absence, gate epoch, workload/duty, policy and receipt guards before committing. On the relation arm allocate a fresh branch-zero gate ID with the installed allocator. Use the installed gate type and initial workflow state, a bounded host-derived name, and checked defaults. Stamp each child allocation with its internal action ordinal. The public receipt preserves one operation result per original operation. In the generalized receipt keep a private versioned child-allocation list under its parent create result and validate the one-to-one mapping between subject/child allocations and the combined public/private result positions. The baseline `model.ValidateAllocationReceipt` accounts only for its sealed predecessor result list. Dispatch validation by authenticated receipt edition at commit, replay, name-history traversal and native restore. Preserve the old codec and its original result cardinality. For the new codec require a bijection between decided allocations and combined public/private results, with every child ID unique and every (parent result, internal action ordinal, child ordinal) assigned exactly once. Corrupt private allocations refuse before exposing any replay or accepting the restore. Use the parent request's actor/method/key and canonical request digest. An authorized retry reads the same stored IDs, bindings and epoch. It cannot allocate a second gate. Charge every generated record, index operation, allocation and descriptor against the same transaction limits. Insufficient rights, missing creation provenance, input tampering, a conflict, or exceeding a cap aborts the entire publication. A failed attempt leaves zero committed subject, gate, binding, allocation or success receipt. Revalidate ordered prefixes and final protected effects.

For operation i retain its canonical input and touched paths, the committed
base and the already applied prefix through i. Resolve aliases only from
earlier operations. Validate explicit prefix expectations, protected action
admission, observed state, before/after routing and generic transition at
that prefix. A later edit cannot retroactively satisfy that guard. Preserve
today's ordered-close treatment of final core/plugin-owned field patches.
Gather each unique old/new validating-pre route on its detached allowed
proposal before the transaction. Prefix replay of proposed changes includes
deterministic trusted effects and the frozen mutator attribution. A final pass
checks graph cardinality/cycles, negative predicates, guarded parent states,
schema, authorization consequences and typed projections on the whole
post-effect overlay. Seal prefix digests, dependency generations, validator
manifest/input/output and final images. Live commit rechecks the facts;
migration dry-runs against the complete projected final graph and explicitly
simulates any proposed transitions. Historical replay verifies the seal and
historical inputs. It never invokes an old mutator/validator or a live issuer
to recreate the original decision.

| Store state | Selector and activity authority |
|---|---|
| Before R, G absent | Old scope defaults, wire syntax and original field epoch apply. The field marker alone cannot activate typed scope. |
| R sealed, before G | Keep the typed scope/defaultScope selector `{type,id}`. Resolve supported node references separately by ID or slug. Mixed or legacy project syntax returns scope_selector_removed before dispatch. A missing required selector returns scope_selector_required. |
| R and G | Use the same R wire rules and the explicit G state predicates. Verified principal-node authority activates at the later identity seal I. Expand each old scope type's active.status_categories into the exact set of nonarchived workflow states satisfying it **per target type/effective overlay**, including empty scopes. Evaluate that predicate independently of any principal activity. A later workflow replacement must recompile both and pass an authority-impact plan. |
| Genesis G | Initialize the typed-scope capability with an empty predecessor mapping in the genesis receipt. I is optional and separate. No old-project name fallback. Historical editions predating genesis are impossible. |

The predecessor date (calendar YYYY-MM-DD), timestamp (strict RFC3339 UTC),
canonical node_ref and node_ref.many spellings retain their declared meanings.
A scalar request ref can enter via exactly one ID/slug arm where R permits it;
persist canonical branch-zero typed IDs and deterministic ref arrays.
Typed refs in fields carry no traversable relation or permission by themselves.
Parent and scope remain independent. Explicit beads-import destination and
verified source-plane identity are required for that import route. A new
ontology option cannot reactivate a removed project selector or retired
reverse converter.

For the SQLite and PostgreSQL old-binary fence, activation selection record, bounded materialized history sections, as-of read addresses, authenticated restore floor and cross-driver recovery, use the [storage contract](generalized-ontology-storage.md). Both online and offline entrants must check physical admission, including direct CLI, admin/restore, memory and pgtransfer. No pre-G binary can change the new database, lease or checkpoint under the deployed runtime identities.

**Gate dispositions.** Distinct humans means distinct canonical protected
person bindings at the installation's declared identity assurance level.
Linking two issuers to one person requires verified proof of control for
each credential and an independent identity administrator's proof/census
including active decisions. Ambiguous cross-source matches stay unresolved.
For each pending observation proposed for transfer into I, classify its original eligible counted
identity and required continuity using a sealed mapping. Keep it eligible only
if source evidence proves that identity and continuity to activation. Else
retain evidence and require explicit per-epoch recollection or defer that gate
and hold I when continued compatibility requires it. Surface changed pending
counts/ready actions to the applier. A stale resolver report and a duplicate
legacy approval that repairs an already-met pending count retain their
method-specific atomic semantics under the selected migration policy. A
new mapping cannot retrospectively supply assurance or human presence.

## Policy inheritance, continuity and first adoption

For this edition an overlay can add requirements to a positive success
predicate or narrow its positive eligibility. Freeze veto/failure predicates,
failure precedence, duty exclusions, distinct-key matching, identity collapse,
protected actions, decision inputs, timeout and resolution actions at the
protected base. Even adding an eligibility conjunct to a veto can remove the
only admissible adverse statement. Compile the positive leaf restriction and
require its allowed-success set to be a subset for **identical** bound
observations and clock. Reject all substitutions for which that containment
is not structurally proved. For one sealed epoch write B for base success,
O for overlay success and V for the fixed veto. Reachable (B,O) pairs are
(0,0), (1,0) and (1,1). If V is true all three resolve failure. Otherwise
only (1,1) authorizes overlay release, which necessarily implies base release.
This proof depends on the same observation set, decision time, activity,
protected dependency inputs and exclusion semantics. Altering their writers
or interpretation requires base-level authority and a new epoch. A later
adverse statement cannot rewrite an already resolved epoch. If a veto issuer
must have reported before success, require its positive participation in the
success policy; explicitly declare the failure deadline/precedence. Hold
pending if the protected veto facts lack certified coverage. Replacing a protected base policy is an
administrative migration with fresh epoch(s). Previously issued context-bound
permits do not follow an overlay change.

First adoption of protected identity (I) is available on a populated G store that has never activated I through
a dedicated **offline target-operator** procedure. Quiesce it, verify all
prior marker/lease proofs at the pinned head, establish from trusted
installation history that the identity installation has never been sealed,
and stage the authenticated enrollment described above. Bind the one-use
operator seed and verified external subject to this existing store,
incarnation, head, predecessor receipts, candidate digest and physical
target. Reconcile current legacy authority, all eligible/unenrollable
actors and old routes; require all unresolved authority dispositions to be
explicit. Simulate the actual routed after-state. Atomically publish I,
first verified principal, binding, admin grant and spent seed in the switch.
The old anonymous echo or CP7 policy cannot authorize identity adoption.
Lost history, unexplained marker absence on restore, existing consumption
or a mismatched issuer refuses. This one-time concession cannot operate on
an adopted store. Target operator authority is a deployment input.

Define sealed historical identity separately from target-incarnation active
authority. Preserve source store, original namespace, principal ref and
incarnation in every historical edge, evidence and decision. After native
recovery issue fresh target bindings only under the independently authorized
target operator and verified current issuer/revocation input. Never import
a bearer, API-key digest, active login, presence nonce, or current permit.
Reconcile archived grants with target policy and post-backup revocation
before enabling active access. Restore can remain in audited, offline
recovery mode until a target maintainer independently proves enrollment.
The signed lineage map separates read access to an old receipt from
authorization for a fresh operation. Where identity attribution cannot be
proved, preserve historical evidence and refuse active replay or recollect
a pending observation.

A protected node can hold both ordinary content and security data. A readable
node ID or facet does not disclose its protected fields, credential refs,
private membership, sponsor, authority edges or attestation evidence. Use a
schema-classified projection for get/list/graph, history versions/patches,
events/watch, receipt replay, derived indexes and diagnostics. Strip hidden
field values, paths, setters, IDs and identifying counts consistently before
serialization. Allow identity-admin audit details through a separately
authorized projection. Ordinary readiness can use hidden facts without
disclosing which fact decided it. Seal the full audit privately.

A normal terminal workflow state can satisfy an ordinary completion predicate.
Any protected positive authority depending on a gate must instead consume a
verified decision for the required outcome, context digest, gate and policy
epoch. A later action also rechecks the recorded live positive-source lifetimes required by authority §3. This changes eligibility for a future action and preserves the immutable historical decision. A stock closed-looking bead, a historical close event, a failed gate
or a field named approved can never discharge that protected predicate.
When importing a permissive legacy success path, bind a verified decision
policy or keep it an explicitly non-authoritative workflow indicator.

For pending attestation continuity, capture a deterministic eligible path
and its edge/node lifetime versions, credential/issuer binding, actor/count
key, protected eligibility-field revisions and proof receipt. Recheck each
stored witness at resolution. Removal and re-add, inactive→active or a
new eligible path do not revive a lapsed witness. A different witness for
the same counted identity may be used only if it was stored at submission
and remained continuously valid; limit stored witnesses and charge work.
Conservative invalidation on a changed covered generation requires explicit
fresh evidence. Pin the grant, policy and hierarchy components actually used.
A separately authorized new epoch retains rejected/inactive old observations.

A protected apply receipt includes canonical public request digest (excluding
ephemeral proof bytes but including proof purpose, actor, exact expectations,
method, payload, key and predecessor binding) and trusted lowered operation
digest. Look up a committed hit and reauthorize its stored result before
requiring retained plan bytes or nonce consumption. A mismatched request
cannot read the old result. A miss needs the complete retained plan, fresh
preconditions and verified proof. Restart/eviction after a lost reply
returns the original projected commit to the reauthorized caller. Fresh
operations cannot use this replay exception.

## Replay, time and public projections

* For pre-G retries construct the old receipt scope with the predecessor
  `driver.PrincipalKey` (kind plus ID), method, caller key and anonymous-only agent
  label via a sealed lineage mapping. Sponsor and caveats are reauthorization
  context. Changing those inputs never creates a new predecessor receipt scope. A node
  ID alone is insufficient. Carry forward the receipt's original expiry and
  canonical request hash. At preflight and in the committing transaction
  check both the new key and the sealed old key under canonical order.
  Conflicting hits or uncertain mapping refuse. A valid old hit reauthorizes
  and returns its original projected result. After the method's existing
  receipt horizon, use its documented expired-key semantics. Never choose an
  old descriptor merely because it would yield a hit. A changed context can
  read an audited result only through a separately authorized history route.
* A gate observation has independent permanence. On a fresh request for the
  same sealed attribution key/epoch/class/content, first reauthorize and look up the
  original private observation. If the epoch is pending, return a projected duplicate outcome without another count or proof consumption after the 24-hour ordinary receipt has expired. A fresh write to a terminal epoch follows the original precondition refusal. An authorized decision read or valid receipt can still expose the terminal result. Replaying a distinct method requires its own request authority
  and receipt namespace, even if it lowers to the same action. Preserve the
  named legacy repair of a pending-but-already-met count under that alias.
* Select one store-authoritative UTC instant at final admission after the
  last conflicting lock. Fence the accepted clock against the last recorded
  publication time, including after takeover. Refuse a regressing clock or
  uncertainty crossing a required deadline until the trusted clock catches
  up. Bind the accepted instant to changeset `Time`, proof/lease expiry,
  timeout precedence and protected receipt. Preserve any separate source
  timestamp as provenance. A bounded read uses a pinned evaluation instant
  and separately checks expiry at release. An operation cannot carry a
  pre-lock time across a contended lock or reconstruct time from client data.
* At an attestation or other gate-dependent write, evaluate a due deadline in
  the guarded operation before admitting the new statement. A read computes
  due status as of its snapshot and returns only the declared provisional
  view until an actual resolution commit. A due predicate never releases a
  protected action by itself. A fenced timer scans the certified
  (deadline,gate,epoch) index, at most 128 due items per pass, and backs off
  on storage contention. Its single operation capability admits only the
  declared timeout action of that epoch. Key it by the digest of length-framed
  (installation,incarnation,gate,epoch,deadline,policy,"timeout"). Restart
  resumes from the first uncommitted due item. A failed transition guard
  leaves the epoch pending with a typed diagnostic; no unbounded retry loop
  on a permanently refused item. Recheck when an observed guard fact changes.
* Original `GateResult{commit,state,approvals}` comes from the atomic
  observation/decision and the post-image at that commit. A public alias
  projects its five compatibility fields into the returned record by the
  installed policy, including `bead.get` and `gate.list`. History projects
  the original epoch at the requested revision. New storage never trusts
  those client-visible fields. Preserve method-specific stale, repeat, and
  timeout semantics in the compatibility adapter. Register authenticated
  gate writes explicitly when the installed policy permits that exact route.
* Compile a projection table for fields (including nested node refs), old and
  new actor descriptors, grants, memberships, attestation records and
  decisions. Govern before/after images, patches, record keys, resource
  filters, aggregates, omitted-row counts, event descriptors, error hints and
  retry metadata alike. A protected fact can be read only with the current
  separately authorized projection; admitting its containing bead does not
  imply that privilege. A6 redaction of personal/profile/evidence bytes
  leaves opaque counted identity and protected decision commitments. Forbid
  enumeration by graph fanout, total counts or search on invisible fields.
* New named views bind an effective schema and select caller-visible,
  declared projectable fields. Scalar equality/order require a fully covered
  typed index for all selected types. Refuse missing or hidden bindings before
  execution, with a non-enumerating error. Keep the Beads-only sort/query and
  string path aliases and type-group limitation on their current methods.
  Generalized type counts still obey #20. A neutral document fixture must
  project its own scalar field, sort it, page and count without using title
  or tracker fields. Protected employment/relationship predicates are only
  queryable on a specifically authorized projection.
* `on_delete: detach` accounts for every source edit, event and closure
  change, including the root deletion. With exactly one event per source
  plus root, 999 detaches can fit if all other bounds hold; 1,000 cannot.
  Overflow returns `scope_too_large` (event/operation) or
  `closure_too_large` (ordinary closure) before any mutation. Essential
  security revocations use their separate bounded denial publication.
* The existing chain deadline is 50 ms by default and admits configuration
  up to 100 ms. Run the full point-evaluation chain, issuer/graph context
  and selected readable fields within the effective budget. A timed-out
  authorization returns its existing typed result. The end-to-end Q4/Q5
  budget stays tighter than the maximum configured chain deadline. For the
  attained gate quorum at the 5,000-participant boundary retain elapsed
  prepare, matching, lock and commit times, work counts and largest record.
  Bounded work exhaustion refuses without publishing any statement or proof.

## Protected plan identity and callback order

The v2 management target is exactly one of `{kind:"base"}` and
`{kind:"scope",scope:{type,id}}`. Management requests selecting base
bypass DefaultScope injection for target selection. Authenticate any separate
request-context scope normally. For overlay management resolve exactly one R
scope type and immutable ID, then bind the canonical branch-zero identity. A slug belongs to the separate node-reference resolution route and is never a management scope selector. Reject missing type/ID, a slug member or mixed arms before creating a plan. Apply names
the same target and plan digest. The predecessor API retains its precise
serving-era selector/refusal. Schema/read/describe/check/history/diff use the
same target resolver as plan/apply in v2.

A plan records `plannedBy` and its read context for audit. The plan digest
binds the immutable target, revision, candidate, exact inventory, normalized
directives, proof requirements and source/postcondition digests.
The v2 plan may be prepared by an authorized agent. The interactive applier
reauthorizes with current authority, obtains (or reruns) the full authorized
inventory, and confirms the host-computed authority diff. The trusted confirmation surface shows the host-computed before/after authority impact, including affected scopes, issuers, entitlement gains and losses, protected gate consequences and maintainer reachability. Bind that summary and the retrievable full diff to the signed target and plan digest. Unknown or truncated material impact holds confirmation. Bind actual appliedBy, session incarnation, assignment ceilings,
immutable candidate, expected old head/facts and fresh proof to the apply
receipt. A less privileged planner cannot launder a hidden projection or
action through a different applier. A stale, partial or differently scoped
plan cannot be upgraded implicitly. The seed is independently applier-bound.
Pre-G preserves the exact-principal restriction in
`ontologyops.validatePlanPrincipal`. On both editions an existing
committed receipt uses the current-authority projection before returning
sensitive output.

The pinned `pipeline.Writer.pre` order is pre-image authorization, mutators,
normalize/effects planning, pure ontology validation (ordered prefixes and
final graph where required), post-image authorization, then validating-pre
subscribers on the fully attributed and masked proposal. Edition 2 keeps that
order and rechecks protected consequences on every post-mutator effect. User
validators cannot receive an unauthorized proposal. No callback executes
under commit locks. The post-prepare seal includes the validated prefix and
final observations. The protected commit validates the sealed proof and
ordinary request expectations again. Maintain the original bounded subscriber
snapshot (32 points and four queries per invocation) plus one bounded
operation-level union/route budget for fanout. A failure to cover a batch
refuses with a typed budget error. Splitting one request into many invocations
cannot turn the same unaffordable observation into a successful certification.

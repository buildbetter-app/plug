# Kernel ontology census

## Source boundary

This census describes the source at `b399c38266d1a44269cfe91c931d70084df59c9c`,
tree `65ef44ad620456d928b1d867e0f973b6da1de60d`. File and symbol references
in this document refer to that commit. The denominator under `internal/core`
is 250 production Go files, 151 Go test files and 39 other tracked files.
The inventory includes build variants. Following callers into the workflow
provider, composition root, wire methods and storage adapters is necessary
because the same public request can use different implementations.

| Family under `internal/core` | Production Go files | Go test files |
|---|---:|---:|
| model, port, recordimage | 26 | 17 |
| ontology, ontologymigration, ontologyops | 25 | 13 |
| pipeline, service, viewops | 94 | 49 |
| events, checkpointmeta | 7 | 3 |
| authz, scopeclosure, scopecoverage, scopemigration, scopeprojection | 18 | 13 |
| dumpformat, nativeprojection, restore, sourceprovenance | 80 | 56 |

The file inventory is reproducible with `git ls-files internal/core`. The audit
used Go tokens, identifiers, dispatch tables, branch conditions, callers and
the assertions for each public operation. A literal search alone misses facts
such as the default exclusions spelled `"mole" + "cule"` and `"r" + "ig"`.

## Landed contracts

| Contract | Current authority and limits |
|---|---|
| Allocation and names | A marked source can declare one store-wide allocator and a trusted host prefix resolver. Identity-enabled rows have a core name and nullable slug. String title is a compatibility alias subject to ownership, precondition and history rules. Legacy parent-counter IDs remain stable. See `ontology/types.go`, `pipeline/creation_identity.go`, `recordimage/document.go` and `scopemigration/read.go`. |
| Relation declarations | `EdgeKinds` declares property types and optional covering/equality indexes. `ScopeTypes` and `ScopeRelations` bind endpoint eligibility, activity, nesting, cardinality and overlay selection. Their keys are data. Runtime requires durable source/index/closure coverage. `ontology.Source.Candidate` only compiles a candidate. `ontologyops.NewCoverageBuilder` inventories both ordinary graph and installed workflow contributors. |
| Typed fields and guards | The three source constructors have distinct historical shapes. `LegacyDefaultDocument` omits priority/template fields. `DefaultDocument` declares integer priority 0–4 default 2 and boolean template default false. `DeclaredDefaultDocument` also replaces the stock `not_template` guard with `field_equals`. The stored migration revision selects the decoder and implicit rules. See `ontology/default.go`, `types.go` and `source.go`. |
| Ready order | Type `ReadyOrder` takes precedence over workflow `ReadyOrder`. Marked tuples compare typed scalars without numeric rounding. The declared default sorts by priority, creation instant and ID. Unmarked sources use the 48-hour classifier. `DerivedSortKey` is an optional version-bound rank projection. Separate certified SQL scope-ready indexes support an ordinary row-local subset. See `ontology/behavior.go`, `service/ready_order.go`, `pipeline/ready_sort.go` and `storage/sourceindex/edge_property_sql.go`. |
| Typed scopes and provider authority | Scope identity comes from typed refs, declared relations and authenticated coverage. Historical legacy names come from the sealed mapping. Workflow routes, run bodies, private partitions and checkpoint generations retain separate authority. One typed scope can include both ordinary nodes and provider items. See `projects-as-nodes.md` and `ontologyops/coverage.go`. |

## Graph prior inventory

An ordinary local dependency points from dependent to blocker. Both canonical
Parent and a retained local `parent-child` link can represent a child-to-parent
relation. If both exist they must agree. External endpoints have an explicit
discriminator. A same-spelled local ID cannot satisfy an external dependency.

| Surface | Behavior at the audited commit | Source |
|---|---|---|
| Link admission | One relation per typed source/target pair across kinds. Kind replacement requires unlink. Typed properties and metadata have separate update rules. Local self-links refuse. Existing endpoints are required for every local kind. An opaque custom relation is inert for scheduling. | `pipeline/prepare.go` link/unlink, `pipeline/dependency.go`, `model/changes.go` |
| Hierarchy | Single logical parent, ordered detach/reparent, independent child-ID allocation. A property-bearing retained link and parent metadata have distinct representations. A parent change does not move the child's scope. | `pipeline/hierarchy.go`, `prepare.go`, `service/hierarchy_guards.go` |
| Cycle and ancestry admission | Acyclic **union** of Parent, local `parent-child`, `blocks` and `conditional-blocks`. Separately, links of kinds `blocks`, `conditional-blocks` and `waits-for` cannot join ancestor and descendant in either direction. Hard deletion checks surviving incoming references and outgoing links. | `pipeline/graph_validation.go`, `blocking_hierarchy.go`, `hierarchy_indexed_graph.go` |
| Cycle reporting | Base reporting traverses local blocks and conditional blocks. Optional tracks can complete a return path through a blocking edge. A pure tracks loop is excluded. Reporting redacts hidden positions and uses its own scope and counting rules. | `service/cycles.go`, `cycles_workflow*.go`, `storage/sourceindex/cycle_topology.go` |
| Certificates | `core/graph-validity/v2` requires the same nonzero revision as `graph/blocking` and active typed-write coverage. Incoming source-link coverage enumerates four fixed kinds. Empty covered groups and unavailable indexes have different meanings. | `pipeline/graph_validation.go`, `source_indexes.go`, `storage/driver/source_links.go` |
| Hierarchy reads and disclosure | Current/history hide unreadable local endpoint details. Hidden parents can disclose existence. Blocked counts unavailable reasons without disclosing endpoints. Direct explanation uses three-valued verdicts, endpoint-specific visibility and hidden counts. A hidden dependency outside the selected scope can affect truth. | `service/direct_blockers.go`, `blocked.go`, `history.go`, `scope_reads.go`, `viewops/run.go` |
| Import and provider edges | Native `related` can map to `relates-to`. Opaque metadata, typed external arm, absent SQL metadata and explicit empty JSON retain distinct meaning. Provider-local `closed` supplies terminal truth. Its conditional edge to another provider item cannot observe a failure outcome. Mixed writes fence the checkpoint and graph. | `dumpformat/edge_metadata.go`, `nativeprojection/planner.go`, `service/workflow_bridge.go`, `plugins/workflow/source_graph.go` |

### Membership, guards and public explanations

For the table, **T** means the target's own effective ontology says completed,
native done or canceled. **F** means literal category `completed` and outcome
`failure`. Let **O** mean at least one open child and **C** at least one
terminal child of the spawner. Missing coverage or failed I/O must remain
distinguishable from a complete group containing zero children.

| Input | Ordinary ready and transition checks | Blocked report / direct verdict |
|---|---|---|
| `blocks` | Satisfied by T. External or unavailable target cannot discharge it. | Blocked can count an unresolved reason. Direct verdict distinguishes unknown. |
| `conditional-blocks` | Satisfied by F. A terminal success, cancel or native done/success does not discharge the condition. | An unsatisfying terminal target can still be a display reason. Audit emits condition-change data. |
| `waits-for`, no typed predicate | T(spawner) OR every direct child terminal. An empty set satisfies. | Direct verdict has the spawner shortcut. Blocked applies the child test and independently decides whether to show a spawner. An open spawner can be displayed for a satisfied wait, a terminal one omitted for an unsatisfied wait. |
| `waits-for`, typed predicate | `(!O || (any_children && C)) && (!also_blocks || T(spawner))`. Both parent representations contribute children. | Direct verdict may return unknown for incomplete child facts. The independent spawner display rule still applies. |
| Manual and inherited blockage | Boolean `fields.blocked` excludes subject and ready ancestors. A direct close guard sees subject and direct blocker facts. A direct claim also checks ancestors. Ready rejects an external parent on the subject. Ready walks past terminal ancestors, ignoring their blocker links while retaining their manual blocked check. | Blocked excludes literal `pinned` and terminal subjects, ignores the manual field as a direct reason, and propagates blocked seeds through hierarchy. Direct display reasons take precedence over parent fallback. Get has its own field/provider projection. |
| Imported defer | Literal `deferred` plus protected native status provenance enables the imported parent time exception. Direct children compare the defer time. Grandchildren still inherit blockers but skip that timer. | Source restoration and the installed provider have separate status mappings. |

These rows are exercised by different code in `service/graph.go`,
`ontology.go`, `hierarchy_guards.go`, `direct_blockers.go`, `blocked.go`,
`workflow_bridge.go`, `pipeline/audit.go` and `plugins/workflow/workflow.go`.
The default ordinary close guard also checks direct children. Adding or
reopening a child can recheck its parent's existing guarded terminal status.

## Ready, claim and field prior inventory

| Surface | Current contract | Source |
|---|---|---|
| Membership | Type eligibility, active workflow/status, unstarted/active category, implicit legacy template or applicable marked claim-field guards, direct/ancestor dependencies, time, leases, scope and permissions. The general reader evaluates full membership before ranking visible candidates. | `ontology/behavior.go`, `service/graph.go`, `reads.go`, `selection_filters.go` |
| Default type selection | Public ordinary Ready excludes merge-request, gate, molecule, rig, agent, role and message. Source alias preference is `_plug_native_type`, `beads.source.source_type`, `beads.source_fields.issue_type`, stored type. Explicit type can opt in. Ordinary ClaimNext skips the exclusions and alias rewrite. Provider items have their own type and owner filter. | `ontology/behavior.go`, `service/ready_types.go`, `reads.go`, `plugins/workflow/workflow.go` |
| Ordering and cache | Recent means creation ≥ evaluation time minus 48h, tuple `(0,priority,createdAt,id)`. Older rows use `(1,999,createdAt,id)`. P0–P4, P2 default. Rank cache maximum lag 60s inclusive, same revision and creation instant, with validation against classification. Metadata-only restamp may leave old cache. Marked tuple currently also requires genuine creation time, even for a different declared sort. | `service/ready_order.go`, `pipeline/ready_sort.go`, `ontology/behavior.go` |
| Consumers | Plain Ready offset is live. Combined page binds the provider generation, valid-until, ordered IDs and durable revision. Guarded pages bind an authorized membership commitment. Certified SQL continuations use order-key/member-ID keysets. Count covers all authorized rows. Claim rotates only equivalent legacy positions, retries a selected candidate and proves terminal null under Head, including provider and scope fencing. Replay reauthorizes the previously selected result or null. | `service/reads.go`, `ready_count.go`, `service.go`, `scope_reads.go`, `server/authzrpc/ready_compiled.go`, `workflow_claimnext.go` |
| Query predicates | Fixed priority selectors accept 0–4 in the legacy field contract. Label selectors have all/any/exclude semantics. Unassigned tests stored lease/claim presence. An expired lease and no lease can differ. Ready parent filtering is transitive, history and Blocked use direct children. | `service/selection_filters.go`, `parent_filter.go`, `reads.go`, `history.go` |
| Leases | Claim/release/recovery/heartbeat use actor, anonymous label, active storage epoch, TTL, durable lease and quiet checkpoint overlay. Default TTL 5m, minimum 1ms. Same-owner and expired-owner cases are distinct. The provider has its own claim image and deadline comparison. | `pipeline/options.go`, `claim_recovery.go`, `lease_overlay.go`, `service/heartbeat.go`, `plugins/workflow/workflow.go` |
| Stamps and settlement | Method-specific `startedAt`, `closedAt`, `closeReason` and optional close comment. Same-status settlement preserves first time. Start comes from a real claim. Reopen/release/defer can clear settlement. Missing historical stamps stay absent. Application clock, durable commit time and native import instants differ. | `pipeline/lifecycle.go`, `ordered_close.go`, `service/ontology.go` |
| Labels and assignment | Legacy labels deduplicate, sort, bound 255 Unicode scalars and inherit from the immediate parent on create. Marked fields and provider labels have their own shapes. Rename has revision and batch constraints. Imported assignee, lease holder, provider claim and verified actor are distinct facts. | `pipeline/labels.go`, `service/label_rename.go`, `recordimage/document.go`, `authz/mutation.go` |
| SQL | A covered row-local marked scope query may use ordered SQL or complete grouped count. Dynamic members, due lease deadlines, uncovered projection, parent/label/priority/unassigned/excluded-type filters and ClaimNext have distinct fallback rules. For small authorized ref sets the engines use an indexed member probe. Raw driver query is a record paginator. | `service/scope_reads.go`, `server/authzrpc/ready_compiled.go`, `storage/sourceindex/edge_property_sql.go`, SQLite and Postgres schemas |

### Reference fixtures

The B01 public native capture has SHA-256
`30741ec284a9dfffadde302cf8fdccac4b51f04ee14f3cf26c1e6539d722a47f`.
Its provenance includes a failed owning run. B23's native history archive
has SHA-256 `6bb282aa991fdf3f22527fa171808acfdef65b158b259c83c3badf3cdc153c8d`.
Distinct baseline oracles include `//internal/integration/b01readyorder:b01readyorder_test`,
`//spec/cardb02:blocked_public_test`, `//spec/s1-b05-b08:acceptance`,
`//spec/cardb23query:public_query_test`, `//internal/integration/graphacceptance:graphacceptance_test`
and both scoped graph and query performance targets in `//internal/integration/scopequeryperf`.

## Workflow, field and callback priors

| Surface | Source behavior and authority |
|---|---|
| State machine | Ten category spellings, six slot names. Completed defaults to success and can carry failure. Native done only admits success. All live workflows require close/reopen, with initial defaulting to reopen. Claim is required when a non-excluded type can enter a ready category. Claim targets started/wip, close completed/done success, reopen unstarted/active, fail completed failure, cancel canceled, defer backlog/frozen. Overlapping matching rules conjoin. `ontology/compile.go`, `runtime.go`, `types.go`. |
| Intent | Exact create target can be another active nonterminal status. Exact close/reopen target must satisfy that slot's category and outcome. Generic patches cannot touch status even with the old value. The tagged batch union has explicit create and close arms, and ordered close supports prefix-image expectations. Release lowers to reopen. Same-status close settlement retains the first instant/reason. `model/changes.go`, `pipeline/ordered_close.go`, `service/ontology.go`, `service/service.go`. |
| Guard vocabulary | Field presence, typed equality, fixed template, direct open children, blockers, evidence kinds, resolved gate kinds, permission. Missing observations refuse a guard. Typed comparison uses final owned/defaulted fields. Transition permission uses the trusted actual from/to, method, scope and resource. Fixed-policy authority is method-specific. The wire has no free choice of transition intent via fields. `ontology/runtime.go`, `service/hierarchy_guards.go`, `server/authzrpc/lifecycle.go`. |
| Ordinary fields | Primitive domains string, strings, enum, boolean, integer, number. Numeric bounds are signed integer bounds. Typed field ownership must be an admitted mutator, missing owner degrades writes. Status/type/project/metadata/id and special await names are reserved in the field schema. Stored body also carries parent and metadata, links, comments, attachments, lease, archive and lifecycle members. `ontology/{compile,check,schema}.go`, `recordimage/document.go`. |
| Await | Permitted independent of type or resolver. `await_type` ≤32 Unicode scalars and `timeout` nonnegative signed int64 nanoseconds are create-only, including same-value touches. `await_id` ≤255 scalars. Ordered `waiters` preserves duplicates, up to 65,535 encoded JSON bytes, explicit public null normalizes to empty. Both per-operation and final validation apply. `ontology/await_members.go`, `service/await_members.go`. |
| Gate | Five distinguished names are `gate_kind`, `gate_state`, `gate_approvals`, `gate_approval_count`, `gate_details`. Gate settlement dispatches by method and resulting state. List uses literal type gate, hides the close-slot status by default, zero limit means unlimited, and the CLI check operation uses the await-type filter of `gate.list` **after** the limit. `ontology/{gate,runtime}.go`, `service/{gate,gate_listing,ontology}.go`. |
| Registered callbacks | Manifest supplies phase, read/own maximums, dataflow order, field masking and time budget. Core validates final proposals after mutators. Validating-pre adapters and planner manifests already have routing/coverage semantics of their own. The live writer's final timestamps/leases follow validation. Post failures produce warnings after commit. `pipeline/{apply,callbacks}.go`, `server/pluginhost/{load,adapters,fields}.go`, `ontologymigration/planner.go`. |

## Identity, policy and gates

| Boundary | Source behavior |
|---|---|
| Verified identity | The wire model carries kind/id and optional sponsor/caveats. Six kinds are anonymous, user, agent, service, plugin and system. Authn admits a narrower public actor/sponsor shape than the historical gate evaluator. No-provider admission yields a single anonymous caller on loopback. A scoped token requires an installed authorizer. Host-deputy and system identities have trusted origins. `model/principal.go`, `server/authn/{authn,session}.go`. |
| Presence | OIDC interactive user sessions can be checked for liveness. API-key authentication does not supply that proof. Ordinary manual gate approval does not require an interactive session. Anonymous ontology apply accepts an echo of the plan digest. Authenticated apply checks the live user and proof fields. A5's operation-bound one-use proof protocol has broader obligations. `internal/plugins/authnoidc/session.go`, `server/ontologyrpc/bind.go`. |
| Finite policy | `SubjectRef` accepts user/team. Actions read, modify, importBulkHistory, transition and override_guard, resources bead/project/history, grant scopes authority/team/project/node. Prepared expressions support true/false, AND/OR, principal/sponsor kind, grant, active project and one-hop team involvement. Installed chain defaults deny, forbid wins, restrictions intersect. A pass alone grants nothing. `authz/{types,filter,chain,prepared}.go`. |
| Grants and callers | Fixed tuple set admits user-admin at authority, user-member at team and user/team-involved at project/node. Chain method allowlist is exact. Actor and sponsor caveats intersect across actions, refs, projects and scopes, including empty sets. Registration, typed membership and live activity are independent checks. The stock checker can bind host-supplied facts and a default caller epoch. MutableFacts fences replacement with a derived revision. Generic selection on SQL drivers and the narrow certified Ready path have different capabilities. `internal/plugins/authzfixed`, `server/authzrpc/{authority,authzrpc,scope,slice,checker,ready_compiled}.go` under `internal`. |
| Manual counts | Minimum positive uint32, default one. Humans collapse a user to itself or an agent/service to the terminal user sponsor. Principals count executing identities, including plugin and excluding system. Anonymous canonicalizes to one and cannot contribute at a multi-approval threshold. Receipt replay precedes live terminal-state evaluation. A duplicate on a recovered pending image can settle it without an additional approval event. `ontology/gate.go`, `pipeline/gate.go`, `service/gate.go`. |
| Reports | Nonmanual pending/stale accepts success or failure, updates optional details, recomputes existing count, adds no approval. Terminal maps to close/fail. The stock no-policy report path does not verify the named resolver as the caller. The installed finite-policy service does not register gate writes. Timeout/escalation configuration is broader than stock execution. `service/ontology.go`, `server/rpc/service.go`, `server/authzrpc/gate_listing.go`. |
| Attribution and disclosure | Receipt keys use verified kind/id, plus agent label only for anonymous. Request, grant and replay projection are independently bound. Existing actor masking walks designated paths in bead, workflow and memory images. Arbitrary gate approval data and details need their own typed disclosure paths. Events record executing actor, and emit a slot event before companion gate events when applicable. `model/{audit,events,principal_projection}.go`, `storage/driver/keys.go`, `pipeline/audit.go`. |

## Remaining host and historical assumptions

* The view grammar fixes scalar selectors including title/status/type/project,
  label predicates, a special epic-progress grouping and visibility caps.
  Relationship displays and history have separate field projections.
  `viewops/{service,run,label_predicate}.go`, `service/history.go`.
* The physical resource family and RPC vocabulary still say bead. A separate
  memory record and the installed workflow's item/run IDs, active/durable
  routes, provider statuses, lease duration and checkpoint namespaces carry
  meaning. The source provider supplies a default issue type in some paths.
  A changeset and its event descriptors have fixed method, slot and resource
  arms, including the anchored conditional-edge notice. A historical changeset
  may predate descriptors. `model/{changes,audit,events}.go`,
  `pipeline/{memory_overlay,source_operations}.go`, `plugins/workflow`.
* ID format, counter width, prefix ownership, dotted child depth and imported
  allocator strategies have versioned behavior. Scope membership, parentage,
  provider partition and installation authority are four independent facts.
  Identical text across these namespaces does not establish identity.
  `pipeline/{allocator_population,creation_identity,hierarchy}.go`,
  `scopeprojection/projection.go`, `dumpformat`, `sourceprovenance`.
* Portable status projection and native status catalogs differ. The portable
  mapper collapses deferred, blocked, pinned and frozen into backlog. The native
  catalog preserves open/active, closed/done-success, in_progress/hooked/blocked
  in wip, and deferred/pinned in frozen. Its slots and per-project overlays
  differ from the stock issue workflow. Imported metadata is provenance.
  Forward import, Plug-native restore and retired reverse conversion are
  separate contracts. `dumpformat/status_categories.go`,
  `nativeprojection/{planner,image}.go`, `restore/archive.go`.

## Migration and current admission

1. The pure planner supports map_type, map_status, set_field, convert_field,
   drop_field and exact grandfather. The stored public plan admits only
   typeMappings of kind map_type. It replaces a whole base or overlay and
   compares independent inventory and scan digests. It validates candidate
   target-status guards and a complete validating-pre manifest. A reported
   failure and an unobserved fact have different dispositions.
2. Typed reads can resolve an overlay through the selected scope. The marked
   plan lowering still uses the internal Project selector. Its row observer
   only understands selected embedded links, sets NoOpenChildren for its
   supported graph, and misses canonical Parent-backed children. It does not
   construct the full graph of all proposed row changes. Gate facts and
   installed-authorization policy revalidation are limited. The stock host
   with an installed authorizer leaves protected ontology apply unbound.
3. Above 5,000 **affected** rows the pure planner refuses. A source-changing
   protected commit has at most 999 byte-changing beads under the separate
   1,000-event limit. Counting the entire scanned population against either
   bound would change admission. A ready report can presently exceed the
   publishable event budget.
4. The source field migration revision, authenticated projects-as-nodes
   marker/mapping/receipt and certified index publication have distinct proofs.
   Protected apply rechecks exact source and after-images, returns a durable
   receipt on authorized replay and refreshes from current storage. Shadow
   cutover and restore use dedicated driver transactions outside the ordinary
   Writer. Imported source-plane checkpoints and marked streaming restore
   have additional unsupported cases. Coverage from an ordinary bounded
   restore cannot certify those cases.

Sources include `ontologymigration/{planner,directives,guards,types}.go`,
`ontologyops/{source,reads,rows,coverage,plan,apply}.go`,
`pipeline/{protected,protected_coverage}.go`, `scopemigration/{read,replay}.go`,
`server/{ontologyrpc/bind,composition/config}.go` under `internal`, and the
scoped rehearsal and converter round-trip integration targets. These differences
are inputs to the successor design and its acceptance tests.

## Baseline execution

On the source pin above, a fresh uncached Bazel run executed and passed
`//internal/core/ontology:ontology_test`, `//internal/core/authz:authz_test`
and `//internal/core/ontologymigration:ontologymigration_test`. The same
three Go packages passed with `go test -count=1`. These checks exercise the
existing compiler and evaluators. Generalized compilation, native replay and
Q4/Q5/Q6 performance require their own candidate receipts. The historical A5
measured workload missed its latency budgets on both engines.

### Route-specific source checks

The stock domain service exposes gate approval and report for installed gate
kinds. The finite-policy registry exposes gate listing. The CLI's gate check
uses the await-type projection of the gate.list RPC. A resolved gate produces
no live GuardFacts.Gates value for a different node's transition at this pin.
Explicit close selectors, even one equal to the default, refuse under the
installed lifecycle policy. All four await members pass final create validation
and refuse CreationFields in certified identity preallocation. Their declaration
is reserved in the legacy schema.

The selected G1 and B08 Bazel targets passed on draft commit
`87b5f9123dc05064a76a59af32221c69767d5bee`, whose runtime sources equal the
census pin. The B08 log lists memory, SQLite and PostgreSQL. A separate Go
overlay probe exercised the two await evaluators under both source editions.
See `server/authzrpc/checker.go` at the explicit close check,
`service/ontology.go` in the guard observation path, and
`service/creation_identity.go` at `CreationFields`.

### Named view projections and marked local opening

`internal/core/viewops/service.go:657` accepts only type grouping with
explicit fields for summaries. `supportedSort` at 705 is a closed list, and
`supportedField` accepts only title, description and status below
`fields.*`, alongside whole-envelope projections. `viewops/run.go` separately
parses the finite scalar query. Rename tests for generic fields must cover
each entry. `internal/cli/local.go:193` refuses a migrated scope epoch and
directs the caller to the configured server. Existing local auto-creation
and the proposed explicit edition-2 initializer have different contracts.

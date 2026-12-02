# Beads compatibility inventory

The historical draft pin below binds the baseline discovery. Run the published oracle on the current review candidate; its receipt supplies the executing SHA, tree and parent.

## Completion contract

Done = the selected legacy method, edition, serving epoch and owner plane each
have a compatibility disposition, proven by a source-checked registry inventory,
a differential guard witness and, for integrated acceptance B, exact normal-route
before/after requests and committed evidence. A catalog descriptor or a slot-only
allow is insufficient evidence of route or effect parity.

This Phase 1 receipt binds reviewed HEAD
`87b5f9123dc05064a76a59af32221c69767d5bee`, tree
`9fe111ebe6a50b2d45f05edf2dbd25efb1d85e88`, parent
`aa7cc241c5b2a9b36c0bddb19dbbdf0563fc5a18` and production source base
`b399c38266d1a44269cfe91c931d70084df59c9c`. The intervening changes are
documentation. Use Go 1.26.10. The Phase 1 status applies to the inventory
and bounded source differential below. Integrated candidate evidence belongs
to acceptance B.

## Resolve the compatibility cell

Identify an invocation by `(entry point, registered method + argument form,
effective source edition and digest, serving R epoch, owner plane, policy)`.
Select the effective document using trusted target/overlay binding and the
pinned read or write snapshot. Keep reader and writer epoch, checkpoint owner,
candidate content version and authority generation in evidence. Addressing
epoch and ontology field marker are independent. A historical read uses the
retained content and ontology at its revision and the applicable current
authority projection. A post-G compatibility alias retains the admitted
pre-G cell and its receipt identity. A changed capability needs an explicit
plan disposition.

| Axis | Values and selection |
|---|---|
| Edition | Use `U0` for the historical `LegacyDefaultDocument`, `U1` for `DefaultDocument`, `D` for a field-marked declared document, `N` for the native Beads category catalog, and `P` for portable Beads mapping. Append the effective overlay digest. `internal/core/ontology/{default,source}.go`, `internal/core/dumpformat/{status_categories,migration}.go`. |
| Serving epoch | `R−` uses legacy project selectors. `R+` uses typed scope and named-node admission with generation/coverage fence. Pick the private provider partition from trusted scope resolution. An R-marked ledger opened through the local CLI refuses with `unsupported`. `internal/server/rpc/{server,node_references}.go`, `internal/core/service/scope_reads.go`, `internal/cli/local.go:193`. |
| Owner | `durable` contains ordinary core rows including native imports. `provider` owns private workflow item/checkpoint state. `mixed` joins both at matching pinned evidence and uses a joint publication path for coupled writes. `historical` can cover retained durable and admitted provider images and receipts. `archive` is administrative import or restore. |
| Policy/host | `S` is `composition.Runtime.bind`, with the stock anonymous profile when no auth provider or policy is configured. Host-configured authorizers, providers and OIDC change admission on that composition. `F` is the separate finite-policy `authzrpc.New` host seam. `L` is `cli.OpenLocal` with normal in-process dispatch. The configured ontology/compaction path and policy are capability inputs. `internal/server/composition/config.go:1086`, `internal/server/authzrpc/authzrpc.go:143`, `internal/cli/local.go:81`. |

The preset derives these sets from the effective v1 categories and outcomes.
Preserve source keys and archival separately. A key can belong to several
sets.

| Source categories | Preset membership |
|---|---|
| `triage` | Outside ready, started, backlog and terminal. |
| `backlog`, `frozen` | Backlog. Keep literal `pinned` and imported `deferred` in the consumer rows that read them. |
| `unstarted`, `active` | Ready-category set used for reopen target and claim source admission. Each query adds its own eligibility facts. |
| `started`, `wip` | Started. |
| `completed` | Completed and terminal. Default success and explicit failure are separate subsets. Only failure in this category satisfies conditional-blocks. |
| `done` | Native completed and terminal, with success. |
| `canceled` | Terminal outside completed. |

Use `ontology.Category` and `SatisfiesConditionalBlocks` as the source
oracle. Lower the legacy claim source by intersecting every rule source
selector, including omission, with the ready-category set. Keep parent
invariant rechecks independent of claim source admission.

### Registered surface

The executable inventory reads this table and compares exact method sets with
actual binder registrations or direct Go AST call sites. The domain lists
include interface-registered routes whose handlers may refuse when the
underlying capability or data is absent. The host rows record which binder
is called. Method availability also depends on RPC discovery/admission and the
caller. Discovery probes should exercise the real request after listing methods.

<!-- registry-inventory -->
| ID | Registry or call site | Exact bindings |
|---|---|---|
| `domain` | `rpc.BindService(*service.Service)` without event provider, S/L base | `bead.get` `bead.ready` `bead.create` `bead.update` `bead.claim` `bead.claimNext` `bead.comment` `bead.close` `bead.reopen` `bead.defer` `bead.cancel` `bead.fail` `bead.link` `bead.unlink` `tx.apply` `history.query` `bead.blocked` `gate.list` `bead.cycles` `admin.compact` `history.revert` `agent.brief` `memory.get` `memory.list` `memory.save` `memory.delete` `gate.approve` `gate.report` `x.workflow.invoke` `x.workflow.run.promote` `x.workflow.run.demote` `history.get` `history.diff` `admin.health` |
| `domain+event` | Same base with `EventListConfigured`, L and event-capable S | `bead.get` `bead.ready` `bead.create` `bead.update` `bead.claim` `bead.claimNext` `bead.comment` `bead.close` `bead.reopen` `bead.defer` `bead.cancel` `bead.fail` `bead.link` `bead.unlink` `tx.apply` `history.query` `bead.blocked` `gate.list` `bead.cycles` `admin.compact` `history.revert` `agent.brief` `memory.get` `memory.list` `memory.save` `memory.delete` `gate.approve` `gate.report` `x.workflow.invoke` `x.workflow.run.promote` `x.workflow.run.demote` `event.list` `history.get` `history.diff` `admin.health` |
| `fixed` | `rpc.BindService(*authzrpc.GuardedService)` and `claimrpc.Bind`, F | `bead.get` `bead.ready` `bead.create` `bead.update` `bead.claim` `bead.claimNext` `bead.comment` `bead.close` `bead.reopen` `bead.defer` `bead.cancel` `bead.fail` `bead.link` `bead.unlink` `tx.apply` `history.query` `bead.blocked` `gate.list` `bead.cycles` `x.workflow.invoke` `x.workflow.run.promote` `x.workflow.run.demote` `history.get` `history.diff` `bead.release` `bead.heartbeat` |
| `ontology` | S with configured ontology and no protected apply adapter | `ontology.get` `ontology.describe` `ontology.schema` `ontology.check` `ontology.plan` `ontology.history` `ontology.diff` |
| `ontology+apply` | S configured ontology with `ProtectedApplyEnabled` | `ontology.get` `ontology.describe` `ontology.schema` `ontology.check` `ontology.plan` `ontology.history` `ontology.diff` `ontology.apply` |
| `views` | S `viewrpc.BindWithConfig` | `view.run` `view.explain` |
| `archive` | S/L `rpc.BindAdmin` | `admin.dump` `admin.restore.begin` `admin.restore.chunk` `admin.restore.finish` |
| `collaboration` | S `collab.Bind` | `session.open` `session.close` `presence.set` `presence.list` |
| `watch` | S `watchhttp.Adapter.Register`, presence conditional | `event.subscribe` `event.unsubscribe` `view.watch` `bead.watch` `presence.watch` |
| `typed-additions` | `rpc.newServer` with node reference access and selected R+ authority | `node.resolve` `node.capabilities` |
| `discovery` | `rpc.Server.registerDiscovery` | `server.hello` `rpc.methods` `rpc.describe` `rpc.discover` |
| `stock-binders` | `composition.Runtime.bind` | `rpc.BindService` `ontologyrpc.Bind` `rpc.BindAdmin` `collab.Bind` `viewrpc.BindWithConfig` `watchAdapter.Register` |
| `fixed-binders` | `authzrpc.New` via `newWithClock` | `rpc.BindService` `claimrpc.Bind` |
| `local-binders` | `cli.OpenLocal` | `rpc.BindService` `rpc.BindAdmin` `rpc.New` |
<!-- /registry-inventory -->

On F the gate list is guarded. `gate.approve`, `gate.report`, `ontology.*` and
`view.*` have no handler in that constructor. On S/L `bead.release` and
`bead.heartbeat` have no handler. There is no `gate.check` or `ready.count`
method. Await-type checking takes the `gate.list` argument. Ready count is
`bead.ready` with `countOnly` and optional `groupByType`. `gate.attest` and
`node.transition` are candidate methods. Catalog availability alone never
fills an unavailable cell. A custom embedding of a binder is its own
profile. The CLI server command enters S through `composition.Open`,
the remote client sends the same RPC methods and local enters L through
`OpenLocal`. See `internal/cli/{run,server}.go`. The legacy no-provider
profile admits an anonymous actor on loopback. Configured S without a read
or write authorizer can bind `ontology.apply` and accepts the anonymous
digest-echo proof, or requires a live interactive session on its user arm.
Configured authorization disables that apply route. These legacy proofs
supply no new identity authority. See `internal/server/authn/{authn,session}.go`,
`internal/server/composition/config.go:1157` and
`internal/server/ontologyrpc/bind.go:139`. `internal/server/rpc/service.go:207,373,379,634`,
`internal/server/rpc/gate_listing.go:16`, `internal/cli/gate.go:15`.

### Durable transition and field consumers

| Method/intent | Editions, planes and translation | Source anchor and required B comparison |
|---|---|---|
| `bead.create`, `tx.apply` create | Durable all editions. Omitted or explicit initial uses create admission. Exact noninitial must resolve a declared nonarchived nonterminal status and satisfy every matching rule from initial using create facts, including direct blockers and the actual create/transaction permission request. Stock `in_progress` uses template+direct blockers+permission, `backlog` uses permission, native `hooked` uses the native WIP initial-to-target rules. The core assigns normal system create times. No claim lease or lifecycle start/close effect. Ordered follow-up changes keep the original create intent. | `service.CreateWithOutcome`, `service.Ontology.validate/observeTransitionGuards`, `ontology.Effective.CreateStatus`, `ontology.Validate`, `pipeline.Writer.lifecycleTimes`. Assert omitted/equal/empty/null/alternate/terminal/archived targets, typed create plus later patch, denial and stored fields/timestamps/lease. |
| `bead.claim`, positive `bead.claimNext` | Durable all editions. Fresh claim reads direct blockers, manual flag, and ancestors. Terminal ancestor links are skipped while its manual flag is still checked. Native literal `deferred` plus native provenance applies the timer only to direct children; equality admits and a later time refuses. Stock claim also requires unstarted and eligible work, and installed transition permission. Queue selection is a distinct consumer. Different holders, expired vs absent lease and same-holder repeat keep their existing admission precedence. Same live holder skips the slot and keeps its lease and start instant while ordinary final validation still applies. | `service.ClaimWithOutcome`, `service.Ontology.validate`, `service.Ontology.readyAncestors`, `pipeline/{lease_overlay,lifecycle,prepare}.go`. Compare actual start, holder/anonymous label/TTL, `bead.claimed`, refusal and replay including provider owner. |
| `bead.close`, `tx.apply` close | Durable and mixed. Exact target may name an available completed-success status, including native `done` keys. For the omitted arm use the installed close slot. An explicit key, including explicit-equal, remains distinct in admission and digest. F's lifecycle policy forbids any explicit close selection for named and ordered close. Require all matching broad and source rules. Close reads direct blockers and also provider children. Same-target settlement rechecks applicable guards, preserves first reason/instant and may add the requested comment. Ordered close validates each prefix and final invariants, with original target and expectations. | `service.CloseWithOutcome`, `service.Ontology.closeSettlement`, `service.sourceOrdinaryCloseGuard`, `ontology.ValidateCloseSettlement`, `pipeline.Writer.prepareClose`, `server/authzrpc/checker.go:348`, `internal/integration/g1exactstatus/{lifecycle,installed_user}_test.go`. Compare lost response/replay, same-target new key, earlier vs later child operation, explicit equal on F, no changes on refusal. |
| `bead.reopen`, `bead.defer`, `bead.fail`, `bead.cancel` | Durable. Reopen exact targets must be declared ready-category destinations with existing rules. Fail uses durable child facts, while fail/cancel slots are unavailable for native catalogs. Preserve broad-rule exits from archived sources where the v1 evaluator admits them, and reject archived exact destinations. Terminality and exact conditional-block failure criteria are separate. Reopen/defer clear first-close fields and retain last start. Fail/cancel settle using their own events and stamp. | `ontology.{LifecycleStatus,Validate}`, `ontology.Effective.SatisfiesConditionalBlocks`, `pipeline/lifecycle.go`, `service.lifecycle`. Compare archived escapes, failure/cancel vs success, and native unavailable slot through bound method. |
| `bead.release`, `bead.heartbeat` | F binds both. Release goes through the release Writer seam and reopen guard using its method binding. Live holder can release own claim; trusted system recovery has a grace/expiry path and recovery event. Release clears lease/settlement and retains prior start. Heartbeat advances its quiet owner checkpoint, with no graph revision, and returns the effective expiry. Same-holder claim, release and heartbeat are separate cases. | `server/claimrpc/service.go:35`, `service.ReleaseWithOutcome`, `service.HeartbeatWithOutcome`, `pipeline/claim_recovery.go`, `internal/core/service/claim_recovery_integration_test.go`. Compare another holder, expired vs absent lease, repeat, stale lease and exact receipt. |
| `bead.create`, `bead.update`, `bead.link`, `bead.unlink`, `tx.apply` hierarchy | Keep the unchanged-parent check for graph-affecting operations. Recheck each rule whose destination equals the unchanged parent's current status, across every source selector. Restrict this recheck to durable children and direct blockers. The scan selects affected canonical `Parent` IDs from old and new images. Child membership includes local `parent-child` links as well as scalar Parent. It emits no synthetic transition. | `service.hierarchyGraphNeeded`, `service.Ontology.validateHierarchyParents` and `noOpenChildren`. Compare open child addition, reopen and reparent under done, in_progress and native blocked. Include blocked/unblocked parent, terminal children and old/new Parent without duplicate effects. |
| `bead.create`, `bead.update` and typed operations with sparse fields or await | U0/U1/N retain legacy effective rank/flag projection, stored omission and parent-label inheritance. D preserves declared fields, defaults and absence, core name/title projection and labels; reuse declared rank/flag only if installed. On v1 final create the reserved members `await_type`, `await_id`, `timeout`, `waiters` pass under their native constraints. Certified identity preflight `CreationFields` refuses these undeclared members, including on the marked constructor. V1 compile reserves the names. Keep the admitted ordinary path, and preserve or explicitly disposition the certified preallocation refusal. Existing bytes and immutability survive. | `ontology/{default,behavior,schema,await_members,compile}.go`, `service/creation_identity.go:249`, `service/await_members.go`, `pipeline/labels.go`. Verify 32/255 Unicode scalars, nonnegative int64 nanoseconds, ordered duplicates and ≤65,535-byte waiters JSON, null-to-empty waiters, create-only await type/timeout, sparse missing/null/bad field cases and actual marked public preallocation. |

### Read, view and provider consumers

| Method/selector | Effective behavior and plane | Source anchor and required B comparison |
|---|---|---|
| `bead.ready` list and `countOnly` | U0/U1/N legacy hybrid with 48h equality in the recent rank bucket, P0–P4 with P2 default and a rank-cache limit of 60 seconds inclusive at matching creation/revision. D declared typed sort, type precedence over workflow, genuine creation required, with sparse rows retained. Ready default excludes merge-request, gate, molecule, rig, agent, role, message. Alias precedence is `_plug_native_type`, `beads.source.source_type`, `beads.source_fields.issue_type` then stored type. Explicit types can opt in. Mixed uses provider inclusion, visibility and generation. Private checkpoint items participate through named legacy adapters. Candidate custom SQL queues require an explicitly indexed source and provider eligibility proof to include them. Ordinary offset is live, combined cursor binds provider generation/deadline and durable snapshot, and a covered scoped keyset uses ordered member identity. Count covers authorized membership. | `service/{reads,ready_order,ready_types,ready_count,scope_reads}.go`, `server/authzrpc/ready_compiled.go`, `ontology/behavior.go`, `plugins/workflow/workflow.go`. Assert 48h and 60s boundaries ±1ns, missing creation, sparse order tie, all exclusions and aliases, labels including inheritance, scoped hidden rows, stale/changed cursor and exact groups. |
| `bead.claimNext` queue / terminal null | Ordinary candidate selection skips Ready's automatic exclusions and alias rewrite. Keep candidate-local guards, view/filter inputs, tie behavior, publication-time null proof and historical key replay. Mixed and provider-only selections consume private generations, coverage, authorization and deadlines. Keep typed unsupported where a complete eligible terminal probe is unavailable. Distinguish suppressed provider candidate from a globally empty queue. | `service/service.go` actions `ClaimNextWithOutcome` and `CommitClaimNextEmpty`, `service/workflow_claimnext.go`, `server/authzrpc/service.go`, `plugins/workflow/workflow.go`. Compare positive, cross-plane, dismissed/tied, unassigned, held, expired, due timer and terminal receipts and retry/authorization outcomes. |
| `bead.blocked`, `bead.get`, `bead.cycles`, relation edits | Blocked has display predicates, ignores the manual flag as a direct reason, excludes terminal and literal `pinned` subjects, and propagates hierarchy blockage. Ready/claim/close/mixed check separate predicates. Translate the three `waits-for` arms, absent/opaque metadata, explicit empty and explicit named predicate, with `also_blocks`, external collisions and exact `Completed + Failure` conditional truth. Native `done + Success` satisfies plain blocks. Graph views and relation writes keep local/external, kind and endpoint visibility by owner. | `service/{blocked,direct_blockers,cycles,graph,workflow_bridge,workflow_batch}.go`, `plugins/workflow/{source_graph,scheduling}.go`. Compare reasons and masking, two Parent representations, all wait metadata arms, DAG and mixed cycle union, and exact unavailable/provider errors. |
| `gate.list` with `all`, `excludeTemplates`, `awaitType` and `limit` | Durable/mixed gate list selects literal type `gate`. Default excludes installed close-slot status with provider literal `closed`. Gate listing ranks unmarked priority ASC, creation DESC, ID ASC and marked declared tuple. Merge visible durable and provider rows before the limit. Await-type filter follows the limit, with empty/`all` matching any and `gh` also matching `gh:`. Limit zero is unbounded and negative is invalid. `ExcludeTemplates` uses the appropriate legacy flag or marked field predicate. | `service/gate_listing.go:54–261`, `server/rpc/gate_listing.go:16`. Compare tied mixed rows at limit, invisible prior candidate, await mismatch before a match, open failure/cancel statuses, marked sparse fields and missing time. |
| `gate.approve`, `gate.report` and guard observations | S/L domain bind both verbs; configured applicable gate kind selects actual route outcome. Report in the old no-authorizer lane can settle a nonmanual pending/stale gate and adds no vote. An admitted compatibility path must retain legacy result fields, history and first settlement semantics. Before G preserve the actual predecessor route. At G without I, if the legacy route was mounted, explicitly configured anonymous threshold-one approval and pending/stale nonmanual reports remain available as ordinary workflow indications with original result, event and replay semantics. These cannot authorize protected release. At I, absence of an independently verified mapping or explicit retirement holds adoption of the affected policy. No protected decision is manufactured from an ordinary result. Authority changes go through the protected protocol. F leaves both unbound. Live ordinary Writer never supplies `GuardFacts.Gates`, even after an independent gate reports success. Preserve the missing-fact refusal until a concrete authorized relation/policy is installed with a declared permission effect. | `service/{gate,ontology}.go`, `pipeline/gate.go`, `ontology/{gate,runtime}.go`, `spec/cardb08/public_test.go:113,212,298,314`. Compare decision vs listing, guarded dependents before/after resolved, recovered duplicate report/approval, no-observation denial, current masking and receipt replay. |
| `view.run`, `view.explain`, `view.watch` | S views are separate from ordinary Ready dispatch and depend on installed reader/projection/authority. For stale, omitted selector uses effective ready+started, explicit empty matches none, and exact nonempty picks that status. Compare latest persisted update strictly before the frozen cutoff, keeping content, ontology and cursor pinned and filtering under current read authority. Preserve saved view and built-in report/parent/epic routing and view watch authority/cursor behavior. | `internal/server/viewrpc/bind.go:117`, `internal/core/viewops/{stale,service}.go`, `internal/server/watchhttp/watchhttp.go`. Compare explicit empty/omitted/exact, cutoff equality and historical read/watch, stale errors and projection generation. |
| `admin.compact`, `history.revert` | S/L binding depends on domain interface; compaction can refuse `compaction_unavailable` without host capability. Candidate selection uses completed category including native done, valid imported `fields.closed_at` or the header timestamp of the latest observed transition into completed, with separate ordinary permissions and retained receipt. Default tier thresholds are 30 and 90 days. Cursor is closed time then ID, and may name a closed row no longer eligible. `history.revert` is its own publication and replay path. F leaves both unbound. | `service/compact.go` symbols `CompactWithOutcome`, `nextCompaction`, `compactionClosedAt`, `replayCompaction` and `RevertCompactionWithOutcome`. Compare ordinary/native closed, alternate terminal, missing legacy close time, tied candidate order, bad tier, failed summarizer and exact target/receipt. |
| `x.workflow.invoke`, `x.workflow.run.promote`, `x.workflow.run.demote` | S/F method handles require applicable workflow runtime. Permanent invocation writes ordinary core rows; ephemeral uses owner checkpoint and its own state. Promotion needs a same-project/type unleased target. A provider open/claimed source needs a ready-category target, while a closed source needs the exact close-slot target. A provider operation claim blocks the move. Demotion maps unstarted/started/active/wip to provider open and completed/canceled/done to provider closed, with no imported claim. It refuses deferred or triage and unrepresentable metadata/edge/attachment cases. Coupled publication fences both planes and retains suppression, revisions and receipt ownership. | `service/{cycles_workflow,workflow_moves,source_workflow}.go`, `plugins/workflow/workflow.go`. Compare real same/mixed owner runs, named vs ordered edges, sparse field encoding, closed/claimed/unrepresentable cases, dry run and replay with suppressed item. |
| Provider point/bridge | `bead.get/update/claim/claimNext/comment/close/link/unlink` route by admitted provider address and private scope/partition. Exact close `targetStatus` refuses `unsupported` for a provider item. Active source runtime routes mixed typed changes through `tx.apply` staging. Provider local open/claimed/closed maps via the compiled workflow when that bridge applies. Missing child/permission/evidence/gate observation stays missing and can refuse. Native deadlines and provider blocker resolver are explicit inputs. | `server/rpc/service.go:267–295`, `service/{service,source_workflow,workflow_bridge,workflow_close,workflow_batch}.go`, `plugins/workflow/{workflow,scheduling,source_graph}.go`. Compare provider-only and mixed, native statuses, boundary expiry, target selector rejection, and staged-child ordering without restoring absent facts. |
| Archive and historical | `admin.restore.finish` selects native Plug replay vs Beads forward import by manifest/profile and admission. Native Beads keeps per-scope active/wip/done/frozen spellings and four slots. Portable maps statuses to kernel aliases (e.g. deferred/pinned→backlog); preserve literal-dependent behavior only where source supplied it. Durable/imported images and provider journals retain independent source provenance/cursors. Archived record projection through `bead.get`, `history.query/get/diff`, `event.list` and watches uses the source/owner version and current visibility. | `composition/restore_import.go`, `core/restore/archive.go`, `dumpformat/{migration,status_categories}.go`, `core/nativeprojection/planner.go`, `service/{history,audit}.go`. Compare hashes, sparse source members, exact native/portable statuses and receipt replay/error across history and G. |

Paths beginning `service/`, `ontology/` or `dumpformat/` in these tables
are under `internal/core/`. Paths beginning `server/` or `composition/`
are under `internal/server/`. The checked registry also records collaboration,
memory, health and discovery. Those bindings keep their unchanged-source
wire/visibility contract, plus regression checks if a compatibility alias
modifies the affected result. They do not imply support on another constructor.

## Integrated acceptance B

Use independently pinned pre-G and post-G fixtures and normal RPC ingress on
the S and F lanes they claim, plus local `L` refusals as applicable. For each
row run its named edge case on all applicable source editions, R−/R+ lanes
and durable/provider/mixed owners. Record selected ontology source, epoch,
principal, authorization/visibility, method and canonical request bytes,
expected typed result or error, exact read results and ordering, continuation
mode and cursor outcome, changeset/events/lease/fields, logical time, receipt
namespace, key and bytes, and before/after graph/checkpoint generations. Refusal
tests inspect absence of event, receipt, lease and revision changes. Existing
route refusals remain literal golden cells. Permit a changed wire projection
only when the migration plan explicitly identifies and validates it. Compare
first settlement, new-key repeat and old-key replay independently. Provider
receipts retain the owner tuple and exact namespace. Current authorization
controls replay visibility without re-executing the original write.

When B0 and S6b promote design checks into ordinary Go test packages, use descriptive parity names and load native status spellings from the pinned fixture. Run the uncached lexicon and census gates on the ordinary paths. Keep the oracle's expected native status semantics and source-provenance checks intact during promotion.

## Reproduction and coverage

Run from the repository root with Go 1.26.10 and the pinned Go sources. The command prints the active commit, tree and parent, checks the base and records independent positive and mutation results in a temporary directory.

```sh
timeout -k 10 150 bash -c 'bash engdocs/design/plug/spec/run-parity.sh' </dev/null
```

The guard witness uses real `service.Ontology.validate` over small supplied
graph images. It supplies the trusted provider-child observation and drives
the actual permission-observer interface. The in-memory Writer tests execute
ordinary service entry points and read persisted results. Native catalog
construction uses the public `producer-0f44-reprocody.tar` archive
(SHA-256 `fe136810685c5d7c438ea7ebc3b868caf130ace167be24f671816ef69f9889c8`). There
is no live provider, SQL/HTTP candidate or G cutover in this proof. The source
addendum's B08 and G1 receipts are prior baseline runs, and the await
preflight probe exercises individual evaluators. The full candidate matrix
and marked public preallocation receipt remain pending.

| Review item | Evidence/disposition |
|---|---|
| Sol M3 / m3 | Registry denominator and method/epoch/owner consumer rows, exact gate listing route and package correction below. Full B remains pending. |
| Fable M1, Opus M6 | Marked JSON splits claim/close/create and close/fail observations, compares real service validation in stock/native/overlay cells and checks denial, missing and no authorizer. Negative controls mutate these mappings. |
| Opus M7 | Preserve archived exits and unchanged-parent constraints, plus noninitial create guards and independent stored effects. |
| Astra M12 | Named query, compaction, stale, move, gate and claim adapters with inputs, route availability and required edge-case receipts. |
| Carbon B5 and Neon B6/m2, compatibility portions | Exact-target, archived and omitted-source claim overlay decisions, complete legacy category membership table, and native literal status dispositions. |
| Source addendum | Gate missing-observation, exact-equal F close refusal and final-create versus certified await preflight all have explicit compatibility rows. |

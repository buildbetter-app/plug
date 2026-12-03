# Composing the integrated V1 host

These are provisional notes for the V1 owner (ledger issue 0000000011). They
cover two things:

- how the host of each engine, in the owner's two profiles I and L,
  composes every V1 leaf through `v1host.HostConfig`;
- the adapters the owner writes from the leaves to the `gateattest` ports.

The leaves were read with `git show` at the heads below. Names may still
change before the B0 freeze, and the owner finalizes this file once the
leaves land.

| Branch | Head | Holds |
|---|---|---|
| `impl/generalized-v1-int` | `cd8f0ca98` | presence `dc6954f10`, fence `676047d8b`, ordinary `7b0e01874` and `be0528f53`, owner driver change `f44f6cb2f` |
| `impl/generalized-v1-compose` | `874e1bc45` | `internal/server/v1compose`: presence and fence on one owner host |
| `impl/generalized-v1-attest` | `dbaca4a97` | `internal/core/gateattest`: ports and writer. There is no `gate.attest` extension or decision consumer yet. |
| `impl/generalized-v1-adapt` | `1965889ba` | `internal/server/v1attestcompose`: a README only |

## 1. Two host profiles per engine

Each cell runs on SQLite and then PostgreSQL. It opens one host with
`v1host.OpenHost(t, engine.Fresh(t), rec, cell, cfg)` and sends every
request through the served handler over loopback. v1host itself writes only
the seeding changeset, its lease and `ReplaceFacts`.

The owner decided on two labelled profiles per engine
(`round-6/implementation/v1/decision-q5-host-profiles.md`, 2026-12-02,
"Owner decision: V1 host profiles for Q5 and the close alias"):

- **Profile I** has no lifecycle policy. It hosts Q4, Q5 (claim and null),
  Q6, the write receipt and watch release, the protected gate, attest and
  stop. The qualifying Q5 cell runs here.
- **Profile L** is Profile I plus the exact User-close lifecycle policy. It
  hosts O2 only: the `bead.close` alias with its selector-specific refusal
  and authorized replay. Q5 on Profile L is recorded literally RED (see D2,
  section 7); it is never the qualifying Q5 cell.

| `HostConfig` field | Profile I | Profile L |
|---|---|---|
| `Source` | `{Base: merged}`, where `merged` is `ontology.MergeEdition2Projection(ontology.DefaultDocument(), layer)` (section 2) | same |
| `InstallLifecycle`, `Lifecycle` | unset: `false`, no grants | `true`, `CloseGrant(owner, issue, todo, done)` |
| `Principals` | `DefaultPrincipals()` plus the permit principals the ordinary cells use: author `agent:v1-author` (sponsor `user:v1-owner`), approver `user:v1-approver` and CI `service:v1-ci` | same |
| `Ontology` | the edition-2 hook (section 2) | same |
| `MountViews` | `true`, so the `view.run` type summary serves the Q6 grouped count (D1) | same |
| `Extensions` | fresh ordinary and attest extensions on every bind (section 3) | same |
| `Issuer` | the presence bindings issuer, with no provider of its own (section 4) | same |
| `Compose` | `v1compose.New`, then `Start`, then the registry bindings (section 4) | same |
| `Watch` | an adapter over the owner's watch route (section 4) | same |
| `WrapProvider`, `WrapHandler`, `Configure` | unset (section 4) | same |
| `TransientAttempts` | unset: the default 6 (see below) | same |

**Composing through the v1compose full builder.** If `Compose` builds the
host with `v1compose.Config.V1` set (`V1.Profile` `ProfileI` or
`ProfileL`), the builder installs the V1 layer and the profile's policy
itself, and `prepareV1` refuses a `Host.Ontology`, `Host.Audit`,
`Host.HistoricalOntology` or `Host.LifecyclePolicy` that is already set.
v1host always sets `Ontology` and `Audit` (and `LifecyclePolicy` with
`InstallLifecycle`), so the `Compose` hook clears all four before the call,
as the vertical cells' `compose` does (`vc_fullhost_test.go`, branch
`impl/generalized-v1-vcells` at `764b89027`). For Profile L it also passes
`v1host.NodeRef(v1host.LifecyclePolicyID)` as `V1.LifecyclePolicy`: the
record v1host seeds with `InstallLifecycle`. Profile I passes none, and
`prepareV1` refuses one ("profile I has no lifecycle policy").

**Transient time-limit refusals.** On this loaded host the stock
composition answers some requests `authz_unavailable` (HTTP 200) or
`authn_unavailable` (HTTP 503), both retryable. The owner's and the
review's per-request diagnostics (instrumented builds, 2026-12-03) traced
every refusal they instrumented to a fixed authorization or authentication
time limit expiring; the wire carries no cause, so for any other refusal
the cause is unconfirmed and that expiry is only suspected. The host's client
(`Host.Client`, and every query helper through it) resends such a refusal
with the exact request bytes, at most `HostConfig.TransientAttempts` sends
in all (default 6). It does so only when the refusal has the bare
time-limit shape inside 50 ms <= elapsed < 5 s, a readback digest before
and after it shows no change, and the storage lease is not lost. Every send is
a `wire.jsonl` line with its `attempt` and `trace_id`; each refusal is a
`transient-refusal` note with the cause "unconfirmed", counted in the
cell's `transient_refusals`. A call that expects a time-limit refusal sends
with `v1host.WithoutTransientRetry(ctx)`, as `D-lifecycle-q5` does for its
subject requests, and a host whose every call must be literal sets
`TransientAttempts: 1`. See the v1host README, "Wire client".

## 2. The edition-2 record and the `Ontology` hook

Follow the ordinary leaf's `installedHost` in
`internal/integration/v1ordinary/host_full_test.go`:

1. Compile the layer with
   `layer := edition2.Compile(edition2.V1ExtensionDocument())`. Its
   `layer.Digest` must equal the reviewed `4bd53219…5b81`
   (`v1ExtensionLayerDigest`).
2. Seed the merged edition-1 document as the protected source
   `ontology/v1-host` through `HostConfig.Source`. Its record kind,
   `ontology`, has a canonical event.
3. The `Ontology` hook calls
   `service.CompileStoredOntology(ctx, in.Reader, in.SourceRow, in.Source)`,
   then `snapshot.WithEdition2(layer)`, and returns
   `service.NewOntology(snapshot.Effective)`. Any problem fails the bind.
   - The attached layer is what makes `node.transition`, the guarded
     `release` create and the generated `review` gate live
     (`pipeline.typedLayer`).
   - Without the layer, the Writer keeps its edition-1 behaviour.
4. Keep the edition-2 document host-configured, as the ordinary leaf does.
   Do not seed it as a new record kind through `HostConfig.Records`:
   - The default event describer (`describeBasic` in
     `internal/server/events/storage.go`) has canonical events only for
     `bead`, `memory`, `view`, `ontology` and `plugins`/`plugin_set`.
   - Addendum 41 reports `event.list` failing with `ErrUnsupported` on such
     records.

The sealed `deploy_review` policy digest is `b9a6bd74…bdf33`
(`v1DeployReviewPolicyDigest`). The attest `Policies` adapter must serve
the same digest (section 6).

## 3. Extensions and their order

`authzrpc.New` binds extensions once, in order, after the stock bindings and
before the dispatcher snapshots the registry. With `v1compose`, the
integrated host binds them in this order:

1. **Fence slot** (`v1compose`). It binds the principal and presence commit
   gate to `HostBinding.Fence`.
2. **Presence**: `stepup.Extension`, which serves `auth.stepUp.begin` and
   `auth.stepUp.complete`. It exposes `Seam()` (a `presence.Seam`) and
   `Lookup()` (a `principal.Lookup`). Both sit on the protected bindings
   registry and the challenges.
3. **Views**: `v1host.NewViewsExtension`, from `MountViews`. It serves
   `view.run` and `view.explain`.
4. **Ordinary**:
   `&authzrpc.V1OrdinaryExtension{Permits: authzrpc.V1OrdinaryPermits(p), Obligations: hook}`.
   - `BindHost` installs the permits with `Checker.InstallRuleSet` and binds
     `node.transition`.
   - `p.Project` is `v1host.NodeRef(bc.Project)`.
   - The generated gate needs no extension of its own. Once the layer is
     attached and the author holds the `release` and `review` create
     permits, the pipeline creates the gate inside the guarded `release`
     create.
5. **Attest**: the `gate.attest` extension with the section 6 adapters. The
   attest track adds it as `internal/server/authzrpc/attest_extension.go`;
   it is not in `dbaca4a97`.
6. **Owner watch** (`owner.Watch`): `event.subscribe`, `event.unsubscribe`,
   `bead.watch`, `view.watch` and `event.list`. `owner.New` appends it
   unless the list already holds one.
7. **Owner stop**: `identity.stop`. `owner.New` appends it last.

Without `v1compose`, the order is views (`MountViews` always comes first),
ordinary, presence, attest. Two constraints hold either way:

- **Ordinary before attest.** `HostBinding.Chain` and `Composition.Chain` are
  copies of the base chain, taken before extensions run. Only
  `Checker.Chain()`, read after `InstallRuleSet`, holds the permit tuples.
  So the attest `Authority` adapter reads `Checker.Chain()` per decision, or
  only after the ordinary extension has bound.
- **Presence before attest.** The attest `Principals` and `Presence` adapters
  wrap `Lookup()` and `Seam()` of the bound step-up extension. See section 7,
  item 1.

## 4. The fence: provider, handler and watch mount

The fence's constructor `owner.New` wraps `authzrpc.New`. So the fence
composes through `HostConfig.Compose`, not through `WrapProvider` or
`WrapHandler`.

**Provider.**

- `owner.New` wraps `Host.Provider` with `NewStopProvider`, built on
  `authn.Guard`. The result keeps `authn.CredentialProvider`, so protected
  routes still get the issuer-verified credential.
- `v1compose.New` builds that provider itself: `principalauthn.NewProvider`
  over the registry it creates. It refuses a `Host.Provider` that is
  already set.
- So the integrated `Issuer` returns a nil `Provider()`, and
  `HostConfig.WrapProvider` stays unset.
- Since S7, v1host then passes a nil `config.Provider` to `Compose`. Without
  a `Compose`, a nil provider is refused.

**Compose.**

1. Call `v1compose.New` with a `v1compose.Config` holding `Host: config`
   plus the installation, owner, floor registry, verifier, issuers, relying
   party, operators, methods and human types.
2. Call `Start(ctx)`. It opens the owner term, and dispatch is refused
   before it.
3. Write the trusted registry entries for each principal: `PutIssuer`,
   `PutNode` and `Bind`. These must come after `Start`.
4. Return a `Composed` with:
   - `Composition: h.Owner().Composition()`;
   - `Handler: h.Handler()`;
   - `ConnContext: h.Owner().ConnContext`;
   - `Close`: `h.Close`, wrapped to drop the term receipt.

v1host runs `Close` once the listener stops accepting connections and
before it waits for active requests and releases the lease, so `Close`,
`Reopen` and `Rebind` all close the term cleanly.

- A watch stream still open at that point ends because of the owner's
  close (`not_serving`), not because of its client. A cell can keep a
  `Host.OpenWatch` stream open across a `Reopen` and read the end of it.
- A request the close leaves active is cut after `HostConfig.CloseGrace`
  (3 s by default) and noted as `host-unbind-forced`. With the owner this
  should not happen; if it does, the note shows that the harness, not the
  owner, ended the stream.

The external floor registry is a loopback process that lives with the
cell.

**Credentials.**

- Since S7, v1host issues credentials after `Compose` and before serving.
  The issuer can therefore call `principalauthn.Issuer.Issue(ctx, registry, req)`
  on the registry that `Compose` built, and wrap the token with
  `v1host.NewCredential`.
- `Reopen` issues new credentials on the reopened registry. `Rebind` keeps
  the existing ones.

**Stop status secrets.** `identity.stop` takes a `statusSecret`. The owner's
`POST /control/v1/stop-status` (`owner.StopStatusPath`) returns the stop's
status to anyone who presents that secret, so it is a credential.

- The redactor already redacts a `statusSecret` member, and any member
  whose name ends in `secret`, `token` or `password`. The secret scan
  reports such a member that reaches evidence unredacted.
- Register each status secret before the request that carries it:
  `rec.Redactor().AddSecret("stop-status:<label>", secret)`. The literal
  rule then also redacts copies outside that member, in hints, notes or
  plain text, and the scan reports any copy that reaches evidence.
- This covers the stop-status request too. It is not JSON-RPC, so the
  `Client` does not send or record it. A cell that records it (as a note,
  or through `Recorder.Append`) records it after the registration, and the
  recorder redacts it like any other line.

**Handler.**

- `Owner.Handler()` is the release fence. It serves JSON-RPC, health, stop
  status and the NDJSON watch stream at `owner.WatchPath` (`/watch/v1`).
- It must be the served handler: serving `Composition.Handler` would bypass
  the fence. So `HostConfig.WrapHandler` stays unset; it could only wrap
  outside the fence.
- `Owner.TrustedHandler()` serves issuer stop notices. It is not public;
  mount it on a separate trusted loopback listener if a cell needs it.

**Watch mount.** `HostConfig.Watch` returns the handler unchanged, plus a
`WatchTransport` whose `Open`:

1. sends `event.subscribe` through
   `v1host.NewClient(bc.Recorder, bc.URL, nil)`, under the request's cell
   and step;
2. opens `POST /watch/v1 {"subscriptionId": ...}`, authenticated with
   `Credential.Authorize` (new in S7);
3. yields the NDJSON lines as frames.

`Host.OpenWatch` records the frames in `watch.jsonl`.

## 5. The permits seam (R2)

R2 asked for a rule-set seam in `authzrpc.go`. The ordinary leaf resolved it
without touching that file:

- `Checker.InstallRuleSet` (`internal/server/authzrpc/rule_install.go`)
  installs the explicit `authzpermits` set before the checker serves any
  decision. `V1OrdinaryExtension.BindHost` calls it.
- The set applies only to the typed decision chain: owned-type creates,
  `node.transition` and `attest`.
- CP7, lifecycle, hierarchy, claims and reads keep the exact base chain.

R2 is therefore withdrawn: permits need no `authzrpc.go` change. The fence's
only change there is `Config.Fence` and `HostBinding.Fence`.

## 6. Adapters to the `gateattest` ports

`gateattest.Ports` must be complete: `Validate` refuses any nil port, and
there is no default. The adapters live in `internal/server/v1attestcompose`
(task `v1-adapt`).

**`Principals`**, from `principal.Lookup` (`stepup.Extension.Lookup()`) and
`principal.Caller`.

- `Resolve(ctx, by, now)` takes the issuer-verified credential from
  `authn.CredentialFor(ctx, by)`, never from params. It builds a
  `principal.Verified` from that credential's issuer, ID, subject, kind,
  expiry and session, and calls `Lookup.Resolve`.
- The adapter maps `principal.Caller` to `gateattest.Caller` field by field:
  `Kind` and `Reason` become strings, `Fields` become scalars.
- `LockRequests` is `Lookup.LockRequests`.
- `Recheck` is `Lookup.Recheck`.
  - It reads nothing. It guards the generations observed at resolution, so
    a registry change fails the commit with `driver.ErrCheckpointConflict`,
    which the writer retries.
  - A `*principal.InactiveError` maps to `Active: false` with its reason.
- `IdentityLockRequests` and `Live` check earlier contributors, and `Lookup`
  has no method for them. Plan them with `principal.Load` before the
  transaction, then guard the planned generations inside it.

**`Presence`**, from `presence.Seam` (`stepup.Extension.Seam()`).

- The seam plans before the transaction with
  `Plan(ctx, challengeID, Binding)`, and reads nothing inside it with
  `Consume(ctx, tx, plan)`.
- The port's `LockRequests(challengeID, want)` takes no context, and its
  `Consume` gets no plan. So the adapter plans once per attempt, with that
  attempt's context, and keeps the plan for `Consume`.
- The adapter builds the `presence.Binding` from the request:
  - store, incarnation and installation from the host;
  - the method;
  - the params and expectation digests, computed exactly as step-up
    `begin` computed them (params without `humanPresence` and `_meta`);
  - the idempotency key;
  - the gate binding: ref, epoch, statement, policy digest and workload
    digest;
  - actor, person, issuer, subject, credential and generations from the
    resolved caller.
- The seam samples the presence service's clock, so that clock must be the
  host clock. Leave `v1compose.Config.Now` nil, because `authzrpc.New` uses
  `time.Now`.

**`Authority`**, from `Checker.Chain()` with the permit attest tuples.

- One `authz.CheckRequest` with `Action: authz.Attest`,
  `Method: "gate.attest"` and
  `Typed: authz.TypedContext{Type: review, Project, Statement, Issuer}`.
- The tuples come from `V1OrdinaryPermits`: `approve` from `people_idp`
  for the approver; `ci_pass` and `ci_fail` from `build_issuer` for CI.
- CP7 alone refuses. Never use `HostBinding.Chain` (section 3).

**`Fence`**, from `publication.Fence` (`HostBinding.Fence`).

- `Begin` returns
  `fence.Gate(publication.CommitIntent{Keys: publication.KeysFrom(ctx), Request: publication.RequestFrom(ctx), Method: "gate.attest"})`.
- The ticket's `Acquire` is the admission. Bind it with
  `driver.WithWorkflowScopeAuthority(ctx, gate.Acquire)`, so it runs inside
  the native boundary just before COMMIT. Since `f44f6cb2f` the request's
  own `CheckCommit` runs first (outer-first).
- Map the commit outcome:
  - nil: `Committed`;
  - `driver.Indeterminate(err)`: `Indeterminate`;
  - anything else: `Aborted`.
- If the commit published, or ended with an unknown outcome, while no ticket
  was held, call `fence.Latch`. This follows the `v1compose.CommitGate`
  pattern.
- The response is then published through the owner handler's release
  fence: `Stage`, then `Staged.Admit`, then `Admitted.Write`.

**`Clock`**, from `HostBinding.Now`: `gateattest.Clock(b.Now)`.
`authzrpc.New` passes `time.Now` and has no public clock seam.

**`Instances` and `Policies`**, from the ordinary leaf's `gatestate`
checkpoint reader and the compiled `deploy_review` policy. The policy
digest must equal the sealed `PolicyDigest` (`b9a6bd74…bdf33`); fail at
construction otherwise.

**`GateNode` and `Storage`**, from the attest track's own implementations.

**The deploy decision.** `node.transition deploy` calls
`gatestate.ObligationHook`: `PlanObligation` before the transaction and
`ConsumeObligation` inside it.

- Back both with the attest decision consumer. It verifies the sealed
  successful decision for the subject, action, gate and epoch, and consumes
  it once.
- Pass the hook as `V1OrdinaryExtension.Obligations`.
- Until then, the default `gatestate.RefuseObligations` refuses `deploy`
  with a typed precondition refusal and writes nothing.

## 7. Open points for the owner

1. **The attest extension cannot reach presence through `v1compose`
   today.**
   - `v1compose.New` builds the step-up extension inside the constructor
     and exposes it only on the `Host` it returns.
   - But `config.Host.Extensions` must be final before that call.
   - Possible fix: a hook such as
     `v1compose.Config.Protected func(*stepup.Extension) ([]authzrpc.HostExtension, error)`,
     called after the step-up extension exists and before `owner.New`. The
     attest extension could then take `Seam()` and `Lookup()` at
     construction.
2. **Earlier contributors' stop keys are not available.**
   - `CommitIntent.Keys` must hold every key that a proof in the commit
     depends on.
   - The owner binds only the current request's
     `publication.CredentialKey(<bearer>)` (`owner.serveRPC`).
   - `gateattest.Identity` persists a credential ID but no stop key.
   - So the `Fence` adapter cannot add the keys of earlier contributors
     (`FenceIntent.Contributors`). One option: store each contributor's
     `publication.Key`, a non-secret digest, on the observation.
3. **D1: the Q6 grouped count.**
   - The literal `bead.ready {countOnly, groupByType}` is served only after
     a typed-scope migration. After that migration, requests with
     `_meta.project` are refused `scope_selector_removed` (diagnostic
     `H2T`).
   - The ordinary O6 and fence F3 cells record it as a typed refusal on the
     unmarked store.
   - On the integrated host, use the `view.run` type summary for the Q6
     grouped count (`MountViews`; H2 step `q6-view`).
4. **D2: the lifecycle policy and Q5 (decided).**
   - On a host with the exact User-close lifecycle policy, the Agent's
     `bead.claimNext` does not claim. It ends `authz_unavailable` or `busy`
     with no write (diagnostic `D-lifecycle-q5`, RED on both engines). In
     attempt 131, three of the four Q5 requests ran 28-30 s; the PostgreSQL
     claim ended at 2.3 s.
   - Cause unconfirmed. Suspected: a policy refusal that `claimNextRace`
     keeps retrying.
   - Decided by the owner (`decision-q5-host-profiles.md`, items 1-3): the
     qualifying Q5 cell runs on Profile I, which has no lifecycle policy,
     and O2 runs on Profile L. Q5 on Profile L is recorded literally RED as
     a predecessor limitation (it reproduces on the V0 composition) and is
     handed to the queue/claim owner (S6c).
   - `D-lifecycle-q5` is the literal record of that limitation on the stock
     fixed host with the same User-close policy (Profile L's policy without
     the V1 leaves). It sends its subject requests once
     (`v1host.WithoutTransientRetry`), so each outcome is recorded as it
     came.
5. **`event.list` over the seeding changeset.**
   - The seeded `lifecycle_policy` record has no canonical event in the
     default describer (section 2).
   - No cell here exercised this. The stock host does not bind `event.list`
     (H2 step `discovery`), but the owner watch does.
   - Check `event.list` from revision 0 on the integrated host.
6. **R1.** `typedscope` stays Bazel `manual` until
   `//internal/integration/v1vertical/typedscope:__pkg__` is added to the
   visibility of the `scoperehearsal` library.

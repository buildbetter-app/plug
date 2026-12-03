# V1 attestation writer engine evidence

Owner-track evidence for generalized ontology V1 (ledger issue 0000000011).
Engine-level tests for the protected `gate.attest` writer and its terminal
decision on real SQLite and PostgreSQL stores. These cells are labelled
engine-level diagnostics; the public-wire attestation cells run in the owner's
integrated matrix once every component is composed.

## Harness

- `engine_test.go`: `TestMain` requires `PLUG_TEST_CONTAINER_LABEL` and
  `TEST_UNDECLARED_OUTPUTS_DIR`. It starts one disposable PostgreSQL container
  named `plug-swarm-v1-attest-<nonce>` with `--rm` and
  `--label plug.test.run=$PLUG_TEST_CONTAINER_LABEL` on `127.0.0.1::5432` from
  the pinned image digest, writes the non-secret identity (name, loopback
  address, version, run label, DSN SHA-256 only) to
  `v1-attest/postgres-fixture.json`, and removes the container by its exact
  name. No container is ever selected by image or filter. `engines()` runs a
  test on a fresh SQLite file and on a fresh owned PostgreSQL database.
- `recorder_test.go`: per-engine evidence under
  `$TEST_UNDECLARED_OUTPUTS_DIR/v1-attest/<engine>/`. Every catalogued cell
  starts `NOT_RUN`; only an executed subtest turns it `PASS` or `RED`
  (`cells.d/<cell>.json`, merged into `cells.json`; both engines are merged
  into `v1-attest/cells.json`). It writes `wire.jsonl`, `digests.jsonl`,
  `readback.jsonl`, `events.jsonl`, `fixtures.jsonl` and `redactions.jsonl`,
  redacting credential fields, connection URLs, API keys and bearer values
  with the original's SHA-256. The RPC client sends exact bytes to
  `httpjson.Path` with `Plug-RPC: 1` and parses `result`,
  `error.data.code`/`details` and the envelope `_meta.replayed`. Bearers
  travel only in the `Authorization` header and are never recorded.
- `digest_test.go`: the complete store digest, labelled readback over a
  separate read-only connection (SQLite `mode=ro` with `query_only`;
  PostgreSQL `REPEATABLE READ READ ONLY`). Tables are enumerated from the
  engine catalog (`sqlite_master`; `information_schema.tables` for
  `plug_postgres`) and each is hashed in `ORDER BY` every column. The logical
  digest excludes exactly the lease liveness tables (`active_lease`, `lease`)
  and the PostgreSQL lock placeholder table (`locks`); the exclusion set is
  asserted, and `locks` is recorded as a separate physical digest. Helpers
  assert zero-write, checkpoint-only, one-commit and byte-identical replay.
- `host_test.go`: one fixed-policy host per cell and engine: the stock
  `authzrpc.New` composition (fixed CP7 checker, guarded service, API-key
  authentication) behind an `httptest` loopback listener, with an injectable
  extension list, a lease renewal loop, close and cold reopen on the same
  DSN, and the engine events reader as a labelled diagnostic (the fixed host
  binds no `event.list`).
- `fixture_test.go`: the protected edition-1 fixture ontology (`release`:
  shipment `staged -> shipped` with required `artifact_digest`; `review`:
  assessment `pending`, `accepted`, `declined`, no ordinary transition rule),
  the fixture callers, labelled bead seeding through a no-authorizer
  `pipeline.Writer` (CP7 denies `bead.create` on the fixed host), the
  labelled checkpoint fixture writer (plan-then-guard like the protected
  writers: `LoadCheckpoint` before the transaction, then the read-fact locks,
  `Head`, `StageCheckpoint` compare-and-set at the loaded generation and
  `CommitNoop` as `system:v1attest-fixture`) and the rolled-back write probe.
- `ports_test.go`: labelled test adapters for the `gate.attest` writer
  ports. None permits by default. Principals: a checkpoint-plane fixture
  registry (`v1attest-fixture/principal/<frame>`); `Resolve` and
  `Contributor` read before the transaction, `Recheck` and `Live` read
  nothing and guard the observed generation. Presence: fixture-confirmed
  challenges (`v1attest-fixture/presence/<sha256(handle)>`) bound to a digest
  of the method, the params without `humanPresence` and `_meta`, the
  idempotency key, the gate statement with its sealed digests, the actor and
  its credential; `Consume` refuses consumed (`replayed`), expired or
  mismatched (`stale`) challenges and stages the consumed state by
  compare-and-set inside the writer's transaction; an unknown handle is
  `missing`. Authority: visibility through the real fixed chain
  (`Checker.BindAuthorization(Read, Bead, "bead.get")`, fenced by the ACL read
  fact) and the attest permit from an explicit, revocable tuple list; the
  chain is empty. Fence: an in-memory admission slot with a trace and
  stoppable actor keys, acquired inside the driver's publication boundary.
  Instances: the ordinary track's `gate/instance` and `gate/subject` layout
  with the frozen `gatestate` codec. Clock: real UTC time plus an explicit
  forward offset.
- `adapters_test.go`: the per-cell attestation fixture (permit tuples,
  fence and clock survive a cold reopen; the extension and its store-bound
  adapters are rebuilt on every bind), the production `StaticPolicies`,
  `RecordGateNode{SortKey: b.Ontology.ReadySortKey}` and
  `NewCheckpointStorage` ports, the principal registry and permit tuples of
  PLAN.md section 5, sealed `deploy_review` gates `review-1` and `review-s`,
  fixture-confirmed challenges, and the `AT0-adapters` smoke cell.
  `host_test.go` attaches the `gate.attest` extension (`hostConfig.Attest`)
  on every bind.
- `commit_test.go` and `refusals_test.go`: the shared pending, terminal
  (`requireTerminal`, and `requireTerminalCall`, which also returns the
  exact public exchange), decision-event and exact-refusal helpers, and the
  `AT2-commit`, `AT5-veto` and `AT3-refusals` cells.
- `replay_test.go`: receipt-scope readback through a driver reader
  (`IdempotencyByKey`: request hash and the exact result bytes a scope
  replays), the byte-identical replay helper with zero-write and
  no-admission checks, labelled permit revocation, and the
  `AT4-replay-cold` cell.
- `consume_test.go`: the production `DecisionConsumer` composed over the
  live store with the same labelled test adapters, the labelled
  engine-level diagnostic deploy transaction (`DecisionConsumer.Plan`, then
  `Write`, `Lock` of exactly the plan's locks, `Head`, `Consume` and
  `CommitNoop` as `system:v1attest-diagnostic`, no receipt), planning
  refusals between two complete digests, a labelled registry deactivation
  (compare-and-set), and the `AT6-deploy-consume` cell. The public deploy
  route is the ordinary track's `node.transition` in the owner's
  integrated matrix.

## Cells

| Cell | Test | Proves |
|---|---|---|
| `AT0-harness` | `TestAT0Harness` | public `bead.get` of the seeded review returns `pending`; the logical digest is unchanged around that read, around a rolled-back `WriteTx` over the writer's key families and across one lease renewal interval; the checkpoint fixture writer changes only `checkpoints`; a cold reopen leaves the digest equal |
| `AT0-adapters` | `TestAT0Adapters` | the `gate.attest` extension composed from the test adapters on the stock fixed host: a pending `ci_pass` changes only checkpoints and the receipt (observation, tally and group readable, one fence admission `begin, acquire, committed`); a present approval consumes its fixture-confirmed challenge once; the same request replays its original bytes with nothing written; a visible caller without a permit is `forbidden` and an invisible one `not_found` (identical to an unknown gate), both writing nothing; the engine events reader still reads the whole log |
| `AT2-commit` | `TestAT2Commit` | `bead.get` of `review-1` is `pending`; the reviewer's approve with challenge C1 (key K1) is pending with leaves `[human_approval]` and presence, changing only checkpoints and the receipt (observation O1, one-entry tally, C1 consumed with O1's binding digest; no new event); `service:ci`'s `ci_pass` (K2) is `accepted` with a `success` decision dispatching `authorize_release` in one commit at H0+1 whose changeset is `service:ci`'s `/status` patch of `review-1` with one `bead.updated` event under `gate.attest` (also found through the `gate.attest` receipt scope); the decision record (both observations live, per-leaf counts, author exclusion, receipt) and the settled tally read back; the fence intent names the reviewer as contributor; `bead.get` reads `accepted` at H0+1; the engine events reader reads the whole log, including that `bead.updated` |
| `AT3-refusals` | `TestAT3Refusals` | 24 predeclared sub-cells, each one public request between two complete store digests with an identical logical digest and head, the exact HTTP status, code and details, no fence admission (one aborted admission for the fence refusal) and the PostgreSQL lock placeholder digest recorded: unauthenticated (missing and malformed bearer, HTTP 401), forbidden (outsider), not_found (unknown, hidden agent, non-gate release; indistinguishable envelopes), epoch_mismatch, ineligible (principal_type, excluded author, excluded issuing sponsor, inactive, membership, field), human_presence_required (required, missing, stale-expired, stale-mismatched, replayed-consumed), invalid carrier on `ci_pass`, duplicate_observation (fresh challenge left unconsumed), idempotency_key_reused, exclusive_group_conflict, epoch_settled, and the fence refusal of a stopped actor (`forbidden{stopped}`, ticket `begin, acquire, aborted`, challenge unconsumed); the three setup writes are asserted as authorized writes and excluded from the zero-write claims |
| `AT4-replay-cold` | `TestAT4ReplayCold` | 10 predeclared sub-cells on one store, one key K1 used by two principals on `review-1`: `original` (the reviewer's approve P1 with challenge C1 is pending and returns B1; the reviewer's receipt holds B1 under P1's request hash); `replay-identical` (B1 byte for byte with `_meta.replayed`, zero write, no fence admission); `replay-fresh-proof` (P1 carrying a fresh valid challenge C7, bound to the same request, returns B1 with zero write; C7 stays confirmed); `changed-payload` (K1 with `ci_pass` is `idempotency_key_reused`, zero write); `other-actor-scope` (`service:ci`'s `ci_pass` under the same K1 runs in its own receipt scope and settles the gate at head+1, returning B2; both scopes hold their own receipt); `replay-after-settle` (the reviewer still gets the pending B1 although the gate is `accepted`); `cold-reopen` (server, lease and store closed, same DSN reopened, host rebuilt, fresh key provider: logical digest equal, a key of the closed host is `unauthenticated`, the log reads the same events); `replay-after-reopen` (B1 and B2 byte for byte with freshly issued keys, zero write); `replay-revoked-visible` (the reviewer's approve tuple revoked: the replay is reauthorized and refused `forbidden{attest_permit}`, zero write); `replay-revoked-hidden` (`service:ci2`'s `ci_pass` K10 on `review-10` is pending and replays while permitted; with its tuple revoked the replay is `not_found`, indistinguishable from an unknown gate, zero write) |
| `AT5-veto` | `TestAT5Veto` | sub-cell `pass-then-veto` (`review-5`): `service:ci`'s `ci_pass` is pending; `service:ci2`'s eligible `ci_fail` declines the gate with a `failure` decision dispatching `reject_release` in one commit at head+1 with one `bead.updated` event; a later approve with a valid challenge is refused `epoch_settled` with nothing written and the challenge unconsumed; `bead.get` reads `declined`; the events reader reads the whole log. Sub-cell `approve-then-veto` (`review-6`): a present approval, then `ci_fail`, also declines |
| `AT6-deploy-consume` | `TestAT6DeployConsume` | every decision comes from the public `gate.attest` route; each consumption runs in the labelled diagnostic deploy transaction. 5 predeclared sub-cells: `decision-missing` (a gate with no observation and a gate with only a pending approval refuse `precondition_failed{obligation_unsatisfied, decision_missing}`, zero write); `consume-once` (after an approve and a `ci_pass` accepted `review-7`, the plan locks exactly the instance, subject index, decision and both contributors' registry facts for share and the consumption key for update; the consumption commits with the head unchanged and only `checkpoints` changed; the consumption record reads back exactly and the decision is unchanged); `consumed` (a plan taken before that consumption fails its commit with a checkpoint conflict, and a fresh plan refuses `consumed`, both zero write); `decision-failed` (a vetoed gate refuses `decision_failed`, zero write); `positive-lapsed` (a positive contributor of an accepted gate deactivated by a labelled registry compare-and-set: a plan taken before fails its commit, a fresh plan refuses `positive_lapsed`, both zero write). The authorized setup writes are asserted and excluded from the zero-write claims; the events reader stays readable and the consumptions publish no event |

`AT1-evaluator` is pure and runs in `internal/core/gateattest`
(`go test -run TestAT1 ./internal/core/gateattest/...`, evidence under
`$TEST_UNDECLARED_OUTPUTS_DIR/v1-attest/pure/`).

Cells with predeclared sub-cells (`AT3-refusals`, `AT4-replay-cold`,
`AT5-veto`, `AT6-deploy-consume`) report each sub-cell's literal status in
`cells.json`; such a cell passes only when every sub-cell ran and passed,
and a failing sub-cell stops only itself. A sub-cell whose prerequisite (an
earlier sub-cell of the same cell) did not complete is reported `NOT_RUN`
with the missing prerequisite as its reason, which also fails the cell.

## Running

```sh
RUN=local-v1-attest-$(date -u +%Y%m%dT%H%M%SZ)
OUT=/path/to/evidence/go-test/$RUN
mkdir -p "$OUT"
PLUG_TEST_CONTAINER_LABEL=$RUN TEST_UNDECLARED_OUTPUTS_DIR=$OUT \
  nice -n 10 go test -count=1 -p 4 -timeout 9m -run TestAT0Harness ./internal/integration/v1attest/...
```

Select one cell with `-run 'TestAT4'` or `-run 'TestAT6'`, or the whole
package with `-run .` (every cell on both engines; it took about one
minute on the shared host). Every run writes `v1-attest/cells.json` for
both engines under its own outputs directory.

After a killed run, remove only the exact container name recorded in
`postgres-fixture.json`.

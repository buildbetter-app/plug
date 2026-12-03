# V1 integrated vertical acceptance

Integration-owner evidence for generalized ontology V1 (ledger issue
0000000011). Once the ordinary, protected and release components are merged,
this package composes them on one host per engine. It then runs the complete
V1 acceptance matrix through public routes on disposable SQLite and
PostgreSQL stores.

For now it holds the harness self-test cells. They run on the stock fixed
CP7 host from `internal/integration/v1host`. `COMPOSITION.md` describes how
the integrated host composes the ordinary, presence, fence and attest
leaves through `v1host.HostConfig`, and the adapters to the `gateattest`
ports.

## Tests

- `TestMain` calls `v1host.RunWithPostgres(m, "plug-swarm-v1-vertical-")`.
  It records the container's exact name in `postgres-<name>.json` and on
  stdout before any Docker call. It then starts one labelled `--rm`
  PostgreSQL container under that name, records its identity in the same
  file and removes it by exact name.
  - Both engines are mandatory.
  - Without `PLUG_TEST_CONTAINER_LABEL` and an absolute
    `TEST_UNDECLARED_OUTPUTS_DIR`, the package fails before any container
    starts.
- `TestEngines` is a smoke test of the engines and the store digest. It is
  not a cell.
- `TestHarness` runs the harness cells on `sqlite` and then `postgres`, in
  suite `v1-vertical`.
  - Each cell gets a fresh store location (`Engine.Fresh`) and its own host.
  - Every request goes through `POST /rpc/v1` over loopback `httptest`, into
    `authzrpc.New` (fixed CP7, `Hierarchy`) with `authnapikey` API keys.
  - Store digests are labelled readback through a separate read-only
    connection.
  - The host's client resends a transient time-limit refusal
    (`authz_unavailable` or `authn_unavailable`) with the exact bytes, at
    most 6 sends, and only after proving the refused attempt wrote nothing
    (see the v1host README, "Wire client"). After the cells, every executed
    cell's refusals are checked again from the evidence files alone: each
    note names its wire line, each counted one has an equal readback digest
    pair, each retried one is followed by the next attempt with the same
    request bytes, a PASS cell gave up on none, and the count equals the
    cell's `transient_refusals`. The test log prints that count per cell.

- `TestDiagnostics` records the opt-in diagnostics on both engines, in suite
  `v1-vertical-diagnostics` (see Diagnostics). They are not cells.

## Cells

| Cell | Landed | What it proves |
|---|---|---|
| `H1-engines` | S4 | open, seed, digest, close and cold reopen of each engine |
| `H2-fixed-reads` | S6 | discovery, Q4 pages, Q6 count and type summary, the same reads filtered for non-Users, Q5 claim, refusals, null and replays |
| `H3-cold-reopen-replay` | S4 | write, exact-byte replay, changed-payload refusal, cold reopen, replay again |
| `H4-redaction` | S4 | credential and connection-URL redaction, secret scan |

Every cell predeclares its steps. A cell is `PASS` only when every step
passed and it made at least one public exchange.

**H1-engines.** The profile is the default ontology plus an exact lifecycle
policy: the owner may move `issue` from `todo` to `done`.

1. `open-seed`. Opening the host seeds one changeset by
   `system:v1-configuration`. Readback then shows head 1, 1 changeset,
   0 receipts and 2 records (ontology source and lifecycle policy). The
   inventory and the volatile-table flags are checked.
2. `engine-identity`. The identity line in `engines.jsonl` equals a fresh
   readback.
   - SQLite: version, `journal_mode=wal`.
   - PostgreSQL: version, `system_identifier`, `current_database`, and the
     fixture. The fixture must have the `plug-swarm-v1-vertical-` prefix,
     this run's label, the pinned image, and a loopback address that is not
     port 55433.
3. `hello`. `server.hello` without a credential gets HTTP 401
   `unauthenticated`. With the owner key it gets 200, `authMode`
   `authenticated`, the readback incarnation and `defaultProject`
   `v1-project`.
4. `ready-owner`. The owner's `bead.ready {"limit":10}` returns an empty page
   at revision 1.
5. `ready-anonymous`. `bead.ready` without a credential gets 401
   `unauthenticated`.
6. `close`. The closed store reads back with the same digest as after
   seeding.
7. `reopen`. A cold reopen does not re-seed and keeps the same digest. The
   owner read is repeated, then the host closes.

Every read in H1 is a zero write.

**H2-fixed-reads.** The V0 B14 fixed-route profile: the default ontology
plus a `defect` type (a copy of `issue` named "Defect"), no lifecycle
policy, and the CP7 `view.run` type summary mounted (`MountViews`).

1. `open`. Readback after seeding: head 1, 1 changeset, 0 receipts and
   1 record (the ontology source).
2. `create`. The sponsored Agent creates the issues `q-alpha` and `q-beta`
   and the defect `q-gamma`. Each is exactly one write: head +1, one
   receipt, one record.
3. `discovery`. `rpc.methods` is filtered per principal (CP7
   `checker.Visible`).
   - The owner sees `bead.ready`, `bead.get`, `view.run` and `view.explain`,
     but not `bead.claimNext` or `bead.close`.
   - The worker sees `bead.claimNext` and none of the User reads.
4. `q4-owner`. The owner's `bead.ready` with limit 2 walks two pages: two
   beads and a cursor, then one bead without a cursor. The union is the
   workload in creation order, at the workload head.
5. `q4-reader`. A User with no grant reads the same three beads. CP7 Read is
   principal-kind User.
6. `q6-count`. `bead.ready {"countOnly":true}` returns 3.
7. `q6-view`. `view.run` with `filter.types [issue, defect]`, `fields []`
   and `groupBy [type]` returns `{issue:2, defect:1}`.
8. `q6-grouped-refused`. The literal `bead.ready countOnly+groupByType` is
   refused `invalid_params` naming `groupByType` on this unmarked host
   (decision D1; see `typedscope/`).
9. `q6-nonuser`. At the same revision, the Service, the worker Agent (its
   User sponsor holds the grant) and the outsider Agent each read the Q6
   type summary, the Q6 count and a Q4 page. Each answers HTTP 200 with no
   group, a count of 0 and an empty page: CP7 Read filters non-Users. A
   permit-all read path, including the `view.run` read callbacks, fails
   this step on both engines.
10. `q5-claim`. The Agent's `bead.claimNext` of `q-alpha` is one write
   (head +1, one receipt, no new record). The bead is `in_progress` under a
   lease whose principal is `agent:v1-worker` sponsored by `user:v1-owner`.
   That comes from the authenticated key: the request carries only `filter`
   and `_meta`.
11. `claim-forbidden`. The owner (a User) and the outsider Agent (its
    sponsor has no grant) are refused `forbidden`.
12. `after-claim`. The Q4 page and Q6 count drop the claimed bead. The type
    summary still counts it, because it is not readiness-aware. The three
    non-Users, the worker that holds the claim included, still read
    nothing at the claim revision.
13. `q5-null`. The next `bead.claimNext` of the same bead returns the
    cataloged JSON null with a terminal receipt: head +1, one receipt, no
    change.
14. `replay-null` and `replay-claim`. The exact bytes of the null and of the
    claim replay: the original bytes plus `,"_meta":{"replayed":true}`, and
    nothing is written.
15. `wire-evidence`. Both replay lines in `wire.jsonl` pass the independent
    marker check.

Every read and refusal in H2 is a zero write.

**H3-cold-reopen-replay.** Default profile.

1. `open`. The host opens on a fresh store. Readback shows head 1,
   1 changeset, 0 receipts and 1 record (the ontology source).
2. `create`. The Agent `agent:v1-worker`, sponsored by `user:v1-owner`,
   creates a bead with key K. This is exactly one write: head +1, one
   receipt, one record.
3. `replay`. The same request bytes are sent again. The response is the
   original bytes plus `,"_meta":{"replayed":true}` before the final brace,
   and nothing is written.
4. `reuse-changed`. K with a changed title gets `idempotency_key_reused`
   and writes nothing.
5. `cold-reopen`. The reopen gives a new store handle, lease, composition
   and key ring, with keys re-issued for the same principals. The digest is
   unchanged.
6. `replay-after-reopen`. The same bytes, sent with the re-issued key,
   replay again with no write.
7. `stale-credential`. The pre-reopen key gets 401.
8. `bead-get`. The owner's `bead.get` returns the title and status `todo`.
9. `wire-evidence`. The cell re-reads `wire.jsonl`. Each of its two replay
   lines must differ from the original line only by the marker.

**H4-redaction.** Default profile.

1. `credentials`. The owner (User), worker (Agent) and verifier (Service)
   tokens, a well-formed but unissued API key, and a fixture connection URL
   are registered literal secrets. The `host-bind` note names each
   credential only by role, principal and `credential_sha256`.
2. `read-outcomes`. The owner and the Service each read an empty page. CP7
   Read is User-only, and `bead.ready` filters the Service rather than
   refusing it.
3. `token-param`. The owner's own token goes into a `bead.ready` member and
   gets `invalid_params`. In evidence the request shows
   `"token":"<redacted>"`, and its `redactions.jsonl` entry hashes the
   in-memory request.
4. `connection-url`. The worker creates a bead whose `description` is the
   fixture URL. This is one write. The URL is in the in-memory request and
   response, and `<redacted>` takes its place in evidence. The same holds
   for the owner's `bead.get`.
5. `service-read`. With the bead stored, the owner reads it and the Service
   reads an empty page at the same revision.
6. `unissued-key`. The unissued API key gets 401.
7. `secret-scan`. `ScanSecrets` covers every file of the engine directory
   and, on PostgreSQL, the fixture file. It checks every registered literal,
   credential fields, API keys, bearer values and connection URLs. A strict
   scan also requires that no raw or decoded view holds `Bearer `,
   `postgres://`, `postgres:\/\/`, the fixture password or a
   `plg_k_<32 hex>_` key.
8. `redaction-hashes`. Every H4 redaction entry must reproduce from the
   in-memory original: the original SHA-256, the redacted SHA-256 (equal to
   the hash of the `wire.jsonl` bytes), the rules and the matches. An
   exchange has an entry exactly when re-redaction changes it. The cell's
   exchanges include any transient refusal a call was resent after; each
   has its own wire line and is checked the same way.

Every read, refusal and replay in H4 is a zero write.

## Diagnostics

Diagnostics are not brief cells and never count toward H1-H4.

**`D-lifecycle-q5`** (`TestDiagnostics`, suite `v1-vertical-diagnostics`).
It stays `NOT_RUN` unless `PLUG_V1_DIAGNOSTICS=lifecycle-q5` is set; an
unknown name fails the test.

- Profile: H1's lifecycle profile. It is the stock-host counterpart of the
  owner's Profile L: the exact User-close lifecycle policy on the fixed CP7
  host, without the V1 leaves (`COMPOSITION.md`, section 1). The owner's
  decision records that the claim-next stall reproduces on the pure V0
  composition, records Q5 on Profile L literally RED and hands it to the
  queue/claim owner (D2, `COMPOSITION.md` section 7). The qualifying Q5
  cell runs on Profile I. This diagnostic is the literal record of that
  limitation here.
- Its subject requests (the Q5 claim and null, the direct claim and the
  close) are sent once (`v1host.WithoutTransientRetry`), so each outcome is
  recorded exactly as it came. Its two setup creates may be resent after a
  transient time-limit refusal that provably wrote nothing, like any
  harness call (attempt 150: a create refused that way had ended the
  PostgreSQL record before its subject).
- Calls: the Agent's two creates, a Q5 claim and a Q5 null, a direct
  `bead.claim` of the same bead (recorded only), and the owner's default
  `bead.close`.
- Every call has a `lifecycle-q5-request` note with the lease status and a
  readback head before and after it.
- In-process goroutine captures are taken at 10 s and 25 s of any request
  still in flight (`lifecycle-q5-stall`).
- The `lifecycle-q5-verdict` note holds the checks, computed observations,
  and `cause: unconfirmed` when a check is RED.

**`H2T-q6-typed-scope`** (package `typedscope`, suite `v1-typedscope`). The
literal Q6 shape after a protected typed-scope migration; see
`typedscope/README.md`. Its Bazel target is tagged `manual` until request R1
is granted.

## Evidence

All evidence is under `$TEST_UNDECLARED_OUTPUTS_DIR/`:

- `postgres-<container name>.json` is the fixture identity and its removal.
- `v1-vertical/<engine>/` holds `cells.json`, `wire.jsonl`,
  `digests.jsonl`, `redactions.jsonl`, `engines.jsonl`, `hosts.jsonl` and
  `notes.jsonl`. The v1host README describes each file.
- `v1-vertical-diagnostics/<engine>/` holds the same files for the
  diagnostics.
- In `cells.json`, a cell whose subtest does not start (excluded by `-run`,
  or after `-failfast`) stays `NOT_RUN` with that reason.

Wire lines are labelled `<step>.<call>` when a step makes several calls.
The JSON-RPC id is `<cell>/<label>`. The idempotency key is the SHA-256 of
`<cell>/<label>`.

## Running

The cells alone:

```sh
RUN=local-v1-integ-$(date -u +%Y%m%dT%H%M%SZ)
OUT=<absolute evidence dir>/$RUN
mkdir -p "$OUT"
PLUG_TEST_CONTAINER_LABEL=$RUN TEST_UNDECLARED_OUTPUTS_DIR=$OUT \
  nice -n 10 go test -count=1 -p 4 -timeout 9m \
  -run 'TestHarness/(sqlite|postgres)/(H1-engines|H2-fixed-reads|H3-cold-reopen-replay|H4-redaction)' \
  ./internal/integration/v1vertical/
```

The whole matrix is the same command without `-run`, on
`./internal/integration/v1vertical/...`:

- `TestEngines`;
- `TestHarness` (H1-H4 on both engines);
- `TestDiagnostics` (`D-lifecycle-q5` stays `NOT_RUN` unless requested);
- the `typedscope` package (`H2T`).

Each package starts its own container, under its own name prefix. It takes
well under a minute.

To run the lifecycle diagnostic, set `PLUG_V1_DIAGNOSTICS=lifecycle-q5`
and `-run TestDiagnostics`. It takes about a minute per engine, because the
claims run to the 30 s request timeout.

- Use a fresh `TEST_UNDECLARED_OUTPUTS_DIR` for every run: a recorder
  refuses a directory that already holds evidence.
- If a run is killed and its container remains, remove only the exact name
  recorded in `postgres-<name>.json`.

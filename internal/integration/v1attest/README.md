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
  labelled checkpoint fixture writer (read-fact lock, `LoadCheckpoint`,
  `Head`, `StageCheckpoint`, `CommitNoop` as `system:v1attest-fixture`) and
  the rolled-back write probe.

## Cells

| Cell | Test | Proves |
|---|---|---|
| `AT0-harness` | `TestAT0Harness` | public `bead.get` of the seeded review returns `pending`; the logical digest is unchanged around that read, around a rolled-back `WriteTx` over the writer's key families and across one lease renewal interval; the checkpoint fixture writer changes only `checkpoints`; a cold reopen leaves the digest equal |

## Running

```sh
RUN=local-v1-attest-$(date -u +%Y%m%dT%H%M%SZ)
OUT=/path/to/evidence/go-test/$RUN
mkdir -p "$OUT"
PLUG_TEST_CONTAINER_LABEL=$RUN TEST_UNDECLARED_OUTPUTS_DIR=$OUT \
  nice -n 10 go test -count=1 -p 4 -timeout 9m -run TestAT0Harness ./internal/integration/v1attest/...
```

After a killed run, remove only the exact container name recorded in
`postgres-fixture.json`.

# V1 integrated vertical acceptance

Integration-owner evidence for generalized ontology V1 (ledger issue
0000000011). Once the ordinary, protected and release components are merged,
this package composes them on one host per engine. It then runs the complete
V1 acceptance matrix through public routes on disposable SQLite and
PostgreSQL stores.

For now it holds the harness self-test cells. They run on the stock fixed
CP7 host from `internal/integration/v1host`.

## Tests

- `TestMain` calls `v1host.RunWithPostgres(m, "plug-swarm-v1-vertical-")`.
  It starts one labelled `--rm` PostgreSQL container, records its identity
  in `postgres-<name>.json` and removes it by exact name.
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

## Cells

| Cell | Status in S4 | What it proves |
|---|---|---|
| `H1-engines` | implemented | open, seed, digest, close and cold reopen of each engine |
| `H2-fixed-reads` | `NOT_RUN` until step S6 | Q4 page, Q6 grouped count, Q5 claim and null |
| `H3-cold-reopen-replay` | implemented | write, exact-byte replay, changed-payload refusal, cold reopen, replay again |
| `H4-redaction` | implemented | credential and connection-URL redaction, secret scan |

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

**H3-cold-reopen-replay.** Default profile.

1. `create`. The Agent `agent:v1-worker`, sponsored by `user:v1-owner`,
   creates a bead with key K. This is exactly one write: head +1, one
   receipt, one record.
2. `replay`. The same request bytes are sent again. The response is the
   original bytes plus `,"_meta":{"replayed":true}` before the final brace,
   and nothing is written.
3. `reuse-changed`. K with a changed title gets `idempotency_key_reused`
   and writes nothing.
4. `cold-reopen`. The reopen gives a new store handle, lease, composition
   and key ring, with keys re-issued for the same principals. The digest is
   unchanged.
5. `replay-after-reopen`. The same bytes, sent with the re-issued key,
   replay again with no write.
6. `stale-credential`. The pre-reopen key gets 401.
7. `bead-get`. The owner's `bead.get` returns the title and status `todo`.
8. `wire-evidence`. The cell re-reads `wire.jsonl`. Each of its two replay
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
   exchange has an entry exactly when re-redaction changes it.

Every read, refusal and replay in H4 is a zero write.

## Evidence

All evidence is under `$TEST_UNDECLARED_OUTPUTS_DIR/`:

- `postgres-<container name>.json` is the fixture identity and its removal.
- `v1-vertical/<engine>/` holds `cells.json`, `wire.jsonl`,
  `digests.jsonl`, `redactions.jsonl`, `engines.jsonl`, `hosts.jsonl` and
  `notes.jsonl`. The v1host README describes each file.
- In `cells.json`, a cell whose subtest does not start (excluded by `-run`,
  or after `-failfast`) stays `NOT_RUN` with that reason.

Wire lines are labelled `<step>.<call>` when a step makes several calls.
The JSON-RPC id is `<cell>/<label>`. The idempotency key is the SHA-256 of
`<cell>/<label>`.

## Running

```sh
RUN=local-v1-integ-$(date -u +%Y%m%dT%H%M%SZ)
OUT=<absolute evidence dir>/$RUN
mkdir -p "$OUT"
PLUG_TEST_CONTAINER_LABEL=$RUN TEST_UNDECLARED_OUTPUTS_DIR=$OUT \
  nice -n 10 go test -count=1 -p 4 -timeout 9m \
  -run 'TestHarness/(sqlite|postgres)/(H1-engines|H3-cold-reopen-replay|H4-redaction)' \
  ./internal/integration/v1vertical/
```

- Use a fresh `TEST_UNDECLARED_OUTPUTS_DIR` for every run: a recorder
  refuses a directory that already holds evidence.
- If a run is killed and its container remains, remove only the exact name
  recorded in `postgres-<name>.json`.

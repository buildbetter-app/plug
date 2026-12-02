# V1 shared integration host

Owner-track test support for generalized ontology V1 (ledger issue
0000000011). A library used by the V1 integration test packages: disposable
SQLite and PostgreSQL engines, the fixed-policy host over loopback HTTP,
credential issuance, exact wire recording with redaction, and complete store
digests for zero-write and replay assertions.

The package is `testonly` and may import `testing`. It keeps no mutable
package state except the write-once process PostgreSQL fixture that
`RunWithPostgres` installs for `Engines`.

Implemented so far (steps S1 and S2): engines, the PostgreSQL fixture, the
store digest, redaction, the evidence recorder and the wire client. The
host, principals, query helpers and the watch placeholder follow in later
steps.

## Engines and the PostgreSQL fixture

- `RunWithPostgres(m, "plug-swarm-<package>-")` is the whole `TestMain`. It
  exits 1 before any container starts when `PLUG_TEST_CONTAINER_LABEL` is
  missing or `TEST_UNDECLARED_OUTPUTS_DIR` is not absolute. Otherwise it
  starts exactly one labelled `--rm` container, writes
  `postgres-<container name>.json`, runs the tests, removes the container by
  exact name and rewrites the file with `removed` and `removed_utc`. A failed
  removal fails the run.
- `StartPostgres` identifies the container positively. Docker must report,
  for the exact name, the container ID `docker run` returned, this run's
  `plug.test.run` label, the pinned image and auto-removal. The published
  address must be the single loopback binding `127.0.0.1:<port>`, and port
  55433 (the live ledger) is refused. The server reached through that port
  must report one of the container's own network addresses
  (`inet_server_addr()`). Any failure removes the container by exact name.
- Backstops: SIGINT and SIGTERM, and a `-test.timeout` panic due within 15 s,
  remove the container first and record `interrupted`. A reaper in its own
  session removes the exact name once the test process has ended (for a
  panicking test, SIGKILL or a crash) and notes it in
  `postgres-<name>.reaper.log`.
- `Engines(t, run)` runs `run` as `sqlite` then `postgres` subtests, on a
  fresh SQLite file and a fresh PostgreSQL database that is dropped
  `WITH (FORCE)` at cleanup. PostgreSQL is mandatory: without a fixture the
  test fails, and it is never skipped. `EnginesWith(t, pg, run)` takes an
  explicit `StartPostgres` fixture instead.
- `Engine` methods:
  - `Open` opens the store.
  - `OpenReadback` opens a separate read-only connection.
  - `ReadDigest` reads the store digest.
  - `Fresh` returns a new location of the same engine.
  - `Identity` returns the non-secret engine identity: SQLite version and
    journal mode, or PostgreSQL version, system identifier, current database
    and fixture identity.
  - `Secrets` returns the DSN material, for redaction only.
- DSNs never reach output. `Engine` and `Postgres` format without them, and
  errors that could carry them are scrubbed.

## Docker use

- The fixture uses one daemon, `unix:///var/run/docker.sock`. `DOCKER_HOST`,
  `DOCKER_CONTEXT` and the `DOCKER_TLS*` and `DOCKER_CERT_PATH` variables are
  stripped.
- It runs only `run`, `port`, `container inspect --format <identity fields>`
  and `rm -f -v`, each on one exact name of the form
  `plug-swarm-<package>-<24 hex>`.
- It never lists, filters, stops or execs into containers, and never selects
  them by image.
- If a run is killed and its container remains, remove only the exact name
  recorded in `postgres-<name>.json` and stdout.

## Store digest (labelled readback)

Readback means direct reads of the store, clearly labelled. It is never a
substitute for the public wire.

- **Connection.** `ReadDigest(ctx, db, engine)` reads through a separate
  read-only connection in one snapshot:
  - SQLite: a `query_only` connection with `mode=rw`. It never creates a file
    and can read a closed WAL store.
  - PostgreSQL: a session with `default_transaction_read_only=on`, read in
    one `REPEATABLE READ READ ONLY` transaction.
- **Inventory.** The table list is read live, from `sqlite_master` or from
  `information_schema.tables`, so a table added later is covered without a
  code change.
- **Hashing.** Each table hash covers its name, its column names and the
  sorted exact encoding of every row. The encoding keeps the type tag,
  length and raw bytes. `Digest` hashes every non-volatile table.
- **Volatile tables.** These are hashed and reported but kept out of
  `Digest`. `VolatileTables(engine)` lists them with the reason:

  | Engine | Table | Why it changes without a graph write |
  |---|---|---|
  | SQLite | `active_lease` | Lease, Renew and Release |
  | PostgreSQL | `plug_postgres.lease` | Lease, Renew and Release |
  | PostgreSQL | `plug_postgres.locks` | lock rows committed outside the write transaction; a refused or rolled-back write may add rows |

- **Counters.** `StoreDigest` reports engine, store ID, incarnation, head,
  history floor, live records, receipts (ordinary and no-op), changesets and
  per-table digests. `Changed` lists the tables that differ.
- **Assertions.**
  - `RequireZeroWrite`: head, counters, inventory and `Digest` are all
    unchanged. Volatile changes are only logged.
  - `RequireWrite(want)`: head advances by `want.Head`, with one changeset
    per step. Receipts and live records change by the wanted amounts, and
    `Digest` changes if and only if `want` is non-zero.
  - `RequireReplay`: the replay is a zero write with the same HTTP status and
    no error. The result bytes are equal, and only the replay carries the
    top-level `"_meta":{"replayed":true}`. When the JSON-RPC ids are equal,
    the replay is exactly the original bytes with that member inserted
    before the final brace. The raw response bytes are decoded independently
    of any parsed fields.

## Redaction

`Redactor` removes credential material from evidence bytes. Every replaced
value becomes `<redacted>`. The rules apply in this order:

1. **Field rule.** The string value of every credential-named JSON member,
   matched case-insensitively: `token`, `accessToken`, `refreshToken`,
   `apiKey`, `authorization`, `bearer`, `dsn`, `databaseUrl`, `password`,
   `secret`, `clientSecret`, `privateKey` and `seed`. `AddField` adds names.
   Only string values are matched.
2. **Literal rule.** Every secret registered with `AddSecret(label, value)`,
   wherever it occurs, raw or JSON-escaped (with and without HTML escaping,
   so `&` written as `\u0026` is covered). Longer secrets go first.
3. **API-key rule.** Any Plug API key `plg_k_<32 hex>_...`, issued or not.
4. **Bearer rule.** The credential after a `Bearer` scheme word.
5. **URL rule.** Any `postgres`, `postgresql`, `sqlite`, `mysql` or `file`
   URL, including a JSON-escaped separator. Inside a JSON string it stops at
   an escaped quote, so the redacted document stays valid JSON.

`Redact` reports the rules that fired, every replaced value as its rule
plus the SHA-256 of the exact replaced bytes, and the SHA-256 of the whole
original and redacted bytes. Assertions always use the in-memory originals.

## Evidence recorder

`NewRecorder(t, suite, engine, cells...)` owns
`$TEST_UNDECLARED_OUTPUTS_DIR/<suite>/<engine>/`, one recorder per suite and
engine. The directory must be empty, so two recorders never mix evidence.
The recorder removes `PLUG_SERVER`, `PLUG_TOKEN` and `PLUG_LEDGER_SCOPE` from
the process environment and registers the engine's DSNs as literal secrets.

| File | Content |
|---|---|
| `cells.json` | per cell: `status` (`PASS`, `RED` or `NOT_RUN`), `reason`, and for an executed cell `proof: public-wire`, `route`, start and end, `exchanges`, `digests` and ordered `steps`; at the end `final: true` and the `secret_scan` summary |
| `wire.jsonl` | one line per exchange: cell, step, sequence, method, raw RPC id, role, principal, credential SHA-256, HTTP status, start and elapsed time, redacted request and response bytes (base64), SHA-256 of the original bytes, redaction flags, error code, `replayed` |
| `digests.jsonl` | labelled readback digests (`source: readback`) |
| `redactions.jsonl` | every redaction: cell, step, field, sequence, rules, matches and both SHA-256 values |
| `engines.jsonl`, `hosts.jsonl` | engine identities and host lifecycle events of cells |
| `notes.jsonl` | free-form cell notes |

- **Statuses.** `cells.json` is written atomically (temporary file, then
  rename) at creation with every cell `NOT_RUN`, and again after every
  change.
  - `Cell(id, route, run)` runs a predeclared cell as a subtest. It is
    `RED` from its start, so a crash, kill or timeout leaves `RED`.
  - It becomes `PASS` only when its test passed, every step it declared or
    ran is `PASS`, and it made at least one public wire exchange, meaning a
    complete HTTP response through the client.
  - Otherwise it is `RED` with every reason: a failed step, a declared step
    that never ran, no public exchange, a skip, a panic, or a failure
    outside the steps.
  - `NotRun(id, reason)` sets the reason of a cell that did not run.
- **Steps.** `Cell.Declare` predeclares steps. `Cell.Step` runs one as a
  subtest. A failed step ends the cell, and the rest stay `NOT_RUN`. Cells
  and steps never call `t.Parallel`.
- **Redaction.** Every line and every `cells.json` write passes through the
  recorder's redactor. Changes to whole lines are logged in
  `redactions.jsonl`.
- **Secret scan.** `Scan` and `ScanSecrets` read every file of the
  directory, plus the PostgreSQL fixture evidence of the engine and any
  extra files. Each file is scanned raw line by line and then as JSON; every
  string, and every string that decodes as base64 (the wire bytes), is
  scanned decoded. A scan reports registered literals, credential fields
  whose value is not the placeholder, Plug API keys, bearer credentials and
  connection URLs. A hit names the file, line, view and rule, never the
  secret. The recorder scans its directory at the end of its test and fails
  the test on any hit.

## Wire client

`NewClient(recorder, baseURL, httpClient)` accepts only
`http://<loopback IP>:<port>`. Its default HTTP client uses no proxy,
follows no redirects and does no compression.

- **Sending.** `Send` posts exact caller bytes to `POST /rpc/v1` with
  `Plug-RPC: 1`, `Content-Type: application/json` and, with a credential,
  `Authorization: Bearer <token>`. `Call` builds the bytes with `Request`
  (id `<cell>/<step>`, `_meta` from `Meta`). `Resend` sends an earlier
  exchange's bytes again, optionally with a re-issued credential.
- **Recording.** Headers are never recorded. Every token sent is registered
  with the redactor first.
- **Exchange.** It holds the exact request and response bytes, the HTTP
  status, start and elapsed time, the parsed `result`, the `error` and its
  `error.data.code`, and `Replayed`. `Replayed` comes only from the
  top-level `"_meta":{"replayed":true}` member; the owner skeleton read
  `_meta` from inside `result`, which was a bug. Transport and decode
  failures are reported in the exchange.
- **Credential.** It keeps its token unexported and never formats or
  marshals it.
- **Helpers.** `Key(label)` is the hex SHA-256 of the label, a valid
  idempotency key. `OutcomeProblems`, `RequireOK` and `RequireErrorCode`
  check the HTTP status and the typed error code.

## Running

- Unit tests (SQLite, pure logic and an httptest JSON-RPC stub; no
  container, not acceptance cells): `go test ./internal/integration/v1host/`.
  They point `TEST_UNDECLARED_OUTPUTS_DIR` at a temporary directory. The
  recorder lifecycle test runs the test binary again as a child process,
  because its deliberately `RED` cells must fail a test.
- Live fixture and engines: `internal/integration/v1vertical`, with
  `PLUG_TEST_CONTAINER_LABEL` and an absolute `TEST_UNDECLARED_OUTPUTS_DIR`
  set.

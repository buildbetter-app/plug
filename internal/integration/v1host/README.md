# V1 shared integration host

Owner-track test support for generalized ontology V1 (ledger issue
0000000011). A library used by the V1 integration test packages: disposable
SQLite and PostgreSQL engines, the fixed-policy host over loopback HTTP,
credential issuance, exact wire recording with redaction, and complete store
digests for zero-write and replay assertions.

The package is `testonly` and may import `testing`. It keeps no mutable
package state except the write-once process PostgreSQL fixture that
`RunWithPostgres` installs for `Engines`.

Implemented so far (step S1): engines, the PostgreSQL fixture and the store
digest. The evidence recorder, wire client, host, principals, query helpers
and the watch placeholder follow in later steps.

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

## Running

- Unit tests (SQLite and pure logic, no container, not acceptance cells):
  `go test ./internal/integration/v1host/`.
- Live fixture and engines: `internal/integration/v1vertical`, with
  `PLUG_TEST_CONTAINER_LABEL` and an absolute `TEST_UNDECLARED_OUTPUTS_DIR`
  set.

# pgtransfer: SQLite to PostgreSQL logical transfer

`pgtransfer` moves a frozen Plug SQLite store into an empty PostgreSQL store in
one atomic transaction, then proves the result plane by plane. It lives beside
the drivers and edits none of them: it reads SQLite directly and writes the
PostgreSQL driver's tables with SQL, so the stock server opens the result cold.

The operator command is `tools/pg-transfer`.

## Procedure

1. Stop the SQLite server and take a copy of `plug.db` (and `plug.db-wal` if
   present). The tool refuses a source whose lease row still looks held unless
   `--allow-live-source-lease` is given.
2. Point `PLUG_POSTGRES_DSN` at an empty database. The tool runs the stock
   driver's `Open` once to create the schema, exactly as a cold server start
   would, then closes it.
3. `pg-transfer transfer --sqlite plug.db --receipt receipt.json`. This copies,
   then runs the independent verifier. `--skip-verify` copies only.
4. `pg-transfer verify --sqlite plug.db --receipt receipt.json` re-proves any
   target later. Run it with no server attached: reopening through the stock
   driver runs its idempotent schema statements, and a lease acquire advances the
   target lease epoch by one, as any cold start does. No Plug data is written.

## Source safety

The SQLite file is opened with `mode=ro` and `query_only`, and every read shares
one read transaction. Reading a write-ahead-log database may create the
`-shm` index file beside it, so the snapshot's directory must be writable; the
database file and the log are never modified. The file and any write-ahead log are hashed before the
first read; the transfer refuses to publish if their size or modification time
changed while it ran. Only schema version 3 is read. An older store must be
opened once by the stock driver to migrate; a streamed scratch restore (schema
4) is not a production store.

A SQLite table the tool does not map is ignored only when empty. A non-empty
unmapped table, an unexpected column on a mapped table, a view or a trigger
fails the transfer before any target write. Additive tables that older stores
may lack are treated as empty when absent.

## Target fence

One PostgreSQL transaction does everything. It follows the driver's canonical
lock order: the Head row first, then `LOCK TABLE checkpoints, core_sessions,
receipts IN SHARE MODE`, then every other table. Only after that does it read
emptiness, so no checkpoint writer can add a first key between the check and the
commit. It refuses with `ErrTargetNotEmpty`, before writing anything, when any
data table holds a row (including a lone checkpoint), the head or history floor
is nonzero, or a server holds the lease. A failure, refusal or cancellation
rolls back and leaves the target exactly as empty as it was. If COMMIT fails
without a server error its outcome is unknown (`ErrCommitIndeterminate`): run
`verify`; the target is either empty or complete, never partial. A lock-order
conflict with a live server surfaces as a PostgreSQL deadlock error and also
rolls back.

## Mapping

| SQLite | PostgreSQL | Conversion |
| --- | --- | --- |
| `meta` | `meta` | store id, incarnation, head and history floor are carried; `schema_version` stays 1 |
| `objects` + `records` + `versions` | `records` | one row per object. A live row comes from the record image; a deleted object keeps a tombstone from its newest version. `version_count` is the version count |
| `versions` | `versions` | `data` is copied byte for byte; `base` is `is_base`; `query_fields` is recomputed in PostgreSQL's base64 `jsonb` form |
| `key_history` | `states` | `data` is copied byte for byte |
| `blobs` | `blobs` | the original publication revision is kept |
| `changesets` | `changesets` | copied byte for byte |
| `replays` | `receipts` | rebuilt into the PostgreSQL receipt value. Expiry is `created` plus the idempotency window. A pending response stays unfinalized |
| `checkpoints` | `checkpoints` | generations and payloads are exact. A NULL payload becomes empty, as the PostgreSQL driver stores it |
| `core_sessions` | `core_sessions` | nanosecond expiry becomes a microsecond `timestamptz` |
| `allocator_states` | `allocator_states` | copied; allocator journals and parent counters are rows of this table |
| `hierarchy_*`, `graph_link_*` | same names | typed source images, coverage and link rows; revisions become `numeric(20,0)`, keys become `bytea` |
| `edge_property_epochs`, `_endpoints`, `_facts` | same names | copied; facts have no key, so they are a multiset |
| `active_lease` | `lease` | only the epoch is carried, so the target epoch never regresses. The lease is left released |

Intentional exclusions, listed in every receipt: `objects.query_order` and
`objects.query_kind_order` (SQLite ranks PostgreSQL derives by design),
`active_lease` runtime ownership, `meta.schema_version`, and the PostgreSQL-only
`locks` placeholders.

## Verification

`Verify` streams every plane from both engines in canonical form and compares
row counts and digests. A canonical row is length-prefixed cells in which
SQLite's padded revision text and PostgreSQL's `numeric` are the same decimal,
BLOB and `bytea` are the same bytes, and NULL differs from empty. A plane digest
is the SHA-256 of the plane name, its row count and the 256-bit modular sum of
its row hashes, so it does not depend on row order, which differs between
engines. It is a multiset digest.

Digests compare what was written with what the converter produced, so a
converter fault could agree with itself. The second pass is independent: it
reopens the target through the stock driver and compares, with rows decoded
straight from SQLite: identity, every live record, deleted records absent,
the whole changelog from the history floor, every blob at head and the first
blobs just before and at their publication revision, every checkpoint, every
unexpired receipt, a sample of key states (including derived rows) through
`Observe`, and a deterministic sample of historical versions read at their own
revisions. It also acquires a fresh lease.

## Receipt

The receipt records the source file and log SHA-256, store id, incarnation, head,
floor, per-plane row counts and digests, the exclusions, and the readbacks that
passed. The target is only host, port and database. No DSN, user name or password
is ever written to a receipt, an error or a log line.

## Tests

`pgtransfer_test.go` has unit tests that need no server (canonical cells,
digests, redaction, query-field encoding, unknown-table refusal, read-only
source) and real-PostgreSQL tests. The real-PostgreSQL tests skip unless
`PLUG_PGTRANSFER_TEST_DSN` holds an administrative `postgres://` URL; each test
creates and drops its own database.

```sh
PLUG_PGTRANSFER_TEST_DSN=postgres://... bazel --ignore_all_rc_files test \
  //internal/storage/pgtransfer:pgtransfer_test --test_env=PLUG_PGTRANSFER_TEST_DSN \
  --test_output=all --test_arg=-test.v
```

# pgtransfer: SQLite to PostgreSQL logical transfer

`pgtransfer` moves a frozen Plug SQLite store into an empty PostgreSQL store in
one atomic transaction, then proves the result plane by plane. It lives beside
the drivers and edits none of them: it reads SQLite directly and writes the
PostgreSQL driver's tables with SQL, so the stock server opens the result cold.

The operator command is `tools/pg-transfer`.

## Runbook

1. **Freeze the source.** Stop the SQLite server. Take a copy of `plug.db`, and
   of `plug.db-wal` if present, into a directory the tool may write to (SQLite
   creates a `-shm` index there). The copy must be taken with the server stopped
   or from a clean checkpoint; a log copied apart from its database, or while the
   server writes, is not a valid snapshot. The tool refuses a source whose lease
   row still looks held unless `--allow-live-source-lease` is given.
2. **Isolate and provision the target.** Create a dedicated, empty PostgreSQL
   database, reached directly: the guards below are session-level advisory locks,
   which a transaction-pooling proxy cannot provide. From this step through
   verification no other session may write to it or change its schema: no Plug
   server, standby, migration or administrative job. This is a requirement of the
   procedure, not something the tool can enforce: it coordinates only through the
   stock driver's migration lock, its own run guard and its fence (see "Target
   provisioning and fence"), and it fails fast with `ErrTargetBusy` (exit 8) if
   anything holds them; it does not wait behind or race a live server. Then run
   `pg-transfer provision` once, ahead of the window. It creates the Plug schema
   in a database that has none and proves the target holds no Plug data and no
   live lease. Cut over with `transfer --require-provisioned`, which refuses a
   database with no Plug schema, so the **import** runs no DDL. (Verification
   still does; see "Where schema statements run".) Without
   `--require-provisioned`, `transfer` provisions a database that has no Plug
   relation at all, exactly as `provision` does, in a transaction of its own
   before the import; the isolation window then starts before `transfer` does.
   Either way a schema that is already complete is never opened by the stock
   driver by the import, and a schema that is only partly there is refused
   untouched (`ErrTargetNotProvisioned`, exit 3). "Complete" means every table the
   stock schema creates exists; a target made by an older Plug build must be
   opened once by the current stock driver, outside this tool, before it can be
   used.
3. **Supply the connection string through the environment.** Set
   `PLUG_POSTGRES_DSN`. This is required for a cutover: a string in argv is
   visible in process listings and shell history. `--postgres-dsn` exists for
   rehearsal and prints a warning.
4. **Choose a new receipt path.** `--receipt` must not exist; it is created
   exclusively and refused, before any database work, if it names the database,
   its `-wal`, `-shm` or `-journal` file, or a link to one. When `--sqlite` is
   itself a symbolic link, SQLite opens the link's target and takes its log from
   beside that file, so both spellings are protected: the name given and the
   fully resolved one.
5. `pg-transfer transfer --sqlite plug.db --receipt receipt.json
   --require-provisioned` copies, then runs the independent verifier.
   `--skip-verify` copies only. The import runs no schema statement. The
   verification pass reopens the target through the stock driver, as a cold server
   start does, and that reopening runs the driver's idempotent schema statements
   (`Store.initialize`, under the migration lock), so verification needs the
   privileges and isolation a server start needs. With `--skip-verify` the whole
   command runs no schema statement against a provisioned target.
6. `pg-transfer verify --sqlite plug.db --receipt receipt2.json` re-proves a
   target later. Reopening through the stock driver runs its idempotent schema
   statements (under the migration lock), and a lease acquire advances the target
   lease epoch by exactly one and releases it, as any cold start does. No Plug data
   is written.

Read the status line the tool prints, not only the exit code:

| status | meaning |
| --- | --- |
| `committed=false` | the transfer failed or was refused before COMMIT: this run committed no Plug data. A fresh target's schema and identity rows are created by a separate, earlier step and may remain |
| `committed=unknown` | COMMIT's outcome is unknown (exit 6); run `verify`, the target is empty or complete |
| `committed=true verified=false` | the target holds the transferred data and verification failed or could not finish (exit 7); run `verify` |
| `verified=true` | every plane and every stock readback matched |

## Source safety and byte stability

The SQLite path is resolved first, symbolic links in the file name included,
because SQLite does the same and takes the `-wal` and `-shm` names from the
resolved file. The hash, the open, the log hash, the stability proof and the
receipt guard all bind that one canonical name, and the receipt records it. The
SQLite file is opened with `mode=ro` and `query_only`, and every read shares
one read transaction. Schema versions 3 and 4 are read; an older store must be
opened once by the stock driver to migrate, and a newer one is refused. Schema 4
is what a native restore leaves when it keeps a blob in chunks: a nullable
`blobs.stream_size` column and a `blob_chunks` table. Its structure must be
exactly that, or the source is refused, and a `blob_chunks` table in a schema 3
store must be empty.

A blob with `stream_size IS NULL` is inline, whatever its size: it is one row and
one value, even at tens of megabytes, and a batch holds it alone if it alone
exceeds `--batch-bytes`. A blob with a `stream_size` has its bytes in
`blob_chunks`, in chunks of exactly 1 MiB but the last, numbered from zero, and
its `data` column must be exactly an empty BLOB (`typeof(data) = 'blob'` and
`length(data) = 0`), as a native restore writes it. Any other value, an empty TEXT
included, is refused (`ErrSourceInconsistent`, in `transfer` and in `verify`),
because the chunked row is copied without `data` and inline bytes would be dropped
silently. The tool proves, as it reads the chunk rows, that the chunks of every
such blob are contiguous, are the right sizes, add up to `stream_size`, and hash to
the blob's SHA-256 identity. It does so in memory that does not depend on how many
blobs there are: the chunks are read in blob and ordinal order (the primary key's
own order, with the blob's `stream_size` looked up by key beside each chunk), and
the audit keeps only the one blob it is reading, checking that blobs arrive in
strictly increasing order. Three queries, each returning at most one row, find what
an ordered scan of chunks cannot see: a chunk of no chunked blob, a blob of positive
size with no chunk, and a zero-length chunked blob that is not the empty blob. A
chunk that does not match its blob refuses the transfer (`ErrSourceInconsistent`)
before the import transaction can commit, so the target is left holding no Plug
data.

The database file and its `-wal` are hashed in full, with their device, inode,
size and modification time, before SQLite opens, and again after the last read of
each pass. Any difference refuses the run (`ErrSourceChanged`). A missing log and
an empty one are distinct in the receipt; SQLite may create an empty `-wal` when
it opens a log-mode database, which is recorded as `walCreatedEmpty` and accepted
only if the database file and any non-empty log are byte-identical. The `-shm`
index is volatile and is not part of the snapshot. `TransferAndVerify` opens the
source twice and requires both passes to see the same files by identity and
SHA-256 and the same source-side row counts and digests for every plane. The
combined receipt keeps the transfer pass's evidence under `transfer`.

A SQLite table the tool does not map is ignored only when empty. A non-empty
unmapped table, an unexpected column on a mapped table, a view or a trigger
fails the transfer before any target write. Additive tables that older stores
may lack are treated as empty when absent.

## Target provisioning and fence

Every command of the tool (`provision`, `transfer` with its verification, and
`verify`) first takes a session-level advisory lock of its own on a dedicated
connection, and keeps it until the whole command ends. The key is 7820558681975490137
(0x6c8834afa83f0659): the first eight bytes of SHA-256 of
`plug.pg-transfer.run-guard/v1`, big-endian, top bit cleared. It is derived so that
it cannot collide with the stock driver's keys: the migration lock 58193481276901,
the core-session issuance lock 58193481276902, and the hashed checkpoint keys. A
second command against the same target cannot finish its inspection while the first
provisions or imports, so it cannot act on a decision that went stale between its
inspection and its stock `Open`; and two verifications cannot race on the lease
epoch each pins. It reports `ErrTargetBusy` instead. The guard is unlocked
explicitly and its connection closed when the command ends. It coordinates this
tool with itself only, and it needs a session-pinned connection.

Before it runs any schema statement, the tool inspects the target read-only,
inside a transaction that first takes the stock driver's database-local migration
lock (advisory key 58193481276901, the one every stock `Open` takes before its
schema statements). It refuses (`ErrTargetNotEmpty`, `ErrTargetUnexpected`) a
database that holds Plug data, holds a live lease, holds a table the Plug driver
does not own, or holds a relation, trigger or rule in `plug_postgres` that the
driver's schema never creates. It then classifies the schema from the relations
that exist:

- **complete**: every relation the stock schema creates is there. The stock driver
  is not opened. No schema statement of any kind, and no backfill, runs against the
  target, and the import goes straight to its fence.
- **none**: the database holds no Plug relation at all. The stock `Open` initializes
  it, as a cold start does, bounded: a migration lock another session holds is
  reported as `ErrTargetBusy` instead of waited on. With `--require-provisioned`
  (`Options.RequireProvisioned`) this is refused instead
  (`ErrTargetNotProvisioned`) and nothing is created.
- **partial**: some but not all. Refused untouched (`ErrTargetNotProvisioned`);
  repair it by hand or recreate the database.

A refused run therefore never runs the stock migrations or backfill against an
occupied, leased, unexpected or partly initialized database. Views and sequences
outside `plug_postgres` are ignored; use a dedicated database.

The inspection, the stock `Open` and the import are three transactions. The run
lock keeps a second run of this tool out between them, the migration lock
serializes every stock `Open`, and the import proves emptiness and the lease again
under its own locks, but nothing can stop an unrelated session from writing
between the steps, or from running DDL that does not take the migration lock. That
is why the target must be dedicated and isolated from before the first step, and
why provisioning it ahead of the window with `provision`, and importing with
`--require-provisioned`, is the path on which the import runs no DDL.

### Where schema statements run

| step | schema statements |
| --- | --- |
| `provision` | the stock `Open` creates the schema, only in a database with no Plug relation |
| the import (`transfer`, with or without `--skip-verify`) | none against a complete schema; with `--require-provisioned` a database with none is refused |
| cold verification (`transfer` without `--skip-verify`, and `verify`) | the stock `Open` runs its idempotent statements under the migration lock, as any server start does |

The zero-DDL property is the import's. Verification needs DDL privileges and the
same isolation a cold start needs.

One PostgreSQL transaction then does the import. Its first statement takes the
migration lock without waiting, so a stock `Open` queues at that lock before it
touches any table and the import can never sit in a cycle with stock DDL (for
example `ALTER TABLE edge_property_epochs`, which also needs `versions`). Every
other lock is `NOWAIT`, in the driver's canonical order: the Head row, then the
checkpoint gate (`LOCK TABLE checkpoints, core_sessions, receipts IN SHARE
MODE`), then the lease row, held `FOR UPDATE` through COMMIT. `NOWAIT` covers
only those acquisitions, so the transaction also sets `lock_timeout`: the reads
that prove emptiness fail busy within what is left of the fence budget, and once
the fence is held every insert waits at most 30 seconds before the transfer is
rolled back and reported busy. A session that holds anything out of order, or a
deadlock, makes the attempt fail at once, and the tool rolls back and retries from
scratch for up to 15 seconds (`Options.FenceTimeout`) before returning
`ErrTargetBusy`. Emptiness, the head and floor, and the lease are read under those
locks. The lease epoch carried is `max(source, locked target)`, read from the
locked row, so an acquire or release elsewhere can never regress it.

COMMIT's outcome is classified conservatively, as the stock driver does for its
own: a wrongly unknown outcome costs one `verify` run, a wrongly certain one could
hide a published transfer. SQLSTATE `40003`, every class `08` connection
exception, class `57` operator intervention (administrator or crash shutdown,
cannot connect now), class `58` system error and class `XX` internal error, any
error the server marked `FATAL` or `PANIC`, a code that is not a well-formed
SQLSTATE, and any failure after COMMIT reached the driver that carries no SQLSTATE
are unknown (`ErrCommitIndeterminate`). A cancellation before COMMIT was sent,
`pgx.ErrTxCommitRollback`, a request that was never written, and every other
SQLSTATE (a serialization failure, a constraint violation) are certain refusals:
the import rolled back and no Plug data was committed, though a fresh target keeps
the schema its earlier step created. Anything failing after COMMIT returns
`ErrCommittedUnverified`.

## Mapping

| SQLite | PostgreSQL | Conversion |
| --- | --- | --- |
| `meta` | `meta` | store id, incarnation, head and history floor are carried; `schema_version` stays 1 |
| `objects` + `records` + `versions` | `records` | one row per object. A live row comes from the record image; a deleted object keeps a tombstone from its newest version. `version_count` is the version count |
| `versions` | `versions` | `data` is copied byte for byte; `base` is `is_base`; `query_fields` is recomputed in PostgreSQL's base64 `jsonb` form |
| `key_history` | `states` | `data` is copied byte for byte |
| `blobs` (`stream_size IS NULL`) | `blobs` | the original publication revision is kept |
| `blobs` (`stream_size IS NOT NULL`, schema 4) | `stream_blobs` | hash, original publication revision and byte size; the blob has no `blobs` row, as the stock driver writes it |
| `blob_chunks` (schema 4) | `blob_chunks` | hash, ordinal and bytes copied exactly; every chunked blob is audited as above |
| `changesets` | `changesets` | copied byte for byte |
| `replays` | `receipts` | rebuilt into the PostgreSQL receipt value. Expiry is `created` plus the idempotency window, refused if that overflows. A pending response stays unfinalized |
| `checkpoints` | `checkpoints` | generations and payloads are exact. A NULL payload becomes empty, as the PostgreSQL driver stores it |
| `core_sessions` | `core_sessions` | the digest must be 32 bytes; nanosecond expiry becomes a microsecond `timestamptz` |
| `allocator_states` | `allocator_states` | copied; allocator journals and parent counters are rows of this table |
| `hierarchy_*`, `graph_link_*` | same names | typed source images, coverage and link rows; revisions become `numeric(20,0)`, keys become `bytea` |
| `edge_property_epochs`, `_endpoints`, `_facts` | same names | copied; facts have no key, so they are a multiset |
| `scope_ready_epochs`, `scope_ready_scopes`, `scope_ready_live_order` | same names | the ordered Ready projection of certified scopes, one set per edge-property epoch, copied exactly (revisions become `numeric(20,0)`, keys and order keys `bytea`, the lease deadline stays text). The stock writer builds and advances these rows incrementally, so they cannot be rebuilt here. They follow the epochs and, within them, the epoch row, then the scope header, then the order rows. An older store, one never opened by a build that has them, lacks the tables; that is an empty plane, not a refusal. A row whose epoch or scope is missing is refused as inconsistent before any target write |
| `active_lease` | `lease` | only the epoch is carried. The lease is left released |

Intentional exclusions, listed in every receipt: `objects.query_order` and
`objects.query_kind_order` (SQLite ranks PostgreSQL derives by design),
`active_lease` runtime ownership, `meta.schema_version`, and the PostgreSQL-only
`locks` placeholders.

## Verification

`Verify` has three layers.

1. **Plane digests.** It streams every plane from both engines in canonical form
   and compares row counts and digests in a read-only REPEATABLE READ snapshot of
   the target, and pins the target identity. A canonical row is length-prefixed
   cells in which SQLite's padded revision text and PostgreSQL's `numeric` are the
   same decimal, BLOB and `bytea` are the same bytes, and NULL differs from empty.
   A plane digest is the SHA-256 of the plane name, its row count and the 256-bit
   modular sum of its row hashes, so it does not depend on row order, which differs
   between engines. It is a multiset digest.
2. **Independent stock readback.** Digests compare what was written with what the
   converter produced, so a converter fault could agree with itself. The second
   layer reopens the target cold through the stock driver and compares, against
   rows decoded straight from SQLite: identity (which must equal the pinned
   snapshot); every live record; deleted records absent; the whole changelog from
   the history floor; every blob at head (an inline blob whole; a chunked blob
   streamed through the stock reader, chunk by chunk, equal to its source chunks,
   ending exactly there, of the recorded size and hashing to its identity; the
   chunked blobs are walked one keyed step at a time, so the readback holds one
   blob's identity and size however many there are), and the first retained blobs
   just before and at their publication revision (absent just before it; at it, of
   the source's size and readable through a probe of at most 4 KiB, opened through
   the stock reader's stream, never loaded whole, so a sampled blob never costs
   memory in proportion to its size); every
   checkpoint; every receipt state
   (initially final, pending, finalized with its post outcome, no-op, expired),
   including the full commit payload and attempt identity and, through the stock
   idempotent `FinalizeResponse`, the stored outcome; core sessions through
   `LookupCoreSession`; the allocator snapshot and inventory; the newest
   edge-property epoch at head, read through both stock coverage reads on both
   stores; sampled key states including derived rows; and sampled historical
   versions at their own revisions. A PAN migration marker is authenticated by the stock
   `scopemigration.IdentityEpoch` against its independent migration changeset
   receipt and the sealed name reservations; the source and the verifier must
   agree on whether a marker exists.
3. **Lease and bytes.** The verification lease must take exactly the epoch the
   snapshot saw plus one. A background heartbeat renews it every 10 seconds on its
   30-second lifetime for the whole pass, because a pass over a large ledger can
   outlast that lifetime and the stock driver never renews by itself. A renewal
   that fails, or a lease the driver reports lost, cancels the pass and fails it
   with `ErrLeaseLost`; the receipt counts the renewals. The heartbeat is stopped
   before `Release`, and only then is the driver's loss signal read once more, by
   the verifier itself, not the heartbeat: a loss signalled before or during the
   stop, even one that cancelled a renewal in flight, always fails the pass. That
   read is the lease's validity point, because stock `Release` also clears an
   expired lease, so a successful release proves nothing about the pass. After `Release` the lease row must be unheld at that epoch. A
   failed release is never ignored: it is named in the receipt
   (`leaseReleaseError`) and joined with any earlier failure of the pass, so
   neither hides the other. Last, the source is re-hashed.

   Edge-property coverage is the one readback where "the source had it current" is
   not a single fact. Stock SQLite keeps `through_revision` (installed definitions)
   at head even when `relation_through` (relation membership) falls behind, and a
   provider inventory that moved since the epoch was built makes either read
   refuse. So the newest epoch of the incarnation at or below head is read through
   the stock definition read and the stock coverage read on both the source
   (through the stock source-index code on its read-only snapshot) and the target
   (through the stock PostgreSQL reader). Both stores must give the same outcome:
   the same certificate, or both refusing. A read only one side refuses is a
   mismatch; one both refuse is counted (`propertyRefused`), not failed.

Bounds are explicit in the receipt. Deleted records are checked up to 1000,
publication gates for 16 retained blobs, key states for two groups of 500, receipts
up to 20,000 (a fixed stride beyond that, recorded as `receiptStride`) and
sessions up to 5,000. Historical probes default to 512 and are chosen from
versions at or above the history floor, before the bound applies, and stop at 32
MiB of decoded versions (`probesCapped`). Record batches stop at 16 MiB. Insert
batches flush before a row would push them past 8 MiB.

Not covered: no stock historical `Query` filter comparison; hierarchy coverage is
compared by digest only; and the PAN marker path is exercised end to end only by
the stock verifier on a real marked store, which no test fixture here provides.
Errors the stock verifier returns for that path are reduced to a phase and a
SQLSTATE like every other diagnostic; their text is never printed.

## Receipt and credentials

The receipt (`plug.pg-transfer.receipt/v2`) records the source file and log
SHA-256 and identity, store id, incarnation, head, floor, per-plane row counts and
digests, the exclusions, `committed`, `verified`, `status` and the readbacks that
passed. The target is only host, port and database. Connection and SQL failures
are reduced to a phase, a SQLSTATE and a fixed message (`SafeError`); the original
error, which can carry a user name, host or configuration, is not kept or
unwrappable. A SQLSTATE is kept only if it is five characters of digits and
upper-case letters; anything else the peer sends in that field is dropped. The CLI also replaces the flag parser's diagnostics with fixed text
and never echoes an unknown command or argument.

## Tests

`scopeready_test.go` covers the ready projection. Without a server: that every table the
stock SQLite schema creates is mapped, that the three ready tables are owned target
tables whose planes follow their parents, that a store with the projection is read
exactly, that a store without the tables or with them empty has empty planes (schema 3
and schema 4 alike), and that an orphaned row, an extra column or a lost column is refused
before any target write. Against PostgreSQL: that every table the stock schema provisions
is owned and has a plane, so a table added later cannot be refused as unexpected or left
behind; that the projection transfers byte for byte, with its foreign keys holding, and
that drift in any of its planes is a parity mismatch on that plane; and that an older store
transfers cleanly to a target that holds none of its rows.

`streamblobs_test.go` covers chunked and very large blobs. Without a server: the
chunk audit (a missing, short, extra, reordered or changed chunk, a size that does
not match, blobs out of order or whose chunks are not together; that it keeps no
collection and passes thousands of blobs through one instance), the whole-ledger
queries (a chunk of an inline blob or of no blob, a blob with no chunk, a
zero-length chunked blob with a foreign identity or with a chunk), the publication
gates against readers that refuse a whole-blob read (a terabyte-long blob costs at
most the probe), a schema 4 store opened and split into its inline, chunked and
chunk planes, the
refusals of a schema 4 store that is not exactly what a restore writes (including
a chunked blob whose `data` column holds any bytes), and an oversized single row
sent alone in a batch. Against PostgreSQL: a freshly
provisioned schema (with `stream_blobs` and `blob_chunks`) is admitted and a row in
either makes the target occupied; inline blobs, one larger than `--batch-bytes`,
and chunked blobs, one of several chunks and one empty, transfer byte for byte and
read back through the stock reader and gated at their revisions; more chunked blobs
than the gate bound are audited, read back by key and sampled; verification fails on the exact plane for a
changed, missing or extra chunk or a wrong size; and a corrupt source chunk, or a
chunked blob carrying inline bytes, is refused with the target left empty (and by
`verify`).

`pgtransfer_test.go` and `hardening_test.go` have unit tests that need no server
(canonical cells, digests, redaction, query-field encoding, unknown-table refusal,
read-only source, byte stability including a log-only row and a symbolic-link
source, receipt-path safety, COMMIT classification, SQLSTATE validation,
credential-safe diagnostics including the stock verifier's, lease renewal and
release, a lost lease the heartbeat missed) and real-PostgreSQL tests (fence,
busy target, the migration lock, the run guard (its derived key, its independence
from stock core-session issuance, and its lifetime across transfer, verification and
standalone verify), a provisioned target meeting zero
stock `Open` calls, a partly initialized schema refused untouched, a leased target
refused before the stock `Open`, a foreign table lock, competing
imports, lease epoch and renewal, unexpected objects, receipt states, an allocator
published by ordinary writes, definition-only edge-property coverage). No
real-PostgreSQL test is ever skipped. Without configuration each one starts its own
owned, loopback-only PostgreSQL container through `//internal/testclock`, whose
only database is new and goes with the container when the test ends. To use an
existing server instead, set `PLUG_PGTRANSFER_TEST_DSN` to an administrative
`postgres://` URL; each test then creates and drops its own database there, and a
value that is not a `postgres://` URL fails the test rather than skipping it.
SQLite fixtures take their lease for `driver.LeaseTTL`, the most the SQLite driver
allows, and a background heartbeat keeps it alive until the fixture is closed.

```sh
bazel --ignore_all_rc_files test //internal/storage/pgtransfer:pgtransfer_test \
  --test_output=all --test_arg=-test.v

# or against an existing disposable server:
PLUG_PGTRANSFER_TEST_DSN=postgres://... bazel --ignore_all_rc_files test \
  //internal/storage/pgtransfer:pgtransfer_test --test_env=PLUG_PGTRANSFER_TEST_DSN \
  --test_output=all --test_arg=-test.v
```

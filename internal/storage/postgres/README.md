# PostgreSQL storage driver

`postgres.Driver{}.Open(ctx, driver.Config{DSN: dsn})` opens one dedicated
PostgreSQL database containing one Plug store. The caller supplies a pgx DSN and
database credentials through its existing configuration. SQL, schema objects and
connection handles remain private to this package. The database role needs
permission to create the private `plug_postgres` schema on first open. Schema 1
initialization is transactional and serialized across independent handles.

Readers hold read-only repeatable-read transactions. Close readers promptly;
their MVCC snapshots remain stable across writes, response finalization and
other pool closures. As-of reads reconstruct records from full bases and forward
JSON Patch replacements, with at most 31 patches. Creation, recreation and
every 32nd version position create replay boundaries; tombstones retain their
revision. Current records preserve the caller's JSON bytes. Batched point reads
resolve missing keys from the current-record lookup without probing version
history for each absence. Only a physical row newer than the requested snapshot
requires historical reconstruction; current tombstones are retained.

Writers declare the complete, bytewise sorted lock set once. Exact bytea lock
rows cover missing records, read facts, sentinels and derived rows without hash
collisions. Share locks permit shared reads; update and skipLocked locks permit
writes. Failed NOWAIT attempts roll back their entire prefix before waiting.
Placeholder lock rows carry no graph state. Head is acquired after the complete
data lock set; successful publication alone advances it. One SQL transaction
publishes records, tombstones, versions, blobs, derived rows, predicate bumps,
the complete changeset and any replay receipt.

Runtime DML transactions that touch checkpoint state follow one lock order: the
lease fence and Head, then the per-key advisory locks in key order, then the
checkpoints table gate (SHARE for a complete-inventory fence, a property build
or a restore's target-empty proof; ROW EXCLUSIVE for a writer), then record
rows. A record-guarded save takes the gate before its record FOR SHARE, and
graph commits, offline history publication and streaming history publication
take it before writing records, so they cannot deadlock. A restore takes SHARE
before it reads target emptiness, so a plain checkpoint save cannot slip into
the empty target. The gate is the table lock mode checkpoint DML already needs,
so the complete-inventory and first-insert absence proofs are unchanged. A
record-guarded save holds it from before its record guard instead of from its
INSERT, which lengthens the time an inventory SHARE waiter queues behind it.
A publication attempt that has begun checkpoint fencing is terminal: any error
closes its transaction and releases every lock, and the original typed error is
returned. Later calls on it return the closed-transaction error. An attempt that
is refused before it takes its first checkpoint lock is not: a malformed header,
a mismatched actor, a staged record the changes do not describe or an unstaged
final image is checked first, takes no checkpoint lock, returns its typed error
and leaves the transaction usable. An offline-history publication checks all of
these before its fence.

This order does not cover concurrent multi-relation DDL. `Open`'s additive
schema DDL and backfill, and any out-of-band `ALTER TABLE` or `CREATE INDEX`,
take conflicting relation lock modes on several relations in an unrelated
order. The mode depends on the statement: `ALTER TABLE` forms can take ACCESS
EXCLUSIVE, `CREATE INDEX` takes SHARE and `CREATE INDEX CONCURRENTLY` takes
SHARE UPDATE EXCLUSIVE. `Open`'s advisory lock serializes initializers with
each other, not with live writers. Run initialization and maintenance with
every writer quiesced.

Every publication holds the lease ownership key FOR KEY SHARE until SQL COMMIT.
The unique ownership index makes acquisition and release conflict with this
fence, while expiry-only renewal uses its reserved connection independently.
Contenders use NOWAIT so their stronger lock cannot queue ahead of renewal.
Graph writes, no-op receipts,
checkpoint CAS and response finalization all check epoch/owner/expiry under the
publication lock. Expiry closes Lost; stale or foreign handles cannot publish
or renew. Close rolls back unfinished work, releases snapshots and leases, and
closes the pool. Callers should close readers and finish transactions before
closing their store and should use bounded operation contexts.

Idempotency uses the full principal/anonymous-label/method/key scope for 24 hours
on the database clock, independently of attribution time. Authenticated labels
are ignored. Request-digest mismatches conflict. Keyed graph writes
can publish a pending response atomically with their data. Readers retain that
state across pool closure and reopen; core must await durable finalization
before returning success. The fenced finalizer appends its outcome once and
clears pending even for no warnings, preserving receipt age and graph state.
Final receipts are immutable; identical post outcomes replay, different ones
conflict. No-op replay refuses pending receipts. No-op receipts retain the current
head and each result's original revision and create no graph or history entry.
Unknown COMMIT outcomes return ErrIndeterminate with the original key.

Supported queries are string equality on kind, id, key, type, project and status,
ordered by canonical record key. Pages bind incarnation, snapshot, method and
filter. This implementation scans candidate keys; it makes no query-performance
claim. Branches other than zero, unknown query operators/configuration options,
and migrations beyond schema 1 return explicit errors. Revisions, epochs and
checkpoint generations cover uint64, including values above MaxInt64, with
checked conversion and overflow refusal. Indexed opaque keys/scopes are limited
to 2048 bytes explicitly. Blob writes are content addressed and transactional.

Allocator continuation is durable in `allocator_states` and participates in
the existing complete lock set, read-fact history and fenced SQL publication.
Sequential top-level and direct-child counters continue across reconnects.
The table is an additive schema-1 initialization step, so reopening an older
schema-1 database creates it without changing existing records or identity.
Hash-mode evidence is retained, but hash allocation remains fail-closed until
a collision/nonce contract is admitted; this driver never falls back to a
random ID. Duplicate or non-canonical restore prefixes refuse before staging.

Replication, physical backups, HA promotion and uncertain-recovery incarnation
rotation require the deployment's managed PostgreSQL recovery integration; this
package does not orchestrate them. The managed-HA design targets RPO 5 minutes
and RTO 1 hour. Local transactional tests do not certify either target. Stable
database continuation preserves incarnation; callers must not admit traffic
after an uncertain restore/promotion without a separately qualified recovery
path that changes incarnation. No production cutover is provided here.

Run the real-engine tests through Bazel:

```sh
bazel --ignore_all_rc_files test //internal/storage/postgres:postgres_test \
  --jobs=2 --lockfile_mode=error --test_output=all --test_arg=-test.v \
  --test_timeout=900
```

The test harness always creates and removes its own loopback-only Docker
container and fresh synthetic databases. Docker's local socket and the pinned
image must be available; absence fails the test, never skips or substitutes a
memory store. The image is
`postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3`
(observed PostgreSQL 17.11). Shared conformance runs directly on this driver.
Additional tests cover reopen persistence, independent SQL sessions, a late
engine error rolling back every data family, 24 concurrent snapshots, numeric
boundaries, expiry, pending receipt recovery after an SQL finalizer error, and
takeover during graph/no-op/checkpoint/finalizer writes. Two-session tests park
a graph commit with an inventory fence, or a property build with no explicit
inventory guard, and a record-guarded checkpoint save at the record/gate
boundary, then require no SQLSTATE 40P01 and exact outcomes. A refused restore
over a populated target must release its gate and Head and reject re-entry. Each
scenario runs under one bounded context with a lease that outlives it.

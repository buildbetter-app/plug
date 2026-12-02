# SQLite V0 fixtures

Run the fixture target from the repository root with Python 3 available on
`PATH`. The test resolves its inputs and the built `plug` and `scope-rehearsal`
binaries from Bazel runfiles.

```sh
timeout -k 10 1100 bash -c '
  /tmp/plug-swarm/bin/local-bazel "$PWD" v0sqlite-fixtures-capture-$(date -u +%Y%m%dT%H%M%SZ) -- \
    test //internal/integration/ontologyv0sqlite/fixtures:fixtures_test \
    --nocache_test_results --flaky_test_attempts=1 --test_output=all \
    --test_env=GO_TEST_WRAP_TESTV=1
' </dev/null
```

Default captures go to `$TEST_UNDECLARED_OUTPUTS_DIR` and ship in
`outputs.zip`. To opt into a disposable leaf evidence directory, pass
`--test_env=V0_FIXTURE_EVIDENCE=/tmp/plug-generalized-ontology-reviews-<id>/round-6/implementation/v0-sqlite/leaf-fixtures`
and create that directory before running. Every capture uses a new subdirectory
and each child uses a fresh private home. A fixture-only bearer travels through
a one-use 0600 file in the private test temp directory.

| Cell | Route and observation |
| --- | --- |
| F1 | Native public restore installs the stock unmarked source and two aged issues. The shared JSON-RPC corpus creates the remaining issues. Public ready shows the 48-hour ordering. |
| F2 | `NOT_RUN`. The public ontology plan/apply document has no marker member. Scope rehearsal sets `target.MigrationRevision` in `internal/integration/scoperehearsal/prepare.go:88-89` and the migration plan checks it in `internal/core/scopemigration/plan.go:27`. F3 carries the marked-explicit observation. |
| F2R | Independent SHA-256-verified copies of F1 and R run the same checked-in discriminator. The marked source publishes revision 13, uses declared priority order, and exposes the declared boolean default. A write flips that field to false. Its cold replay returns identical commit bytes with zero new writes. |
| F3 | Scope rehearsal publishes R from the F1 backup. An authenticated scoped read sees marker 13's declared order. The local CLI refuses the migrated epoch. |
| F4 | The stock and pre-import genesis registries are captured. The pinned edition-2 document receives the actual refusal and the store stays at head 0. |
| V0-X.C4.wire-shapes | Read-only C4 observation on a hash-verified copy of the retained F1 fixture, in fresh processes with the head checked before and after. It records the `Ref.branch` shape that `history.get` returns for `Recent P4` at the record revision read from `bead.get`. The stock composition does not mount `history.versions`; the cell records that probe outcome. It also records how `ontology.history` returns the r1 restore changeset: whether r1 is returned, its `chain` shape (omitted, `null` or `[]`), and that the route returns a projected changeset (source-ref changes only, events dropped), not the raw history row. When the restored history floor makes `after: 0` refuse `cursor_expired`, it records that refusal and reads the route again at the floor. PASS means the observation executed with an unchanged head; the shapes are recorded facts, not a parity verdict. |
| V0-X.F1.full-dump-after-restore | Public `admin.dump` returns `internal_error` rather than a typed truncated-history error after the floor-1 restore. The runner records this known adverse observation as RED and fails if it drifts. |

F1 and F3 pin head archives and check the retained history and receipt bytes
with read-only SQLite diagnostics. F4 pins a full archive of the empty store.
Each fixture has a separate cold process. The capture qualifies functional
SQLite behavior for the exercised profiles. PostgreSQL parity, timing, and
G/I activation require their own evidence. The edition-2 input here is a
byte-for-byte copy of `engdocs/design/plug/spec/minimal-document.json` at the
V0 design pin. The catalog names come from the production embedded wire
catalog.

Run the separate lexicon gate through the same wrapper with the target
`//:lexicon_gate`.

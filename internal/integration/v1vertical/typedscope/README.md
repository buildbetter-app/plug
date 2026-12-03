# V1 diagnostic H2T: the literal Q6 shape on a typed-scope host

Diagnostic of the V1 harness for generalized ontology V1 (ledger issue
0000000011). It is not a brief cell and never counts toward H1-H4.

The brief's Q6 grouped count has two shapes:

- On the unmarked fixed CP7 host (cell `H2-fixed-reads` in
  `internal/integration/v1vertical`), the grouped count is the CP7
  `view.run` type summary. The literal `bead.ready
  {"countOnly":true,"groupByType":true}` is refused there with
  `invalid_params` (hint `unknown parameter "groupByType"`).
- `bead.ready groupByType` is served only after a verified typed-scope
  migration, and that host removes every `_meta.project` route (decision D1
  in the v1-integ plan).

This package runs the literal shape through the public route on both
engines, so the integrated host can choose between the two with evidence.

## Cell `H2T-q6-typed-scope`

The suite is `v1-typedscope`, on `sqlite` and then `postgres`. Each engine
uses a fresh store and its own host.

1. `open`. Open the stock fixed CP7 host (`authzrpc.New` with `Hierarchy`,
   `authnapikey` keys) with H2's source: the default ontology plus a
   `defect` type. Readback: head 1, one record.
2. `workload`. The sponsored Agent creates two issues and one defect with
   `_meta.project`, one write each.
3. `grouped-unmarked`. The owner's literal Q6 with `_meta.project` is
   refused `invalid_params` naming `groupByType`. Zero write.
4. `close`. The host closes. Zero write.
5. `migrate`. Protected host maintenance, not a public call: on its own
   store handle and lease, `scoperehearsal.MigrateFixture` migrates the
   store. It uses the production typed-scope planner and commit fences, with
   principal `system:v1-configuration`.
   - `v1-project` becomes the collection `v1-scope`.
   - Relation `affiliation`, edge kind `assignment` with a primary flag.
   - Source types `issue` and `defect`.

   Labelled readback digests bracket the migration, which must be one
   changeset. The `protected-maintenance` note records the commitment
   digests.
6. `reopen`. Cold reopen, with the protected source bound for typed scope
   reads (`authzrpc.Config.HistoricalOntology` through
   `HostConfig.Configure`). The host compiles the migrated stored source.
   Zero write.
7. `grouped-scope`. The owner's literal Q6 with
   `_meta.scope {"type":"collection","id":"v1-scope"}` returns count 3 with
   groups `{issue:2, defect:1}` at the migration revision. Zero write.
8. `page-scope`. The owner's Q4 page with the same scope returns the three
   workload beads. Zero write.
9. `project-refused`. With `_meta.project`, the owner's `bead.ready` and
   literal Q6 are both refused `scope_selector_removed`. Zero write.

The status is literal per engine. `PASS` means every step passed. `RED`
means a step failed, with its reason. `NOT_RUN` means the cell did not
start, with the reason.

## Bazel: request R1

`//internal/integration/scoperehearsal` does not list this package in its
visibility. So the `typedscope_test` target is tagged `manual` and is not
analyzed by wildcard patterns. `go test` runs it today.

R1, the minimal out-of-allowlist change: in
`internal/integration/scoperehearsal/BUILD.bazel`, add
`"//internal/integration/v1vertical/typedscope:__pkg__"` to the
`visibility` of `go_library(name = "scoperehearsal")`. Then remove
`"manual"` from the tags here.

## Running

```sh
RUN=local-v1-integ-$(date -u +%Y%m%dT%H%M%SZ)
OUT=<absolute evidence dir>/$RUN
mkdir -p "$OUT"
PLUG_TEST_CONTAINER_LABEL=$RUN TEST_UNDECLARED_OUTPUTS_DIR=$OUT \
  nice -n 10 go test -count=1 -p 4 -timeout 9m \
  ./internal/integration/v1vertical/typedscope/
```

- Evidence goes to `$OUT/v1-typedscope/<engine>/`, with the files described
  in the v1host README. The fixture identity goes to
  `$OUT/postgres-plug-swarm-v1-typedscope-<nonce>.json`.
- Use a fresh `TEST_UNDECLARED_OUTPUTS_DIR` for every run.
- If a run is killed and its container remains, remove only the exact name
  recorded in `postgres-<name>.json`.

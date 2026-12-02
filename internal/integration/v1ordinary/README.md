# V1 ordinary path and generated gate

Leaf-owned evidence for generalized ontology V1 (ledger issue 0000000011).
This package holds the public-wire tests for the provisional edition-2 typed
action route, the `bead.close` compatibility alias, the explicit scoped permits
evaluated through the fixed authorization chain, and the host-only generated
gate on guarded creation. Each cell runs on disposable SQLite and PostgreSQL
stores through loopback HTTP.

## Cells and host profiles

Two explicitly labelled host profiles per engine (owner decision
2026-12-02): **Profile I** is the V1 host (`authzrpc.New` with
`Extensions: [&authzrpc.V1OrdinaryExtension{Permits}]`, the edition-2 layer
over the stock catalog, Hierarchy, `MutableFacts`, API keys) without the
User-close lifecycle policy; **Profile L** is the same composition plus that
policy.

| Cell | File | Profile |
|---|---|---|
| `O1-brief` | `o1_brief_test.go` | I |
| `O2-close-alias` | `o2_close_alias_test.go` | L (needs the installed close authority) |
| `O3-permits` | `o3_permits_test.go` | I (CP7-alone control: same profile without the extension) |
| `O4-generated-gate` | `o4_generated_gate_test.go` | I |
| `O5-protected-fields` | `o5_protected_fields_test.go` | I |
| `O6-fixed-reads/I` | `o6_fixed_reads_test.go` | I (Q4, Q5 claim/null, Q6; the profile V1 qualifies Q5 on) |
| `O6-fixed-reads/L` | `o6_fixed_reads_test.go` | L (Q5 recorded literally: RED, pre-existing predecessor behavior) |

No cell retries a request. A refusal step names exactly one designed code
and always runs its details check; a designed check this host cannot reach on
the public wire (for example the `protected_relation` link refusal and the
`tx.apply` touch-then-restore rule, both refused first by authorization
because CP7 grants no principal a link or `tx.apply` patch) is recorded as a
`NOT_RUN` step and in the cell's `not_run` list with its unit coverage.

`pool_regression_test.go` is an engine-level PostgreSQL regression, not a
cell: with every general pool connection but two held by pinned readers, a
guarded release create through the Writer must still commit.

Bazel target: `:v1ordinary_test`.

## Running directly

```sh
export PLUG_TEST_CONTAINER_LABEL=local-v1-ordinary-cells-$(date -u +%Y%m%dT%H%M%SZ)
export TEST_UNDECLARED_OUTPUTS_DIR=<absolute evidence directory>
nice -n 10 go test -count=1 -p 4 -buildvcs=false -timeout 9m ./internal/integration/v1ordinary/...
```

`TestMain` starts one disposable PostgreSQL container per test binary
(`--rm`, label `plug.test.run=$PLUG_TEST_CONTAINER_LABEL`, a unique
package-specific name, loopback port), refuses an empty label or the live
ledger port, creates a fresh database per cell over the admin connection and
removes exactly its own container on exit. SQLite stores are files in
`t.TempDir()`.

## Evidence

Under `$TEST_UNDECLARED_OUTPUTS_DIR/v1-ordinary/<engine>/`:
`cells.json` (every cell with PASS, RED or NOT_RUN and the SHA-256 of each
evidence file), `cells/<cell>.json` (with `red_steps`, `deviations` and
`not_run`; a cell with a deviation is never PASS), `wire.jsonl` (exact request and response
bytes, redacted where needed, with the SHA-256 of the bearer token instead of
the token), `digests.jsonl` (driver-oracle and SQL-table digests before and
after every step), `steps.jsonl` (expected and observed outcome per step),
`hosts.jsonl`, `readback.jsonl` (labelled direct store readback) and
`redactions.jsonl`.

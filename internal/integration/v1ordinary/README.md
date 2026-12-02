# V1 ordinary path and generated gate

Leaf-owned evidence for generalized ontology V1 (ledger issue 0000000011).
This package holds the public-wire tests for the provisional edition-2 typed
action route, the `bead.close` compatibility alias, the explicit scoped permits
evaluated through the fixed authorization chain, and the host-only generated
gate on guarded creation. Each cell runs on disposable SQLite and PostgreSQL
stores through loopback HTTP.

## Cells and builds

| Cell | File | Build |
|---|---|---|
| `O1-brief` | `o1_brief_test.go` | `v1ordinary_full` |
| `O2-close-alias` | `o2_close_alias_test.go` | default and `v1ordinary_full` |
| `O3-permits` | `o3_permits_test.go` | `v1ordinary_full` |
| `O4-generated-gate` | `o4_generated_gate_test.go` | `v1ordinary_full` |
| `O5-protected-fields` | `o5_protected_fields_test.go` | `v1ordinary_full` |
| `O6-fixed-reads` | `o6_fixed_reads_test.go` | default and `v1ordinary_full` |

The `v1ordinary_full` build tag compiles the cells that need
`edition2.Compile`, `authzrpc.V1OrdinaryExtension` and the merged route,
ontology, pipeline and authz tracks (`host_full_test.go`,
`full_helpers_test.go`). Without the tag,
`host_stock_test.go` installs the stock fixed CP7 host (no extension, stock
catalog), O2 and O6 run on it, and O1/O3/O4/O5 are recorded `NOT_RUN` with
that reason. With the tag, every cell runs on the V1 extension host
(`authzrpc.New` with `Extensions: [&authzrpc.V1OrdinaryExtension{Permits}]`,
the edition-2 layer over the stock catalog, the User-close lifecycle policy,
Hierarchy, `MutableFacts` and API keys).

Bazel targets: `:v1ordinary_test` (default build) and the manual
`:v1ordinary_full_test` (`gotags = ["v1ordinary_full"]`).

## Running directly

```sh
export PLUG_TEST_CONTAINER_LABEL=local-v1-ordinary-cells-$(date -u +%Y%m%dT%H%M%SZ)
export TEST_UNDECLARED_OUTPUTS_DIR=<absolute evidence directory>
nice -n 10 go test -count=1 -p 4 -buildvcs=false -timeout 9m [-tags v1ordinary_full] ./internal/integration/v1ordinary/...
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
evidence file), `cells/<cell>.json`, `wire.jsonl` (exact request and response
bytes, redacted where needed, with the SHA-256 of the bearer token instead of
the token), `digests.jsonl` (driver-oracle and SQL-table digests before and
after every step), `steps.jsonl` (expected and observed outcome per step),
`hosts.jsonl`, `readback.jsonl` (labelled direct store readback) and
`redactions.jsonl`.

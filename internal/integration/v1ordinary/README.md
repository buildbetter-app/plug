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
| `O4-generated-gate/N` | `profile_n_test.go` | N (subjects created on I, attacks on N) |
| `O5-protected-fields/N` | `profile_n_test.go` | N (subject created on I, attacks on N) |
| `O6-fixed-reads/I` | `o6_fixed_reads_test.go` | I (Q4, Q5 claim/null; the profile V1 qualifies Q5 on. Q6 is only the countOnly total plus the unmarked `groupByType` refusal; the grouped count is `NOT_RUN`) |
| `O6-fixed-reads/L` | `o6_fixed_reads_test.go` | L (Q5 recorded literally: RED, pre-existing predecessor behavior) |

**Profile N** (owner request 2026-12-02) is the stock no-authorizer ordinary
binding (`host_profile_n_test.go`): the authn-only composition of
`internal/integration/apikey.New` (`pipeline.Writer` and `service.Service`
bound by `rpc.BindService`, `rpc.New` in authenticated mode, API-key
authentication, no authorizer) over the same store, installed catalog and V1
edition-2 layer, with its ontology audit and no host extension. The authority
spec (section 1) names this authn-only predecessor, next to the fixed-policy
one, as an authenticated-compatibility composition. It was chosen over a fixed
host with an explicit finite permit for these methods: the V1 permit
component has only create, typed-transition and attest tuples and is consulted
only by typed decisions, so it never widens an untyped route, and widening CP7
itself would change the predecessor's fixed policy. With no authorizer nothing
narrows, so every refusal on N comes from the Writer.

Without an installed authorizer, authn refuses every scoped principal,
including every Agent, so the /N cells write as the named User
`user:v1-owner`. Their guarded subjects are created first on Profile I by the
permitted Agent author, so every sealed duty is the verified author. On
Profile I, CP7 grants no `bead.link`, `bead.unlink` or `tx.apply` patch, so
authorization refuses those first and O4/O5 keep recording the protection
behind it as NOT_RUN. On Profile N those methods reach the Writer (positive
controls prove it), so the /N cells show the Writer's own protection on the
wire, with complete store digests unchanged by every refusal. No
authorization can widen what the Writer refuses, so a protection that holds
with no authorizer holds under every authorizer.

No cell retries a request. A refusal step names exactly one designed code
and always runs its details check; a designed check this host cannot reach on
the public wire (for example the `protected_relation` link refusal and the
`tx.apply` touch-then-restore rule, both refused first by authorization
because CP7 grants no principal a link or `tx.apply` patch) is recorded as a
`NOT_RUN` step and in the cell's `not_run` list with its unit coverage.

Q6 on Profile I is not the V0 grouped count. The unmarked catalog strips
`bead.ready` `groupByType` and `authzrpc.New` binds no `view.run`, so the host
serves no grouped count. `O6-fixed-reads/I` therefore runs the ungrouped
`countOnly` total and the `invalid_params` refusal of `groupByType` (hint
`unknown parameter "groupByType"`), and records
`o6-q6-grouped-count-at-public-wire` as `NOT_RUN`. The substitute coverage is
the V0 CP7 `viewops` grouped count (V0-Q1/V0-Q2) and the integrated
V-REL-q4-q5-q6 `view.run` type summary.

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

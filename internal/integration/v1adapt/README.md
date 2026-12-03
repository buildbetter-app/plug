# V1 attestation adapter cells

Evidence for the V1 attestation adapters in
`internal/server/v1attestcompose` (brief 70, ledger issue 0000000011). Each
cell runs on a disposable SQLite store and a disposable PostgreSQL database.
Every public call goes over loopback HTTP to the host's real handler, with
no retry.

## Cells

| Cell | File | Host | Routes | State |
|---|---|---|---|---|
| `AD1-policy-digest` | not yet | stock Profile I | | not implemented: `NOT_RUN` |
| `AD2-authority` | not yet | stock Profile I, then CP7 alone on the same store | | not implemented: `NOT_RUN` |
| `AD3-obligation` | not yet | V1 full host (`v1compose.New`) | | not implemented: `NOT_RUN` |
| `AD4-no-tx-store-reads` | not yet | V1 full host with a strict store wrapper | | not implemented: `NOT_RUN` |

## Hosts

The stock Profile I host (`stock_test.go`) is the v1ordinary Profile I
composition: `authzrpc.New` with
`Extensions: [&authzrpc.V1OrdinaryExtension{Permits}]`, the V1 edition-2
layer over the stock catalog, Hierarchy, `MutableFacts` and API keys. It has
no User-close lifecycle policy and no obligation hook. The CP7-alone host is
the same composition rebound on the same store without the V1 extension, so
no permit rule set is installed. Neither host has a publication fence, so
neither can host the `gate.attest` extension; AD3 and AD4 need the V1 full
host for that.

A cell file registers its cell with `registerCell`. A catalogued cell that
no file registers is recorded `NOT_RUN` with the reason "not implemented in
this package yet".

## Rules the cells keep

- No cell retries a request or a decision. A refusal, including a retryable
  `authz_unavailable`, is recorded with its trace ID (on the wire) and its
  elapsed time, and the step is RED. A cause is written as "cause
  unconfirmed; X suspected" unless the evidence proves it.
- A refusal step names exactly one designed code.
- Each step records its route: `public-wire`, `go-api`, `readback` or
  `construction`.
- Statuses are literal: PASS (fully executed and matching), RED (executed,
  mismatch) or NOT_RUN (a missing prerequisite, with the reason).

## Running directly

```sh
export PLUG_TEST_CONTAINER_LABEL=local-v1-adapt-cells-$(date -u +%Y%m%dT%H%M%SZ)
export TEST_UNDECLARED_OUTPUTS_DIR=<absolute evidence directory>
nice -n 10 go test -count=1 -p 4 -buildvcs=false -timeout 15m ./internal/integration/v1adapt/...
```

Afterwards remove only the containers that carry exactly that label.

Bazel target: `:v1adapt_test`.

`TestMain` starts one disposable PostgreSQL container per test binary. It
uses `--rm`, the label `plug.test.run=$PLUG_TEST_CONTAINER_LABEL`, a unique
name with the prefix `plug-v1-adapt-cells-` and a loopback port. It refuses
an empty label and the live ledger port. It creates a fresh database per cell
and engine, and removes exactly its own container on exit. SQLite stores are
files in `t.TempDir()`.

## Evidence

Under `$TEST_UNDECLARED_OUTPUTS_DIR/v1-adapt/<engine>/`:

- `cells.json`: every cell with PASS, RED or NOT_RUN, and the SHA-256 of each
  evidence file;
- `cells/<cell>.json`: one cell's status, hosts, routes and `red_steps`;
- `steps.jsonl`: each step's route, expected and observed outcome and
  verdict;
- `hosts.jsonl`: each host composition, with the rule sets of the typed
  chain and the base chain;
- `wire.jsonl`: exact request and response bytes, redacted where needed,
  with the SHA-256 of the bearer token instead of the token;
- `digests.jsonl`: driver-oracle and SQL-table digests before and after
  every public step;
- `readback.jsonl`: labelled direct readback;
- `redactions.jsonl`.

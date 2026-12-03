# V1 attestation adapter cells

Evidence for the V1 attestation adapters in
`internal/server/v1attestcompose` (brief 70, ledger issue 0000000011). Each
cell runs on a disposable SQLite store and a disposable PostgreSQL database.
Every public call goes over loopback HTTP to the host's real handler, with
no retry.

## Cells

| Cell | File | Host | Routes | State |
|---|---|---|---|---|
| `AD1-policy-digest` | `ad1_policy_digest_test.go` | stock Profile I | `public-wire`, `readback`, `construction` | implemented |
| `AD2-authority` | `ad2_authority_test.go` | stock Profile I, then CP7 alone on the same store | `public-wire`, `readback`, `construction`, `go-api` | implemented |
| `AD3-obligation` | not yet | V1 full host (`v1compose.New`) | | not implemented: `NOT_RUN` |
| `AD4-no-tx-store-reads` | not yet | V1 full host with a strict store wrapper | | not implemented: `NOT_RUN` |

**AD1-policy-digest.** The author creates a release through the public
`bead.create` route. The ordinary create path seals a gate instance. A
labelled readback shows that its policy digest is the reviewed
`deploy_review` digest (`b9a6bd74...dbdf33`). It is also the digest of the
host's installed layer and the digest the `Policies` adapter serves.
Built from that layer, the adapter serves the policy only under that digest.
The policy it serves equals gateattest's strict decode of the document.
The derived attest digest (`d9f41efc...72ff`), attest's own `DeployReview`
digest (`b2618aa0...bbe7`) and the empty digest all miss. Construction
refuses three tampered sources, each with `ErrPolicyMismatch` and an error
that names both digests:

- the document with `human_approval.min` set to 2 (`e9f798ef...42b1`);
- a compiled layer whose leaf was edited after sealing (the re-hash check);
- a wrong pin.

**AD2-authority.** The `Authority` adapter decides one attest check per row
of the design table. It uses the host checker's typed chain, the host's own
facts source, and a planning snapshot opened as the attest writer opens it.
On Profile I (CP7 plus the explicit permits), each statement is allowed for
the principal and issuer of its tuple. It is refused for the wrong issuer,
for another principal's statement, and for the author. On CP7 alone (the
same store and configuration without the V1 extension), every check is
refused. `Visible` is the checker's own `bead.get` decision, so it is true
for the approver (a user) and false for the CI service and the agent author.
Every decision must have a valid, sorted fence. The fence holds the
namespace's ACL and context read facts and the `plugins` and `ontology`
sentinels. Every decision must carry the chain marker `authz/fixed`. The
decisions write nothing.

The decisions use the `go-api` route. There is no public attest decision
method. A wrong-issuer check cannot be sent on the wire either, because there
the issuer is the caller's own credential issuer. As a public-wire control,
the CP7-alone host refuses the author's typed release create with
`forbidden`. This shows that host has no permit rule set. The design also
backs rows 1, 2, 7 and 8 with AD3's `gate.attest` wire steps. Those
references are added with AD3; they are not part of AD2's pass condition.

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

The V1 full host (`fullhost_test.go`) is the owner's production builder,
`v1compose.New`, with profile I. `V1.Attest` is set to
`v1attestcompose.Attestation{Facts}.Attest`, a method value of exactly the
type `v1compose.Attestation`, with no glue; `Facts` is the very
`MutableFacts` value given to the host. The builder composes the principal
registry, the binding-aware provider, presence step-up, the V1 ordinary
extension with the permits and the obligation hook the attestation returns,
the `gate.attest` extension and the fence owner. Its installation is
`production`, because every `deploy_review` statement admits only that
installation. The external term and floor registry runs in process on a
loopback listener (`authorityfloor.Serve`), with its own SQLite file outside
the store directory. The host serves the owner's HTTP server on a loopback
listener and opens the owner term. Then trusted provisioning writes the
registry through its host operations: both issuers, and for the owner, the
approver, the author (an agent sponsored by the owner) and the CI service a
principal node, a binding and one real credential from its issuer. The
approver enrolls a virtual authenticator through the operator route. Each
identity sends its one provisioned bearer on every request.

For AD4 the full host is composed on a strict store wrapper
(`store_test.go`, copied from the v1compose cells' C6 wrapper). Every host
component uses it from composition on. It records every store-level call
with the owner's request identity and a phase label (`compose`, `start`,
`provision`, `flow:<step>`, `controls:<step>`), tracks each write
transaction from `Write` until it commits, rolls back or closes, and refuses
any store-level call made while a transaction is open. Readback always uses
the raw store, outside the wrapper. `TestAD4WrapperForwardsTransactionSurface`
and `TestAD4WrapperForwardsStoreSurface` pin its method sets against both
real engines.

A cell file registers its cell with `registerCell`. A catalogued cell that
no file registers is recorded `NOT_RUN` with the reason "not implemented in
this package yet".

## Rules the cells keep

- No cell retries a request or a decision. A refusal, including a retryable
  `authz_unavailable`, is recorded with its trace ID (on the wire) and its
  elapsed time, and the step is RED. A cause is written as "cause
  unconfirmed; X suspected" unless the evidence proves it.
- A refusal step names exactly one designed code.
- Each step records its route: `public-wire`, `go-api`, `readback`,
  `construction`, `direct-hook` (a labelled direct call of the obligation
  hook) or `local` (test-process only: the virtual authenticator, the AD4
  controls).
- On the full host each public step also records the request identity the
  owner bound to it. Exactly one owner dispatch event must name it.
- Statuses are literal: PASS (fully executed and matching), RED (executed,
  mismatch) or NOT_RUN (a missing prerequisite, with the reason).

## Running directly

```sh
export PLUG_TEST_CONTAINER_LABEL=local-v1-adapt-cells-$(date -u +%Y%m%dT%H%M%SZ)
export TEST_UNDECLARED_OUTPUTS_DIR=<absolute evidence directory>
nice -n 10 go test -count=1 -p 4 -buildvcs=false -timeout 25m ./internal/integration/v1adapt/...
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
  with the SHA-256 of the bearer token instead of the token and
  `sha256:<hex>` of each step-up challenge handle instead of the handle;
- `digests.jsonl`: driver-oracle and SQL-table digests before and after
  every public step and around the AD2 decisions;
- `readback.jsonl`: labelled direct readback;
- `construction.jsonl`: AD1's adapter constructions;
- `decisions.jsonl`: AD2's decisions, each with its fence keys, chain and
  elapsed time;
- `registry.jsonl`: the full host's provisioned principals (credential IDs
  and the SHA-256 of each bearer, never the bearer);
- `fence.jsonl`: the owner's fence decisions per public request;
- `redactions.jsonl`.

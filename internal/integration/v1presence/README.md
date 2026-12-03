# V1 identity, presence proof and attestation

Leaf-owned evidence for generalized ontology V1 (ledger issue 0000000011).
This package holds the public-wire tests for issuer/subject principal bindings,
the separately admitted service resolver, the step-up proof verifier driven by
an isolated virtual authenticator with a fixture-only trust root, single-use
request-bound challenges and the `gate.attest` decision path. Each cell runs on
disposable SQLite and PostgreSQL stores through loopback HTTP.

## Composition under test

Each cell builds one stock fixed-policy host per engine with `authzrpc.New`
(fixed CP7 checker, guarded service, loopback HTTP JSON) and these leaf parts:

- `principal.Registry`: protected issuer, principal node, binding and
  credential records in the store's checkpoint plane (keys `principal/...`).
- `principalauthn.Issuer` (`people_idp`, `build_issuer`): disposable genuine
  issuers, each an API-key ring plus an Ed25519 key signing the persisted
  credential statement and ceiling.
- `principalauthn.Provider`: the binding-aware `authn.Provider`. The executing
  actor is always the protected binding's actor, never a request field.
- `presence.Service` and `stepup.Extension`: `auth.stepUp.begin` and
  `auth.stepUp.complete` through `authzrpc.Config.Extensions`, the offline
  enrollment host route and the single-use consumption `presence.Seam`.
- `virtualauthn`: the test-only WebAuthn authenticator (ECDSA P-256) and the
  fixture-only operator key that signs enrollment statements.

## Cells

| Cell | Proves |
|---|---|
| `TestP1Bindings` | one principal per (issuer, subject, kind); zero authority for unknown, ambiguous, retired, inactive, mismatched, revoked and expired; params actors refused or ignored |
| `TestP2Service` | the CI verifier service is admitted through its own issuer and binding and can neither begin, complete nor present a human proof |
| `TestP3StepUpPositive` | begin, virtual authenticator, complete; readback of the exact bound request and a lifetime of at most five minutes |
| `TestP4StepUpRefusals` | wrong, missing and replayed assertions refused with typed errors and full-state digests unchanged |
| `TestP5Consume` | consumption inside a real write transaction: once, second refusal, mismatches, expiry, rollback, failed commit, dry run, a concurrent race and cold reopen |
| `TestP6Disclosure` | ordinary reads, history and events disclose nothing and ordinary writes cannot touch protected records |

Evidence lands in `$TEST_UNDECLARED_OUTPUTS_DIR/v1-presence/<cell>/<engine>/`:
`wire.jsonl` (request and response bytes, HTTP status and state digests around
each call; bearers are sent only in headers and never recorded),
`readback.jsonl` (labelled store readback), `hosts.jsonl` and `summary.json`.
PostgreSQL runs require `PLUG_TEST_CONTAINER_LABEL`; the test binary owns one
labelled container and removes it by exact name.

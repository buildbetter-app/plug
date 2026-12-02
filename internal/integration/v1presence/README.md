# V1 identity, presence proof and attestation

Leaf-owned evidence for generalized ontology V1 (ledger issue 0000000011).
This package holds the public-wire tests for issuer/subject principal bindings,
the separately admitted service resolver, the step-up proof verifier driven by
an isolated virtual authenticator with a fixture-only trust root, single-use
request-bound challenges and the `gate.attest` decision path. Each cell runs on
disposable SQLite and PostgreSQL stores through loopback HTTP.

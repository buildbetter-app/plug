# V1 attestation composition adapters

Provisional V1 glue (ledger issue 0000000011) that implements the
`internal/core/gateattest` writer ports with the real V1 leaves: sealed gate
instances and compiled policies from the ordinary leaf, the attest permit
through the real authorization chain, presence consumption and principal
resolution from the presence leaf, and the commit gate from the fence. It also
wires the ordinary leaf's obligation hook to the attestation decision
consumer.

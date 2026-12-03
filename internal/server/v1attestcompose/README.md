# V1 attestation composition adapters

Provisional V1 glue (ledger issue 0000000011) that implements the
`internal/core/gateattest` writer ports with the real V1 leaves: sealed gate
instances and compiled policies from the ordinary leaf, the attest permit
through the real authorization chain, presence consumption and principal
resolution from the presence leaf, and the commit gate from the fence. It also
wires the ordinary leaf's obligation hook to the attestation decision
consumer.

## Principals, presence and the commit fence

- `Principals` (`principals.go`) resolves the caller through the presence
  leaf's `principal.Lookup`. The credential that admitted the request comes
  from the request context, never from params. `Resolve` and `Contributor`
  read the registry before the write transaction. `Recheck` and `Live` only
  stage commit-time guards at the generations those reads observed. A caller
  the registry finds inactive comes back with `Active=false` and the
  registry's reason, not as an error.
- `Presence` (`presence.go`) plans a challenge consumption before the
  transaction (`presence.Seam.Plan`) and consumes it inside it
  (`presence.Seam.Consume`). The binding is built field by field from the
  attest request: gate ref, epoch, statement, policy digest, workload digest,
  method, params digest and idempotency key, plus the store identity and the
  caller's credential facts. It must equal what `auth.stepUp.begin` stored.
  The seam's own clock stamps the consumption, so the host must give the
  presence service and the writer one clock.
- `Fence` (`fence.go`) builds one lazy `publication.CommitGate` per commit
  from the stop keys and request identity bound to the request context
  (`publication.KeysFrom`, `publication.RequestFrom`). `Begin` takes no side
  of the fence, so the owner's own `CheckCommit` still runs first at
  pre-COMMIT. The writer maps the commit outcome (nil: `Committed`; unknown:
  `Indeterminate`; anything else: `Aborted`). A success or an unknown outcome
  with no ticket held latches the fence. A stopped key is refused as
  `forbidden` with `details.reason = stopped`.

## Known gap: contributor stops (request R5)

The fence does not stop earlier contributors. `gateattest.FenceIntent` lists
the contributors a terminal decision depends on, and its contract says a stop
on any of them refuses the commit. The fence can only stop keys derived from a
bearer token. A contributor's stored identity has no bearer, and the owner
binds only the caller's own key. `identity.stop` also leaves the principal
registry credential active, so the principals port still finds a stopped
contributor live. So if the approver is stopped after approving, CI's later
`ci_pass` still counts the approval, and the decision can pass. The adapter
does not fake this check: it ignores `Contributors`.
`TestFenceContributorStopNotEnforcedKnownGapR5` pins today's behavior. It must
flip when the owner decides R5: either `identity.stop` also retires the
registry credential, or `FenceIntent` gains contributor stop keys filled by
trusted composition.

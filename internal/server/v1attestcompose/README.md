# V1 attestation composition

Provisional V1 glue (ledger issue 0000000011). This package implements the
`gate.attest` writer ports of `internal/core/gateattest` with the real V1
leaves. It also gives `node.transition` an obligation hook backed by the
attestation decision consumer. It keeps no package-level state.

## Ports and leaves

| Port | File | Backed by |
|---|---|---|
| Instances | `instances.go` | the ordinary leaf's sealed gate state (`gatestate.Reader`, `gatestate.Recheck`) |
| Policies | `policies.go` | the host's compiled edition-2 layer, served only under the edition-2 digest each gate instance seals (`deploy_review`: `b9a6bd74...dbdf33`); construction fails on any mismatch |
| Authority | `authority.go`, `slice.go` | one `attest` decision on `Checker.Chain()` (CP7 plus the explicit permits) and the checker's `bead.get` decision |
| Principals | `principals.go` | the principal registry (`stepup.Extension.Lookup()`) |
| Presence | `presence.go` | the presence seam (`stepup.Extension.Seam()`) |
| Fence | `fence.go` | the owner's publication fence (`HostBinding.Fence`) |
| GateNode, Storage | `compose.go` | the attestation track's own `RecordGateNode` and `CheckpointStorage` |

One rule holds for every adapter: no store read inside a write transaction.
Reads happen before the transaction. Inside it, an adapter only adds guards
(`ExpectCheckpoint`) or staged writes to the transaction it is given.

## Obligation hook

`ObligationHook` (`obligation.go`) makes release `deploy` need the exact
successful decision of its gate, and consume it once:

- `PlanObligation` runs before the transaction. The decision consumer checks
  the sealed gate, the decision (gate, epoch, subject, action, policy and
  digest, workload) and that it is a success, not consumed, and still has
  live contributors. Refusals keep the ordinary leaf's shape:
  `precondition_failed` with `reason: obligation_unsatisfied` and a `class`.
- `ConsumeObligation` runs inside the transaction. It reads nothing, guards
  what the plan read and stages the consumption at generation zero, so a
  second consumption cannot commit.
- The hook interface has no plan handle (request R2), so plans wait in a
  table keyed by the request's JSON. A plan leaves the table only when it is
  taken, or when the table drops its oldest entry at 1024. A missing plan
  returns an error wrapping `driver.ErrCheckpointConflict`, and the pipeline
  plans again.

## Installing it on a host

On the V1 full host (`internal/server/v1compose`; this is how request R4 is
met), set `V1.Attest`. No glue is needed:

```go
config.V1 = &v1compose.V1{
	Profile: v1compose.ProfileI, OntologyRef: sourceRef, Permits: permits,
	Attest: v1attestcompose.Attestation{Facts: config.Host.Facts, Caller: config.Host.Caller}.Attest,
}
host, err := v1compose.New(ctx, config)
```

`v1compose.New` calls `Attest` once per build, and again on `Host.Reopen`.
Each call builds a new composer and a new extension. The builder binds the
extension after the V1 ordinary extension and puts the hook in
`authzrpc.V1OrdinaryExtension.Obligations`. `Facts` and `Caller` must be the
host's own values, because `AttestParts` does not carry them.

On a host built by hand (it must be an owner host, because the fence is
required):

```go
composer, err := v1attestcompose.New(ctx, v1attestcompose.Config{
	Store: store, Lookup: stepupExt.Lookup(), Seam: stepupExt.Seam(),
	Policies: v1attestcompose.PolicySource{Layer: layer, Document: edition2.V1ExtensionDocument(), Pins: v1attestcompose.V1PolicyPins()},
	Facts: facts, Caller: nil, Clock: clock,
})
attest, err := composer.Extension()
hostConfig.Extensions = []authzrpc.HostExtension{
	&authzrpc.V1OrdinaryExtension{Permits: permits, Obligations: composer.ObligationHook()},
	stepupExt,
	attest,
}
```

`Ports` refuses a host without the owner's fence (`ErrNoFence`), another
store (`ErrStoreMismatch`) or another edition-2 layer (`ErrPolicyMismatch`).
Every `deploy_review` statement admits only installation `production`.

## Known gaps

- R5: the fence does not stop earlier contributors.
  `TestFenceContributorStopNotEnforcedKnownGapR5` pins today's behavior.
- R1: the authority adapter rebuilds the checker's slice and refuses a store
  with a scope migration marker.
- R2: the plan table stands in for a plan handle between the two hook phases.

# Provisional gate state contract (checkpoint plane)

Revised 2026-12-02 by owner-approved change: sealed gate state lives in the
store's checkpoint plane, not as graph records. A committed graph record of an
unknown kind has no canonical event and makes `event.list` fail for a whole
page, and every graph commit appears in history.

`Instance` is the sealed record for one guarded subject/action instance: gate
and subject branch-zero refs, action, policy and policy digest, epoch, workload
commitment and inputs, creator duties, admitted statement classes and the
creation revision. It is written exactly once, in the subject's creation
transaction, and never changes. The generated review node and its protected
`review_gate` edge stay ordinary graph records with canonical events; the
review node's workflow status is the gate's visible lifecycle state.

Keys live under the host-owned prefix `gate/`: `InstanceKey(gate)` holds the
instance and `SubjectKey(subject)` holds the subject-to-gate index
(`SubjectIndex`, one `Binding` per obligated action). Payloads carry their
`RecordKind` and decode strictly. No ordinary writer stages these keys.

V1 seals relation gates only. The generated-gate writer creates and seals an
`Instance` only for an obligation whose gate is a relation
(`{"relation":edge_kind}`). It seals nothing for the self arm
(`{"self":true}`), so a self-gated action could never be satisfied. The
edition-2 compiler therefore refuses the self arm as `ontology_unsupported`
at `.../obligation/gate/self`. Sealing a subject as its own gate is outside
V1.

Locking and fencing: every key is serialized by the read-fact lock named for
it (`FactLock`; `MergeLocks` builds one sorted driver lock set). The creating
writer joins `CreationLockRequests` (update) to its single lock set and, after
`Head`, calls `StageCreation`, which requires every key to be absent and
publishes each by a generation-zero `StageCheckpoint` compare-and-set
atomically with the graph commit (the driver enforces the expectation at
`Commit`). `Reader` loads the latest committed generation and returns an
`Observation`; a writer that depends on it holds a share lock on the key and
calls `Recheck` (`ExpectCheckpoint`) so the commit publishes nothing if the
generation changed.

No writer or hook reads the store (`LoadCheckpoint`, `NewReader(store)`) after
`Head`: on PostgreSQL that asks the connection pool for another connection
while the writer holds the store-wide write lock. Reads happen before the
transaction; inside it, only expectations and stages.

`ObligationHook` is the two-phase seam `node.transition` calls for an action
with an obligation. `PlanObligation` runs before the transaction: it reads the
pinned graph snapshot (`TxReader`) and the checkpoint plane, verifies the
sealed successful decision for exactly (subject, action, gate, epoch) and the
sealed workload, notes the generation of every key it relied on, and returns
read-fact lock requests (share for keys it reads, update for the consumption
mark). `ConsumeObligation` runs in the same `driver.WriteTx` after the writer
acquired the union of locks and `Head`; it fences every relied-on key at its
observed generation with `ExpectCheckpoint` (`Recheck`) and stages its single
consumption with a generation-zero `StageCheckpoint`. Any error refuses with
zero writes.

Provisional simplification: the `ObligationReceipt` a hook returns is advisory.
The V1 writer does not persist it or bind it into the action's idempotency
receipt or changeset. The consumption checkpoint, staged under its fixed
(subject, action, gate, epoch) key atomically with the action's commit, is the
only durable application record, so it must bind that tuple and the sealed
workload commitment (edition-2 schema: "bind the same tuple and workload
digest into the decision and application receipt"). `ObligationRequest`
carries no action identity (idempotency key, attempt, revision) a hook could
bind instead. Binding the receipt into the action's private receipt is a B0
item. The attestation track
(`internal/core/gateattest`) owns the observation, decision and consumption
keys and codecs and implements the hook; `RefuseObligations` is the default.
The refusal is the existing `precondition_failed` code with
`details.reason = "obligation_unsatisfied"` (the model and wire error catalogs
are closed).

This is a V1 disposable contract that precedes the B0 freeze.

# Provisional gate state contract

`Instance` is the sealed gate record for one guarded subject/action instance.
It binds branch-zero gate and subject references, action, policy and policy
digest, epoch, workload commitment and inputs, creator duties, admitted
statement classes, and creation revision. The review node's workflow status is
the lifecycle state. Observations and decisions are separate immutable records.
`ObservationRef` derives a self-attributed actor and statement key, while
`DecisionRef` derives the one decision key for a gate epoch. `InstanceLock`,
`ObservationLock`, `DecisionLock`, and `LockKeys` return driver record keys and
preserve absence as a lock observation. `PinnedReader` requires a caller-owned
driver snapshot for every lookup. The presence leaf owns the observation and
decision codecs.

This is a V1 disposable contract. Storage adapters must preserve absent versus
present observation and decision records and reject writes that alter sealed
instance fields after creation.

## Additive: obligation hook (V1 ordinary leaf)

`ObligationHook` is the seam `node.transition` calls for a typed action whose
compiled definition declares an obligation. The driver needs one sorted lock
set acquired before `Head` and refuses undeclared writes, so the hook has two
phases. `PlanObligation` reads only the pinned snapshot (`TxReader`, satisfied
by `driver.Reader` and the Writer's `port.SnapshotReader`) and returns every
record lock key it will read or write. `ConsumeObligation` runs inside the same
`driver.WriteTx` after the writer acquired the union of its own and the planned
keys and `Head`; it verifies the sealed successful decision for exactly
(subject, action, gate, epoch) and the sealed workload under those locks, then
stages its single consumption through the transaction. Any error refuses the
action with zero writes; a hook never commits, rolls back or locks again.
`RefuseObligations` is the default and refuses with `obligation_unsatisfied`.
`ConsumptionRef` derives the one consumption key per (subject, action, gate,
epoch); its slash-bearing ID never collides with a node ID.

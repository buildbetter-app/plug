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

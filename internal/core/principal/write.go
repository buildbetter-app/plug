package principal

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ProtectedWrite describes one standalone host-owned protected write. It is
// the only write path for the principal and presence checkpoint namespaces;
// no ordinary node writer stages these keys.
type ProtectedWrite struct {
	// Principal is the executing actor stamped on the no-op publication: the
	// authenticated caller for caller-initiated writes, or the reserved host
	// capability for trusted offline operations.
	Principal model.PrincipalRef
	// Update lists the protected keys the write may replace. Each is held
	// under an update read-fact lock and compare-and-set at commit.
	Update []string
	// Guard lists protected keys the write only reads. Each is held under a
	// share read-fact lock and guarded at commit.
	Guard []string
	// Stage receives the checkpoints of every Update and Guard key, loaded
	// before the transaction opened, and the clock sample taken after the
	// last lock. It returns replacement payloads for a subset of the Update
	// keys. Stage must not read the store: V1 forbids store or pool reads
	// inside a write transaction after Lock/Head. Every loaded generation is
	// compare-and-set or guarded at commit, so a change since the load fails
	// the commit and the write is replanned. An error rolls back with no
	// write.
	Stage func(ctx context.Context, current map[string]driver.Checkpoint, now time.Time) (map[string][]byte, error)
	// Gate, when set, admits the commit through the owner's fence.
	Gate CommitGate
}

// CommitGate is the named pre-COMMIT seam for the owner's publication fence,
// mirroring the owner journal writer. It runs after every check, immediately
// before the protected commit, and returns the context the commit must run
// under (for example one carrying driver.WithWorkflowScopeAuthority(ctx,
// gate.Acquire)) and a finish callback. finish receives the commit's error
// exactly once: nil means published, an error for which
// driver.Indeterminate reports true means the outcome is unknown (the fence
// latches), and any other error means nothing was published. A commit that
// panics reports an indeterminate error to finish before the panic
// continues. A gate error refuses the write with nothing published and
// finish is not called.
type CommitGate func(ctx context.Context) (commitCtx context.Context, finish func(commitErr error), err error)

// HostCapability is the reserved host identity for trusted offline principal
// registry operations. It is operation-specific and cannot act through any
// public method.
var HostCapability = model.PrincipalRef{Kind: "system", ID: "principal-registry"}

// ProtectedNamespace reports whether key is a host-owned protected key.
func ProtectedNamespace(key string) bool {
	return strings.HasPrefix(key, KeyPrefix) && len(key) > len(KeyPrefix) ||
		strings.HasPrefix(key, "presence/") && len(key) > len("presence/")
}

// protectedWriteAttempts bounds replanning after a commit-time generation
// conflict (a concurrent protected writer changed a loaded key).
const protectedWriteAttempts = 3

// RunProtectedWrite loads every key, then executes w in one driver.WriteTx
// and publishes it with CommitNoop: the graph head, changesets, history and
// events are unchanged. No store read happens inside the transaction.
func RunProtectedWrite(ctx context.Context, store driver.Store, lease driver.ActiveLease, clock func() time.Time, w ProtectedWrite) (map[string]driver.Checkpoint, error) {
	if store == nil || lease == nil || clock == nil || w.Stage == nil || len(w.Update) == 0 {
		return nil, fmt.Errorf("principal: protected write is not configured")
	}
	checkpoints, ok := store.(driver.CheckpointStore)
	if !ok {
		return nil, fmt.Errorf("principal: protected writes need checkpoints: %w", driver.ErrUnsupported)
	}
	updates := map[string]bool{}
	var locks []driver.LockRequest
	for _, key := range w.Update {
		if !ProtectedNamespace(key) {
			return nil, fmt.Errorf("principal: protected write outside the host-owned namespaces")
		}
		updates[key] = true
		lock, err := FactLock(key, driver.LockUpdate)
		if err != nil {
			return nil, err
		}
		locks = append(locks, lock)
	}
	for _, key := range w.Guard {
		if !ProtectedNamespace(key) {
			return nil, fmt.Errorf("principal: protected guard outside the host-owned namespaces")
		}
		lock, err := FactLock(key, driver.LockShare)
		if err != nil {
			return nil, err
		}
		locks = append(locks, lock)
	}
	locks, err := MergeLocks(locks)
	if err != nil {
		return nil, err
	}
	keys := append(append([]string{}, w.Update...), w.Guard...)
	for attempt := 1; ; attempt++ {
		published, err := protectedWriteOnce(ctx, store, checkpoints, lease, clock, w, locks, keys, updates)
		if err == nil || attempt == protectedWriteAttempts || !errors.Is(err, driver.ErrCheckpointConflict) {
			return published, err
		}
		if _, unknown := driver.Indeterminate(err); unknown || ctx.Err() != nil {
			return published, err
		}
	}
}

func protectedWriteOnce(ctx context.Context, store driver.Store, checkpoints driver.CheckpointStore, lease driver.ActiveLease, clock func() time.Time,
	w ProtectedWrite, locks []driver.LockRequest, keys []string, updates map[string]bool) (map[string]driver.Checkpoint, error) {
	meta, err := store.Meta(ctx)
	if err != nil {
		return nil, err
	}
	// Plan before the transaction: no pool read happens after Lock/Head.
	current := map[string]driver.Checkpoint{}
	for _, key := range keys {
		if _, seen := current[key]; seen {
			continue
		}
		cp, err := checkpoints.LoadCheckpoint(ctx, key)
		if err != nil {
			return nil, err
		}
		current[key] = cp
	}
	tx, err := store.Write(ctx, lease)
	if err != nil {
		return nil, err
	}
	defer tx.Close()
	defer tx.Rollback(context.Background())
	stager, okStage := tx.(driver.CheckpointWriteTx)
	guarder, okGuard := tx.(driver.CheckpointGuardTx)
	committer, okCommit := tx.(driver.NoopCommitter)
	if !okStage || !okGuard || !okCommit {
		return nil, fmt.Errorf("principal: transaction lacks checkpoint publication: %w", driver.ErrUnsupported)
	}
	states, err := tx.Lock(ctx, locks)
	if err != nil {
		return nil, err
	}
	if len(states) != len(locks) {
		return nil, errors.New("principal: protected lock set was not acquired")
	}
	if _, err := tx.Head(ctx); err != nil {
		return nil, err
	}
	now := clock().UTC()
	payloads, err := w.Stage(ctx, current, now)
	if err != nil {
		return nil, err
	}
	if len(payloads) == 0 {
		return nil, errors.New("principal: protected write stages no change")
	}
	for key := range payloads {
		if _, ok := current[key]; !ok {
			return nil, fmt.Errorf("principal: protected write to an undeclared key")
		}
	}
	sorted := make([]string, 0, len(current))
	for key := range current {
		sorted = append(sorted, key)
	}
	sort.Strings(sorted)
	published := map[string]driver.Checkpoint{}
	for _, key := range sorted {
		cp := current[key]
		payload, write := payloads[key]
		switch {
		case write && !updates[key]:
			return nil, fmt.Errorf("principal: protected write to an unlocked key")
		case write:
			if err := stager.StageCheckpoint(ctx, key, cp.Generation, payload); err != nil {
				return nil, err
			}
			published[key] = driver.Checkpoint{Generation: cp.Generation + 1, Payload: append([]byte(nil), payload...)}
		default:
			if err := guarder.ExpectCheckpoint(ctx, key, cp.Generation); err != nil {
				return nil, err
			}
		}
	}
	lockKeys := make([]driver.LockKey, 0, len(locks))
	for _, request := range locks {
		lockKeys = append(lockKeys, request.Key)
	}
	commitCtx, finish := ctx, func(error) {}
	if w.Gate != nil {
		gated, done, err := w.Gate(ctx)
		if err != nil {
			return nil, err
		}
		if gated != nil {
			commitCtx = gated
		}
		if done != nil {
			finish = done
		}
	}
	// finish runs exactly once. When the commit panics its outcome is unknown
	// to this writer, so it is reported as indeterminate before the panic
	// continues: a fence latches instead of keeping its exclusive side held.
	reported := false
	defer func() {
		if !reported {
			reported = true
			finish(fmt.Errorf("principal: protected commit did not return: %w", driver.ErrIndeterminate{}))
		}
	}()
	_, err = committer.CommitNoop(commitCtx, driver.ChangesetHeader{
		Incarnation: meta.Incarnation,
		Kind:        model.ChangesetWrite,
		Time:        now,
		Principal:   w.Principal,
		LockKeys:    lockKeys,
	})
	reported = true
	finish(err)
	if err != nil {
		return nil, err
	}
	return published, nil
}

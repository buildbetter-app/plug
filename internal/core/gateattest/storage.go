package gateattest

import (
	"context"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// CheckpointStorage is the production Storage port: the store's checkpoint
// plane under the host-owned gate namespace. Reads go through the store's
// committed checkpoint view; guards and compare-and-set writes are staged on
// the caller's write transaction and publish atomically with its Commit or
// CommitNoop. It never commits, rolls back or locks by itself.
//
// Every key must be a canonical key under KeyPrefix. A staged write must
// additionally name one of this track's record families (tally, observation,
// exclusive group, decision, consumption) and carry the canonical encoding
// of a valid record whose derived key is exactly that key, so nothing but a
// well-formed record of this track is ever persisted here. The sealed
// instance and subject index keys of the ordinary track can be locked, read
// and guarded, never written.
type CheckpointStorage struct {
	store driver.CheckpointStore
}

var _ Storage = (*CheckpointStorage)(nil)

// NewCheckpointStorage binds the Storage port to store. The store must offer
// the checkpoint plane (driver.CheckpointStore); every transaction the port
// is later handed must offer checkpoint guards, checkpoint stages and no-op
// commits (driver.CheckpointGuardTx, driver.CheckpointWriteTx and
// driver.NoopCommitter). A missing capability is driver.ErrUnsupported, so
// the writer fails closed before anything is staged.
func NewCheckpointStorage(store driver.Store) (*CheckpointStorage, error) {
	if isNil(store) {
		return nil, fmt.Errorf("%w: checkpoint storage needs a store", ErrNoPort)
	}
	checkpoints, ok := store.(driver.CheckpointStore)
	if !ok {
		return nil, fmt.Errorf("gateattest: the store has no checkpoint plane: %w", driver.ErrUnsupported)
	}
	return &CheckpointStorage{store: checkpoints}, nil
}

// LockRequest returns the read-fact lock request of one gate key.
func (s *CheckpointStorage) LockRequest(key string, mode driver.LockMode) (driver.LockRequest, error) {
	if err := s.ready(); err != nil {
		return driver.LockRequest{}, err
	}
	return FactLock(key, mode)
}

// Peek loads the latest committed checkpoint of key outside any transaction.
// The value is a planning hint only: the writer reloads it under its lock.
func (s *CheckpointStorage) Peek(ctx context.Context, key string) (driver.Checkpoint, error) {
	if err := s.ready(); err != nil {
		return driver.Checkpoint{}, err
	}
	if err := gateKey(key); err != nil {
		return driver.Checkpoint{}, err
	}
	return s.store.LoadCheckpoint(ctx, key)
}

// Load loads the latest committed checkpoint of key after the caller locked
// its read fact in tx. Every writer of a gate key holds that key's update
// lock until it commits, so the loaded generation cannot change before tx
// ends. Load stages nothing; Expect or Stage guards the generation at commit.
func (s *CheckpointStorage) Load(ctx context.Context, tx driver.WriteTx, key string) (driver.Checkpoint, error) {
	if err := s.ready(); err != nil {
		return driver.Checkpoint{}, err
	}
	if _, _, err := checkpointTx(tx); err != nil {
		return driver.Checkpoint{}, err
	}
	if err := gateKey(key); err != nil {
		return driver.Checkpoint{}, err
	}
	return s.store.LoadCheckpoint(ctx, key)
}

// Expect stages a commit-time guard that key is still at generation; zero
// guards an observed absence. A changed generation fails the commit with
// driver.ErrCheckpointConflict and publishes nothing.
func (s *CheckpointStorage) Expect(ctx context.Context, tx driver.WriteTx, key string, generation uint64) error {
	if err := s.ready(); err != nil {
		return err
	}
	guard, _, err := checkpointTx(tx)
	if err != nil {
		return err
	}
	if err := gateKey(key); err != nil {
		return err
	}
	return guard.ExpectCheckpoint(ctx, key, generation)
}

// Stage stages the compare-and-set of key from expected to expected+1 with
// payload. key must name a record family of this track and payload must be
// the canonical encoding of a valid record of that family stored under
// exactly key.
func (s *CheckpointStorage) Stage(ctx context.Context, tx driver.WriteTx, key string, expected uint64, payload []byte) error {
	if err := s.ready(); err != nil {
		return err
	}
	_, stager, err := checkpointTx(tx)
	if err != nil {
		return err
	}
	if err := gateKey(key); err != nil {
		return err
	}
	if err := checkRecordAt(key, payload); err != nil {
		return err
	}
	return stager.StageCheckpoint(ctx, key, expected, payload)
}

func (s *CheckpointStorage) ready() error {
	if s == nil || isNil(s.store) {
		return fmt.Errorf("%w: checkpoint storage is not bound to a store", ErrNoPort)
	}
	return nil
}

// checkpointTx returns tx's checkpoint guard and stage capabilities and
// requires its no-op commit, which publishes a pending observation.
func checkpointTx(tx driver.WriteTx) (driver.CheckpointGuardTx, driver.CheckpointWriteTx, error) {
	if isNil(tx) {
		return nil, nil, fmt.Errorf("gateattest: checkpoint access needs a write transaction")
	}
	guard, guarded := tx.(driver.CheckpointGuardTx)
	stager, staged := tx.(driver.CheckpointWriteTx)
	_, noop := tx.(driver.NoopCommitter)
	if !guarded || !staged || !noop {
		return nil, nil, fmt.Errorf("gateattest: the transaction lacks checkpoint guards, stages or no-op commits: %w", driver.ErrUnsupported)
	}
	return guard, stager, nil
}

func gateKey(key string) error {
	if !ProtectedKey(key) {
		return fmt.Errorf("%w: checkpoint key %q is outside the gate namespace", ErrInvalidKey, key)
	}
	return nil
}

// checkRecordAt requires payload to be the canonical record of the family
// key names, stored under exactly key.
func checkRecordAt(key string, payload []byte) error {
	kind, ok := KindOfKey(key)
	if !ok {
		return fmt.Errorf("%w: %q is not a record key of the attestation track", ErrInvalidKey, key)
	}
	var derived string
	var err error
	switch kind {
	case ObservationRecord:
		var o Observation
		if o, err = DecodeObservation(payload); err == nil {
			derived, err = o.Key()
		}
	case TallyRecord:
		var t Tally
		if t, err = DecodeTally(payload); err == nil {
			derived, err = t.Key()
		}
	case GroupRecord:
		var g Group
		if g, err = DecodeGroup(payload); err == nil {
			derived, err = g.Key()
		}
	case DecisionRecord:
		var d Decision
		if d, err = DecodeDecision(payload); err == nil {
			derived, err = d.Key()
		}
	case ConsumptionRecord:
		var c Consumption
		if c, err = DecodeConsumption(payload); err == nil {
			derived, err = c.Key()
		}
	}
	if err != nil {
		return err
	}
	if derived != key {
		return fmt.Errorf("%w: %s payload belongs under %q, not %q", ErrInvalidRecord, kind, derived, key)
	}
	return nil
}

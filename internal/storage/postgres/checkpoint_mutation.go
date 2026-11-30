package postgres

import (
	"bytes"
	"context"
	"fmt"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sourceindex"
	"math"
	"sort"
)

func (t *transaction) StageCheckpoint(ctx context.Context, key string, expected uint64, payload []byte) error {
	if expected == math.MaxUint64 {
		return fmt.Errorf("checkpoint generation exhausted")
	}
	if err := t.ExpectCheckpoint(ctx, key, expected); err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return err
	}
	if t.checkpointWrites == nil {
		t.checkpointWrites = map[string]driver.Checkpoint{}
	}
	if prior, ok := t.checkpointWrites[key]; ok && (prior.Generation != expected+1 || !bytes.Equal(prior.Payload, payload)) {
		return driver.ErrCheckpointConflict
	}
	if driver.WorkflowReceiptCheckRequested(ctx, key) {
		t.checkWorkflowReceipts = true
	}
	t.checkpointWrites[key] = driver.Checkpoint{Generation: expected + 1, Payload: append([]byte(nil), payload...)}
	return nil
}

func (t *transaction) StageNativeRestoreCheckpoint(ctx context.Context, key string, generation uint64, payload []byte) error {
	if generation == 0 || driver.ValidateCheckpointKey(key) != nil {
		return driver.ErrCheckpointConflict
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return err
	}
	if t.nativeRestore == nil || t.restore == nil {
		return fmt.Errorf("postgres: native restore checkpoint is not admissible")
	}
	if t.checkpointWrites == nil {
		t.checkpointWrites = map[string]driver.Checkpoint{}
	}
	if prior, ok := t.checkpointWrites[key]; ok && (prior.Generation != generation || !bytes.Equal(prior.Payload, payload)) {
		return driver.ErrCheckpointConflict
	}
	t.checkpointWrites[key] = driver.Checkpoint{Generation: generation, Payload: append([]byte(nil), payload...)}
	return nil
}

func (t *transaction) publishCheckpoints(ctx context.Context) error {
	keys := make([]string, 0, len(t.checkpointWrites))
	for key := range t.checkpointWrites {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := t.checkpointWrites[key]
		if t.checkWorkflowReceipts && key == driver.SourcePlaneWorkflowNamespaceV1 {
			if err := sourceindex.Postgres.VerifyReceiptPublication(ctx, t.sql, t.meta, key, nil, value); err != nil {
				return err
			}
		}
		if _, err := t.sql.ExecContext(ctx, `INSERT INTO plug_postgres.checkpoints(key,generation,payload) VALUES($1,$2,$3) ON CONFLICT(key) DO UPDATE SET generation=excluded.generation,payload=excluded.payload`, []byte(key), decimal(value.Generation), value.Payload); err != nil {
			return err
		}
	}
	return nil
}

var _ driver.CheckpointWriteTx = (*transaction)(nil)
var _ driver.NativeRestoreCheckpointTx = (*transaction)(nil)

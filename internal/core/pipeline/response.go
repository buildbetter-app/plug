package pipeline

import (
	"context"
	"errors"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const responsePollInterval = 10 * time.Millisecond

// resolvePublication only reads a fresh durable receipt. An absent or
// mismatched receipt cannot justify another attempt in this invocation.
func (w *Writer) resolvePublication(ctx context.Context, principal string, by model.PrincipalRef, cs model.ChangeSet, meta model.WriteMeta, hash, attemptID string, unknown driver.ErrIndeterminate) (port.WriteOutcome, bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	started := time.Now()
	reader, err := w.reader(ctx)
	w.observePhaseSince(ctx, PhaseAdmission, started, err)
	if err != nil {
		return port.WriteOutcome{}, false, unknown
	}
	defer reader.Close()
	started = time.Now()
	entry, err := reader.IdempotencyByKey(ctx, principal, meta.AgentLabel, meta.Method, meta.IdempotencyKey)
	if err != nil || entry == nil || entry.RequestHash != hash {
		w.observePhaseSince(ctx, PhaseReplay, started, unknown)
		return port.WriteOutcome{}, false, unknown
	}
	// Only this invocation's token proves it published. Its existing write
	// authorization covers returning its own result, even after a lost ack.
	if entry.AttemptID == attemptID {
		if model.ValidateAllocationReceipt(entry.Changeset.Allocations, entry.Commit.Results) != nil {
			return port.WriteOutcome{}, true, responseUnavailable(meta, entry.Commit.Revision, false)
		}
		if entry.ResponsePending {
			err := responseUnavailable(meta, entry.Commit.Revision, true)
			w.observePhaseSince(ctx, PhaseReplay, started, err)
			return port.WriteOutcome{}, true, err
		}
		commit, err := clone(entry.Commit)
		w.observePhaseSince(ctx, PhaseReplay, started, err)
		if err != nil {
			return port.WriteOutcome{}, true, responseUnavailable(meta, entry.Commit.Revision, false)
		}
		return port.WriteOutcome{Commit: commit}, true, nil
	}

	// A concurrent winner's receipt is a separate disclosure. If after the
	// attempted COMMIT that result cannot be returned, keep the uncertainty.
	commit, err := w.replayEntry(ctx, reader, entry, principal, by, cs, meta, hash)
	w.observePhaseSince(ctx, PhaseReplay, started, err)
	if err != nil {
		return port.WriteOutcome{}, false, unknown
	}
	return port.WriteOutcome{Commit: commit, Replayed: true}, false, nil
}

// A changed membership denies access to the retained receipt even when the
// original write committed. Preserve that decision across replay disclosure.
type scopeReplayError struct{ error }

func (e scopeReplayError) Unwrap() error { return e.error }

// ScopeReplayRefusal marks err as the refusal of a retained receipt whose scope
// proof no longer holds. It answers the request that replayed the receipt. It is
// not a lost race between candidates: a claimNext walk must return it, not move on
// to another candidate under the same idempotency key. The typed error is unchanged.
func ScopeReplayRefusal(err error) error {
	if err == nil || IsScopeReplayRefusal(err) {
		return err
	}
	return scopeReplayError{err}
}

// IsScopeReplayRefusal reports whether err is a retained receipt's refused scope proof.
func IsScopeReplayRefusal(err error) bool {
	var scope scopeReplayError
	return errors.As(err, &scope)
}

func replayOutcomeError(err error) error {
	// Preserve current access refusals. Write guards cannot deny an already
	// committed change when the caller is requesting its durable response.
	var scope scopeReplayError
	scopeChecked := errors.As(err, &scope)
	if scopeChecked {
		err = scope.error
	}
	// A scope refusal that is returned keeps its mark, so the caller can tell the
	// denial of a retained receipt from a candidate that lost a race.
	refuse := func(e error) error {
		if scopeChecked {
			return scopeReplayError{e}
		}
		return e
	}
	var typed *model.Error
	if errors.As(err, &typed) {
		switch typed.Data.Code {
		case "precondition_failed":
			if scopeChecked {
				return refuse(err)
			}
		case "ontology_guard_failed", "write_conflict", "ontology_plan_stale", "stale_snapshot":
		default:
			return refuse(err)
		}
	} else if !errors.Is(err, errStale) && !errors.Is(err, driver.ErrConflict) && !errors.Is(err, driver.ErrCheckpointConflict) {
		return refuse(err)
	}
	return &model.Error{Data: model.ErrorData{
		Code: "busy", Retryable: true, Hint: "Retry the same request and idempotency key to read its stored response.",
	}}
}

type responsePauseHookKey struct{}

func withResponsePauseHook(ctx context.Context, hook func()) context.Context {
	return context.WithValue(ctx, responsePauseHookKey{}, hook)
}

func responseUnavailable(meta model.WriteMeta, revision model.Revision, pending bool) error {
	return &model.Error{Message: "write committed; durable response is not yet available", Data: model.ErrorData{
		Code: "busy", Retryable: true,
		Hint:    "Retry the same request and idempotency key; the graph write is already committed.",
		Details: map[string]any{"committedRevision": revision, "idempotencyKey": meta.IdempotencyKey, "responsePending": pending},
	}}
}

func responsePause(ctx context.Context) error {
	if hook, ok := ctx.Value(responsePauseHookKey{}).(func()); ok {
		hook()
	}
	timer := time.NewTimer(responsePollInterval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// waitResponse never prepares a write or runs a subscriber. Receipt state is
// immutable within each reader, so every poll owns a fresh, promptly closed
// snapshot, including when the graph head did not change during finalization.
func (w *Writer) waitResponse(ctx context.Context, principal string, by model.PrincipalRef, cs model.ChangeSet, meta model.WriteMeta, hash string, revision model.Revision) (model.Commit, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	scoped := scopedReplay(cs, meta)
	unavailable := responseUnavailable(meta, revision, true)
	if scoped {
		// Without a fresh access proof, a failed poll cannot disclose receipt metadata.
		unavailable = &model.Error{Data: model.ErrorData{Code: "busy", Retryable: true, Hint: "Retry the same request and idempotency key."}}
	}
	for {
		if err := responsePause(ctx); err != nil {
			return model.Commit{}, unavailable
		}
		reader, err := w.reader(ctx)
		if err != nil {
			return model.Commit{}, unavailable
		}
		entry, err := reader.IdempotencyByKey(ctx, principal, meta.AgentLabel, meta.Method, meta.IdempotencyKey)
		if err == nil {
			if refusal := checkNodeReplayReceipt(ctx, reader, entry, principal, meta); refusal != nil {
				_ = reader.Close()
				return model.Commit{}, refusal
			}
		}
		if err != nil || entry == nil || entry.Commit.Revision.String() != revision.String() {
			_ = reader.Close()
			return model.Commit{}, unavailable
		}
		if entry.RequestHash != hash {
			_ = reader.Close()
			return model.Commit{}, failure("idempotency_key_reused", "idempotency key was used with different parameters")
		}
		if entry.ResponsePending && !scoped {
			_ = reader.Close()
			continue
		}
		// A grant or membership can change while post subscribers still own
		// finalization. Recheck the scoped receipt on every fresh observation.
		result, err := w.replayReceipt(ctx, reader, entry, by, cs, meta)
		_ = reader.Close()
		if err != nil || !entry.ResponsePending {
			return result, err
		}
	}
}

func (w *Writer) loadResponse(ctx context.Context, principal string, meta model.WriteMeta, hash string, revision model.Revision) (*driver.IdempotencyRecord, error) {
	reader, err := w.reader(ctx)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	entry, err := reader.IdempotencyByKey(ctx, principal, meta.AgentLabel, meta.Method, meta.IdempotencyKey)
	if err != nil || entry == nil {
		return nil, responseUnavailable(meta, revision, true)
	}
	if entry.RequestHash != hash || entry.Commit.Revision.String() != revision.String() {
		return nil, responseUnavailable(meta, revision, true)
	}
	if err := model.ValidateAllocationReceipt(entry.Changeset.Allocations, entry.Commit.Results); err != nil {
		return nil, err
	}
	return entry, nil
}

// Even a response with no post phase comes from its published receipt. Dry runs
// are the sole successful path without a receipt and bypass this function.
func (w *Writer) durableResponse(ctx context.Context, principal string, meta model.WriteMeta, hash string, revision model.Revision) (model.Commit, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	entry, err := w.loadResponse(ctx, principal, meta, hash, revision)
	if err != nil || entry.ResponsePending {
		return model.Commit{}, responseUnavailable(meta, revision, err == nil && entry.ResponsePending)
	}
	return clone(entry.Commit)
}

// Retry only the already known post outcome. A failed or lost CAS response
// cannot justify another graph write, another callback or unpersisted success.
// Exhaustion leaves the durable pending receipt recoverable by an active holder.
func (w *Writer) finalizeResponse(ctx context.Context, principal string, meta model.WriteMeta, hash string, revision model.Revision, warnings []model.Warning) (model.Commit, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	finalizer := w.store.(driver.ResponseFinalizer)
	for attempt := 0; attempt < 4; attempt++ {
		finalErr := finalizer.FinalizeResponse(ctx, w.lease, principal, meta.AgentLabel, meta.Method, meta.IdempotencyKey, revision, warnings)
		// A finalizer can commit its CAS and lose the acknowledgment. Only a
		// fresh durable lookup determines whether a success may be returned.
		if entry, err := w.loadResponse(ctx, principal, meta, hash, revision); err == nil && !entry.ResponsePending {
			return clone(entry.Commit)
		}
		code, _, mapped := driver.ErrorMapping(finalErr)
		if ctx.Err() != nil || mapped && code == "lease_not_held" || attempt == 3 {
			break
		}
		if err := responsePause(ctx); err != nil {
			break
		}
	}
	return model.Commit{}, responseUnavailable(meta, revision, true)
}

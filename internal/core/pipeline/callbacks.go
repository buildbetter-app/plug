package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type callbackBusy interface {
	CallbackBusy() bool
}

func callbackFailure(method, kind, id string, err error) error {
	// A claim-next deadline is transient admission pressure. Preserve other
	// callback failures as subscriber_unavailable so callers can distinguish them.
	if method == "bead.claimNext" && errors.Is(err, context.DeadlineExceeded) {
		return failure("busy", "write pre phases exceeded their deadline")
	}
	var busy callbackBusy
	if errors.As(err, &busy) && busy.CallbackBusy() {
		return failure("busy", "write pre phases exceeded their deadline")
	}
	return failure("subscriber_unavailable", "pre "+kind+" "+id+" failed")
}

type callbackKey struct{}

func decode(data []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(into); err != nil {
		return err
	}
	var trailing any
	if err := d.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("trailing JSON value")
	}
	return nil
}

func clone[T any](v T) (T, error) {
	var result T
	data, err := json.Marshal(v)
	if err != nil {
		return result, err
	}
	err = decode(data, &result)
	if err == nil {
		// Public operation JSON excludes the trusted creation decision. Preserve
		// it only when detaching proposals already prepared by this Writer.
		switch original := any(v).(type) {
		case port.ProposedChange:
			copyPrefixDecisions(any(result).(port.ProposedChange).Changes, original.Changes)
		case port.CommittedChange:
			copyPrefixDecisions(any(result).(port.CommittedChange).Changes, original.Changes)
		case []port.Change:
			copyPrefixDecisions(any(result).([]port.Change), original)
		}
	}
	return result, err
}

// Native callbacks receive a deadline and a context that forbids synchronous
// reentrant graph writes. An uncooperative native callback cannot hold a lane.
func invoke[T any](ctx context.Context, timeout time.Duration, fn func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(context.WithValue(ctx, callbackKey{}, true), timeout)
	defer cancel()
	type outcome struct {
		value T
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		var result outcome
		defer func() {
			if recover() != nil {
				result.err = fmt.Errorf("subscriber panicked")
			}
			done <- result
		}()
		result.value, result.err = fn(ctx)
	}()
	select {
	case result := <-done:
		return result.value, result.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// invokeTimedPost keeps the host-owned queue/execution budget while retaining
// the same panic boundary as the legacy callback path. A timed adapter is still
// an untrusted post subscriber: a panic is a post failure, not a process exit.
func invokeTimedPost(ctx context.Context, timeout time.Duration, fn func(context.Context, time.Duration) error) (err error) {
	defer func() {
		if recover() != nil {
			err = fmt.Errorf("subscriber panicked")
		}
	}()
	return fn(ctx, timeout)
}

type claimOntologyKey struct{}
type claimOntologyBinder func(context.Context, port.SnapshotReader, port.Ontology) (port.Ontology, error)

// WithClaimOntology binds an ordinary claim to its authenticated, tracked
// pre-image reader on each Writer attempt, after receipt lookup.
func WithClaimOntology(ctx context.Context, bind func(context.Context, port.SnapshotReader, port.Ontology) (port.Ontology, error)) context.Context {
	return context.WithValue(ctx, claimOntologyKey{}, claimOntologyBinder(bind))
}

type claimScopeKey struct{}

// ClaimScope carries the graph locks and membership proof for a selected
// claim or compaction target. The Writer rechecks the proof after locking.
type ClaimScope struct {
	Member  model.Ref
	Project string
	Scope   *model.ScopeSelector
	// Commitment is the signed membership image selected by claimNext. It is
	// carried alongside the lock/recheck callback so the transaction cannot
	// silently downgrade a scoped request to an unbound claim.
	Commitment string
	// ReplayOnly refuses to start a write if the receipt disappeared.
	ReplayOnly bool
	// Authorize runs on the Writer's preparation snapshot before it takes
	// any storage locks. Publication must retain the same graph Head.
	Authorize func(context.Context, driver.Reader) error
	Locks     []driver.LockKey
	Recheck   func(context.Context, driver.Reader) error
	// RecheckEmptyReplay verifies the membership committed by the retained
	// receipt. A terminal null has no item on which to run a point check.
	RecheckEmptyReplay func(context.Context, driver.Reader, string) error
}

func WithClaimScope(ctx context.Context, scope ClaimScope) context.Context {
	return context.WithValue(ctx, claimScopeKey{}, scope)
}

func claimScopeFromContext(ctx context.Context) (ClaimScope, bool) {
	scope, ok := ctx.Value(claimScopeKey{}).(ClaimScope)
	return scope, ok && (len(scope.Locks) != 0 || scope.Recheck != nil)
}

// VerifyClaimMember supplies the Writer's authorization hook with the exact
// membership that the transaction will recheck under its scope locks. Public
// metadata alone cannot bind a policy target to a project.
func VerifyClaimMember(ctx context.Context, r port.SnapshotReader, target model.Ref, meta model.WriteMeta) (bool, error) {
	scope, ok := claimScopeFromContext(ctx)
	if !ok || scope.Member.ID == "" {
		return false, nil
	}
	pinned, ok := r.(*snapshotReader)
	bound := scope.Project != "" && scope.Project == meta.Project
	if meta.Scope != nil {
		bound = scope.Scope != nil && *meta.Scope == *scope.Scope
	}
	if !ok || pinned.reader == nil || scope.Recheck == nil || meta.ScopeCommitment == "" ||
		scope.Commitment != meta.ScopeCommitment || !bound ||
		!target.IsID() || !target.Branch.IsZero() || target.ID != scope.Member.ID || !scope.Member.Branch.IsZero() {
		return false, failure("forbidden", "scoped claim target differs from its membership proof")
	}
	if err := scope.Recheck(ctx, pinned.reader); err != nil {
		return false, err
	}
	return true, nil
}

func (w *Writer) pre(ctx context.Context, p *prepared) error {
	if w.cfg.creationRevision != nil {
		p.snapshot.creationRevision = sync.OnceValues(func() (model.Revision, error) {
			if w.cfg.identityEpoch != nil && p.cachedIdentityEpoch != nil && !*p.cachedIdentityEpoch {
				return "", nil
			}
			return w.cfg.creationRevision(ctx, p.snapshot)
		})
	}
	var sourceBodies map[string][]byte
	if len(p.external) != 0 {
		var err error
		sourceBodies, err = p.sourceCoreBodies()
		if err != nil {
			return err
		}
	}
	if err := w.authorize(ctx, port.AuthorizeBefore, p.proposal, p.snapshot); err != nil {
		return err
	}
	// A stale expectation can carry a current revision token. Release it only
	// after the pre-image visibility decision, before any callback or ontology
	// code can observe the proposed write.
	if p.refusal != nil {
		return p.refusal
	}
	if err := w.checkWorkflowGuard(ctx, p); err != nil {
		return err
	}
	if w.cfg.ontology == nil {
		return failure("invalid_params", "pipeline requires an ontology hook for bead writes")
	}
	for _, binding := range w.cfg.mutators {
		proposal, err := clone(p.proposal)
		if err != nil {
			return err
		}
		var patches []port.Patch
		if timed, ok := binding.Mutator.(port.TimedMutator); ok {
			patches, err = timed.MutateWithTimeout(ctx, 250*time.Millisecond, proposal, p.snapshot.child())
		} else {
			patches, err = invoke(ctx, 250*time.Millisecond, func(call context.Context) ([]port.Patch, error) {
				return binding.Mutator.Mutate(call, proposal, p.snapshot.child())
			})
		}
		if err != nil {
			if binding.FailOpen {
				p.warnings = append(p.warnings, skipped(binding.ID))
				continue
			}
			return callbackFailure(p.proposal.Meta.Method, "mutator", binding.ID, err)
		}
		patches, err = clone(patches)
		if err != nil {
			return failure("subscriber_unavailable", "pre mutator returned an invalid result")
		}
		if err := p.patches(patches, binding.ID, append([]string{}, binding.Owns...)); err != nil {
			return err
		}
		p.mutators = append(p.mutators, binding.ID)
	}
	proposal, err := clone(p.ontologyProposal())
	if err != nil {
		return err
	}
	if p.release != nil {
		// Recovery enters the canonical reopen slot. The public operation remains
		// bead.release, so this translation is trusted pipeline context only.
		proposal.Meta.Method = "bead.reopen"
	}
	rules := w.cfg.ontology
	if bind, _ := ctx.Value(claimOntologyKey{}).(claimOntologyBinder); bind != nil && isClaim(proposal.Meta.Method) {
		rules, err = bind(ctx, p.snapshot, rules)
		if err != nil {
			return err
		}
		p.claimOntology = rules
	}
	patches, err := rules.Normalize(ctx, proposal, p.snapshot)
	if err != nil {
		return err
	}
	if err := p.patches(patches, "request", nil); err != nil {
		return err
	}
	// The setter survives ordered operations, mutators and normalization.
	// Creation resolves its own policy for the initial empty membership set.
	var nameEdits []NameEdit
	for _, ref := range p.refs {
		row := p.writes[ref.ID]
		if row != nil && row.priorName != "" && row.setBy["name"] != "" {
			nameEdits = append(nameEdits, NameEdit{Type: row.doc.Type, Overlay: row.doc.Project, Setter: row.setBy["name"], Changed: row.doc.Name != row.priorName})
		}
	}
	if len(nameEdits) != 0 {
		if w.cfg.nameEdits == nil {
			return failure(model.CodeUnsupported, "node name edits require the certified ontology")
		}
		if err := w.cfg.nameEdits(ctx, p.snapshot, nameEdits); err != nil {
			return err
		}
	}
	proposal, err = clone(p.ontologyProposal())
	if err != nil {
		return err
	}
	if p.release != nil {
		proposal.Meta.Method = "bead.reopen"
	}
	// A standalone typed close has one final image and uses the indexed
	// lifecycle guards. Ordered source writes pass a tx.apply ontology view.
	if p.closes != nil && proposal.Meta.Method == "tx.apply" {
		ordered, ok := rules.(orderedCloseOntology)
		if !ok {
			return failure("invalid_params", "ontology does not support ordered close validation")
		}
		ordinary := make([]port.Change, 0, len(p.ordered))
		for _, image := range p.ordered {
			if image.Resource.Kind == "bead" {
				ordinary = append(ordinary, image)
			}
		}
		images, err := clone(ordinary)
		if err != nil {
			return err
		}
		if err := ordered.ValidateOrdered(ctx, images, proposal, p.snapshot); err != nil {
			return err
		}
	} else if err := rules.Validate(ctx, proposal, p.snapshot); err != nil {
		return err
	}
	if err := w.authorize(ctx, port.AuthorizeAfter, p.proposal, p.snapshot); err != nil {
		return err
	}
	if err := p.checkSourceCoreBodies(sourceBodies); err != nil {
		return err
	}
	type validation struct {
		verdict port.Verdict
		err     error
	}
	results := make([]chan validation, len(w.cfg.validators))
	for i, binding := range w.cfg.validators {
		proposal, err := clone(p.proposal)
		if err != nil {
			return err
		}
		done := make(chan validation, 1)
		results[i] = done
		go func(binding ValidatorBinding) {
			var v port.Verdict
			var e error
			if timed, ok := binding.Validator.(port.TimedValidator); ok {
				v, e = timed.ValidateWithTimeout(ctx, 500*time.Millisecond, proposal, p.snapshot.child())
			} else {
				v, e = invoke(ctx, 500*time.Millisecond, func(call context.Context) (port.Verdict, error) {
					return binding.Validator.Validate(call, proposal, p.snapshot.child())
				})
			}
			done <- validation{v, e}
		}(binding)
	}
	for i, binding := range w.cfg.validators {
		result := <-results[i]
		if result.err != nil {
			if binding.FailOpen {
				p.warnings = append(p.warnings, skipped(binding.ID))
				continue
			}
			return callbackFailure(p.proposal.Meta.Method, "validator", binding.ID, result.err)
		}
		if !result.verdict.Allow {
			return &model.Error{Message: "pre validator rejected the write", Data: model.ErrorData{Code: "ontology_guard_failed", Details: map[string]any{"binding": binding.ID, "violations": result.verdict.Violations}}}
		}
	}
	if err := w.checkRollbackWindow(p); err != nil {
		return err
	}
	return ctx.Err()
}

func skipped(id string) model.Warning {
	return model.Warning{Code: "subscriber_skipped", Message: "fail-open pre subscriber skipped", Details: map[string]any{"binding": id}}
}

func (w *Writer) authorize(ctx context.Context, stage port.AuthorizationStage, proposal port.ProposedChange, reader *snapshotReader) error {
	if proposal.Meta.Method == "bead.release" && proposal.Principal.Kind == "system" && proposal.Principal.ID == "core" {
		// Only ApplyClaimRelease can admit this method. Core recovery is
		// invariant work, including receipt replay, and never enters the chain.
		return nil
	}
	if w.cfg.authorizer == nil {
		return nil
	}
	proposal, err := clone(proposal)
	if err != nil {
		return err
	}
	_, err = invoke(ctx, 100*time.Millisecond, func(call context.Context) (struct{}, error) {
		return struct{}{}, w.cfg.authorizer.Authorize(call, stage, proposal, reader)
	})
	if err == context.DeadlineExceeded {
		return failure("authz_unavailable", "authorization deadline exceeded")
	}
	return err
}

func (w *Writer) post(ctx context.Context, p *prepared, commit model.Commit) ([]model.Warning, error) {
	if len(w.cfg.posts) == 0 {
		return nil, nil
	}
	// The caller may disconnect immediately after commit; committed callbacks
	// still receive their bounded window and read precisely the commit revision.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	view := p.snapshot.Snapshot()
	view.At = &commit.Revision
	reader, readErr := w.store.Read(ctx, view)
	if reader != nil {
		defer reader.Close()
	}
	results := make([]chan error, len(w.cfg.posts))
	for i, binding := range w.cfg.posts {
		done := make(chan error, 1)
		results[i] = done
		if readErr != nil {
			done <- readErr
			continue
		}
		change, err := clone(port.CommittedChange{RequestID: p.proposal.RequestID, Principal: p.proposal.Principal, Revision: commit.Revision, Meta: p.proposal.Meta, Changes: p.proposal.Changes})
		if err != nil {
			done <- err
			continue
		}
		go func(binding PostBinding) {
			snapshot := &snapshotReader{reader: reader, reads: &readSet{states: map[string]driver.LockState{}}, bounded: true}
			var err error
			if timed, ok := binding.Subscriber.(port.TimedPostSubscriber); ok {
				err = invokeTimedPost(ctx, 500*time.Millisecond, func(call context.Context, timeout time.Duration) error {
					return timed.AfterWithTimeout(call, timeout, change, snapshot)
				})
			} else {
				_, err = invoke(ctx, 500*time.Millisecond, func(call context.Context) (struct{}, error) {
					return struct{}{}, binding.Subscriber.After(call, change, snapshot)
				})
			}
			done <- err
		}(binding)
	}
	warnings := []model.Warning{}
	failures := make(chan error, len(w.cfg.posts))
	var persisted sync.WaitGroup
	for i, binding := range w.cfg.posts {
		if err := <-results[i]; err != nil {
			warnings = append(warnings, model.Warning{Code: "post_subscriber_failed", Message: "post subscriber failed after commit", Details: map[string]any{"binding": binding.ID, "revision": commit.Revision}})
			persisted.Add(1)
			go func(id string) {
				defer persisted.Done()
				var failedAt time.Time
				if w.cfg.postFailureObserver != nil {
					failedAt = w.cfg.now().UTC()
				}
				err := w.deadLetterPost(ctx, view.Incarnation, commit.Revision, id)
				if observer := w.cfg.postFailureObserver; observer != nil {
					// Alert the observed failure even if metadata persistence failed.
					// The bounded callback gets no graph handle, images or raw error.
					// Panic/deadline isolation preserves the committed warning path.
					notice := port.PostFailureNotice{Incarnation: view.Incarnation, Revision: commit.Revision, Binding: id, FailedAt: failedAt, Reason: "post_subscriber_failed", DeadLettered: err == nil}
					alertCtx, cancelAlert := context.WithTimeout(context.WithoutCancel(ctx), 100*time.Millisecond)
					_, _ = invoke(alertCtx, 100*time.Millisecond, func(call context.Context) (struct{}, error) {
						observer.NotifyPostFailure(call, notice)
						return struct{}{}, nil
					})
					cancelAlert()
				}
				if err != nil {
					failures <- err
				}
			}(binding.ID)
		}
	}
	persisted.Wait()
	select {
	case err := <-failures:
		return warnings, err
	default:
		return warnings, nil
	}
}

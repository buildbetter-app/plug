package owner

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
)

// Resolution of an unresolved indeterminate ordinary commit.
//
// A /rpc/v1 result that reports an ordinary commit with an unknown outcome
// (indeterminateCommit) may stand for a transaction that can still publish:
// PostgreSQL reports a COMMIT without an outcome when the caller's context
// ends or the connection breaks during it, while the backend may still hold
// the transaction. Storage K2 (generalized-ontology-storage.md:51) orders
// the owner's answer: latch admission first, refuse affected exposure,
// answer an indeterminate status with the original key, drain or fence the
// native transaction, reload a coherent committed view, and only then
// reopen. resolveIndeterminate does exactly that, on the owner's own
// context, so a caller that leaves or lets its deadline pass during COMMIT
// can no longer leave the installation latched.
//
// The drain opens a store write transaction on the owner's lease, takes the
// complete (empty) lock set and the graph Head, and rolls back. Every
// writer that can report an unknown outcome holds Head until its native
// transaction ends: on PostgreSQL every publication that can return
// driver.ErrIndeterminate (Commit, CommitNoop, the source-index build and
// the offline history commits) requires Head, a SELECT ... FOR UPDATE of the
// meta row held to the backend's commit or rollback, and the headless
// checkpoint CAS returns its COMMIT error unclassified; on SQLite the COMMIT
// runs under context.WithoutCancel and the publication is rolled back or its
// connection discarded before the error returns. Taking Head after an
// unknown outcome was reported therefore waits until that transaction can no
// longer commit. The reopening is Fence.RecoverFrom over the durable stops
// read back under the exclusive side, as the journal's settle does.
//
// Concurrent unresolved ordinary commits share one latch. A run starts when
// an ordinary commit's latch raises admission's latch (LatchWithEpoch);
// every ordinary-commit latch while that run is open joins it, and a drain
// covers every latch of the run recorded before the drain began. The run
// reopens admission only when every joined commit is drained and every latch
// epoch since the run began belongs to the run. A latch of any other cause
// (an owner journal publication, a continuity fault, a latch that was
// already raised when the ordinary commit latched) is never cleared here: it
// stays until its own recovery or Owner.Recover. A drain that fails leaves
// the run latched until Owner.Recover, unless a later drain covers it.

// EventIndeterminateResolved reports the owner's resolution of one
// unresolved indeterminate ordinary commit, after its
// EventIndeterminateLatched: Route is "rpc", Connection the connection
// nonce, Stream the request nonce and Method the call's method, as in that
// event. Error is the outcome (OrdinaryResolved, OrdinaryDeferred or
// OrdinaryUnresolved) and Detail what decided it. When this resolution
// reopened admission the fence reports publication.EventLatchRecovered
// before it.
const EventIndeterminateResolved = "indeterminate_resolved"

// Outcomes of EventIndeterminateResolved.
const (
	// OrdinaryResolved: the commit's native transaction was drained (it can
	// no longer commit) and admission was reopened, by this resolution or
	// since its latch.
	OrdinaryResolved = "resolved"
	// OrdinaryDeferred: the commit's native transaction was drained, but
	// other unresolved ordinary commits of the same latch are not drained
	// yet; the last of them to drain reopens admission.
	OrdinaryDeferred = "deferred"
	// OrdinaryUnresolved: admission stays latched until Owner.Recover (or the
	// other cause's own recovery): the drain failed, the latch has another
	// cause, or the reopening was refused.
	OrdinaryUnresolved = "unresolved"
)

// defaultOrdinaryBudget bounds one resolution on the owner's own context:
// the drain and the reopening. A caller's context bounds neither.
const defaultOrdinaryBudget = 5 * time.Second

// ordinaryLatches is the owner's account of the latches that unresolved
// indeterminate ordinary commits set. Its zero value is ready.
type ordinaryLatches struct {
	// mu guards run. A latch is set and recorded under it, so an ordinary
	// latch is never seen without its record.
	mu  sync.Mutex
	run *ordinaryRun
	// reopen serializes the final check and the reopening of every
	// resolution, so a run reopens admission at most once. Latching never
	// takes it.
	reopen sync.Mutex
	// budget overrides defaultOrdinaryBudget when positive (owner tests).
	budget time.Duration
}

// ordinaryRun is the set of ordinary-commit latches that share one raised
// latch.
type ordinaryRun struct {
	// first is the latch epoch whose ordinary-commit latch raised admission's
	// latch.
	first uint64
	// epochs maps every latch epoch an ordinary commit of the run set to
	// whether its native transaction is known to have ended.
	epochs map[uint64]bool
	// reopened records that the run's reopening succeeded.
	reopened bool
}

// recorded returns the run's latch epochs.
func (r *ordinaryRun) recorded() []uint64 {
	out := make([]uint64, 0, len(r.epochs))
	for epoch := range r.epochs {
		out = append(out, epoch)
	}
	return out
}

// blocker reports what keeps the run from reopening at latch epoch current:
// the first epoch since the run began that is not the run's (another
// cause), or else the number of the run's latches that are not drained.
func (r *ordinaryRun) blocker(current uint64) (foreign uint64, undrained int) {
	for epoch := r.first; epoch <= current; epoch++ {
		drained, ok := r.epochs[epoch]
		if !ok {
			return epoch, undrained
		}
		if !drained {
			undrained++
		}
	}
	return 0, undrained
}

// latest returns the run's highest latch epoch.
func (r *ordinaryRun) latest() uint64 {
	var latest uint64
	for epoch := range r.epochs {
		latest = max(latest, epoch)
	}
	return latest
}

func (l *ordinaryLatches) resolutionBudget() time.Duration {
	if l.budget > 0 {
		return l.budget
	}
	return defaultOrdinaryBudget
}

// resolveIndeterminate handles a /rpc/v1 result that reports an unresolved
// indeterminate ordinary commit of method with idempotency key key, on
// request of connection. It latches data admission closed at once
// (latchOrdinary) and traces EventIndeterminateLatched, then runs the
// TEST-ONLY Hooks.Resolving, then resolves the commit on a fresh owner
// context bounded by the resolution budget (settleOrdinary; neither the
// caller's cancellation nor its deadline reaches it) and traces
// EventIndeterminateResolved. It returns whether admission is latched when
// it returns, which decides the answer's hint.
func (o *Owner) resolveIndeterminate(ctx context.Context, connection, request, method, key string) bool {
	epoch, run := o.latchOrdinary(method)
	o.trace(publication.Event{Kind: EventIndeterminateLatched, Route: RouteRPC, Connection: connection, Stream: request, Method: method, Detail: key})
	// The owner's own context: trace attribution only (contextFor), and no
	// deadline until the hook returns, so a held hook does not spend the
	// resolution budget.
	base := contextFor(ctx)
	if hook := o.cfg.Hooks.Resolving; hook != nil {
		hook(base)
	}
	resolution, cancel := context.WithTimeout(base, o.ordinary.resolutionBudget())
	defer cancel()
	outcome, detail := o.settleOrdinary(resolution, epoch, run)
	o.trace(publication.Event{Kind: EventIndeterminateResolved, Route: RouteRPC, Connection: connection, Stream: request, Method: method, Error: outcome, Detail: detail})
	return o.fence.Status().Latched
}

// latchOrdinary latches data admission for an ordinary commit of method and
// records the latch: it starts a run when it raised the latch, joins the
// open run otherwise, and returns no run when the latch was already raised
// by another cause. The latch and its record are one step under the
// account's lock.
func (o *Owner) latchOrdinary(method string) (uint64, *ordinaryRun) {
	l := &o.ordinary
	l.mu.Lock()
	defer l.mu.Unlock()
	epoch, raised := o.fence.LatchWithEpoch("ordinary commit outcome unknown: " + method)
	switch {
	case raised:
		l.run = &ordinaryRun{first: epoch, epochs: map[uint64]bool{epoch: false}}
	case l.run != nil && !l.run.reopened:
		l.run.epochs[epoch] = false
	default:
		return epoch, nil
	}
	return epoch, l.run
}

// settleOrdinary drains the store's Head and, when the run's every latch is
// drained and no latch of another cause came between, reopens admission.
// It returns the outcome and what decided it.
func (o *Owner) settleOrdinary(ctx context.Context, epoch uint64, run *ordinaryRun) (string, string) {
	l := &o.ordinary
	if run == nil {
		// Another cause holds the latch; this resolution can never reopen
		// it, so it does not wait for a drain either.
		return OrdinaryUnresolved, fmt.Sprintf("not drained: admission was already latched by another cause before latch epoch %d, left to its own recovery", epoch)
	}
	// The drain covers every latch recorded before it began: each of those
	// commits had reported its outcome before its latch, so its transaction
	// held Head (or had ended) before the drain asked for Head.
	l.mu.Lock()
	covered := run.recorded()
	l.mu.Unlock()
	if err := o.drainOrdinary(ctx); err != nil {
		return OrdinaryUnresolved, "drain: " + err.Error()
	}
	l.reopen.Lock()
	defer l.reopen.Unlock()
	l.mu.Lock()
	for _, drained := range covered {
		run.epochs[drained] = true
	}
	if run.reopened || l.run != run {
		l.mu.Unlock()
		return OrdinaryResolved, fmt.Sprintf("drained; admission was reopened after latch epoch %d", epoch)
	}
	if !o.fence.Status().Latched {
		// Owner.Recover reopened admission since this run began.
		run.reopened = true
		l.run = nil
		l.mu.Unlock()
		return OrdinaryResolved, fmt.Sprintf("drained; admission was reopened after latch epoch %d", epoch)
	}
	current := o.fence.LatchEpoch()
	foreign, undrained := run.blocker(current)
	l.mu.Unlock()
	switch {
	case foreign != 0:
		return OrdinaryUnresolved, fmt.Sprintf("drained; latch epoch %d has another cause, left to its own recovery", foreign)
	case undrained != 0:
		return OrdinaryDeferred, fmt.Sprintf("drained; %d other ordinary commits of this latch are not drained yet, the last of them reopens admission", undrained)
	}
	err := o.reopenOrdinary(ctx, current)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err == nil {
		run.reopened = true
		if l.run == run {
			l.run = nil
		}
		return OrdinaryResolved, fmt.Sprintf("drained; admission reopened at latch epoch %d", current)
	}
	if later := run.latest(); later > current {
		return OrdinaryDeferred, fmt.Sprintf("drained; reopening at latch epoch %d was refused by a later ordinary commit's latch (epoch %d), whose resolution reopens admission", current, later)
	}
	return OrdinaryUnresolved, fmt.Sprintf("drained; reopening at latch epoch %d failed: %v", current, err)
}

// drainOrdinary waits until no graph writer that took the store's Head
// before it can still commit: it opens a write transaction on the owner's
// lease, takes the complete (empty) lock set and Head, which waits for
// every earlier holder's native transaction to end, and rolls back without
// publishing or reading anything after Head.
func (o *Owner) drainOrdinary(ctx context.Context) error {
	tx, err := o.store.Write(ctx, o.lease)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback(context.Background())
		_ = tx.Close()
	}()
	if _, err := tx.Lock(ctx, nil); err != nil {
		return err
	}
	_, err = tx.Head(ctx)
	return err
}

// reopenOrdinary reopens admission at latch epoch over the durable stops
// read back under the fence's exclusive side (Fence.RecoverFrom). A refusal
// because the exclusive side stayed busy past its budget is retried within
// ctx; any other refusal (a later latch, a failed read, a closed fence)
// leaves admission latched.
func (o *Owner) reopenOrdinary(ctx context.Context, epoch uint64) error {
	read := func(ctx context.Context) ([]publication.StopRecord, error) {
		state, err := o.journal.load(ctx)
		if err != nil {
			return nil, err
		}
		return state.stopRecords(), nil
	}
	for {
		err := o.fence.RecoverFrom(ctx, epoch, read)
		if !errors.Is(err, publication.ErrDeadline) || ctx.Err() != nil {
			return err
		}
	}
}

package publication

import (
	"context"
	"sync"
	"time"
)

// CheckCommit is the final stop-set comparison for an ordinary commit. Its
// signature matches the storage publication boundary's pre-COMMIT callback
// (driver.WithWorkflowScopeAuthority), which both native drivers invoke after
// the transaction's locks and graph Head are held and immediately before the
// native COMMIT. It takes the shared side within PublicationBudget, compares
// the term and every key bound to ctx with WithKeys, and releases the side.
//
// Graph writers serialize on Head, so a keyed stop (which takes the exclusive
// side inside its own boundary and holds it across its COMMIT and deny
// installation) and an ordinary graph commit's check-and-COMMIT never
// interleave: either the ordinary commit is entirely earlier, or it observes
// the deny and is refused before COMMIT. A headless checkpoint publication
// (no Head, for example a PostgreSQL heartbeat overlay) is checked here too,
// but the shared side is released before its COMMIT, so such a commit can
// still land just after a concurrent stop of its key.
//
// When ctx carries an active ticket of this fence (WithTicket), CheckCommit
// compares under that held ticket instead of acquiring the fence again. A
// ticket of another fence is ignored: it holds nothing here.
//
// A caller whose context is cancelled before or during the wait is refused
// with ErrCancelled; a passed context deadline or budget is ErrDeadline.
func (f *Fence) CheckCommit(ctx context.Context) error {
	if f == nil || ctx == nil {
		return ErrInvalid
	}
	keys := KeysFrom(ctx)
	if ticket := TicketFrom(ctx); ticket != nil && ticket.fence == f && ticket.Active() {
		return ticket.Check(keys...)
	}
	intent := CommitIntent{Keys: keys, Request: RequestFrom(ctx)}
	if ctx.Err() != nil {
		err := endedError(ctx)
		f.refuseCommit(intent, 0, err)
		return err
	}
	wait, err := f.gate.rlock(ctx, boundedDeadline(ctx, f.cfg.PublicationBudget))
	if err != nil {
		f.refuseCommit(intent, wait, err)
		return err
	}
	f.state.RLock()
	term := f.term
	err = f.admitCommitLocked(intent)
	f.state.RUnlock()
	// The outcome is reported before the shared side is released, so a
	// Recorder orders it against every deny by the fence's own order.
	if err != nil {
		f.refuseCommit(intent, wait, err)
		f.gate.runlock()
		return err
	}
	f.trace(Event{Kind: EventCommitChecked, Term: term, Keys: keys, Stream: intent.Request, WaitNanos: wait.Nanoseconds()})
	f.gate.runlock()
	f.bump(func(s *Stats) {
		s.Commits++
		if wait > s.MaxCommitWait {
			s.MaxCommitWait = wait
		}
	})
	return nil
}

// CommitGate is the writer-side admission ticket for a commit that installs
// owner-local facts (a keyed stop, a protected decision). Bind Acquire as the
// storage publication boundary's pre-COMMIT callback:
//
//	gate := fence.Gate(publication.CommitIntent{Keys: keys, Method: "gate.attest"})
//	ctx = driver.WithWorkflowScopeAuthority(ctx, gate.Acquire)
//	entry, err := tx.Commit(ctx, header)
//	switch {
//	case err == nil:
//		gate.Committed()
//	case indeterminate(err):
//		gate.Indeterminate("commit outcome unknown")
//	default:
//		gate.Aborted()
//	}
//
// Acquire takes the exclusive side inside the native boundary (after the
// writer's native locks and Head), compares the term and keys, and keeps the
// side held across COMMIT. Committed installs the staged denies before the
// side is released, so no admission can observe the committed change with an
// old fact view. A writer that commits outside a driver can call Acquire
// directly immediately before its COMMIT.
type CommitGate struct {
	fence  *Fence
	intent CommitIntent
	mu     sync.Mutex
	ticket *CommitTicket
	denies []StopRecord
	open   *gateOpen
	err    error
}

type gateOpen struct {
	term  uint64
	stops []StopRecord
}

// Gate returns an unacquired commit gate for intent.
func (f *Fence) Gate(intent CommitIntent) *CommitGate {
	return &CommitGate{fence: f, intent: intent}
}

// Deny stages keyed denies to install when the commit is confirmed.
func (g *CommitGate) Deny(records ...StopRecord) error {
	for _, record := range records {
		if err := record.validate(); err != nil {
			return err
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ticket != nil {
		return g.ticket.Deny(records...)
	}
	g.denies = append(g.denies, records...)
	return nil
}

// Open stages the term open transition (control commits only).
func (g *CommitGate) Open(term uint64, stops []StopRecord) error {
	if term == 0 || !g.intent.Control {
		return ErrInvalid
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ticket != nil {
		return g.ticket.Open(term, stops)
	}
	g.open = &gateOpen{term: term, stops: append([]StopRecord(nil), stops...)}
	return nil
}

// Acquire takes the exclusive side, or rechecks under it when already held.
// It never reenters the store.
func (g *CommitGate) Acquire(ctx context.Context) error {
	if g == nil || g.fence == nil {
		return ErrInvalid
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.err != nil {
		return g.err
	}
	if g.ticket != nil {
		if !g.ticket.Active() {
			return ErrInvalid
		}
		return g.ticket.Check(g.intent.Keys...)
	}
	ticket, err := g.fence.BeginCommit(ctx, g.intent)
	if err != nil {
		g.err = err
		return err
	}
	if len(g.denies) != 0 {
		if err := ticket.Deny(g.denies...); err != nil {
			ticket.Aborted()
			g.err = err
			return err
		}
	}
	if g.open != nil {
		if err := ticket.Open(g.open.term, g.open.stops); err != nil {
			ticket.Aborted()
			g.err = err
			return err
		}
	}
	g.ticket = ticket
	return nil
}

// Ticket returns the held ticket, or nil before Acquire.
func (g *CommitGate) Ticket() *CommitTicket {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ticket
}

// Term returns the owner term observed at acquisition, or zero.
func (g *CommitGate) Term() uint64 { return g.Ticket().Term() }

// Wait returns the measured wait for the exclusive side.
func (g *CommitGate) Wait() time.Duration { return g.Ticket().Wait() }

// Committed installs staged state and releases the side after a confirmed
// native commit. It is a no-op when Acquire never succeeded.
func (g *CommitGate) Committed() { g.Ticket().Committed() }

// Aborted releases the side after a proven rollback.
func (g *CommitGate) Aborted() { g.Ticket().Aborted() }

// Indeterminate latches data admission and releases the side.
func (g *CommitGate) Indeterminate(reason string) { g.Ticket().Indeterminate(reason) }

// LatchEpoch reports the latch epoch that Indeterminate set and whether it
// raised the latch (see CommitTicket.LatchEpoch). It returns zero and false
// before Acquire or without Indeterminate.
func (g *CommitGate) LatchEpoch() (uint64, bool) { return g.Ticket().LatchEpoch() }

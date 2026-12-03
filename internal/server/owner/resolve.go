package owner

import (
	"sync"
	"time"
)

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

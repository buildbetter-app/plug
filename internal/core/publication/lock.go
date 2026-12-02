package publication

import (
	"context"
	"sync"
	"time"
)

// gate is the owner-local synchronization boundary. Response admission holds
// the shared side; writers, keyed stops and lifecycle transitions hold the
// exclusive side. Every acquisition is bounded by an explicit deadline so a
// wait can be measured and refused with a typed failure. Waiting writers block
// new shared acquisitions, so a stop cannot be starved by a stream of reads.
type gate struct {
	mu      sync.Mutex
	readers int
	writer  bool
	waiting int
	changed chan struct{}
}

func newGate() *gate { return &gate{changed: make(chan struct{})} }

// broadcast must be called with mu held.
func (g *gate) broadcast() {
	close(g.changed)
	g.changed = make(chan struct{})
}

// rlock acquires the shared side before deadline. It returns the measured
// wait and ErrDeadline, or the context error, when the side was not acquired.
func (g *gate) rlock(ctx context.Context, deadline time.Time) (time.Duration, error) {
	start := time.Now()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	for {
		g.mu.Lock()
		if !g.writer && g.waiting == 0 {
			g.readers++
			g.mu.Unlock()
			return time.Since(start), nil
		}
		ch := g.changed
		g.mu.Unlock()
		select {
		case <-ch:
		case <-timer.C:
			return time.Since(start), ErrDeadline
		case <-ctx.Done():
			return time.Since(start), ErrDeadline
		}
	}
}

func (g *gate) runlock() {
	g.mu.Lock()
	g.readers--
	g.broadcast()
	g.mu.Unlock()
}

// lock acquires the exclusive side before deadline.
func (g *gate) lock(ctx context.Context, deadline time.Time) (time.Duration, error) {
	start := time.Now()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	g.mu.Lock()
	g.waiting++
	for {
		if !g.writer && g.readers == 0 {
			g.waiting--
			g.writer = true
			g.mu.Unlock()
			return time.Since(start), nil
		}
		ch := g.changed
		g.mu.Unlock()
		var failed bool
		select {
		case <-ch:
		case <-timer.C:
			failed = true
		case <-ctx.Done():
			failed = true
		}
		g.mu.Lock()
		if failed {
			g.waiting--
			g.broadcast()
			g.mu.Unlock()
			return time.Since(start), ErrDeadline
		}
	}
}

func (g *gate) unlock() {
	g.mu.Lock()
	g.writer = false
	g.broadcast()
	g.mu.Unlock()
}

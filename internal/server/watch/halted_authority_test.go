package watch

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// TestHaltedWatchRechecksBindingAuthority: a watch halted by its terminal
// reset (here an overflow replacement nobody consumed) polls nothing more,
// but it still rechecks the binding source's current authority every
// coalescing window: while the source answers, the halted watch stays open
// with its reset; once the source refuses, the watch closes with that
// refusal like a polling watch.
func TestHaltedWatchRechecksBindingAuthority(t *testing.T) {
	f := newWatchFixture(t, 1, 5*time.Millisecond, time.Minute)
	refused := errors.New("binding authority refused")
	var refuse atomic.Bool
	var checks atomic.Int64
	f.manager.config.Bindings = bindingFunc(func(_ context.Context, r Request) (Binding, error) {
		checks.Add(1)
		if refuse.Load() {
			return Binding{}, refused
		}
		return Binding{Principal: r.Principal, Filter: r.Filter, Ontology: r.Ontology, PolicyVersion: r.PolicyVersion}, nil
	})
	subscription := f.open(t, f.request("halted"))
	_ = nextFrame(t, subscription, time.Second)
	for i := 0; i < 4; i++ {
		f.commit(t, fmt.Sprintf("bead-halted-%d", i), fmt.Sprintf("v-%d", i), model.OpCreate)
		time.Sleep(20 * time.Millisecond)
	}
	halted := func() bool {
		subscription.watch.mu.Lock()
		defer subscription.watch.mu.Unlock()
		return subscription.watch.halted
	}
	deadline := time.Now().Add(5 * time.Second)
	for !halted() {
		if time.Now().After(deadline) {
			t.Fatal("the overflowed watch did not halt")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// While the source answers, the halted watch is rechecked every window
	// and stays open (the wait only guards a starved ticker on a loaded
	// host).
	before := checks.Load()
	deadline = time.Now().Add(5 * time.Second)
	for checks.Load() < before+3 {
		if time.Now().After(deadline) {
			t.Fatalf("halted watch: binding checks %d -> %d in 5s; want it rechecked every window", before, checks.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if count := f.manager.WatchCount("session-1"); count != 1 {
		t.Fatalf("halted watch: %d open while its authority answers, want 1", count)
	}
	refuse.Store(true)
	deadline = time.Now().Add(5 * time.Second)
	for f.manager.WatchCount("session-1") != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the halted watch outlived its refused authority")
		}
		time.Sleep(5 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := subscription.Next(ctx); !errors.Is(err, refused) {
		t.Fatalf("Next on the closed halted watch = %v, want the binding refusal", err)
	}
}

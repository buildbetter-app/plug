package publication

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
)

// TestLatchWithEpochReportsTheEpochItSetAndWhetherItRaised checks that
// LatchWithEpoch latches exactly as Latch does and reports the epoch it set
// and whether it raised the latch: true only when admission was not latched
// before it, false while any earlier latch (its own, Latch or an
// indeterminate commit) is still raised. Only a raising call reports the
// latched event. RecoverFrom at the epoch of a raising call reopens
// admission; a later latch moves the epoch so that recovery refuses.
func TestLatchWithEpochReportsTheEpochItSetAndWhetherItRaised(t *testing.T) {
	ctx := context.Background()
	f, recorder := newOpenFence(t, Config{})
	mark := recorder.Mark()

	epoch, raised := f.LatchWithEpoch("first fault")
	if epoch != 1 || !raised || f.LatchEpoch() != 1 || !f.Status().Latched || f.Serving() {
		t.Fatalf("first LatchWithEpoch = %d, %v (fence epoch %d, status %+v); want 1, true and latched", epoch, raised, f.LatchEpoch(), f.Status())
	}
	if epoch, raised := f.LatchWithEpoch("second fault"); epoch != 2 || raised {
		t.Fatalf("LatchWithEpoch while latched = %d, %v; want 2, false", epoch, raised)
	}
	f.Latch("a Latch call")
	if got := f.LatchEpoch(); got != 3 {
		t.Fatalf("Latch after LatchWithEpoch left the epoch at %d, want 3", got)
	}
	indeterminate := holdExclusive(t, f)
	indeterminate.Indeterminate("an unknown outcome")
	if epoch, raised := indeterminate.LatchEpoch(); epoch != 4 || raised {
		t.Fatalf("Indeterminate after LatchWithEpoch = %d, %v; want 4, false", epoch, raised)
	}
	latched := eventsOf(recorder.Since(mark), EventLatched)
	if len(latched) != 1 || latched[0].Error != "first fault" || latched[0].Term != 1 {
		t.Fatalf("latched events %+v; want only the raising call's", latched)
	}

	// A recovery read before a later latch refuses; one read after it
	// reopens admission and the next LatchWithEpoch raises again.
	if err := f.Recover(ctx, 3, nil); !errors.Is(err, ErrLatched) || !f.Status().Latched {
		t.Fatalf("Recover at a superseded epoch = %v (status %+v); want ErrLatched and still latched", err, f.Status())
	}
	if err := f.Recover(ctx, f.LatchEpoch(), nil); err != nil || f.Status().Latched {
		t.Fatalf("Recover at the current epoch = %v (status %+v)", err, f.Status())
	}
	mark = recorder.Mark()
	epoch, raised = f.LatchWithEpoch("after recovery")
	if epoch != 5 || !raised {
		t.Fatalf("LatchWithEpoch after recovery = %d, %v; want 5, true", epoch, raised)
	}
	if latched := eventsOf(recorder.Since(mark), EventLatched); len(latched) != 1 || latched[0].Error != "after recovery" {
		t.Fatalf("latched events after recovery %+v", latched)
	}
	if err := f.RecoverFrom(ctx, epoch, func(context.Context) ([]StopRecord, error) { return nil, nil }); err != nil || f.Status().Latched || !f.Serving() {
		t.Fatalf("RecoverFrom at the raising call's epoch = %v (status %+v); want reopened", err, f.Status())
	}

	var none *Fence
	if epoch, raised := none.LatchWithEpoch("nil fence"); epoch != 0 || raised {
		t.Fatalf("nil fence LatchWithEpoch = %d, %v", epoch, raised)
	}
}

// TestLatchWithEpochIsAtomic races many LatchWithEpoch calls on an open
// fence: exactly one reports that it raised the latch, the reported epochs
// are exactly 1..n (each epoch reported once, so none was read from another
// call's update), and exactly one latched event is reported.
func TestLatchWithEpochIsAtomic(t *testing.T) {
	const n = 64
	f, recorder := newOpenFence(t, Config{})
	mark := recorder.Mark()
	epochs := make([]uint64, n)
	raised := make([]bool, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			epochs[i], raised[i] = f.LatchWithEpoch("concurrent fault")
		}(i)
	}
	close(start)
	wg.Wait()
	raisers := 0
	for _, r := range raised {
		if r {
			raisers++
		}
	}
	sort.Slice(epochs, func(i, j int) bool { return epochs[i] < epochs[j] })
	for i, epoch := range epochs {
		if epoch != uint64(i+1) {
			t.Fatalf("reported epochs %v; want each of 1..%d exactly once", epochs, n)
		}
	}
	if raisers != 1 || f.LatchEpoch() != n {
		t.Fatalf("%d calls reported raising the latch (fence epoch %d); want exactly one and epoch %d", raisers, f.LatchEpoch(), n)
	}
	if latched := eventsOf(recorder.Since(mark), EventLatched); len(latched) != 1 {
		t.Fatalf("%d latched events; want one", len(latched))
	}
}

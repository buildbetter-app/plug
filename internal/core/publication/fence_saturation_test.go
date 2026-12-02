package publication

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// TestSaturatedAdmissionIsBoundedAndIdleAdmissionDoesNotWait is the K2
// saturation control with measured waits. While an exclusive holder keeps
// the fence past the admission budget, every concurrent admission refuses
// with ErrDeadline after about the budget (and before the holder lets go).
// Without a holder the same lane admits everything and the measured
// admission wait stays well below the budget.
func TestSaturatedAdmissionIsBoundedAndIdleAdmissionDoesNotWait(t *testing.T) {
	const (
		budget  = 200 * time.Millisecond
		frames  = 64
		perConn = 8
	)
	f, recorder := newOpenFence(t, Config{AdmissionBudget: budget, PublicationBudget: testTimeout})
	stageRound := func(round string) []*Staged {
		staged := make([]*Staged, frames)
		for i := range staged {
			staged[i] = stageFrame(t, f, testFrame(fmt.Sprintf("conn-%d", i/perConn), fmt.Sprintf("%s-%d", round, i), 1, round+" body"))
		}
		return staged
	}
	admitAll := func(staged []*Staged) []admitResult {
		results := make([]admitResult, len(staged))
		var start, finished sync.WaitGroup
		start.Add(1)
		for i, s := range staged {
			finished.Add(1)
			go func(i int, s *Staged) {
				defer finished.Done()
				start.Wait()
				began := time.Now()
				admitted, err := s.Admit(context.Background())
				results[i] = admitResult{admitted: admitted, err: err, elapsed: time.Since(began)}
			}(i, s)
		}
		start.Done()
		done := make(chan struct{})
		go func() {
			finished.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(testTimeout):
			t.Fatal("concurrent admissions did not all return")
		}
		return results
	}

	saturated := stageRound("saturated")
	holder := holdExclusive(t, f)
	began := time.Now()
	results := admitAll(saturated)
	elapsed := time.Since(began)
	if !holder.Active() {
		t.Fatal("the holder released before the admissions returned")
	}
	for i, result := range results {
		if !errors.Is(result.err, ErrDeadline) || result.admitted != nil {
			t.Fatalf("saturated admission %d = %v, %v; want ErrDeadline", i, result.admitted, result.err)
		}
		if result.elapsed < budget || result.elapsed > budget+3*time.Second {
			t.Fatalf("saturated admission %d refused after %v, want about %v", i, result.elapsed, budget)
		}
	}
	if elapsed > budget+3*time.Second {
		t.Fatalf("saturated round took %v, want about one %v budget", elapsed, budget)
	}
	holder.Aborted()
	refused := eventsOf(recorder.Events(), EventAdmitRefused)
	if len(refused) != frames {
		t.Fatalf("%d admit_refused events, want %d", len(refused), frames)
	}
	for _, event := range refused {
		if wait := time.Duration(event.WaitNanos); event.Error != "deadline" || wait < budget/2 || wait > budget+3*time.Second {
			t.Fatalf("admit_refused = %+v (wait %v), want a deadline refusal after about %v", event, wait, budget)
		}
	}
	assertIdle(t, f, "after the saturated round")
	if stats := f.Stats(); stats.Refused != frames || stats.Admitted != 0 || stats.MaxAdmissionWait != 0 {
		t.Fatalf("stats after the saturated round = %+v", stats)
	}

	idle := stageRound("idle")
	for i, result := range admitAll(idle) {
		if result.err != nil {
			t.Fatalf("idle admission %d: %v", i, result.err)
		}
		writeAll(t, result.admitted)
	}
	stats := f.Stats()
	if stats.Admitted != frames || stats.Written != frames {
		t.Fatalf("stats after the idle round = %+v", stats)
	}
	if stats.MaxAdmissionWait >= budget/2 {
		t.Fatalf("MaxAdmissionWait %v without a holder, want well below the %v budget", stats.MaxAdmissionWait, budget)
	}
	assertIdle(t, f, "after the idle round")
}

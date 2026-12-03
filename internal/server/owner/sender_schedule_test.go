package owner

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
)

// TestSenderScheduleAfterAPass pins what the floor sender schedules after a
// pass (finishLocked). An outage (an unavailable registry, a journal load or
// confirmation that failed or timed out at its senderStep bound) doubles the
// backoff from floorBackoffMin up to the bound and schedules a resume one
// full bound later, so unconfirmed entries are retried without a signal. A
// pass that succeeds resets the backoff and schedules nothing. A floor
// continuity fault resets the backoff and schedules no resume; a local
// continuity fault keeps the backoff and schedules no resume: retrying
// cannot clear either, so only a signal after recovery starts a pass.
func TestSenderScheduleAfterAPass(t *testing.T) {
	now := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)
	const bound = 400 * time.Millisecond
	outages := []error{
		fmt.Errorf("%w: connection refused", authorityfloor.ErrUnavailable),
		context.DeadlineExceeded,
		fmt.Errorf("load the journal: %w", context.DeadlineExceeded),
		errors.New("sql: database is closed"),
	}
	var s floorSender
	generation := uint64(0)
	check := func(label string, err error, backoff time.Duration, resume bool) {
		t.Helper()
		generation++
		s.finishLocked(generation, err, bound, now)
		wantNotBefore := time.Time{}
		if backoff != 0 {
			wantNotBefore = now.Add(backoff)
		}
		wantResumeAt := time.Time{}
		if resume {
			wantResumeAt = now.Add(bound)
		}
		if s.completed != generation || s.result != err || s.backoff != backoff || !s.notBefore.Equal(wantNotBefore) ||
			s.resume != resume || !s.resumeAt.Equal(wantResumeAt) {
			t.Fatalf("%s: completed %d result %v backoff %v notBefore %v resume %v resumeAt %v; want %d %v %v %v %v %v",
				label, s.completed, s.result, s.backoff, s.notBefore, s.resume, s.resumeAt, generation, err, backoff, wantNotBefore, resume, wantResumeAt)
		}
	}
	for i, backoff := range []time.Duration{25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond, 400 * time.Millisecond} {
		check(fmt.Sprintf("outage %d", i+1), outages[i%len(outages)], backoff, true)
	}
	check("success", nil, 0, false)
	check("outage after a success", outages[0], 25*time.Millisecond, true)
	check("floor continuity fault", fmt.Errorf("%w: stop:x: %w", ErrFloorContinuity, authorityfloor.ErrSkipped), 0, false)
	check("outage after a floor continuity fault", outages[1], 25*time.Millisecond, true)
	check("local continuity fault", fmt.Errorf("%w: outbox entry changed before confirmation", ErrContinuity), 50*time.Millisecond, false)

	// The bound is floorBackoffMax, at most a quarter of FloorTimeout and
	// never below floorBackoffMin.
	for _, tc := range []struct {
		floorTimeout, bound time.Duration
	}{
		{2 * time.Second, floorBackoffMax},
		{time.Minute, floorBackoffMax},
		{500 * time.Millisecond, 125 * time.Millisecond},
		{40 * time.Millisecond, floorBackoffMin},
	} {
		o := &Owner{cfg: Config{FloorTimeout: tc.floorTimeout}}
		if got := o.floorBackoffBound(); got != tc.bound {
			t.Fatalf("FloorTimeout %v: backoff bound %v, want %v", tc.floorTimeout, got, tc.bound)
		}
	}
}

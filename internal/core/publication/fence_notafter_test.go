package publication

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestNotAfterBoundsTheFrameDeadline: a frame's absolute NotAfter (its
// credential's expiry) shortens the lane lifetime and never extends it. The
// frame is admitted one nanosecond before NotAfter and refused as expired at
// it, and a write that would start at NotAfter hands zero bytes to the
// transport.
func TestNotAfterBoundsTheFrameDeadline(t *testing.T) {
	clock := newManualClock()
	f, recorder := newOpenFence(t, Config{Clock: clock.Now, FrameLifetime: 5 * time.Second})
	ctx := context.Background()
	start := clock.Now()

	notAfter := start.Add(2 * time.Second)
	early := testFrame("conn", "early", 1, "early")
	early.NotAfter = notAfter
	atEnd := testFrame("conn", "at-end", 1, "at-end")
	atEnd.NotAfter = notAfter
	late := testFrame("conn", "late", 1, "late")
	late.NotAfter = start.Add(time.Hour)
	earlyStaged, atEndStaged, lateStaged := stageFrame(t, f, early), stageFrame(t, f, atEnd), stageFrame(t, f, late)
	if got := earlyStaged.Info().Deadline; !got.Equal(notAfter) {
		t.Fatalf("deadline %v, want the NotAfter %v", got, notAfter)
	}
	if got, want := lateStaged.Info().Deadline, start.Add(5*time.Second); !got.Equal(want) {
		t.Fatalf("a later NotAfter gave deadline %v, want the 5 s lane bound %v", got, want)
	}

	clock.Set(notAfter.Add(-time.Nanosecond))
	admitted, err := earlyStaged.Admit(ctx)
	if err != nil {
		t.Fatalf("Admit one nanosecond before NotAfter: %v", err)
	}
	clock.Set(notAfter)
	if _, err := atEndStaged.Admit(ctx); !errors.Is(err, ErrExpired) {
		t.Fatalf("Admit at NotAfter = %v, want ErrExpired", err)
	}
	called := false
	if err := admitted.Write(func([]byte) error { called = true; return nil }); !errors.Is(err, ErrExpired) || called {
		t.Fatalf("Write at NotAfter = %v (callback ran: %v), want ErrExpired and zero bytes", err, called)
	}
	if _, err := lateStaged.Admit(ctx); err != nil {
		t.Fatalf("a frame with a later NotAfter, inside the lane lifetime: %v", err)
	}
	events := recorder.Events()
	if refused := oneEvent(t, events, EventAdmitRefused, "at-end"); refused.Error != "expired" {
		t.Fatalf("admit_refused = %+v", refused)
	}
	if refused := oneEvent(t, events, EventWriteRefused, "early"); refused.Error != "expired" {
		t.Fatalf("write_refused = %+v", refused)
	}
}

// TestStageRefusesAnEndedAuthorityFirst: a frame whose NotAfter is not after
// the clock (equality included) or whose Lifetime is negative is refused at
// staging as expired, before the size check, and reserves nothing. A
// negative Lifetime never falls back to the lane lifetime.
func TestStageRefusesAnEndedAuthorityFirst(t *testing.T) {
	clock := newManualClock()
	f, recorder := newOpenFence(t, Config{Clock: clock.Now, MaxFrameBytes: 8})
	now := clock.Now()
	cases := []struct {
		stream string
		frame  func(Frame) Frame
	}{
		{"at-clock", func(frame Frame) Frame { frame.NotAfter = now; return frame }},
		{"before-clock", func(frame Frame) Frame { frame.NotAfter = now.Add(-time.Nanosecond); return frame }},
		{"oversize-ended", func(frame Frame) Frame {
			frame.Bytes = []byte(strings.Repeat("x", 64))
			frame.NotAfter = now
			return frame
		}},
		{"negative-lifetime", func(frame Frame) Frame { frame.Lifetime = -time.Nanosecond; return frame }},
	}
	for _, tc := range cases {
		frame := tc.frame(testFrame("conn", tc.stream, 1, "body"))
		if staged, err := f.Stage(context.Background(), frame); !errors.Is(err, ErrExpired) || staged != nil {
			t.Fatalf("%s: Stage = %v, %v; want ErrExpired", tc.stream, staged, err)
		}
		if refused := oneEvent(t, recorder.Events(), EventStageRefused, tc.stream); refused.Error != "expired" {
			t.Fatalf("%s: stage_refused = %+v", tc.stream, refused)
		}
	}
	assertIdle(t, f, "after the expired refusals")

	// Controls: one nanosecond of authority left stages, and an oversize frame
	// with authority left is still refused as too large.
	live := testFrame("conn", "live", 1, "body")
	live.NotAfter = now.Add(time.Nanosecond)
	staged := stageFrame(t, f, live)
	if got := staged.Info().Deadline; !got.Equal(live.NotAfter) {
		t.Fatalf("deadline %v, want %v", got, live.NotAfter)
	}
	staged.Discard()
	oversize := testFrame("conn", "oversize", 1, strings.Repeat("x", 64))
	oversize.NotAfter = now.Add(time.Hour)
	if _, err := f.Stage(context.Background(), oversize); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("an oversize frame with authority left = %v, want ErrTooLarge", err)
	}
	assertIdle(t, f, "after the controls")
}

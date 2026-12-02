package v1compose_test

import (
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
)

// requestEvents finds the owner's dispatch event for method recorded after
// mark and returns the request identity the owner bound and every event of
// that request, in the fence's order.
func (h *host) requestEvents(mark uint64, method string) (string, []publication.Event) {
	h.t.Helper()
	var request string
	for _, event := range h.record.Since(mark) {
		if event.Source == owner.SourceOwner && event.Kind == owner.EventDispatch && event.Method == method {
			request = event.Stream
			break
		}
	}
	if request == "" {
		h.t.Fatalf("no %s dispatch recorded after mark %d", method, mark)
	}
	var out []publication.Event
	for _, event := range h.record.Since(mark) {
		if event.Stream == request {
			out = append(out, event)
		}
	}
	return request, out
}

// kinds lists the fence decision kinds of events (commit and release path).
func kinds(events []publication.Event) []string {
	var out []string
	for _, event := range events {
		if event.Source == publication.SourceFence {
			out = append(out, event.Kind)
		}
	}
	return out
}

// eventsOf returns the recorded events of one kind (and, when method is not
// empty, one commit intent method) after mark.
func (h *host) eventsOf(mark uint64, kind, method string) []publication.Event {
	var out []publication.Event
	for _, event := range h.record.Since(mark) {
		if event.Kind == kind && (method == "" || event.Method == method) {
			out = append(out, event)
		}
	}
	return out
}

// waitEvent waits until an event matching match is recorded after mark.
func (h *host) waitEvent(mark uint64, timeout time.Duration, match func(publication.Event) bool) publication.Event {
	h.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		for _, event := range h.record.Since(mark) {
			if match(event) {
				return event
			}
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("no matching trace event within %s", timeout)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// subsequence reports whether want appears in got in order.
func subsequence(got []string, want ...string) bool {
	i := 0
	for _, kind := range got {
		if i < len(want) && kind == want[i] {
			i++
		}
	}
	return i == len(want)
}

func joined(values []string) string { return strings.Join(values, ",") }

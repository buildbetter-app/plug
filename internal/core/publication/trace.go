package publication

import (
	"sync"
	"time"
)

// Event is one ordered observation for evidence. The fence, the owner's store
// wrapper and the floor client report into the same Tracer so a test can prove
// which database or floor operations fall inside a release interval.
type Event struct {
	// Seq is assigned by the Recorder, strictly increasing in report order.
	Seq        uint64    `json:"seq"`
	At         time.Time `json:"at"`
	Source     string    `json:"source"`
	Kind       string    `json:"kind"`
	Term       uint64    `json:"term,omitempty"`
	Route      string    `json:"route,omitempty"`
	Connection string    `json:"connection,omitempty"`
	Stream     string    `json:"stream,omitempty"`
	Sequence   uint64    `json:"sequence,omitempty"`
	Length     int       `json:"length,omitempty"`
	Digest     string    `json:"digest,omitempty"`
	Keys       []Key     `json:"keys,omitempty"`
	Method     string    `json:"method,omitempty"`
	WaitNanos  int64     `json:"waitNanos,omitempty"`
	// Error is the event's short stable reason, for example a Reason code.
	Error string `json:"error,omitempty"`
	// Detail is supporting text for Error that is not a stable code, for
	// example a failed frame write's raw transport error.
	Detail string `json:"detail,omitempty"`
}

// Tracer receives events. Implementations must be safe for concurrent use and
// must not block for long: tracing runs on release and commit paths.
//
// The fence reports each event that records a decision (admit, admit_refused,
// commit_checked, commit_refused after acquisition, commit_begin,
// deny_installed, term transitions, committed, aborted, indeterminate) while
// the side of the fence that made the decision is still held. A Recorder's
// order therefore matches the fence's own order: an admission reported
// before a deny_installed event was decided before that deny, and one
// reported after it observed the deny. Because of that, a Tracer must not
// call Stage, Admit, CheckCommit or any commit method of the reporting fence;
// it may read Status, Stats and Denied.
type Tracer interface {
	Trace(Event)
}

// Event sources used by this module.
const (
	SourceFence = "fence"
	SourceStore = "store"
	SourceFloor = "floor"
)

// Fence event kinds.
const (
	EventStage          = "stage"
	EventStageRefused   = "stage_refused"
	EventAdmit          = "admit"
	EventAdmitRefused   = "admit_refused"
	EventWriteBegin     = "write_begin"
	EventWriteEnd       = "write_end"
	EventWriteRefused   = "write_refused"
	EventDiscard        = "discard"
	EventCommitBegin    = "commit_begin"
	EventCommitChecked  = "commit_checked"
	EventCommitRefused  = "commit_refused"
	EventCommitted      = "committed"
	EventAborted        = "aborted"
	EventIndeterminate  = "indeterminate"
	EventDenyInstalled  = "deny_installed"
	EventTermOpened     = "term_opened"
	EventTermClosing    = "term_closing"
	EventTermClosed     = "term_closed"
	EventLatchRecovered = "latch_recovered"
	EventLatched        = "latched"
)

// Recorder is an in-memory Tracer that assigns one global sequence.
type Recorder struct {
	mu     sync.Mutex
	next   uint64
	events []Event
}

func (r *Recorder) Trace(event Event) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.next++
	event.Seq = r.next
	if event.At.IsZero() {
		event.At = time.Now().UTC()
	}
	event.Keys = append([]Key(nil), event.Keys...)
	r.events = append(r.events, event)
	r.mu.Unlock()
}

// Events returns a copy of every recorded event in sequence order.
func (r *Recorder) Events() []Event {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Event, len(r.events))
	for i, event := range r.events {
		event.Keys = append([]Key(nil), event.Keys...)
		out[i] = event
	}
	return out
}

// Mark returns the sequence number of the most recent event.
func (r *Recorder) Mark() uint64 {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.next
}

// Since returns copies of the events recorded after mark.
func (r *Recorder) Since(mark uint64) []Event {
	all := r.Events()
	out := all[:0:0]
	for _, event := range all {
		if event.Seq > mark {
			out = append(out, event)
		}
	}
	return out
}

// Tee reports every event to each non-nil tracer in order.
type Tee []Tracer

func (t Tee) Trace(event Event) {
	for _, tracer := range t {
		if tracer != nil {
			tracer.Trace(event)
		}
	}
}

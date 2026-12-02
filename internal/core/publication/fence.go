// Package publication is the owner-local response and write admission fence.
// It has no storage dependency. A protected frame gets an immutable admission
// ticket before it can reach a transport, while a keyed stop commits its
// local deny under the exclusive publication side.
package publication

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

var (
	ErrClosed    = errors.New("publication fence is closed")
	ErrTerm      = errors.New("publication term is not open")
	ErrStopped   = errors.New("publication key is stopped")
	ErrDeadline  = errors.New("publication admission deadline reached")
	ErrCapacity  = errors.New("publication capacity exhausted")
	ErrInvalid   = errors.New("publication request is invalid")
)

// Config bounds the local fence. The default values are the K2 ordinary lane.
type Config struct {
	AdmissionDeadline time.Duration
	QueueResidence   time.Duration
	MaxSlots         int
	MaxPayload       int64
	Clock            func() time.Time
}

// StopState is the durable/local projection of a keyed denial.
type StopState struct {
	Key         string `json:"key"`
	StopID      string `json:"stopId"`
	Sequence    uint64 `json:"sequence"`
	Status      string `json:"status"`
	Confirmed   bool   `json:"confirmed"`
	RequestID   string `json:"requestId"`
}

// Stats is a copy of fence observations suitable for evidence. It does not
// claim anything about database work performed by a caller callback.
type Stats struct {
	Admissions  uint64        `json:"admissions"`
	Refusals    uint64        `json:"refusals"`
	Stops       uint64        `json:"stops"`
	Waits       uint64        `json:"waits"`
	MaxWait     time.Duration `json:"maxWait"`
	Open        bool          `json:"open"`
	Term        uint64        `json:"term"`
}

// Fence is safe for concurrent transport and writer use. It intentionally
// stores only current keyed denial state, never a principal proof or payload.
type Fence struct {
	mu      sync.Mutex
	config  Config
	open    bool
	term    uint64
	closed  bool
	denied  map[string]StopState
	stats   Stats
	started time.Time
}

func New(config Config) (*Fence, error) {
	if config.AdmissionDeadline == 0 {
		config.AdmissionDeadline = 25 * time.Millisecond
	}
	if config.QueueResidence == 0 {
		config.QueueResidence = 5 * time.Second
	}
	if config.MaxSlots == 0 {
		config.MaxSlots = 1024
	}
	if config.MaxPayload == 0 {
		config.MaxPayload = 64 << 20
	}
	if config.AdmissionDeadline < 0 || config.QueueResidence < 0 || config.MaxSlots < 1 || config.MaxPayload < 1 {
		return nil, ErrInvalid
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	return &Fence{config: config, denied: map[string]StopState{}, started: config.Clock()}, nil
}

// OpenTerm makes the local serving fence usable after the external term and
// local start record are durable. A different open term is refused.
func (f *Fence) OpenTerm(term uint64) error {
	if f == nil || term == 0 {
		return ErrInvalid
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return ErrClosed
	}
	if f.open {
		if f.term == term {
			return nil
		}
		return ErrTerm
	}
	f.open, f.term = true, term
	f.stats.Open, f.stats.Term = true, term
	return nil
}

// CloseTerm stops new admissions. Existing tickets remain valid until their
// caller releases them, which preserves K2's admitted-frame ordering.
func (f *Fence) CloseTerm() {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.open, f.closed = false, true
	f.stats.Open = false
	f.mu.Unlock()
}

func (f *Fence) Term() uint64 {
	if f == nil {
		return 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.term
}

// Admit checks the current keyed denial and returns an immutable ticket. The
// optional method is used to permit replay of the control stop route itself.
func (f *Fence) Admit(ctx context.Context, key, method string) (*Ticket, error) {
	if key == "" {
		return nil, ErrInvalid
	}
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= 0 {
		return nil, ErrDeadline
	}
	f.mu.Lock()
	wait := time.Since(start)
	f.stats.Waits++
	if wait > f.stats.MaxWait {
		f.stats.MaxWait = wait
	}
	defer f.mu.Unlock()
	if f.closed {
		f.stats.Refusals++
		return nil, ErrClosed
	}
	if !f.open {
		f.stats.Refusals++
		return nil, ErrTerm
	}
	if prior, stopped := f.denied[key]; stopped && method != "identity.stop" {
		f.stats.Refusals++
		return nil, &StoppedError{State: prior}
	}
	if f.config.AdmissionDeadline > 0 && wait > f.config.AdmissionDeadline {
		f.stats.Refusals++
		return nil, ErrDeadline
	}
	f.stats.Admissions++
	return &Ticket{fence: f, key: key, term: f.term, opened: f.config.Clock()}, nil
}

// Publish runs a bounded exclusive local publication callback. The callback
// may perform the one native write needed by a stop, but response admission
// itself never calls this method.
func (f *Fence) Publish(ctx context.Context, callback func() error) error {
	if f == nil || callback == nil {
		return ErrInvalid
	}
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	wait := time.Since(start)
	if deadline, ok := ctx.Deadline(); ok && time.Now().After(deadline) {
		return ErrDeadline
	}
	if wait > 250*time.Millisecond {
		return ErrDeadline
	}
	if f.closed {
		return ErrClosed
	}
	if !f.open {
		return ErrTerm
	}
	return callback()
}

// Stop commits a keyed denial after the caller has durably stored it. The
// callback runs while the local publication side is held, so no new frame can
// be admitted between durable local publication and the in-memory deny.
func (f *Fence) Stop(ctx context.Context, state StopState, commit func() error) error {
	if state.Key == "" || state.StopID == "" || commit == nil {
		return ErrInvalid
	}
	if err := f.Publish(ctx, func() error {
		if prior, exists := f.denied[state.Key]; exists {
			if prior.StopID != state.StopID || prior.Sequence != state.Sequence {
				return ErrStopped
			}
			return nil
		}
		if err := commit(); err != nil {
			return err
		}
		f.denied[state.Key] = state
		f.stats.Stops++
		return nil
	}); err != nil {
		return err
	}
	return nil
}

func (f *Fence) SetDenied(states []StopState) error {
	if f == nil {
		return ErrInvalid
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, state := range states {
		if state.Key == "" || state.StopID == "" {
			return ErrInvalid
		}
		f.denied[state.Key] = state
	}
	return nil
}

func (f *Fence) Denied(key string) (StopState, bool) {
	if f == nil {
		return StopState{}, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	state, ok := f.denied[key]
	return state, ok
}

func (f *Fence) Stats() Stats {
	if f == nil {
		return Stats{}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stats
}

// Ticket is the only capability that may release a protected frame. Releasing
// is deliberately a local operation and performs no storage or floor call.
type Ticket struct {
	fence  *Fence
	key    string
	term   uint64
	opened time.Time
	once   sync.Once
}

func (t *Ticket) Term() uint64 { if t == nil { return 0 }; return t.term }
func (t *Ticket) Key() string  { if t == nil { return "" }; return t.key }
func (t *Ticket) Release()     { if t != nil { t.once.Do(func() {}) } }

// Stage freezes exact response bytes before admission. Staged bytes have no
// socket capability until Admit is called.
type Stage struct {
	key   string
	bytes []byte
	digest string
}

func (f *Fence) Stage(key string, bytes []byte) (*Stage, error) {
	if key == "" || len(bytes) == 0 || int64(len(bytes)) > f.config.MaxPayload {
		return nil, ErrInvalid
	}
	sum := sha256.Sum256(bytes)
	return &Stage{key: key, bytes: append([]byte(nil), bytes...), digest: hex.EncodeToString(sum[:])}, nil
}
func (s *Stage) Bytes() []byte { if s == nil { return nil }; return append([]byte(nil), s.bytes...) }
func (s *Stage) Digest() string { if s == nil { return "" }; return s.digest }
func (s *Stage) Admit(ctx context.Context, f *Fence, method string) (*Ticket, error) {
	if s == nil || f == nil { return nil, ErrInvalid }
	return f.Admit(ctx, s.key, method)
}

type StoppedError struct { State StopState }
func (e *StoppedError) Error() string { return fmt.Sprintf("key %q is stopped", e.State.Key) }
func (e *StoppedError) Unwrap() error { return ErrStopped }

func KeyForPrincipal(principal model.PrincipalRef) string {
	return principal.Kind + ":" + principal.ID
}

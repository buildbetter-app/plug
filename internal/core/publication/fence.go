// Package publication is the owner-local publication and admission fence of
// the provisional generalized-ontology V1 I owner (Storage K2, Authority §5).
// It has no storage, transport or floor dependency, so admitting or draining
// a response cannot perform database work or call the external floor.
//
// One synchronization boundary has two sides:
//
//   - The exclusive publication side is taken by every fenced writer after its
//     native locks are held and immediately before COMMIT (BeginCommit). The
//     writer compares the current term and keyed stop set, commits, and
//     installs any keyed deny before releasing the side. A keyed stop is such a
//     writer. Lifecycle transitions (term open and close) also use this side.
//   - The shared admission side is taken for a short, deadline-bounded
//     comparison of a staged frame against the current term and stop set
//     (Staged.Admit). A frame becomes writable only through a successful
//     admission. Writing happens outside the boundary.
//
// Authentication admission reads the stop set through StopSet.
package publication

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	// ErrNotServing refuses data admission and data commits before the owner
	// term is open and after it starts closing.
	ErrNotServing = errors.New("publication: owner is not serving")
	// ErrLatched refuses data admission after an indeterminate publication
	// until the owner reconciles its durable state.
	ErrLatched = errors.New("publication: admission latched after an indeterminate publication")
	// ErrStopped refuses a frame or commit that depends on a denied key.
	ErrStopped = errors.New("publication: key is stopped")
	// ErrDeadline reports that the bounded lock wait or admission budget ran
	// out, or that the caller's context passed its deadline first.
	ErrDeadline = errors.New("publication: admission deadline reached")
	// ErrCancelled reports that the caller cancelled (its context ended with
	// context.Canceled) before or while the fence decided, or that the peer of
	// a frame write is gone. It is a deadline refusal (errors.Is ErrDeadline),
	// so callers that handle ErrDeadline keep working, and Reason reports it
	// as "cancelled".
	ErrCancelled = fmt.Errorf("%w: the caller cancelled", ErrDeadline)
	// ErrCapacity reports a full slot, byte, connection or stream lane.
	ErrCapacity = errors.New("publication: release capacity exhausted")
	// ErrTooLarge reports a frame larger than the lane's frame size. It is a
	// capacity refusal (errors.Is ErrCapacity) that retrying cannot clear.
	ErrTooLarge = fmt.Errorf("%w: frame exceeds the lane's frame size", ErrCapacity)
	// ErrExpired reports that a frame's admitted lifetime ended before its
	// write began. Equality with the deadline is expired.
	ErrExpired = errors.New("publication: frame lifetime ended")
	// ErrInvalid reports a malformed request or misuse of a ticket.
	ErrInvalid = errors.New("publication: invalid request")
)

// StoppedError carries the local deny that refused an admission or commit.
type StoppedError struct {
	Record StopRecord
}

func (e *StoppedError) Error() string {
	return fmt.Sprintf("publication: key %s is stopped by %s", e.Record.Key, e.Record.StopID)
}

func (e *StoppedError) Unwrap() error { return ErrStopped }

// Reason maps a fence error to a short stable code for traces and wire
// mapping. It returns "" for nil and "error" for an unrelated error.
func Reason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrStopped):
		return "stopped"
	case errors.Is(err, ErrNotServing):
		return "not_serving"
	case errors.Is(err, ErrLatched):
		return "latched"
	case errors.Is(err, ErrCancelled):
		return "cancelled"
	case errors.Is(err, ErrDeadline):
		return "deadline"
	case errors.Is(err, ErrTooLarge):
		return "too_large"
	case errors.Is(err, ErrCapacity):
		return "capacity"
	case errors.Is(err, ErrExpired):
		return "expired"
	case errors.Is(err, ErrInvalid):
		return "invalid"
	default:
		return "error"
	}
}

// ReasonWriteFailed is the write_end reason of a frame write that failed for
// a reason other than a gone peer ("cancelled") or a write timeout
// ("expired"). WriteContext returns such a failure unchanged.
const ReasonWriteFailed = "write_failed"

// StopRecord is the local projection of one durable keyed denial.
type StopRecord struct {
	Key      Key    `json:"key"`
	StopID   string `json:"stopId"`
	Lifetime string `json:"lifetime"`
	Term     uint64 `json:"term"`
	Sequence uint64 `json:"sequence"`
}

func (r StopRecord) validate() error {
	if r.Key == "" || r.StopID == "" || r.Lifetime == "" || r.Term == 0 || r.Sequence == 0 {
		return ErrInvalid
	}
	return nil
}

// StopSet is the read side of the keyed deny set. Authentication admission
// uses it to refuse a stopped credential before dispatch. Lookups take no
// database, floor or fence action.
type StopSet interface {
	Denied(Key) (StopRecord, bool)
}

// Config bounds the fence. Zero values select the Storage K2 ordinary lane.
type Config struct {
	// AdmissionBudget caps lock wait plus final admission (K2: 25 ms) of an
	// ordinary frame. A control-lane frame uses its StageControl budget,
	// never less than this one.
	AdmissionBudget time.Duration
	// PublicationBudget caps a writer's wait for the exclusive side (K2:
	// 250 ms stop local fence/publication budget).
	PublicationBudget time.Duration
	// FrameLifetime is the lane's bound on queue residence plus write start
	// (K2: at most 5 s ordinary). A frame's own Lifetime can only shorten it.
	FrameLifetime time.Duration
	// MaxSlots caps reserved or queued frames per owner (K2: 1,024).
	MaxSlots int
	// MaxPayloadBytes caps reserved ordinary payload per owner (K2: 64 MiB).
	MaxPayloadBytes int64
	// MaxFrameBytes caps one ordinary serialized frame (K2: 1 MiB).
	MaxFrameBytes int64
	// MaxPerConnection caps outstanding frames per physical connection (K2: 8).
	MaxPerConnection int
	// Clock supplies the time used for frame lifetimes. Nil uses time.Now.
	Clock func() time.Time
	// Hooks are trusted composition callbacks; RPC callers cannot select them.
	Hooks Hooks
	// Tracer receives evidence events. Nil disables tracing.
	Tracer Tracer
}

// Hooks lets a trusted composition (or an evidence harness) observe and pause
// the release and commit paths at fixed points. A hook never runs while the
// fence is held, so a paused hook cannot block a keyed stop.
type Hooks struct {
	// Staged runs after a frame's bytes are frozen and its capacity reserved,
	// before admission. The frame has no write capability yet.
	Staged func(context.Context, FrameInfo)
	// Admitted runs after admission made the frame writable and before its
	// first byte is written.
	Admitted func(context.Context, FrameInfo)
}

func (c Config) withDefaults() (Config, error) {
	if c.AdmissionBudget == 0 {
		c.AdmissionBudget = 25 * time.Millisecond
	}
	if c.PublicationBudget == 0 {
		c.PublicationBudget = 250 * time.Millisecond
	}
	if c.FrameLifetime == 0 {
		c.FrameLifetime = 5 * time.Second
	}
	if c.MaxSlots == 0 {
		c.MaxSlots = 1024
	}
	if c.MaxPayloadBytes == 0 {
		c.MaxPayloadBytes = 64 << 20
	}
	if c.MaxFrameBytes == 0 {
		c.MaxFrameBytes = 1 << 20
	}
	if c.MaxPerConnection == 0 {
		c.MaxPerConnection = 8
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	if c.AdmissionBudget < 0 || c.PublicationBudget < 0 || c.FrameLifetime < 0 || c.MaxSlots < 1 ||
		c.MaxPayloadBytes < 1 || c.MaxFrameBytes < 1 || c.MaxPerConnection < 1 || c.MaxFrameBytes > c.MaxPayloadBytes {
		return Config{}, ErrInvalid
	}
	return c, nil
}

// Phase is the fence lifecycle state.
type Phase string

const (
	PhaseNew     Phase = "new"
	PhaseOpen    Phase = "open"
	PhaseClosing Phase = "closing"
	PhaseClosed  Phase = "closed"
)

// Stats is a copy of fence counters for evidence.
type Stats struct {
	Staged            uint64        `json:"staged"`
	Admitted          uint64        `json:"admitted"`
	Written           uint64        `json:"written"`
	Refused           uint64        `json:"refused"`
	Commits           uint64        `json:"commits"`
	CommitRefusals    uint64        `json:"commitRefusals"`
	Denies            uint64        `json:"denies"`
	MaxAdmissionWait  time.Duration `json:"maxAdmissionWait"`
	MaxCommitWait     time.Duration `json:"maxCommitWait"`
	MaxExclusiveHold  time.Duration `json:"maxExclusiveHold"`
	OutstandingFrames int           `json:"outstandingFrames"`
	OutstandingBytes  int64         `json:"outstandingBytes"`
	// OutstandingControl counts the frames reserved in the control lane
	// (StageControl). OutstandingFrames and OutstandingBytes count the
	// ordinary lane only.
	OutstandingControl int `json:"outstandingControl"`
}

// Status is a consistent snapshot of the fence state.
type Status struct {
	Phase   Phase  `json:"phase"`
	Term    uint64 `json:"term"`
	Latched bool   `json:"latched"`
	Denied  int    `json:"denied"`
	Stats   Stats  `json:"stats"`
}

// Fence is safe for concurrent use. It stores keyed deny state and capacity
// accounting only; it never holds a proof, a bearer or a store handle.
type Fence struct {
	cfg  Config
	gate *gate

	// state is written only while the exclusive side is held; the mutex
	// makes lookups from authentication admission consistent. Latch is the
	// exception: it writes latched and latchEpoch without either side.
	state   sync.RWMutex
	phase   Phase
	term    uint64
	latched bool
	// latchEpoch counts latches: every Latch call and every
	// CommitTicket.Indeterminate advances it (see LatchEpoch).
	latchEpoch uint64
	denied     map[Key]StopRecord

	capacity sync.Mutex
	slots    int
	payload  int64
	perConn  map[string]int
	streams  map[string]bool

	// control is the control lane's slot semaphore (StageControl): one token
	// per reserved control frame, outside the ordinary lane's accounting.
	control chan struct{}

	stats   sync.Mutex
	counter Stats
}

// New returns a fence in PhaseNew: data admission and data commits refuse
// until a control commit opens the term.
func New(config Config) (*Fence, error) {
	config, err := config.withDefaults()
	if err != nil {
		return nil, err
	}
	return &Fence{cfg: config, gate: newGate(), phase: PhaseNew, denied: map[Key]StopRecord{}, perConn: map[string]int{}, streams: map[string]bool{},
		control: make(chan struct{}, ControlSlots)}, nil
}

// Config returns the effective bounds.
func (f *Fence) Config() Config { return f.cfg }

// Denied implements StopSet.
func (f *Fence) Denied(key Key) (StopRecord, bool) {
	if f == nil || key == "" {
		return StopRecord{}, false
	}
	f.state.RLock()
	defer f.state.RUnlock()
	record, ok := f.denied[key]
	return record, ok
}

// DeniedRecords returns every local deny sorted by term and sequence.
func (f *Fence) DeniedRecords() []StopRecord {
	f.state.RLock()
	out := make([]StopRecord, 0, len(f.denied))
	for _, record := range f.denied {
		out = append(out, record)
	}
	f.state.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Term != out[j].Term {
			return out[i].Term < out[j].Term
		}
		return out[i].Sequence < out[j].Sequence
	})
	return out
}

// Status returns the current lifecycle state and counters.
func (f *Fence) Status() Status {
	f.state.RLock()
	status := Status{Phase: f.phase, Term: f.term, Latched: f.latched, Denied: len(f.denied)}
	f.state.RUnlock()
	status.Stats = f.Stats()
	return status
}

// Stats returns a copy of the counters.
func (f *Fence) Stats() Stats {
	f.stats.Lock()
	stats := f.counter
	f.stats.Unlock()
	f.capacity.Lock()
	stats.OutstandingFrames, stats.OutstandingBytes = f.slots, f.payload
	f.capacity.Unlock()
	stats.OutstandingControl = len(f.control)
	return stats
}

// Serving reports whether data admission is currently possible.
func (f *Fence) Serving() bool {
	f.state.RLock()
	defer f.state.RUnlock()
	return f.phase == PhaseOpen && !f.latched
}

// LatchEpoch returns the latch epoch, a monotone counter that every Latch
// call and every CommitTicket.Indeterminate advances, whether or not
// admission was already latched. An owner reads it before it reads the
// durable state it recovers from and passes it to Recover or RecoverFrom,
// which refuse to reopen admission if any latch was raised after that
// read.
func (f *Fence) LatchEpoch() uint64 {
	if f == nil {
		return 0
	}
	f.state.RLock()
	defer f.state.RUnlock()
	return f.latchEpoch
}

func (f *Fence) trace(event Event) {
	if f.cfg.Tracer == nil {
		return
	}
	event.Source = SourceFence
	if event.At.IsZero() {
		event.At = time.Now().UTC()
	}
	f.cfg.Tracer.Trace(event)
}

func (f *Fence) bump(update func(*Stats)) {
	f.stats.Lock()
	update(&f.counter)
	f.stats.Unlock()
}

func boundedDeadline(ctx context.Context, budget time.Duration) time.Time {
	deadline := time.Now().Add(budget)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	return deadline
}

// endedError is the typed refusal for a context that has ended: ErrCancelled
// when the caller cancelled it (context.Canceled) and ErrDeadline when its
// deadline passed.
func endedError(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return ErrCancelled
	}
	return ErrDeadline
}

// checkKeysLocked must be called with f.state held.
func (f *Fence) checkKeysLocked(keys []Key) error {
	for _, key := range keys {
		if record, stopped := f.denied[key]; stopped {
			return &StoppedError{Record: record}
		}
	}
	return nil
}

// ---- Writer side ----

// CommitIntent declares the commit a fenced writer is about to make.
type CommitIntent struct {
	// Keys are every stop key whose current deny must refuse this commit: the
	// executing credential or session and every direct key that a positive
	// proof in the commit depends on.
	Keys []Key
	// Control marks the owner's own bounded metadata path (term start,
	// floor confirmation, term close). Only trusted owner code sets it. A
	// control commit is admitted while the term is new, open or closing, and
	// while admission is latched; a data commit only while the term is open.
	Control bool
	Method  string
	Request string
}

// CommitTicket holds the exclusive publication side for one commit. The
// writer must call exactly one of Committed, Aborted or Indeterminate.
type CommitTicket struct {
	fence    *Fence
	intent   CommitIntent
	term     uint64
	acquired time.Time
	wait     time.Duration
	mu       sync.Mutex
	done     bool
	denies   []StopRecord
	openTerm uint64
	opening  []StopRecord
	// latchEpoch and raised record the latch that Indeterminate set.
	latchEpoch uint64
	raised     bool
}

// BeginCommit waits at most PublicationBudget (and the context deadline) for
// the exclusive side, then compares the term and stop set. A writer calls it
// after its native locks are held and immediately before COMMIT. A caller
// whose context is cancelled before or during the wait is refused with
// ErrCancelled; a passed context deadline or budget is ErrDeadline.
func (f *Fence) BeginCommit(ctx context.Context, intent CommitIntent) (*CommitTicket, error) {
	if f == nil || ctx == nil {
		return nil, ErrInvalid
	}
	if ctx.Err() != nil {
		err := endedError(ctx)
		f.refuseCommit(intent, 0, err)
		return nil, err
	}
	wait, err := f.gate.lock(ctx, boundedDeadline(ctx, f.cfg.PublicationBudget))
	if err != nil {
		f.refuseCommit(intent, wait, err)
		return nil, err
	}
	acquired := time.Now()
	f.state.RLock()
	term := f.term
	err = f.admitCommitLocked(intent)
	f.state.RUnlock()
	if err != nil {
		f.refuseCommit(intent, wait, err)
		f.gate.unlock()
		return nil, err
	}
	f.bump(func(s *Stats) {
		if wait > s.MaxCommitWait {
			s.MaxCommitWait = wait
		}
	})
	f.trace(Event{Kind: EventCommitBegin, Term: term, Keys: intent.Keys, Method: intent.Method, Stream: intent.Request, WaitNanos: wait.Nanoseconds()})
	return &CommitTicket{fence: f, intent: intent, term: term, acquired: acquired, wait: wait}, nil
}

func (f *Fence) admitCommitLocked(intent CommitIntent) error {
	switch f.phase {
	case PhaseOpen:
	case PhaseNew, PhaseClosing:
		if !intent.Control {
			return ErrNotServing
		}
	default:
		return ErrNotServing
	}
	if f.latched && !intent.Control {
		return ErrLatched
	}
	return f.checkKeysLocked(intent.Keys)
}

func (f *Fence) refuseCommit(intent CommitIntent, wait time.Duration, err error) {
	f.bump(func(s *Stats) { s.CommitRefusals++ })
	f.trace(Event{Kind: EventCommitRefused, Keys: intent.Keys, Method: intent.Method, Stream: intent.Request, WaitNanos: wait.Nanoseconds(), Error: Reason(err)})
}

// Term returns the owner term observed when the ticket was acquired.
func (t *CommitTicket) Term() uint64 {
	if t == nil {
		return 0
	}
	return t.term
}

// Wait returns the measured wait for the exclusive side.
func (t *CommitTicket) Wait() time.Duration {
	if t == nil {
		return 0
	}
	return t.wait
}

// Active reports whether the ticket still holds the exclusive side.
func (t *CommitTicket) Active() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.done
}

// Check compares additional keys against the stop set under the held side.
func (t *CommitTicket) Check(keys ...Key) error {
	if !t.Active() {
		return ErrInvalid
	}
	t.fence.state.RLock()
	defer t.fence.state.RUnlock()
	return t.fence.checkKeysLocked(keys)
}

// Deny stages keyed denies that become effective when Committed is called,
// before the exclusive side is released.
func (t *CommitTicket) Deny(records ...StopRecord) error {
	if t == nil {
		return ErrInvalid
	}
	for _, record := range records {
		if err := record.validate(); err != nil {
			return err
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return ErrInvalid
	}
	t.denies = append(t.denies, records...)
	return nil
}

// Open stages the term open transition for a control commit made while the
// fence is new. The durable stops are installed and admission opens when
// Committed is called.
func (t *CommitTicket) Open(term uint64, stops []StopRecord) error {
	if t == nil || term == 0 || !t.intent.Control {
		return ErrInvalid
	}
	for _, record := range stops {
		if err := record.validate(); err != nil {
			return err
		}
	}
	t.fence.state.RLock()
	phase := t.fence.phase
	t.fence.state.RUnlock()
	if phase != PhaseNew {
		return ErrInvalid
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return ErrInvalid
	}
	t.openTerm, t.opening = term, append([]StopRecord(nil), stops...)
	return nil
}

func (t *CommitTicket) finish() (bool, []StopRecord, uint64, []StopRecord) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return false, nil, 0, nil
	}
	t.done = true
	return true, t.denies, t.openTerm, t.opening
}

// Committed installs the staged denies and transitions, then releases the
// exclusive side. The writer calls it only after a confirmed native commit.
func (t *CommitTicket) Committed() {
	if t == nil {
		return
	}
	t.commit(nil)
}

// commit installs the staged denies and term open and applies transition (an
// owner lifecycle change, which may return events to report) in one state
// update, so the lock-free readers (Denied, Serving, Status) never observe a
// partial publication. Events are reported before the exclusive side is
// released, so a Recorder orders them before every admission or commit that
// observes them.
func (t *CommitTicket) commit(transition func(*Fence) []Event) {
	t.commitUnless(nil, transition)
}

// commitUnless is commit guarded by refuse, which runs under the state lock
// before anything is installed. When refuse returns an event, the ticket
// ends without installing its staged denies, term open or transition: that
// event and an aborted event are reported before the exclusive side is
// released, and commitUnless returns false. Otherwise it commits as commit
// does and returns true.
func (t *CommitTicket) commitUnless(refuse func(*Fence) *Event, transition func(*Fence) []Event) bool {
	first, denies, openTerm, opening := t.finish()
	if !first {
		return false
	}
	f := t.fence
	f.state.Lock()
	if refuse != nil {
		if refusal := refuse(f); refusal != nil {
			f.state.Unlock()
			f.trace(*refusal)
			f.trace(Event{Kind: EventAborted, Term: t.term, Keys: t.intent.Keys, Method: t.intent.Method, Stream: t.intent.Request})
			f.release(t, nil)
			return false
		}
	}
	installed := make([]StopRecord, 0, len(opening)+len(denies))
	install := func(record StopRecord) {
		if _, exists := f.denied[record.Key]; exists {
			return // denies are monotone: the first durable stop is kept
		}
		f.denied[record.Key] = record
		installed = append(installed, record)
	}
	for _, record := range opening {
		install(record)
	}
	for _, record := range denies {
		install(record)
	}
	opened := openTerm != 0 && f.phase == PhaseNew
	if opened {
		f.phase, f.term = PhaseOpen, openTerm
	}
	var events []Event
	if transition != nil {
		events = transition(f)
	}
	term := f.term
	f.state.Unlock()
	for _, record := range installed {
		f.trace(Event{Kind: EventDenyInstalled, Term: record.Term, Sequence: record.Sequence, Keys: []Key{record.Key}, Stream: record.StopID})
	}
	if opened {
		f.trace(Event{Kind: EventTermOpened, Term: openTerm})
	}
	for _, event := range events {
		f.trace(event)
	}
	f.trace(Event{Kind: EventCommitted, Term: term, Keys: t.intent.Keys, Method: t.intent.Method, Stream: t.intent.Request})
	f.release(t, func(s *Stats) {
		s.Commits++
		s.Denies += uint64(len(installed))
	})
	return true
}

// release records the ticket's exclusive hold and releases the side.
func (f *Fence) release(t *CommitTicket, update func(*Stats)) {
	hold := time.Since(t.acquired)
	f.bump(func(s *Stats) {
		if update != nil {
			update(s)
		}
		if hold > s.MaxExclusiveHold {
			s.MaxExclusiveHold = hold
		}
	})
	f.gate.unlock()
}

// Aborted discards staged denies after a proven rollback and releases the
// exclusive side.
func (t *CommitTicket) Aborted() {
	if t == nil {
		return
	}
	if first, _, _, _ := t.finish(); !first {
		return
	}
	t.fence.trace(Event{Kind: EventAborted, Term: t.term, Keys: t.intent.Keys, Method: t.intent.Method, Stream: t.intent.Request})
	t.fence.release(t, nil)
}

// Indeterminate latches data admission closed because COMMIT may have
// entered with an unknown outcome, advances the latch epoch, then releases
// the exclusive side. Its staged denies and term open are dropped. Only
// Recover or RecoverFrom reopens admission, after the owner has read the
// durable outcome; LatchEpoch reports the epoch this call set.
func (t *CommitTicket) Indeterminate(reason string) {
	if t == nil {
		return
	}
	if first, _, _, _ := t.finish(); !first {
		return
	}
	f := t.fence
	f.state.Lock()
	raised := !f.latched
	f.latched = true
	f.latchEpoch++
	epoch := f.latchEpoch
	f.state.Unlock()
	t.mu.Lock()
	t.latchEpoch, t.raised = epoch, raised
	t.mu.Unlock()
	f.trace(Event{Kind: EventIndeterminate, Term: t.term, Keys: t.intent.Keys, Method: t.intent.Method, Stream: t.intent.Request, Error: reason})
	f.release(t, nil)
}

// LatchEpoch reports the latch epoch that Indeterminate set on this ticket,
// and whether that call raised the latch (data admission was not latched
// before it). It returns zero and false when Indeterminate was not called.
// An owner that resolves the unknown outcome may reopen admission with
// RecoverFrom at this epoch only when this call raised the latch: an
// earlier latch has a cause of its own that this outcome does not settle.
func (t *CommitTicket) LatchEpoch() (uint64, bool) {
	if t == nil {
		return 0, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.latchEpoch, t.raised
}

// Latch closes data admission and data commits at once (fail closed) after
// a fault the owner cannot resolve locally, such as a publication that may
// have committed outside the fence or a floor continuity fault. It takes
// neither side of the boundary, so it never waits and cannot fail: a latch
// only adds refusals. Every call advances the latch epoch, also while
// admission is already latched, so a recovery read before it cannot clear
// it. Frames admitted before it are still released, as after a stop.
// Recover clears it.
func (f *Fence) Latch(reason string) {
	f.LatchWithEpoch(reason)
}

// LatchWithEpoch is Latch that also reports the latch epoch this call set
// and whether this call raised the latch (data admission was not latched
// before it), as CommitTicket.LatchEpoch does for Indeterminate. The epoch
// is read in the same state update that latches, so no other latch can come
// between them. An owner that later settles this latch's cause may reopen
// admission with RecoverFrom at that epoch only when this call raised the
// latch: an earlier latch has a cause of its own. It returns zero and false
// on a nil fence.
func (f *Fence) LatchWithEpoch(reason string) (uint64, bool) {
	if f == nil {
		return 0, false
	}
	f.state.Lock()
	raised := !f.latched
	f.latched = true
	f.latchEpoch++
	epoch, term := f.latchEpoch, f.term
	f.state.Unlock()
	if raised {
		f.trace(Event{Kind: EventLatched, Term: term, Error: reason})
	}
	return epoch, raised
}

// EventRecoverRefused reports a recovery that the fence refused under the
// exclusive side because a latch was raised after the owner read its latch
// epoch (Error is ReasonLatchEpochChanged): the fence installed nothing and
// stays latched. An aborted event for the recovery follows it.
const EventRecoverRefused = "recover_refused"

// ReasonLatchEpochChanged is the Error of EventRecoverRefused.
const ReasonLatchEpochChanged = "latch_epoch_changed"

// Recover is RecoverFrom with the durable stops already read back.
func (f *Fence) Recover(ctx context.Context, epoch uint64, stops []StopRecord) error {
	stops = append([]StopRecord(nil), stops...)
	return f.RecoverFrom(ctx, epoch, func(context.Context) ([]StopRecord, error) { return stops, nil })
}

// RecoverFrom reopens data admission after a latch (an indeterminate
// publication or a fault). The owner reads epoch (LatchEpoch) before it
// reads the durable state it recovers from. RecoverFrom takes the exclusive
// side within PublicationBudget, calls read under it to read the durable
// stops back while no fenced publication can commit, and installs them and
// clears the latch in one state update, so admission never reopens with an
// incomplete stop set. If the latch epoch is no longer epoch (a Latch or an
// indeterminate commit happened after the owner's read, which may have
// dropped a stop's staged deny or reported a fault the owner never
// checked), it refuses: it installs nothing, stays latched, reports
// EventRecoverRefused and returns ErrLatched. A read error or an invalid
// record also refuses and keeps the latch. read must not call the fence.
func (f *Fence) RecoverFrom(ctx context.Context, epoch uint64, read func(context.Context) ([]StopRecord, error)) error {
	if f == nil || ctx == nil || read == nil {
		return ErrInvalid
	}
	ticket, err := f.BeginCommit(ctx, CommitIntent{Control: true, Method: "owner.recover"})
	if err != nil {
		return err
	}
	stops, err := read(ctx)
	if err != nil {
		ticket.Aborted()
		return err
	}
	if err := ticket.Deny(stops...); err != nil {
		ticket.Aborted()
		return err
	}
	recovered := ticket.commitUnless(func(f *Fence) *Event {
		if f.latchEpoch == epoch {
			return nil
		}
		return &Event{Kind: EventRecoverRefused, Term: f.term, Method: "owner.recover", Error: ReasonLatchEpochChanged}
	}, func(f *Fence) []Event {
		f.latched = false
		return []Event{{Kind: EventLatchRecovered, Term: f.term}}
	})
	if !recovered {
		return ErrLatched
	}
	return nil
}

// BeginClose stops data admission and data commits. The owner's bounded
// close path continues with control commits; Close ends the fence.
func (f *Fence) BeginClose(ctx context.Context) error {
	ticket, err := f.BeginCommit(ctx, CommitIntent{Control: true, Method: "owner.close"})
	if err != nil {
		return err
	}
	ticket.commit(func(f *Fence) []Event {
		if f.phase == PhaseOpen || f.phase == PhaseNew {
			f.phase = PhaseClosing
		}
		return []Event{{Kind: EventTermClosing, Term: f.term}}
	})
	return nil
}

// Close refuses every later admission and commit, and revokes egress: an
// admitted frame that has not begun its write can no longer write.
func (f *Fence) Close(ctx context.Context) error {
	ticket, err := f.BeginCommit(ctx, CommitIntent{Control: true, Method: "owner.closed"})
	if err != nil {
		return err
	}
	ticket.commit(func(f *Fence) []Event {
		f.phase = PhaseClosed
		return []Event{{Kind: EventTermClosed, Term: f.term}}
	})
	return nil
}

// ---- Release side ----

// Frame is one complete serialized response or stream frame.
type Frame struct {
	// Route names the public transport, for example "rpc" or "watch".
	Route string
	// Connection is the physical connection nonce the frame is bound to.
	Connection string
	// Stream is the logical request or stream identity on that connection.
	Stream string
	// Sequence is the frame's sequence within its stream.
	Sequence uint64
	// Keys are the stop keys the frame's authority depends on.
	Keys []Key
	// Bytes are the exact immutable wire bytes.
	Bytes []byte
	// Lifetime is the frame's bound lifetime (for example its credential's
	// remaining validity). It further caps the configured FrameLifetime and
	// never extends it; zero uses FrameLifetime. Stage refuses a negative
	// Lifetime as expired.
	Lifetime time.Duration
	// NotAfter, when set, is the absolute end of the frame's authority (for
	// example its credential's expiry). The frame's deadline is the earlier
	// of NotAfter and the lifetime bound, so it is never admitted or written
	// at or after NotAfter. Stage refuses a frame whose NotAfter is not after
	// the clock (equality is expired). Zero sets no absolute bound.
	NotAfter time.Time
}

// FrameInfo is the immutable binding of a staged frame.
type FrameInfo struct {
	Route      string    `json:"route"`
	Connection string    `json:"connection"`
	Stream     string    `json:"stream"`
	Sequence   uint64    `json:"sequence"`
	Keys       []Key     `json:"keys"`
	Length     int       `json:"length"`
	Digest     string    `json:"digest"`
	Deadline   time.Time `json:"deadline"`
	// Control marks a frame reserved in the control lane (StageControl).
	Control bool `json:"control,omitempty"`
}

const (
	frameStaged int32 = iota
	frameAdmitting
	frameAdmitted
	frameWriting
	frameDone
)

// Staged is a frame whose bytes are frozen and whose capacity is reserved.
// It has no write capability until Admit succeeds.
type Staged struct {
	fence *Fence
	info  FrameInfo
	bytes []byte
	state atomic.Int32
	freed atomic.Bool
	// budget bounds the admission (lock wait plus final admission) of a
	// control-lane frame (info.Control); ordinary frames use AdmissionBudget.
	budget time.Duration
}

// Admitted is the only capability that can write a frame's bytes.
type Admitted struct {
	staged *Staged
}

func streamKey(connection, stream string) string { return connection + "\x00" + stream }

// Stage reserves capacity without holding the fence and freezes the frame's
// bytes. A full lane refuses immediately with ErrCapacity. A frame whose
// authority has already ended (a NotAfter that is not after the clock, or a
// negative Lifetime) is refused with ErrExpired before any size or capacity
// check, and its deadline never passes NotAfter.
func (f *Fence) Stage(ctx context.Context, frame Frame) (*Staged, error) {
	if f == nil || ctx == nil || len(frame.Bytes) == 0 || frame.Connection == "" || frame.Stream == "" || frame.Route == "" {
		return nil, ErrInvalid
	}
	size := int64(len(frame.Bytes))
	lifetime := f.cfg.FrameLifetime
	if frame.Lifetime > 0 && frame.Lifetime < lifetime {
		lifetime = frame.Lifetime
	}
	info := FrameInfo{Route: frame.Route, Connection: frame.Connection, Stream: frame.Stream, Sequence: frame.Sequence, Keys: append([]Key(nil), frame.Keys...), Length: len(frame.Bytes)}
	now := f.cfg.Clock()
	if frame.Lifetime < 0 || !frame.NotAfter.IsZero() && !now.Before(frame.NotAfter) {
		f.refuseStage(info, ErrExpired)
		return nil, ErrExpired
	}
	if size > f.cfg.MaxFrameBytes {
		f.refuseStage(info, ErrTooLarge)
		return nil, ErrTooLarge
	}
	key := streamKey(frame.Connection, frame.Stream)
	f.capacity.Lock()
	full := f.slots >= f.cfg.MaxSlots || f.payload+size > f.cfg.MaxPayloadBytes ||
		f.perConn[frame.Connection] >= f.cfg.MaxPerConnection || f.streams[key]
	if !full {
		f.slots++
		f.payload += size
		f.perConn[frame.Connection]++
		f.streams[key] = true
	}
	f.capacity.Unlock()
	if full {
		f.refuseStage(info, ErrCapacity)
		return nil, ErrCapacity
	}
	sum := sha256.Sum256(frame.Bytes)
	info.Digest = hex.EncodeToString(sum[:])
	info.Deadline = now.Add(lifetime)
	if !frame.NotAfter.IsZero() && frame.NotAfter.Before(info.Deadline) {
		info.Deadline = frame.NotAfter
	}
	staged := &Staged{fence: f, info: info, bytes: append([]byte(nil), frame.Bytes...)}
	f.bump(func(s *Stats) { s.Staged++ })
	f.trace(Event{Kind: EventStage, Route: info.Route, Connection: info.Connection, Stream: info.Stream, Sequence: info.Sequence, Length: info.Length, Digest: info.Digest, Keys: info.Keys})
	if hook := f.cfg.Hooks.Staged; hook != nil {
		hook(ctx, staged.Info())
	}
	return staged, nil
}

func (f *Fence) refuseStage(info FrameInfo, err error) {
	f.bump(func(s *Stats) { s.Refused++ })
	f.trace(Event{Kind: EventStageRefused, Route: info.Route, Connection: info.Connection, Stream: info.Stream, Sequence: info.Sequence, Length: info.Length, Keys: info.Keys, Error: Reason(err)})
}

// ---- Control lane ----

// ControlSlots caps the frames reserved in the control lane at once
// (StageControl). The control lane is outside every ordinary lane cap.
const ControlSlots = 64

// LaneControl is the Detail of the stage, stage_refused, admit and
// admit_refused events of a control-lane frame (StageControl).
const LaneControl = "control"

// StageControl reserves one control response in the fence's control lane and
// freezes its bytes. A control response is a typed answer that carries no
// protected data and depends on no stop key, for example the minimal effect
// status that answers the request which stopped its own credential (Storage
// K2 bounds control responses independently of blocked data queues). A frame
// with keys is invalid.
//
// The control lane is reserved outside the ordinary lane's slot, byte,
// per-connection and per-stream caps, so a full or blocked data lane never
// refuses a control response. It holds at most ControlSlots frames of at most
// MaxFrameBytes each. While it is full, StageControl waits for a slot within
// budget and refuses with ErrCapacity when none frees, or with ErrCancelled
// or ErrDeadline when ctx ends first. A frame whose authority already ended
// is refused with ErrExpired, and a frame over MaxFrameBytes with
// ErrTooLarge, before any wait.
//
// budget also replaces AdmissionBudget for the frame's admission (Admit):
// lock wait plus final admission takes at most budget, never less than
// AdmissionBudget, and is still capped by the caller's deadline. An exclusive
// holder of the fence (a keyed stop's commit, a floor confirmation) therefore
// delays a control response within budget instead of refusing it at the
// ordinary budget. Admission still refuses the frame while the term is not
// open (ErrNotServing) or admission is latched (ErrLatched), and after the
// frame's lifetime (ErrExpired). WriteContext, Discard and the frame
// lifetime apply as they do to every frame.
func (f *Fence) StageControl(ctx context.Context, frame Frame, budget time.Duration) (*Staged, error) {
	if f == nil || ctx == nil || len(frame.Bytes) == 0 || frame.Connection == "" || frame.Stream == "" || frame.Route == "" || len(frame.Keys) != 0 || budget <= 0 {
		return nil, ErrInvalid
	}
	budget = max(budget, f.cfg.AdmissionBudget)
	size := int64(len(frame.Bytes))
	lifetime := f.cfg.FrameLifetime
	if frame.Lifetime > 0 && frame.Lifetime < lifetime {
		lifetime = frame.Lifetime
	}
	info := FrameInfo{Route: frame.Route, Connection: frame.Connection, Stream: frame.Stream, Sequence: frame.Sequence, Length: len(frame.Bytes), Control: true}
	if frame.Lifetime < 0 || !frame.NotAfter.IsZero() && !f.cfg.Clock().Before(frame.NotAfter) {
		f.refuseControlStage(info, 0, ErrExpired)
		return nil, ErrExpired
	}
	if size > f.cfg.MaxFrameBytes {
		f.refuseControlStage(info, 0, ErrTooLarge)
		return nil, ErrTooLarge
	}
	wait, err := f.reserveControl(ctx, boundedDeadline(ctx, budget))
	if err != nil {
		f.refuseControlStage(info, wait, err)
		return nil, err
	}
	sum := sha256.Sum256(frame.Bytes)
	info.Digest = hex.EncodeToString(sum[:])
	info.Deadline = f.cfg.Clock().Add(lifetime)
	if !frame.NotAfter.IsZero() && frame.NotAfter.Before(info.Deadline) {
		info.Deadline = frame.NotAfter
	}
	staged := &Staged{fence: f, info: info, bytes: append([]byte(nil), frame.Bytes...), budget: budget}
	f.bump(func(s *Stats) { s.Staged++ })
	f.trace(Event{Kind: EventStage, Route: info.Route, Connection: info.Connection, Stream: info.Stream, Sequence: info.Sequence, Length: info.Length, Digest: info.Digest, WaitNanos: wait.Nanoseconds(), Detail: LaneControl})
	if hook := f.cfg.Hooks.Staged; hook != nil {
		hook(ctx, staged.Info())
	}
	return staged, nil
}

// reserveControl takes one control-lane slot before deadline. It returns
// the measured wait, and ErrCapacity when no slot freed in time or
// ErrCancelled or ErrDeadline when ctx ended first.
func (f *Fence) reserveControl(ctx context.Context, deadline time.Time) (time.Duration, error) {
	select {
	case f.control <- struct{}{}:
		return 0, nil
	default:
	}
	start := time.Now()
	if ctx.Err() != nil {
		return 0, endedError(ctx)
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case f.control <- struct{}{}:
		return time.Since(start), nil
	case <-ctx.Done():
		return time.Since(start), endedError(ctx)
	case <-timer.C:
		return time.Since(start), ErrCapacity
	}
}

func (f *Fence) refuseControlStage(info FrameInfo, wait time.Duration, err error) {
	f.bump(func(s *Stats) { s.Refused++ })
	f.trace(Event{Kind: EventStageRefused, Route: info.Route, Connection: info.Connection, Stream: info.Stream, Sequence: info.Sequence, Length: info.Length, WaitNanos: wait.Nanoseconds(), Error: Reason(err), Detail: LaneControl})
}

// lane is the Detail of the frame's lane events: LaneControl for a
// control-lane frame, empty for an ordinary one.
func (s *Staged) lane() string {
	if s.info.Control {
		return LaneControl
	}
	return ""
}

// Info returns a copy of the frame binding.
func (s *Staged) Info() FrameInfo {
	info := s.info
	info.Keys = append([]Key(nil), s.info.Keys...)
	return info
}

func (s *Staged) free() {
	if !s.freed.CompareAndSwap(false, true) {
		return
	}
	f := s.fence
	if s.info.Control {
		<-f.control
		return
	}
	f.capacity.Lock()
	f.slots--
	f.payload -= int64(len(s.bytes))
	if f.perConn[s.info.Connection]--; f.perConn[s.info.Connection] <= 0 {
		delete(f.perConn, s.info.Connection)
	}
	delete(f.streams, streamKey(s.info.Connection, s.info.Stream))
	f.capacity.Unlock()
}

// Discard releases the frame's capacity without writing any byte. It ends a
// staged frame, a frame whose admission is still pending (that Admit then
// refuses with ErrInvalid) or an admitted frame whose write has not begun.
// A frame whose write has begun keeps its reservation until the write
// returns, so its stream never has two outstanding frames.
func (s *Staged) Discard() {
	if s == nil {
		return
	}
	for {
		state := s.state.Load()
		if state == frameWriting || state == frameDone {
			return
		}
		if s.state.CompareAndSwap(state, frameDone) {
			break
		}
	}
	s.free()
	s.fence.trace(Event{Kind: EventDiscard, Route: s.info.Route, Connection: s.info.Connection, Stream: s.info.Stream, Sequence: s.info.Sequence, Digest: s.info.Digest})
}

// Admit takes the shared side within AdmissionBudget (a control-lane frame:
// within its StageControl budget), compares the term, latch, keyed stop set
// and frame lifetime, and returns the write capability. Lock wait plus final
// admission stays within the admission budget and the caller's deadline. A
// refusal releases the reserved capacity; no byte of the frame can be
// written afterwards. A caller whose context is cancelled before the wait,
// during it or before the final admission is refused with ErrCancelled
// (reason "cancelled"); a passed deadline or budget is ErrDeadline.
func (s *Staged) Admit(ctx context.Context) (*Admitted, error) {
	if s == nil || ctx == nil || !s.state.CompareAndSwap(frameStaged, frameAdmitting) {
		return nil, ErrInvalid
	}
	f := s.fence
	budget := f.cfg.AdmissionBudget
	if s.info.Control {
		budget = s.budget
	}
	deadline := boundedDeadline(ctx, budget)
	if ctx.Err() != nil {
		return nil, s.refuseAdmission(0, 0, endedError(ctx))
	}
	wait, err := f.gate.rlock(ctx, deadline)
	if err != nil {
		return nil, s.refuseAdmission(0, wait, err)
	}
	f.state.RLock()
	term := f.term
	switch {
	case f.phase != PhaseOpen:
		err = ErrNotServing
	case f.latched:
		err = ErrLatched
	default:
		err = f.checkKeysLocked(s.info.Keys)
	}
	f.state.RUnlock()
	if err == nil && !f.cfg.Clock().Before(s.info.Deadline) {
		err = ErrExpired
	}
	switch {
	case err != nil:
	case ctx.Err() != nil:
		err = endedError(ctx)
	case time.Now().After(deadline):
		err = ErrDeadline
	}
	// The frame becomes writable here, under the shared side, unless it was
	// discarded while its admission was pending.
	if err == nil && !s.state.CompareAndSwap(frameAdmitting, frameAdmitted) {
		err = ErrInvalid
	}
	// The outcome is reported before the shared side is released, so a
	// Recorder orders it against every deny by the fence's own order.
	if err != nil {
		err = s.refuseAdmission(term, wait, err)
		f.gate.runlock()
		return nil, err
	}
	f.trace(Event{Kind: EventAdmit, Term: term, Route: s.info.Route, Connection: s.info.Connection, Stream: s.info.Stream, Sequence: s.info.Sequence, Length: s.info.Length, Digest: s.info.Digest, Keys: s.info.Keys, WaitNanos: wait.Nanoseconds(), Detail: s.lane()})
	f.gate.runlock()
	f.bump(func(st *Stats) {
		st.Admitted++
		if wait > st.MaxAdmissionWait {
			st.MaxAdmissionWait = wait
		}
	})
	if hook := f.cfg.Hooks.Admitted; hook != nil {
		hook(ctx, s.Info())
	}
	return &Admitted{staged: s}, nil
}

// refuseAdmission ends a frame whose admission failed, releases its capacity
// and reports the refusal. It returns err.
func (s *Staged) refuseAdmission(term uint64, wait time.Duration, err error) error {
	s.state.Store(frameDone)
	s.free()
	f := s.fence
	f.bump(func(st *Stats) { st.Refused++ })
	f.trace(Event{Kind: EventAdmitRefused, Term: term, Route: s.info.Route, Connection: s.info.Connection, Stream: s.info.Stream, Sequence: s.info.Sequence, Length: s.info.Length, Digest: s.info.Digest, Keys: s.info.Keys, WaitNanos: wait.Nanoseconds(), Error: Reason(err), Detail: s.lane()})
	return err
}

// Info returns the binding of the admitted frame.
func (a *Admitted) Info() FrameInfo { return a.staged.Info() }

// Bytes returns a copy of the admitted wire bytes.
func (a *Admitted) Bytes() []byte { return append([]byte(nil), a.staged.bytes...) }

// Write is WriteContext without a caller lifetime:
// WriteContext(context.Background(), write).
func (a *Admitted) Write(write func([]byte) error) error {
	return a.WriteContext(context.Background(), write)
}

// WriteContext rechecks the frame lifetime and the term's egress (a closed
// term writes nothing) and hands the exact bytes to write. It runs outside
// the fence and performs no database or floor work. The capacity is released
// when write returns. A frame is written at most once: a second call, or a
// call after Discard, returns ErrInvalid.
//
// ctx is the lifetime of the write's caller, for example the HTTP request
// whose peer receives the frame. If ctx has ended with context.Canceled
// before the write starts, the peer is gone: WriteContext writes nothing,
// releases the frame's capacity, reports write_refused with reason
// "cancelled" and returns ErrCancelled. Any other ended context (a passed
// deadline) does not refuse the write; the frame's own lifetime bounds it.
//
// A failed write is classified in its write_end event (Event.Error carries
// the reason, Event.Detail the transport's error text) and in the returned
// error, which wraps the transport's error:
//   - a peer that is gone (syscall.EPIPE, syscall.ECONNRESET, net.ErrClosed,
//     io.ErrClosedPipe, or ctx ended with context.Canceled) is ErrCancelled,
//     reason "cancelled";
//   - a write deadline or timeout (os.ErrDeadlineExceeded or a net.Error
//     whose Timeout is true) is ErrExpired, reason "expired";
//   - any other failure keeps the transport's error unchanged, reason
//     "write_failed".
//
// The timeout check comes first: an HTTP server cancels the request context
// of a connection whose write failed, so a timed-out write must not be
// reported as a gone peer.
func (a *Admitted) WriteContext(ctx context.Context, write func([]byte) error) error {
	if a == nil || ctx == nil || write == nil {
		return ErrInvalid
	}
	s := a.staged
	if !s.state.CompareAndSwap(frameAdmitted, frameWriting) {
		return ErrInvalid
	}
	f := s.fence
	defer func() {
		s.state.Store(frameDone)
		s.free()
	}()
	f.state.RLock()
	closed := f.phase == PhaseClosed
	f.state.RUnlock()
	var refused error
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		refused = ErrCancelled
	case closed:
		refused = ErrNotServing
	case !f.cfg.Clock().Before(s.info.Deadline):
		refused = ErrExpired
	}
	if refused != nil {
		f.bump(func(st *Stats) { st.Refused++ })
		f.trace(Event{Kind: EventWriteRefused, Route: s.info.Route, Connection: s.info.Connection, Stream: s.info.Stream, Sequence: s.info.Sequence, Digest: s.info.Digest, Error: Reason(refused)})
		return refused
	}
	f.trace(Event{Kind: EventWriteBegin, Route: s.info.Route, Connection: s.info.Connection, Stream: s.info.Stream, Sequence: s.info.Sequence, Length: s.info.Length, Digest: s.info.Digest})
	err := write(s.bytes)
	event := Event{Kind: EventWriteEnd, Route: s.info.Route, Connection: s.info.Connection, Stream: s.info.Stream, Sequence: s.info.Sequence, Length: s.info.Length, Digest: s.info.Digest}
	if err != nil {
		event.Detail = err.Error()
		err, event.Error = classifyWrite(ctx, err)
	} else {
		f.bump(func(st *Stats) { st.Written++ })
	}
	f.trace(event)
	return err
}

// classifyWrite maps a failed frame write to the error WriteContext returns
// and the reason its write_end event reports (see WriteContext).
func classifyWrite(ctx context.Context, err error) (error, string) {
	var timeout net.Error
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout():
		return fmt.Errorf("%w: %w", ErrExpired, err), Reason(ErrExpired)
	case errors.Is(err, syscall.EPIPE), errors.Is(err, syscall.ECONNRESET), errors.Is(err, net.ErrClosed),
		errors.Is(err, io.ErrClosedPipe), errors.Is(ctx.Err(), context.Canceled):
		return fmt.Errorf("%w: %w", ErrCancelled, err), Reason(ErrCancelled)
	default:
		return err, ReasonWriteFailed
	}
}

// Discard releases an admitted frame that will not be written.
func (a *Admitted) Discard() {
	if a == nil {
		return
	}
	s := a.staged
	if !s.state.CompareAndSwap(frameAdmitted, frameDone) {
		return
	}
	s.free()
	s.fence.trace(Event{Kind: EventDiscard, Route: s.info.Route, Connection: s.info.Connection, Stream: s.info.Stream, Sequence: s.info.Sequence, Digest: s.info.Digest})
}

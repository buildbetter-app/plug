package owner

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/authn"
)

// Stop result statuses. StatusStopped is the full acknowledgement: the local
// deny is durable and the matching signed floor entry is durably confirmed.
// StatusFloorPending means the local deny is durable and effective on every
// route, but the external floor has not confirmed it yet.
const (
	StatusStopped      = "stopped"
	StatusFloorPending = "stop_effective_floor_pending"
)

// Stop classes.
const (
	ClassSelf   = "self"
	ClassIssuer = "issuer"
)

// LifetimeCredential names the lifetime of a bearer credential. It is the
// only stop lifetime V1 admits.
const LifetimeCredential = "credential"

const (
	// credentialKeyPrefix and credentialKeyHex give the typed V1 stop key
	// shape: publication.CredentialKey's "credential:" plus 64 lowercase hex.
	credentialKeyPrefix = "credential:"
	credentialKeyHex    = 64
	// maxStopRequestID bounds a stop's request identity (an idempotency key
	// or an issuer notice ID).
	maxStopRequestID = 256
	// maxIssuerID bounds a notice issuer identifier.
	maxIssuerID = 128
	// statusReadBudget bounds the detached journal read of a status request.
	statusReadBudget = 5 * time.Second
)

// Trace kinds reported by the stop path.
const (
	// EventFloorPending reports a stop answered floor-pending: its wait for
	// the floor confirmation ended first. Error names why.
	EventFloorPending = "floor_pending"
	// EventFloorContinuityFault reports a floor continuity fault; I
	// admission is latched.
	EventFloorContinuityFault = "floor_continuity_fault"
	// EventIssuerStopRefused reports a verified issuer notice refused without
	// any journal write or floor call. Method is the notice issuer and Error
	// is "installation" (signed for another installation) or "namespace" (a
	// key outside the issuer's credential namespace).
	EventIssuerStopRefused = "issuer_stop_refused"
)

var (
	// ErrFloorContinuity is a floor continuity fault: the registry refused or
	// mis-signed an append of an exact local outbox entry, or returned a
	// receipt that does not match it. I admission is latched closed.
	ErrFloorContinuity = fmt.Errorf("%w: floor continuity fault", ErrContinuity)
	// ErrStopConflict refuses a request identity reused with a different
	// payload, or a stop of an already stopped key by a conflicting request.
	ErrStopConflict = errors.New("owner: stop request conflicts with the recorded stop")
	// ErrStatusDenied refuses a status read without the original status
	// secret.
	ErrStatusDenied = errors.New("owner: stop status is not available to this caller")
	// ErrInvalidStop refuses, before any journal write, a stop whose request
	// identity, key or lifetime breaks the external registry's field rules or
	// the V1 typed credential key and lifetime: the registry would refuse its
	// floor entry and the outbox could never drain.
	ErrInvalidStop = errors.New("owner: invalid stop request")
	// ErrIssuerNamespace refuses an issuer stop of a key outside the
	// issuer's configured credential issuer namespace, including a key whose
	// credential issuer this owner has not observed at authentication
	// admission.
	ErrIssuerNamespace = errors.New("owner: the key is outside the issuer's credential namespace")
)

// StopRequest is one validated stop intent. Only trusted code builds it: the
// identity.stop handler from the authenticated caller and its own presented
// credential, and the trusted issuer route from a verified signed notice.
type StopRequest struct {
	// RequestID is the initiating route's idempotency key, scoped by class
	// and initiator.
	RequestID string
	Class     string
	Key       publication.Key
	Lifetime  string
	// Initiator is the verified caller for ClassSelf.
	Initiator model.PrincipalRef
	// Issuer is the verified issuer for ClassIssuer.
	Issuer string
	// StatusVerifier is the SHA-256 hex of the caller's status secret, so a
	// stopped caller can read only this operation's status after response
	// loss. Empty when no secret was supplied.
	StatusVerifier string
}

// StopStatus is the result of a stop or a status read.
type StopStatus struct {
	Status    string `json:"status"`
	StopID    string `json:"stopId"`
	Term      uint64 `json:"term"`
	Sequence  uint64 `json:"sequence"`
	Chain     string `json:"chain"`
	Confirmed bool   `json:"confirmed"`
	Replayed  bool   `json:"replayed"`
}

func (r StopRequest) validate() error {
	if len(r.RequestID) > maxStopRequestID || !authorityfloor.ValidField(r.RequestID) {
		return fmt.Errorf("%w: a bounded request identity is required", ErrInvalidStop)
	}
	if err := validStopTarget(r.Key, r.Lifetime); err != nil {
		return err
	}
	switch r.Class {
	case ClassSelf:
		if r.Initiator.Kind == "" || r.Initiator.ID == "" {
			return fmt.Errorf("%w: a self stop needs its verified caller", ErrInvalidStop)
		}
	case ClassIssuer:
		if !validIssuerID(r.Issuer) {
			return fmt.Errorf("%w: an issuer stop needs its verified issuer", ErrInvalidStop)
		}
	default:
		return fmt.Errorf("%w: unknown stop class", ErrInvalidStop)
	}
	return nil
}

// validStopTarget admits only what the external registry accepts and V1
// defines: a key and lifetime that pass the registry's field rule
// (authorityfloor.ValidField), the credential lifetime, and the typed
// credential key shape.
func validStopTarget(key publication.Key, lifetime string) error {
	if !authorityfloor.ValidField(string(key)) || !authorityfloor.ValidField(lifetime) {
		return fmt.Errorf("%w: the key and lifetime must satisfy the floor registry's field rules", ErrInvalidStop)
	}
	if lifetime != LifetimeCredential {
		return fmt.Errorf("%w: V1 stops have the %s lifetime only", ErrInvalidStop, LifetimeCredential)
	}
	if !validCredentialKey(key) {
		return fmt.Errorf("%w: the key is not a typed credential stop key", ErrInvalidStop)
	}
	return nil
}

// validCredentialKey reports whether key has the shape of
// publication.CredentialKey: "credential:" plus 64 lowercase hex digits.
func validCredentialKey(key publication.Key) bool {
	digits, ok := strings.CutPrefix(string(key), credentialKeyPrefix)
	if !ok || len(digits) != credentialKeyHex {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if c := digits[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// scope is the request identity namespace: class plus initiator or issuer.
func (r StopRequest) scope() string {
	if r.Class == ClassIssuer {
		return "issuer:" + r.Issuer + ":" + r.RequestID
	}
	principal, _ := json.Marshal(r.Initiator)
	return "self:" + string(principal) + ":" + r.RequestID
}

func (r StopRequest) digest() string {
	h := sha256.New()
	for _, part := range []string{"plug.v1.owner.stop-request", r.Class, string(r.Key), r.Lifetime, r.scope(), r.StatusVerifier} {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// stopID is stable per installation and key/lifetime.
func stopID(installation string, key publication.Key, lifetime string) string {
	h := sha256.Sum256([]byte("plug.v1.owner.stop-id\x00" + installation + "\x00" + string(key) + "\x00" + lifetime))
	return "stop:" + hex.EncodeToString(h[:])[:32]
}

// StatusVerifier returns the stored verifier of a caller's status secret.
func StatusVerifier(secret string) string {
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("plug.v1.owner.status-secret\x00" + secret))
	return hex.EncodeToString(sum[:])
}

func statusOf(stop stopEntry, replayed bool) StopStatus {
	status := StopStatus{Status: StatusFloorPending, StopID: stop.StopID, Term: stop.Term, Sequence: stop.Sequence, Replayed: replayed}
	if stop.Confirmation != nil {
		status.Status, status.Confirmed, status.Chain = StatusStopped, true, stop.Confirmation.Entry.Chain
	}
	return status
}

// Stop commits the keyed deny and its outbox record under the publication
// fence, ends the key's credential watch session (closing every watch the
// credential opened), signals the single floor sender and answers from the
// durable entry.
// The floor append and its confirmation run in the sender on the owner
// lifetime context, never on ctx, so a caller that disconnects or runs out
// of time cannot cancel them. The answer is the full acknowledgement when the
// matching confirmation becomes durable within min(FloorTimeout, ctx's
// remaining time), and otherwise the durable floor-pending status of the
// committed entry. After the deny commits nothing is read on ctx: a
// committed stop never answers busy.
//
// A replay of the same request returns the recorded stop; once it is
// confirmed a replay performs no write and no floor call. A request against
// an already stopped key returns that stop's status without a new stop. An
// issuer stop is authorized against the issuer's credential namespace before
// any journal write and rechecked by the committing writer
// (ErrIssuerNamespace).
func (o *Owner) Stop(ctx context.Context, request StopRequest) (StopStatus, error) {
	if err := request.validate(); err != nil {
		return StopStatus{}, err
	}
	o.mu.Lock()
	term, phase := o.term, o.phase
	o.mu.Unlock()
	if phase != "open" {
		return StopStatus{}, ErrNotStarted
	}
	scope, digest := request.scope(), request.digest()
	// Read first: a replay of a committed stop opens no write transaction.
	state, err := o.journal.load(ctx)
	if err != nil {
		return StopStatus{}, err
	}
	stop, replayed, err := o.recorded(state, request, scope, digest)
	if err != nil {
		return StopStatus{}, err
	}
	if !replayed {
		stop, replayed, err = o.commitStop(ctx, term, request, scope, digest)
		if err != nil {
			return StopStatus{}, err
		}
	}
	// The key's deny is installed: end its credential's watch session now, so
	// every watch the credential opened closes with the reason stopped,
	// attached or not and halted or not, instead of at the session's idle or
	// expiry deadline.
	o.endCredentialSession(publication.Key(stop.Key), &publication.StoppedError{Record: stop.record()})
	return o.answer(ctx, stop, replayed)
}

// recorded returns the recorded stop that answers request, if any: the
// replay of this request identity (refused if its payload differs), or,
// after the request's stop authority is checked, the existing stop of its
// key. A replay of an issuer's own recorded notice answers without the
// namespace check: the stop was authorized when it committed, and only the
// same verified issuer can present that request identity.
func (o *Owner) recorded(state journalState, request StopRequest, scope, digest string) (stopEntry, bool, error) {
	if stop, ok := state.stopByRequest(scope); ok {
		if stop.RequestDigest != digest {
			return stopEntry{}, false, ErrStopConflict
		}
		return stop, true, nil
	}
	if err := o.authorize(request); err != nil {
		return stopEntry{}, false, err
	}
	if stop, ok := state.stopByKey(string(request.Key)); ok {
		if stop.Lifetime != request.Lifetime {
			return stopEntry{}, false, ErrStopConflict
		}
		return stop, true, nil
	}
	return stopEntry{}, false, nil
}

// authorize checks the request's keyed stop authority. A self stop names
// the caller's own presented credential. An issuer stop must name a key
// whose credential issuer, observed at authentication admission, is in the
// configured issuer's namespace.
func (o *Owner) authorize(request StopRequest) error {
	if request.Class != ClassIssuer {
		return nil
	}
	if !o.issuerOwns(request.Issuer, request.Key) {
		return ErrIssuerNamespace
	}
	return nil
}

func (o *Owner) commitStop(ctx context.Context, term authorityfloor.TermReceipt, request StopRequest, scope, digest string) (stopEntry, bool, error) {
	var committed stopEntry
	var replayed bool
	principal := ownerPrincipal
	if request.Class == ClassSelf {
		principal = request.Initiator
	}
	// One stop-path journal publication at a time: concurrent stops queue
	// here within their own budget rather than racing the journal's
	// optimistic checkpoint CAS. The floor sender's confirmation takes the
	// slot only around its write transaction (confirm), so a stop never
	// waits here for a confirmation's reads.
	if err := o.journalSlot.acquire(ctx); err != nil {
		return stopEntry{}, false, err
	}
	defer o.journalSlot.release()
	_, _, err := o.journal.mutate(ctx, publication.CommitIntent{Method: "identity.stop", Request: scope}, principal, func(state *journalState, gate *publication.CommitGate) (bool, error) {
		// The committing writer rechecks the replay, the stop authority and
		// the key against the snapshot it publishes over.
		stop, found, err := o.recorded(*state, request, scope, digest)
		if err != nil {
			return false, err
		}
		if found {
			committed, replayed = stop, true
			return false, nil
		}
		entry := state.termEntry(term.Term)
		if entry == nil || entry.Close != nil {
			return false, ErrNotStarted
		}
		entry.Sequence++
		stop = stopEntry{
			StopID: stopID(o.cfg.Binding.Installation, request.Key, request.Lifetime), Key: string(request.Key), Lifetime: request.Lifetime,
			Term: term.Term, Sequence: entry.Sequence, Class: request.Class, RequestID: scope, RequestDigest: digest,
			StatusVerifier: request.StatusVerifier, Issuer: request.Issuer, CommittedAt: o.cfg.Clock().UTC(),
			Previous: state.chain(o.cfg.Binding.Installation, state.Lineage),
		}
		if request.Class == ClassSelf {
			initiator := request.Initiator
			stop.Initiator = &initiator
		}
		stop.Receipt = receiptDigest(o.cfg.Binding.Installation, stop)
		stop.Chain = authorityfloor.ChainDigest(o.cfg.Binding.Installation, stop.floorEntry())
		// Never commit an outbox entry the registry must refuse: it would
		// latch admission on every append and block every later entry.
		if err := authorityfloor.ValidateEntry(stop.floorEntry()); err != nil {
			return false, fmt.Errorf("%w: %w", ErrInvalidStop, err)
		}
		if err := gate.Deny(stop.record()); err != nil {
			return false, err
		}
		state.Stops = append(state.Stops, stop)
		committed = stop
		return true, nil
	})
	if err != nil {
		return stopEntry{}, false, err
	}
	return committed, replayed, nil
}

// answer builds the response of a durable stop: the full acknowledgement
// once its confirmation is durable, otherwise the floor-pending status of
// the committed entry. It fails only with ErrFloorContinuity, when the
// sender's pass for this stop latched I admission.
func (o *Owner) answer(ctx context.Context, stop stopEntry, replayed bool) (StopStatus, error) {
	status := statusOf(stop, replayed)
	if stop.Confirmation != nil {
		return status, nil
	}
	confirmed, why, err := o.awaitConfirmation(ctx, stop)
	if err != nil {
		// The local deny is durable and installed, but I admission is
		// latched: no clean acknowledgement can be given.
		return StopStatus{}, err
	}
	if !confirmed {
		o.trace(publication.Event{Kind: EventFloorPending, Term: stop.Term, Sequence: stop.Sequence, Stream: stop.StopID, Error: why})
		return status, nil
	}
	// The sender confirms an entry only with a verified receipt whose entry
	// equals the local outbox entry, so the confirmed chain is stop.Chain.
	status.Status, status.Confirmed, status.Chain = StatusStopped, true, stop.Chain
	return status, nil
}

// ---- single floor sender ----

// Bounded backoff of the floor sender after an outage: the next pass starts
// no earlier than the backoff after a failed one. It doubles from
// floorBackoffMin up to its bound (floorBackoffBound: floorBackoffMax, and
// at most a quarter of FloorTimeout), and a pass that succeeds resets it.
// While an outage may have left entries unconfirmed, the sender also
// resumes on its own, without a signal, one full bound after the failed
// pass (Authority §5.4: bounded backoff on outages, resuming from the
// durable confirmed high-water).
const (
	floorBackoffMin = 25 * time.Millisecond
	floorBackoffMax = 400 * time.Millisecond
)

// floorBackoffBound is the bound of the sender's backoff and the delay of an
// unsignalled resume.
func (o *Owner) floorBackoffBound() time.Duration {
	return min(floorBackoffMax, max(o.cfg.FloorTimeout/4, floorBackoffMin))
}

// senderStep bounds one store step of the floor sender, the journal load of
// a pass or one confirmation, by the journal publication budget on the
// owner lifetime. A store read that never answers (for example on a
// black-holed connection) then ends the pass as an outage at that bound
// instead of holding the sender, and with it Recover and Close, until the
// connection gives up.
func (o *Owner) senderStep(life context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(life, o.journal.publicationBudget())
}

// floorSender is the owner's single floor sender (Authority §5.4, Storage
// M3's separately scheduled owner reconciler). Request paths only signal it
// and wait, within their own budget, for their entry's confirmation. At most
// one goroutine runs passes, on the owner-lifetime context and under o.send;
// every signal made while a pass runs is served by one later pass. A pass
// that ends in an outage keeps a later pass scheduled with bounded backoff
// even when no signal is pending, until a pass succeeds, a continuity fault
// stops the sender for the operator, or the owner lifetime ends. The zero
// value is ready.
type floorSender struct {
	mu sync.Mutex
	// running is set while a sender goroutine runs passes.
	running bool
	// requested counts signals. completed is the value of requested at the
	// start of the last finished pass, and result is that pass's outcome:
	// a waiter whose signal is at or below completed has had a pass.
	requested, completed uint64
	result               error
	// confirmed holds the stop ID of every durably confirmed stop a pass has
	// read or confirmed. Confirmation is monotone, so it only grows.
	confirmed map[string]bool
	// changed is closed (and replaced) whenever the sender learns of a new
	// confirmation, a pass finishes or the sender stops.
	changed chan struct{}
	// notBefore and backoff bound the pass rate after an outage.
	notBefore time.Time
	backoff   time.Duration
	// resume is set while the last pass ended in an outage, so entries may
	// still be unconfirmed: the sender runs its next pass at resumeAt even
	// without a signal.
	resume   bool
	resumeAt time.Time
	// wake is closed (and cleared) by the next signal: a sender waiting for
	// its unsignalled resume then runs the signalled pass after the current
	// backoff instead.
	wake chan struct{}
}

// changedLocked returns the channel closed at the next change.
func (s *floorSender) changedLocked() <-chan struct{} {
	if s.changed == nil {
		s.changed = make(chan struct{})
	}
	return s.changed
}

func (s *floorSender) broadcastLocked() {
	if s.changed != nil {
		close(s.changed)
		s.changed = nil
	}
}

// observe records the durably confirmed stops among stops.
func (s *floorSender) observe(stops ...stopEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	added := false
	for _, stop := range stops {
		if stop.Confirmation == nil {
			continue
		}
		if s.confirmed == nil {
			s.confirmed = map[string]bool{}
		}
		if !s.confirmed[stop.StopID] {
			s.confirmed[stop.StopID] = true
			added = true
		}
	}
	if added {
		s.broadcastLocked()
	}
}

// signalFloor asks the sender for a pass over every pending stop and returns
// the signal's generation. It starts the sender goroutine unless one runs
// or the owner lifetime has ended, and wakes a sender that waits for its
// unsignalled resume.
func (o *Owner) signalFloor() uint64 {
	life := o.life.context()
	s := &o.sender
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requested++
	if s.wake != nil {
		close(s.wake)
		s.wake = nil
	}
	if !s.running && life.Err() == nil {
		s.running = true
		go o.runFloorSender(life)
	}
	return s.requested
}

// runFloorSender runs passes while signals are outstanding or an outage
// left a resume scheduled, and exits when neither holds or the owner
// lifetime ends. A signalled pass starts no earlier than the backoff after
// a failed pass; an unsignalled resume waits one full backoff bound, and a
// signal during that wait wakes it.
func (o *Owner) runFloorSender(life context.Context) {
	s := &o.sender
	for {
		s.mu.Lock()
		signalled := s.completed < s.requested
		if life.Err() != nil || !signalled && !s.resume {
			s.running = false
			s.broadcastLocked()
			s.mu.Unlock()
			return
		}
		at, wake := s.notBefore, (<-chan struct{})(nil)
		if !signalled {
			at = s.resumeAt
			if s.wake == nil {
				s.wake = make(chan struct{})
			}
			wake = s.wake
		}
		s.mu.Unlock()
		if delay := time.Until(at); delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-wake:
			case <-life.Done():
			}
			timer.Stop()
			continue
		}
		s.mu.Lock()
		generation := s.requested
		s.mu.Unlock()
		err := life.Err()
		if err == nil {
			err = o.floorPass(life)
		}
		s.mu.Lock()
		s.finishLocked(generation, err, o.floorBackoffBound(), time.Now())
		s.broadcastLocked()
		s.mu.Unlock()
	}
}

// finishLocked records the outcome of the pass that served every signal up
// to generation and schedules what follows it:
//   - a pass that succeeds confirmed every entry it read, so it resets the
//     backoff and schedules nothing (a later stop signals again);
//   - a continuity fault (ErrContinuity: the registry refused or mis-signed
//     an exact local entry, latching admission, or the local journal
//     disagrees with itself) is not an outage: retrying cannot clear it, so
//     no resume is scheduled and only a later signal, after the operator's
//     recovery, starts a pass. A floor continuity fault also resets the
//     backoff;
//   - any other failure is an outage (an unavailable registry, or a journal
//     load or confirmation that failed or timed out at its senderStep
//     bound): entries may be unconfirmed, so the backoff doubles up to bound
//     and a resume is scheduled one full bound after now.
func (s *floorSender) finishLocked(generation uint64, err error, bound time.Duration, now time.Time) {
	s.completed, s.result = generation, err
	if err == nil || errors.Is(err, ErrFloorContinuity) {
		s.backoff, s.notBefore = 0, time.Time{}
	} else {
		s.backoff = min(max(2*s.backoff, floorBackoffMin), bound)
		s.notBefore = now.Add(s.backoff)
	}
	s.resume = err != nil && !errors.Is(err, ErrContinuity)
	s.resumeAt = time.Time{}
	if s.resume {
		s.resumeAt = now.Add(bound)
	}
}

// awaitSenderStopped waits, within ctx, until no sender goroutine runs.
// Close calls it once the owner lifetime has ended: a sender waiting for a
// pass or for o.send stops at once, a pass in a store read or a floor call
// ends with the lifetime, and a confirmation's write transaction within the
// journal publication budget.
func (o *Owner) awaitSenderStopped(ctx context.Context) {
	s := &o.sender
	for {
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			return
		}
		changed := s.changedLocked()
		s.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return
		}
	}
}

// awaitConfirmation signals the sender and waits for stop's durable
// confirmation for at most FloorTimeout and never past ctx. It reports
// whether the confirmation is durable, and otherwise why the wait ended:
// ctx or the budget ended first, or a pass that started after the signal
// ended without confirming the stop. It fails only with ErrFloorContinuity,
// when that pass latched I admission.
func (o *Owner) awaitConfirmation(ctx context.Context, stop stopEntry) (bool, string, error) {
	generation := o.signalFloor()
	life := o.life.context()
	budget := time.NewTimer(o.cfg.FloorTimeout)
	defer budget.Stop()
	s := &o.sender
	for {
		s.mu.Lock()
		if s.confirmed[stop.StopID] {
			s.mu.Unlock()
			return true, "", nil
		}
		if s.completed >= generation {
			result := s.result
			s.mu.Unlock()
			if errors.Is(result, ErrFloorContinuity) {
				return false, "", result
			}
			if result == nil {
				return false, "floor pass ended without its confirmation", nil
			}
			return false, "floor pass: " + result.Error(), nil
		}
		changed := s.changedLocked()
		s.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return false, "caller deadline", nil
			}
			return false, "caller cancelled", nil
		case <-budget.C:
			return false, "floor wait budget", nil
		case <-life.Done():
			return false, "owner closed", nil
		}
	}
}

// flushFloor signals the sender and waits, within ctx, for a pass that
// started after the signal, returning that pass's result.
func (o *Owner) flushFloor(ctx context.Context) error {
	generation := o.signalFloor()
	life := o.life.context()
	s := &o.sender
	for {
		s.mu.Lock()
		if s.completed >= generation {
			result := s.result
			s.mu.Unlock()
			return result
		}
		changed := s.changedLocked()
		s.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		case <-life.Done():
			return ErrNotStarted
		}
	}
}

// floorPass is one pass of the single floor sender. It appends every
// unconfirmed local stop in journal order, outside store locks and the
// fence, verifies each signed receipt against the exact local outbox entry,
// and persists each confirmation in its own fenced control transaction. It
// stops at the first failure, leaving later entries pending. ctx is the
// owner lifetime, never a caller's context. The journal load and each
// confirmation are bounded on it (senderStep), each floor call by
// FloorTimeout, so a pass that holds o.send always ends.
func (o *Owner) floorPass(ctx context.Context) error {
	if err := o.send.acquire(ctx); err != nil {
		return err
	}
	defer o.send.release()
	loadCtx, cancel := o.senderStep(ctx)
	state, err := o.journal.load(loadCtx)
	cancel()
	if err != nil {
		return err
	}
	o.sender.observe(state.Stops...)
	for _, stop := range state.Stops {
		if stop.Confirmation != nil {
			continue
		}
		request := authorityfloor.AppendRequest{
			OperationID:  appendOperation(o.cfg.Binding.Installation, stop.Term, stop.Sequence),
			Installation: o.cfg.Binding.Installation, Owner: o.cfg.Binding.Owner, Entry: stop.floorEntry(),
		}
		callCtx, cancel := context.WithTimeout(ctx, o.cfg.FloorTimeout)
		receipt, err := o.registry.AppendStop(callCtx, request)
		cancel()
		if err != nil {
			if floorFault(err) {
				return o.continuityFault(ctx, stop, err)
			}
			return err
		}
		if err := o.cfg.Verifier.Append(receipt); err != nil {
			return o.continuityFault(ctx, stop, err)
		}
		if receipt.Entry != stop.floorEntry() || receipt.Installation != o.cfg.Binding.Installation || receipt.Owner != o.cfg.Binding.Owner {
			return o.continuityFault(ctx, stop, errors.New("floor receipt does not match the outbox entry"))
		}
		confirmed, err := o.confirm(ctx, stop, receipt)
		if err != nil {
			return err
		}
		o.sender.observe(confirmed)
	}
	return nil
}

// floorFault reports whether a registry error is a continuity fault rather
// than an outage: any typed refusal (skipped, rollback, conflict, foreign,
// invalid, unauthenticated) or an unverifiable signature. A pure transport
// or availability failure (ErrUnavailable without ErrSignature) is an
// outage and leaves the stop floor-pending.
func floorFault(err error) bool {
	if errors.Is(err, authorityfloor.ErrSignature) {
		return true
	}
	return !errors.Is(err, authorityfloor.ErrUnavailable)
}

// continuityFault latches I admission closed (Storage M3 / Authority §5.4:
// conflicting sequence, content or anti-rollback state closes admission)
// and reports the fault. The local deny stays durable and installed.
func (o *Owner) continuityFault(ctx context.Context, stop stopEntry, cause error) error {
	reason := "floor continuity fault at " + stop.StopID + ": " + cause.Error()
	o.fence.Latch(reason)
	o.trace(publication.Event{Kind: EventFloorContinuityFault, Term: stop.Term, Sequence: stop.Sequence, Stream: stop.StopID, Error: cause.Error()})
	return fmt.Errorf("%w: %s: %w", ErrFloorContinuity, stop.StopID, cause)
}

// confirm persists the verified receipt of stop in its own fenced control
// transaction and returns the confirmed entry. Confirmations are strictly in
// journal order; an already confirmed entry is returned unchanged. life is
// the owner lifetime. The confirmation runs within one senderStep bound:
// its reads before the transaction end with it, and it takes journalSlot
// within it only around its write transaction (journal.mutateHolding), so a
// new stop never queues behind a confirmation whose reads stall. A stop
// that commits between those reads and the transaction makes the
// confirmation's checkpoint CAS conflict, and mutate retries it from a
// fresh read.
func (o *Owner) confirm(life context.Context, stop stopEntry, receipt authorityfloor.AppendReceipt) (stopEntry, error) {
	ctx, cancel := o.senderStep(life)
	defer cancel()
	var confirmed stopEntry
	_, _, err := o.journal.mutateHolding(ctx, o.journalSlot.hold, publication.CommitIntent{Control: true, Method: "owner.confirm", Request: stop.StopID}, ownerPrincipal, func(state *journalState, _ *publication.CommitGate) (bool, error) {
		for i := range state.Stops {
			current := &state.Stops[i]
			if current.StopID != stop.StopID {
				continue
			}
			if current.floorEntry() != stop.floorEntry() {
				return false, fmt.Errorf("%w: outbox entry changed before confirmation", ErrContinuity)
			}
			if current.Confirmation != nil {
				confirmed = *current
				return false, nil
			}
			// Confirm strictly in journal order.
			for _, earlier := range state.Stops[:i] {
				if earlier.Confirmation == nil {
					return false, fmt.Errorf("%w: earlier stop %s is unconfirmed", ErrContinuity, earlier.StopID)
				}
			}
			verified := receipt
			at := o.cfg.Clock().UTC()
			current.Confirmation, current.ConfirmedAt = &verified, &at
			confirmed = *current
			return true, nil
		}
		return false, fmt.Errorf("%w: unknown stop %s", ErrContinuity, stop.StopID)
	})
	if err != nil {
		return stopEntry{}, err
	}
	return confirmed, nil
}

// StatusBySecret returns one operation's stop status to a caller that proves
// its original high-entropy status secret, including a caller whose own
// credential is now stopped. It conveys no data and restores no authority.
// The stop is already durable, so its journal read is a short read detached
// from ctx: an expired or cancelled poll never turns a committed stop into a
// refusal. While the owner serves and the stop is pending, it signals the
// floor sender and waits for the confirmation like Stop, bounded by
// min(FloorTimeout, ctx's remaining time).
func (o *Owner) StatusBySecret(ctx context.Context, secret string) (StopStatus, error) {
	if len(secret) < minStatusSecret {
		return StopStatus{}, ErrStatusDenied
	}
	want := StatusVerifier(secret)
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusReadBudget)
	state, err := o.journal.load(readCtx)
	cancel()
	if err != nil {
		return StopStatus{}, err
	}
	var stop stopEntry
	found := false
	for _, candidate := range state.Stops {
		if candidate.StatusVerifier != "" && subtle.ConstantTimeCompare([]byte(candidate.StatusVerifier), []byte(want)) == 1 {
			stop, found = candidate, true
			break
		}
	}
	if !found {
		return StopStatus{}, ErrStatusDenied
	}
	if stop.Confirmation != nil {
		return statusOf(stop, true), nil
	}
	o.mu.Lock()
	phase := o.phase
	o.mu.Unlock()
	if phase != "open" {
		return statusOf(stop, true), nil
	}
	return o.answer(ctx, stop, true)
}

// Reconcile asks the single floor sender to publish and confirm every
// pending stop now, and waits within ctx for that pass's result.
func (o *Owner) Reconcile(ctx context.Context) error { return o.flushFloor(ctx) }

// ---- owner lifetime and stop-path serialization ----

// lifetime is the owner-lifetime context. New creates it and Close cancels
// it once the term is sealed and the sender has drained. The floor sender
// runs on it; no caller's context reaches a floor append or confirmation.
// The zero value creates the context on first use.
type lifetime struct {
	once   sync.Once
	ctx    context.Context
	cancel context.CancelFunc
}

func (l *lifetime) init() { l.ctx, l.cancel = context.WithCancel(context.Background()) }

func (l *lifetime) context() context.Context {
	l.once.Do(l.init)
	return l.ctx
}

func (l *lifetime) end() {
	l.once.Do(l.init)
	l.cancel()
}

// slot is a one-slot semaphore acquired within a context. The zero value is
// ready.
type slot struct {
	once sync.Once
	ch   chan struct{}
}

func (s *slot) acquire(ctx context.Context) error {
	s.once.Do(func() { s.ch = make(chan struct{}, 1) })
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case s.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *slot) release() { <-s.ch }

// hold acquires the slot within ctx and returns its release.
func (s *slot) hold(ctx context.Context) (func(), error) {
	if err := s.acquire(ctx); err != nil {
		return nil, err
	}
	return s.release, nil
}

// ---- issuer credential namespaces ----

// maxCredentialIssuers bounds the admission provenance kept per owner; the
// oldest record is evicted first.
const maxCredentialIssuers = 1 << 16

// credentialIssuers is the admission provenance of stop keys: for each key
// that a credential provider admitted, the issuer ID it reported
// (authn.Credential.Issuer). It never holds bearer material. A key two
// issuers admitted is ambiguous and belongs to no namespace. The zero value
// is ready.
type credentialIssuers struct {
	mu     sync.Mutex
	byKey  map[publication.Key]credentialIssuer
	order  []publication.Key
	oldest int
}

type credentialIssuer struct {
	issuer    string
	ambiguous bool
}

// admitted is the owner's authentication After guard: it records the
// credential issuer of an admitted credential under the bearer's stop key.
// The bearer is used only to derive the key. Plain providers report no
// credential and record nothing.
func (c *credentialIssuers) admitted(_ context.Context, token string, principal model.PrincipalRef, credential *authn.Credential) error {
	if credential == nil || credential.Kind != principal.Kind || credential.ID == "" || !authorityfloor.ValidField(credential.Issuer) {
		return nil
	}
	c.record(publication.CredentialKey(token), credential.Issuer)
	return nil
}

func (c *credentialIssuers) record(key publication.Key, issuer string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if prior, ok := c.byKey[key]; ok {
		if prior.issuer != issuer {
			c.byKey[key] = credentialIssuer{ambiguous: true}
		}
		return
	}
	if c.byKey == nil {
		c.byKey = map[publication.Key]credentialIssuer{}
	}
	for len(c.byKey) >= maxCredentialIssuers && c.oldest < len(c.order) {
		delete(c.byKey, c.order[c.oldest])
		c.order[c.oldest] = ""
		c.oldest++
	}
	if c.oldest > len(c.order)/2 {
		c.order = append([]publication.Key(nil), c.order[c.oldest:]...)
		c.oldest = 0
	}
	c.byKey[key] = credentialIssuer{issuer: issuer}
	c.order = append(c.order, key)
}

// issuerOf returns the unambiguous credential issuer recorded for key.
func (c *credentialIssuers) issuerOf(key publication.Key) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	record, ok := c.byKey[key]
	if !ok || record.ambiguous {
		return "", false
	}
	return record.issuer, true
}

// issuerOwns reports whether the configured notice issuer may stop key: the
// credential issuer that admitted key is in the issuer's namespace.
func (o *Owner) issuerOwns(issuer string, key publication.Key) bool {
	config, ok := o.cfg.Issuers[issuer]
	if !ok {
		return false
	}
	credentialIssuer, ok := o.credentials.issuerOf(key)
	if !ok {
		return false
	}
	for _, owned := range config.Namespace {
		if owned == credentialIssuer {
			return true
		}
	}
	return false
}

// validIssuerID bounds issuer identifiers used in request scopes.
func validIssuerID(id string) bool {
	return len(id) <= maxIssuerID && authorityfloor.ValidField(id) && !strings.Contains(id, ":")
}

// copyIssuers validates the configured notice issuers and returns a private
// copy, so the issuer, key and namespace that the committing writer
// rechecks cannot change after New.
func copyIssuers(issuers map[string]IssuerConfig) (map[string]IssuerConfig, error) {
	copied := make(map[string]IssuerConfig, len(issuers))
	for id, issuer := range issuers {
		if !validIssuerID(id) || len(issuer.Key) != ed25519.PublicKeySize || len(issuer.Namespace) == 0 {
			return nil, fmt.Errorf("owner: issuer %q needs a bounded identifier, an Ed25519 notice key and a non-empty credential issuer namespace", id)
		}
		namespace := make([]string, 0, len(issuer.Namespace))
		for _, credentialIssuer := range issuer.Namespace {
			if !authorityfloor.ValidField(credentialIssuer) {
				return nil, fmt.Errorf("owner: issuer %q has an invalid credential issuer in its namespace", id)
			}
			namespace = append(namespace, credentialIssuer)
		}
		copied[id] = IssuerConfig{Key: append(ed25519.PublicKey(nil), issuer.Key...), Namespace: namespace}
	}
	return copied, nil
}

// validNotice checks a decoded notice before its signature is verified: the
// issuer and installation are bounded fields, the notice ID is a bounded
// request identity, and the key and lifetime are exactly what the floor
// registry accepts and V1 defines (a typed credential key and the credential
// lifetime). A malformed notice is refused before any journal write.
func validNotice(notice IssuerNotice) bool {
	return validIssuerID(notice.Issuer) && authorityfloor.ValidField(notice.Installation) &&
		len(notice.Notice) <= maxStopRequestID && authorityfloor.ValidField(notice.Notice) &&
		validStopTarget(publication.Key(notice.Key), notice.Lifetime) == nil
}

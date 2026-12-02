package owner

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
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

// LifetimeCredential names the lifetime of a bearer credential.
const LifetimeCredential = "credential"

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
	if r.RequestID == "" || r.Key == "" || r.Lifetime == "" || len(r.RequestID) > 256 {
		return fmt.Errorf("%w: request identity, key and lifetime are required", ErrStopConflict)
	}
	switch r.Class {
	case ClassSelf:
		if r.Initiator.Kind == "" || r.Initiator.ID == "" {
			return fmt.Errorf("%w: a self stop needs its verified caller", ErrStopConflict)
		}
	case ClassIssuer:
		if r.Issuer == "" {
			return fmt.Errorf("%w: an issuer stop needs its verified issuer", ErrStopConflict)
		}
	default:
		return fmt.Errorf("%w: unknown stop class", ErrStopConflict)
	}
	return nil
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
// fence, then (outside every store lock and the fence) publishes pending
// floor entries in order and persists their confirmations. It returns the
// full acknowledgement only after the matching confirmation is durable, and
// the durable floor-pending status when the floor cannot confirm.
//
// A replay of the same request returns the recorded stop; once it is
// confirmed a replay performs no write and no floor call. A request against
// an already stopped key returns that stop's status without a new stop.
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
	stop, replayed, err := o.existing(state, request, scope, digest)
	if err != nil {
		return StopStatus{}, err
	}
	if !replayed {
		stop, replayed, err = o.commitStop(ctx, term, request, scope, digest)
		if err != nil {
			return StopStatus{}, err
		}
	}
	if stop.Confirmation != nil {
		return statusOf(stop, replayed), nil
	}
	if err := o.reconcile(ctx); err != nil {
		if errors.Is(err, ErrFloorContinuity) {
			// The local deny is durable and installed, but I admission is
			// latched: no clean acknowledgement can be given.
			return StopStatus{}, err
		}
		o.trace(publication.Event{Kind: "floor_pending", Term: stop.Term, Sequence: stop.Sequence, Stream: stop.StopID, Error: err.Error()})
	}
	state, err = o.journal.load(ctx)
	if err != nil {
		return StopStatus{}, err
	}
	confirmed, _ := state.stopByKey(stop.Key)
	return statusOf(confirmed, replayed), nil
}

// existing returns a recorded stop for this request or key.
func (o *Owner) existing(state journalState, request StopRequest, scope, digest string) (stopEntry, bool, error) {
	if stop, ok := state.stopByRequest(scope); ok {
		if stop.RequestDigest != digest {
			return stopEntry{}, false, ErrStopConflict
		}
		return stop, true, nil
	}
	if stop, ok := state.stopByKey(string(request.Key)); ok {
		if stop.Lifetime != request.Lifetime {
			return stopEntry{}, false, ErrStopConflict
		}
		return stop, true, nil
	}
	return stopEntry{}, false, nil
}

func (o *Owner) commitStop(ctx context.Context, term authorityfloor.TermReceipt, request StopRequest, scope, digest string) (stopEntry, bool, error) {
	var committed stopEntry
	var replayed bool
	principal := ownerPrincipal
	if request.Class == ClassSelf {
		principal = request.Initiator
	}
	_, _, err := o.journal.mutate(ctx, publication.CommitIntent{Method: "identity.stop", Request: scope}, principal, func(state *journalState, gate *publication.CommitGate) (bool, error) {
		stop, found, err := o.existing(*state, request, scope, digest)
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

// reconcile is the single floor sender: it appends every unconfirmed local
// stop in journal order, outside store locks and the fence, verifies each
// signed receipt against the exact local outbox entry, and persists each
// confirmation in its own fenced control transaction. It stops at the first
// failure, leaving later entries pending.
func (o *Owner) reconcile(ctx context.Context) error {
	o.send.Lock()
	defer o.send.Unlock()
	state, err := o.journal.load(ctx)
	if err != nil {
		return err
	}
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
		if err := o.confirm(ctx, stop, receipt); err != nil {
			return err
		}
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
	if ticket, err := o.fence.BeginCommit(context.WithoutCancel(ctx), publication.CommitIntent{Control: true, Method: "owner.continuity"}); err == nil {
		ticket.Indeterminate(reason)
	}
	o.trace(publication.Event{Kind: "floor_continuity_fault", Term: stop.Term, Sequence: stop.Sequence, Stream: stop.StopID, Error: cause.Error()})
	return fmt.Errorf("%w: %s: %v", ErrFloorContinuity, stop.StopID, cause)
}

func (o *Owner) confirm(ctx context.Context, stop stopEntry, receipt authorityfloor.AppendReceipt) error {
	_, _, err := o.journal.mutate(ctx, publication.CommitIntent{Control: true, Method: "owner.confirm", Request: stop.StopID}, ownerPrincipal, func(state *journalState, _ *publication.CommitGate) (bool, error) {
		for i := range state.Stops {
			current := &state.Stops[i]
			if current.StopID != stop.StopID {
				continue
			}
			if current.floorEntry() != stop.floorEntry() {
				return false, fmt.Errorf("%w: outbox entry changed before confirmation", ErrContinuity)
			}
			if current.Confirmation != nil {
				return false, nil
			}
			// Confirm strictly in journal order.
			for _, earlier := range state.Stops[:i] {
				if earlier.Confirmation == nil {
					return false, fmt.Errorf("%w: earlier stop %s is unconfirmed", ErrContinuity, earlier.StopID)
				}
			}
			confirmed := receipt
			at := o.cfg.Clock().UTC()
			current.Confirmation, current.ConfirmedAt = &confirmed, &at
			return true, nil
		}
		return false, fmt.Errorf("%w: unknown stop %s", ErrContinuity, stop.StopID)
	})
	return err
}

// StatusBySecret returns one operation's stop status to a caller that proves
// its original high-entropy status secret, including a caller whose own
// credential is now stopped. It conveys no data and restores no authority.
// While the owner serves and the stop is pending, it first retries the floor
// in order.
func (o *Owner) StatusBySecret(ctx context.Context, secret string) (StopStatus, error) {
	if len(secret) < minStatusSecret {
		return StopStatus{}, ErrStatusDenied
	}
	want := StatusVerifier(secret)
	find := func(state journalState) (stopEntry, bool) {
		for _, candidate := range state.Stops {
			if candidate.StatusVerifier != "" && subtle.ConstantTimeCompare([]byte(candidate.StatusVerifier), []byte(want)) == 1 {
				return candidate, true
			}
		}
		return stopEntry{}, false
	}
	state, err := o.journal.load(ctx)
	if err != nil {
		return StopStatus{}, err
	}
	stop, found := find(state)
	if !found {
		return StopStatus{}, ErrStatusDenied
	}
	if stop.Confirmation != nil {
		return statusOf(stop, true), nil
	}
	o.mu.Lock()
	phase := o.phase
	o.mu.Unlock()
	if phase == "open" {
		if err := o.reconcile(ctx); err != nil {
			if errors.Is(err, ErrFloorContinuity) {
				return StopStatus{}, err
			}
			o.trace(publication.Event{Kind: "floor_pending", Term: stop.Term, Sequence: stop.Sequence, Stream: stop.StopID, Error: err.Error()})
		}
		if state, err = o.journal.load(ctx); err != nil {
			return StopStatus{}, err
		}
		stop, _ = find(state)
	}
	return statusOf(stop, true), nil
}

// Reconcile publishes and confirms every pending stop now.
func (o *Owner) Reconcile(ctx context.Context) error { return o.reconcile(ctx) }

// validIssuerID bounds issuer identifiers used in request scopes.
func validIssuerID(id string) bool {
	return id != "" && len(id) <= 128 && !strings.ContainsAny(id, ":\x00")
}

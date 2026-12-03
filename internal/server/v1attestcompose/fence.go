package v1attestcompose

import (
	"context"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
)

// ErrNoFence refuses a composition without the owner's publication fence.
// Only an owner host has one (authzrpc.HostBinding.Fence); a stock host
// cannot serve gate.attest.
var ErrNoFence = errors.New("v1attestcompose: the host has no publication fence; compose gate.attest on an owner host")

// Latch reasons. A latch closes data admission and data commits until the
// owner recovers.
const (
	// latchPublishedWithoutTicket: the store reported a published commit, but
	// the fence never admitted it (no ticket is held).
	latchPublishedWithoutTicket = "gate.attest published without a fence ticket"
	// latchUnknownWithoutTicket: the commit outcome is unknown and no ticket
	// is held. It is used only when the writer gives no reason of its own.
	latchUnknownWithoutTicket = "gate.attest commit outcome unknown without a fence ticket"
)

// Fence serves the attest Fence port from the fence leaf's publication
// fence: one lazy commit gate per protected commit.
//
// The gate's commit intent carries the stop keys and the request identity
// that trusted host code bound to the request context
// (publication.KeysFrom and publication.RequestFrom). On an owner host
// these are the caller's own credential key and the owner's request nonce.
// Request params never choose them.
//
// Begin takes no side of the fence. The writer binds the ticket's Acquire as
// the driver's pre-COMMIT callback, inside the native commit after its
// locks and Head. The owner has already bound its own CheckCommit on the
// request context, and the driver runs bound callbacks outer first. So the
// owner's CheckCommit runs first (shared side, released), then Acquire
// (exclusive side, held across COMMIT until the writer reports the
// outcome). If Begin took the exclusive side, that CheckCommit would wait
// for it and refuse.
//
// The writer maps the commit outcome three ways and reports it to the
// ticket: nil is Committed, an error driver.Indeterminate recognizes is
// Indeterminate, anything else is Aborted (it also reports a published
// commit whose callback never ran as Indeterminate). The ticket forwards
// each report to the commit gate. When no ticket is held, the gate's own
// methods do nothing, so two cases latch the fence instead: a success with
// no ticket (Committed) and an unknown outcome with no ticket
// (Indeterminate). Aborted with no ticket stays a no-op: nothing was
// published.
//
// Known gap (request R5): gateattest.FenceIntent.Contributors names the
// earlier contributors a terminal decision depends on, and the port
// contract says a stop on any of them refuses the commit. This adapter
// cannot honor that. The fence stops only bearer-derived keys
// (publication.CredentialKey), a contributor's persisted identity carries no
// bearer, and the owner binds only the caller's own key. identity.stop also
// leaves the principal registry credential active, so the principals port
// still finds a stopped contributor live. A stopped approver's earlier
// approval therefore still counts toward a later terminal decision. The
// adapter does not pretend otherwise: it ignores Contributors, and a unit
// test pins this behavior until the owner decides R5.
type Fence struct {
	fence *publication.Fence
}

var _ gateattest.Fence = (*Fence)(nil)

// NewFence serves the attest fence port from fence, the owner's publication
// fence (authzrpc.HostBinding.Fence). A nil fence is refused with
// ErrNoFence: without it every acquisition would fail and every latch would
// do nothing.
func NewFence(fence *publication.Fence) (*Fence, error) {
	if fence == nil {
		return nil, ErrNoFence
	}
	return &Fence{fence: fence}, nil
}

// Begin declares one protected commit. It builds an unacquired commit gate
// whose intent carries the context's stop keys and request identity and the
// intent's method, and takes no side of the fence. It makes no store call.
// intent.Contributors is not fenced (see the known gap on Fence).
func (f *Fence) Begin(ctx context.Context, intent gateattest.FenceIntent) (gateattest.FenceTicket, error) {
	if f == nil || f.fence == nil {
		return nil, ErrNoFence
	}
	if ctx == nil {
		return nil, errors.New("v1attestcompose: a fence admission needs the request context")
	}
	if intent.Method == "" {
		return nil, errors.New("v1attestcompose: a fence admission names its method")
	}
	gate := f.fence.Gate(publication.CommitIntent{
		Keys:    publication.KeysFrom(ctx),
		Method:  intent.Method,
		Request: publication.RequestFrom(ctx),
	})
	return &fenceTicket{fence: f.fence, gate: gate}, nil
}

// fenceTicket is one admission: the commit gate of one commit and the fence
// it latches when the gate holds no ticket.
type fenceTicket struct {
	fence *publication.Fence
	gate  *publication.CommitGate
}

var _ gateattest.FenceTicket = (*fenceTicket)(nil)

// Acquire runs inside the driver's publication boundary, immediately before
// COMMIT. It takes the exclusive side and compares the owner term, the
// latch and every stop key of the intent; a second call rechecks under the
// held side. A stopped key is the typed refusal forbidden with
// details.reason stopped. Any other fence refusal (not serving, latched,
// deadline, capacity, invalid) is returned unchanged.
func (t *fenceTicket) Acquire(ctx context.Context) error {
	err := t.gate.Acquire(ctx)
	if errors.Is(err, publication.ErrStopped) {
		return stoppedRefusal()
	}
	return err
}

// Committed reports a confirmed commit. With a held ticket it releases the
// exclusive side. With no ticket the store published a commit the fence
// never admitted, so the fence latches.
func (t *fenceTicket) Committed() {
	if t.gate.Ticket() == nil {
		t.fence.Latch(latchPublishedWithoutTicket)
		return
	}
	t.gate.Committed()
}

// Aborted reports a proven rollback. With a held ticket it releases the
// exclusive side; with no ticket there is nothing to release and nothing
// was published.
func (t *fenceTicket) Aborted() {
	t.gate.Aborted()
}

// Indeterminate reports a commit whose outcome is unknown (or, from the
// writer, a commit published without the fence callback). With a held
// ticket the gate latches admission and releases the side. With no ticket
// the publication may have happened outside the fence, so the fence
// latches with reason.
func (t *fenceTicket) Indeterminate(reason string) {
	if t.gate.Ticket() == nil {
		if reason == "" {
			reason = latchUnknownWithoutTicket
		}
		t.fence.Latch(reason)
		return
	}
	t.gate.Indeterminate(reason)
}

// stoppedRefusal is the typed refusal of a commit whose stop key is denied:
// forbidden with details.reason stopped, not retryable, credential-free.
// The attest track classifies this shape (gateattest.RefusalOf).
func stoppedRefusal() error {
	return &model.Error{
		Message:      "the credential behind this request is stopped",
		Data:         model.ErrorData{Code: gateattest.CodeForbidden, Details: map[string]any{"reason": "stopped"}},
		NotRetryable: true,
	}
}

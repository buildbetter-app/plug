// Package v1compose is the V1 owner's provisional composition glue for
// generalized ontology V1. It composes the presence step-up leaf (principal
// registry, issuer-bound admission, step-up presence) with the fence leaf's
// single owner (term, release fence, keyed stop, journal) on one fixed-policy
// host per engine.
//
// The package holds no package-level mutable state. Every component takes
// explicit dependencies, so a harness can build, drive, close and cold-reopen
// a host on the same store.
package v1compose

import (
	"context"
	"errors"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Commit intent methods that label protected publications in the fence's
// trace.
const (
	MethodRegistryCommit = "principal.protected"
	MethodPresenceCommit = "presence.protected"
)

// ErrNoFence refuses composing a commit gate without the owner's fence.
var ErrNoFence = errors.New("v1compose: the owner's publication fence is required")

// CommitGate returns the principal.CommitGate that admits protected principal
// and presence publications through the owner's fence. It follows the owner
// journal's writer (internal/server/owner/journal.go, mutate):
//
//   - The commit context binds gate.Acquire as the storage publication
//     boundary's pre-COMMIT callback, so the exclusive side is taken inside
//     the native commit, after the writer's locks and Head, and held across
//     COMMIT. Callbacks chain outer first, so a request's own CheckCommit
//     (bound by the owner at admission) still runs before Acquire.
//   - The commit intent carries the request's stop keys and request identity
//     (publication.KeysFrom and RequestFrom), so a keyed stop that lands
//     between admission and commit refuses the commit.
//   - finish maps the commit error to exactly one fence outcome: nil is
//     Committed; an error for which driver.Indeterminate reports true is
//     Indeterminate (admission latches); any other error is Aborted.
//   - A commit that published, or whose outcome is unknown, without the
//     fenced callback ever running bypassed the fence: the fence latches.
//
// finish is idempotent and safe to call from a deferred panic path.
func CommitGate(fence *publication.Fence, method string) (principal.CommitGate, error) {
	if fence == nil {
		return nil, ErrNoFence
	}
	return func(ctx context.Context) (context.Context, func(error), error) {
		if ctx == nil {
			return nil, nil, publication.ErrInvalid
		}
		gate := fence.Gate(publication.CommitIntent{
			Keys:    publication.KeysFrom(ctx),
			Method:  method,
			Request: publication.RequestFrom(ctx),
		})
		commitCtx := driver.WithWorkflowScopeAuthority(ctx, gate.Acquire)
		var once sync.Once
		finish := func(commitErr error) {
			once.Do(func() { settle(fence, gate, commitErr) })
		}
		return commitCtx, finish, nil
	}, nil
}

// Outcome names how settle resolved one protected commit.
type Outcome string

// Outcomes of one protected commit.
const (
	OutcomeCommitted     Outcome = "committed"
	OutcomeAborted       Outcome = "aborted"
	OutcomeIndeterminate Outcome = "indeterminate"
	OutcomeBypassLatched Outcome = "bypass_latched"
	OutcomeUnknownLatch  Outcome = "unknown_outside_fence_latched"
)

// Classify reports the outcome settle applies for a commit error and whether
// the fenced pre-COMMIT callback acquired a ticket. It is exported for
// evidence and tests.
func Classify(commitErr error, ticketHeld bool) Outcome {
	_, unknown := driver.Indeterminate(commitErr)
	switch {
	case commitErr == nil && !ticketHeld:
		return OutcomeBypassLatched
	case commitErr == nil:
		return OutcomeCommitted
	case unknown && !ticketHeld:
		return OutcomeUnknownLatch
	case unknown:
		return OutcomeIndeterminate
	default:
		return OutcomeAborted
	}
}

func settle(fence *publication.Fence, gate *publication.CommitGate, commitErr error) {
	switch Classify(commitErr, gate.Ticket() != nil) {
	case OutcomeBypassLatched:
		// The driver published without running the fenced pre-COMMIT
		// callback, so the owner's fact view cannot be proven current: latch
		// data admission closed until the owner recovers.
		fence.Latch("protected publication bypassed the fence")
	case OutcomeCommitted:
		gate.Committed()
	case OutcomeUnknownLatch:
		// The outcome is unknown and the fenced callback never ran, so the
		// publication may have committed outside the fence.
		fence.Latch("protected publication outcome unknown outside the fence")
	case OutcomeIndeterminate:
		gate.Indeterminate("protected publication outcome unknown")
	default:
		gate.Aborted()
	}
}

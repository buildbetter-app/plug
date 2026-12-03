package owner

import (
	"context"
	"errors"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/authn"
)

// checkCommit is the ordinary pre-COMMIT callback that serveRPC binds on
// every /rpc/v1 dispatch: the fence's final term and stop-set comparison
// (publication.Fence.CheckCommit) with its refusals mapped to typed errors.
// Both native drivers run it immediately before COMMIT and roll the
// transaction back on its error, so every refusal is a proven rollback of
// this publication and is answered as such, never as internal_error:
//   - a deadline (including a cancelled caller) or capacity refusal is a
//     retryable busy. Its hint claims only that this publication rolled
//     back: a request that publishes more than once (bead.heartbeat reserves
//     its receipt, saves the lease overlay and publishes the receipt, each
//     behind this check) may already have committed an earlier publication,
//     which a retry with the same idempotency key resumes or replays;
//   - a term that is not open, or latched admission, is a retryable
//     lease_not_held, as the release refusals answer;
//   - a stopped key is unauthenticated.
//
// A check that passes is recorded on the request's cell (rpcRequest.checked,
// found through the commit's own context), so a release whose bearer cannot
// be re-admitted never answers a published result as if nothing happened
// (releaseFrame).
func (o *Owner) checkCommit(ctx context.Context) error {
	err := commitRefusal(o.fence.CheckCommit(ctx))
	if err == nil {
		requestCell(ctx).commitChecked()
	}
	return err
}

// commitRefusalHint completes the hint of a deadline or capacity refusal of
// the pre-COMMIT check after "commit <reason>".
const commitRefusalHint = "; this publication was rolled back; retry with the same idempotency key"

func commitRefusal(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, publication.ErrStopped):
		return &model.Error{Message: "authentication required", Data: model.ErrorData{Code: "unauthenticated"}}
	case errors.Is(err, publication.ErrLatched):
		return &model.Error{Message: "owner admission is latched", Data: model.ErrorData{Code: "lease_not_held", Hint: "owner admission is latched pending reconciliation", Retryable: true}}
	case errors.Is(err, publication.ErrNotServing):
		return &model.Error{Message: "owner term is not open", Data: model.ErrorData{Code: "lease_not_held", Hint: "owner term is not open", Retryable: true}}
	case errors.Is(err, publication.ErrDeadline), errors.Is(err, publication.ErrCapacity):
		return &model.Error{Message: "commit refused before publication", Data: model.ErrorData{Code: "busy", Hint: "commit " + publication.Reason(err) + commitRefusalHint, Retryable: true}}
	default:
		return err
	}
}

// stageRefusal is the refusal of a frame that Stage refused. A term that is
// not open, a latch and a stop of one of the frame's keys take precedence
// over the staging refusal (frame size, lane capacity), so a stopped key
// never receives a hint about its result, and a refusal of an ended
// credential is answered as token_expired.
func (o *Owner) stageRefusal(frame publication.Frame, err error) error {
	if refusal := o.admissionRefusal(); refusal != nil {
		return refusal
	}
	for _, key := range frame.Keys {
		if record, stopped := o.fence.Denied(key); stopped {
			return &publication.StoppedError{Record: record}
		}
	}
	return o.credentialExpired(frame.NotAfter, err)
}

// credentialExpired maps a fence expiry at or after the frame's NotAfter,
// its credential's expiry, to the typed token_expired refusal. Any other
// error is returned unchanged.
func (o *Owner) credentialExpired(notAfter time.Time, err error) error {
	if errors.Is(err, publication.ErrExpired) && !notAfter.IsZero() && !o.clock().Before(notAfter) {
		return authn.ErrTokenExpired
	}
	return err
}

// endReason is the short stable reason of a refused release or an ended
// stream or session in owner traces: the credential refusal's code
// ("token_expired", "unauthenticated", "authn_unavailable"), "session_idle",
// or the fence's publication.Reason.
func endReason(err error) string {
	var failure authn.Failure
	switch {
	case err == nil:
		return ""
	case errors.As(err, &failure):
		return string(failure)
	case errors.Is(err, errSessionIdle):
		return "session_idle"
	default:
		return publication.Reason(err)
	}
}

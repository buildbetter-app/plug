package owner

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
)

// releaseControl releases the answer of an initiating identity.stop request
// as a control response. The answer is the request's own minimal effect
// status (or its typed refusal): it carries no protected data, restores no
// authority and depends on no stop key, so it is staged with no keys in the
// fence's control lane (publication.Fence.StageControl). That lane is
// reserved outside the ordinary lane's slot, byte and per-connection caps,
// and the answer is admitted within min(FloorTimeout, the request's
// remaining time) instead of the 25 ms ordinary admission budget. Neither a
// saturated data lane nor another exclusive holder of the fence (the next
// stop's commit, a floor confirmation) can therefore turn the status of a
// committed stop into a retryable busy whose retry the stopped credential
// can no longer make (Storage K2, M3).
//
// The answer is still refused while the term is not open or admission is
// latched, and a caller that went away receives nothing. Its write is bound
// to the frame's admitted lifetime like every frame.
func (o *Owner) releaseControl(ctx context.Context, w http.ResponseWriter, header http.Header, body []byte, frame publication.Frame) {
	frame.Keys, frame.Bytes = nil, body
	staged, err := o.fence.StageControl(ctx, frame, o.cfg.FloorTimeout)
	if err != nil {
		o.refuse(w, o.stageRefusal(frame, err))
		return
	}
	admitted, err := staged.Admit(ctx)
	if err != nil {
		o.refuse(w, err)
		return
	}
	deadline := admitted.Info().Deadline
	begun := false
	err = admitted.WriteContext(ctx, func(payload []byte) error {
		begun = true
		// The admitted lifetime bounds the socket write (K2 finite write
		// deadline), so a slow sink cannot hold the control slot.
		controller := http.NewResponseController(w)
		_ = controller.SetWriteDeadline(deadline)
		defer func() { _ = controller.SetWriteDeadline(time.Time{}) }()
		copyHeader(w.Header(), header)
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(payload); err != nil {
			return err
		}
		if err := controller.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		return nil
	})
	// A refusal at write start (cancelled caller, expired lifetime, closed
	// fence) wrote zero bytes: answer it with the typed refusal (none for a
	// cancelled caller). A write that began and failed already started the
	// response.
	if err != nil && !begun {
		o.refuse(w, err)
	}
}

package owner

import (
	"errors"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
)

// TestCommitRefusalHintNamesOnlyThisPublication: a deadline or capacity
// refusal of the ordinary pre-COMMIT check proves only that this
// publication rolled back. A request that publishes more than once (for
// example bead.heartbeat: receipt reservation, lease overlay, receipt
// publication) may already have committed an earlier publication, so the
// hint never claims that nothing was committed: it tells the caller to
// retry with the same idempotency key.
func TestCommitRefusalHintNamesOnlyThisPublication(t *testing.T) {
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{publication.ErrDeadline, "deadline"},
		{publication.ErrCancelled, "cancelled"},
		{publication.ErrCapacity, "capacity"},
		{publication.ErrTooLarge, "too_large"},
	} {
		var typed *model.Error
		if !errors.As(commitRefusal(tc.err), &typed) {
			t.Fatalf("commitRefusal(%v) is not typed", tc.err)
		}
		want := "commit " + tc.reason + "; this publication was rolled back; retry with the same idempotency key"
		if typed.Data.Code != "busy" || !typed.Data.Retryable || typed.Data.Hint != want {
			t.Fatalf("commitRefusal(%v) = %+v; want a retryable busy with the hint %q", tc.err, typed.Data, want)
		}
		if strings.Contains(typed.Data.Hint, "nothing") || strings.Contains(typed.Message, "nothing") {
			t.Fatalf("commitRefusal(%v) claims nothing was committed: %+v", tc.err, typed)
		}
	}
}

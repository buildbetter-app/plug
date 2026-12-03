package v1compose_test

import (
	"net/http"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
)

// FH2-profile-L-close: on a profile L host (profile I plus the User-close
// lifecycle policy) the bead.close alias refuses an exact close target it
// cannot support (forbidden, zero writes, on bead.close and its tx.apply
// twin), the owner's default close commits, the same key replays the
// original result bytes, and a changed payload under the same key is
// idempotency_key_reused.
func TestFH2ProfileLClose(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		h := newHost(t, e, "FH2-profile-L-close", hostOptions{profile: v1compose.ProfileL})
		if h.app.Profile() != v1compose.ProfileL {
			t.Fatalf("profile %q", h.app.Profile())
		}
		issue := h.fhIssue("close-create-issue", h.fhCall("close-create-issue", "author", "bead.create",
			map[string]any{"type": "issue", "fields": map[string]any{"title": "FH2 close target", "priority": 1}}, fhKey("fh2/create")))

		// The selector refusal: exact close targets are not supported by the
		// installed lifecycle policy, on the alias and on its batch twin.
		for _, target := range []string{"done", "canceled"} {
			before := h.digest()
			step := "close-target-" + target
			r := h.fhCall(step, "owner", "bead.close", map[string]any{"id": idObject(issue), "reason": "FH2 exact target", "targetStatus": target}, fhKey("fh2/"+step))
			h.refused(step, r, http.StatusOK, "forbidden", false)
			h.conserve(step, before)
			step = "tx-close-target-" + target
			r = h.fhCall(step, "owner", "tx.apply", map[string]any{"changeSet": map[string]any{"ops": []any{
				map[string]any{"kind": "close", "target": idObject(issue), "targetStatus": target, "reason": "FH2 exact target"}}}}, fhKey("fh2/"+step))
			h.refused(step, r, http.StatusOK, "forbidden", false)
			h.conserve(step, before)
		}

		// The authorized default close by the owner, then its replay.
		closeParams := map[string]any{"id": idObject(issue), "reason": "V1 default close"}
		closed := h.fhCall("close", "owner", "bead.close", closeParams, fhKey("fh2/close"))
		commit := h.fhCommit("close", closed, -1)
		if len(commit.Results) == 0 {
			t.Fatalf("close result %s", closed.Response)
		}
		doc, err := pipeline.DecodeDocument(commit.Results[len(commit.Results)-1].Record)
		if err != nil || commit.Results[len(commit.Results)-1].Ref.ID != issue || doc.Fields["status"] != "done" {
			t.Fatalf("closed image status %v (%v): %s", doc.Fields["status"], err, closed.Result)
		}
		h.fhReplay("close-replay", "owner", "bead.close", closeParams, fhKey("fh2/close"), closed)
		before := h.digest()
		reused := h.fhCall("close-key-reused", "owner", "bead.close", map[string]any{"id": idObject(issue), "reason": "a different reason"}, fhKey("fh2/close"))
		h.refused("close-key-reused", reused, http.StatusOK, "idempotency_key_reused", false)
		h.conserve("close-key-reused", before)

		// Labelled diagnostic, not a pass criterion: the owner's watch on a
		// store that holds the lifecycle_policy record (the event projection
		// has no canonical event for that record kind).
		h.ev.readback("diagnostic-watch-on-L", "diagnostic (not a pass criterion): the owner's watch on profile L", h.fhProbeWatch("diagnostic-watch-on-L", "reader"))
		h.requireNoViolations()
	})
}

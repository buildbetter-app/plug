package v1compose_test

import (
	"net/http"
	"testing"

	"github.com/buildbetter-app/plugs/internal/server/v1compose"
)

// FH3-profile-N-protection: two guarded releases and their generated gates
// are created on a profile I host by the permitted author; the owner term
// closes and the same store and lease are rebound to profile N (the stock
// no-authorizer binding with the V1 layer and the binding-aware provider,
// read only). With no authorizer narrowing anything, an ordinary link
// succeeds as a control, and retargeting the protected review_gate edge is
// refused by the Writer's own protection with zero writes.
func TestFH3ProfileNProtection(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		h := newHost(t, e, "FH3-profile-N-protection", hostOptions{profile: v1compose.ProfileI})
		subject, gate := h.fhRelease("release-1", "fh3/release-1", "cd")
		_, other := h.fhRelease("release-2", "fh3/release-2", "ef")
		h.fhRebindN("rebind-profile-n")
		if h.n.Profile() != v1compose.ProfileN {
			t.Fatalf("profile %q", h.n.Profile())
		}

		// Control: profile N admits the owner and ordinary writes reach the
		// Writer (no authorizer narrows them).
		a := h.fhIssue("control-create-a", h.fhCall("control-create-a", "owner", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "FH3 control a", "priority": 2}}, fhKey("fh3/control-a")))
		b := h.fhIssue("control-create-b", h.fhCall("control-create-b", "owner", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "FH3 control b", "priority": 2}}, fhKey("fh3/control-b")))
		h.fhCommit("control-link", h.fhCall("control-link", "owner", "bead.link", map[string]any{"from": idObject(a), "to": idObject(b), "kind": "blocks"}, fhKey("fh3/control-link")), -1)

		// The protection refusal: attach a second gate to the guarded subject
		// through its protected relation.
		before := h.digest()
		r := h.fhCall("protected-relation", "owner", "bead.link", map[string]any{"from": idObject(subject), "to": idObject(other), "kind": "review_gate"}, fhKey("fh3/retarget"))
		h.refused("protected-relation", r, http.StatusOK, "protected_record", false)
		if r.Error.Data.Details["reason"] != "protected_relation" {
			t.Fatalf("protection refusal %s", r.Response)
		}
		h.conserve("protected-relation", before)
		h.ev.readback("protected-relation", "the guarded subject and its gates", map[string]any{"subject": subject, "gate": gate, "otherGate": other})
		h.requireNoViolations()
	})
}

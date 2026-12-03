package v1compose_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
)

// FH1-profile-I-smoke: one profile I host from the production builder, every
// route served and every response released through the owner fence. A
// watch frame, Q4 paging, Q6 count, Q5 claim and durable null, the brief
// create then node.transition publish, the release create with its generated
// gate, a step-up begin and complete bound to that gate, and an
// identity.stop, all over public HTTP.
func TestFH1ProfileISmoke(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		h := newHost(t, e, "FH1-profile-I-smoke", hostOptions{profile: v1compose.ProfileI})
		start, served := h.record.Mark(), h.released
		if h.app.Profile() != v1compose.ProfileI || h.app.Layer().Layer.Digest != v1compose.V1ExtensionLayerDigest {
			t.Fatalf("profile %q layer %s", h.app.Profile(), h.app.Layer().Layer.Digest)
		}

		// One watch frame: the reader (a user; CP7 grants users bead reads)
		// opens a stream, the author writes once, the delta frame carries it.
		stream, snapshot := h.fhOpenWatch("watch", "reader")
		corpusB := h.fhCall("q4-create-b", "author", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "FH1 corpus b", "priority": 1}}, fhKey("fh1/create-b"))
		b := h.fhIssue("q4-create-b", corpusB)
		delta := h.nextFrame("watch/delta", stream, 10*time.Second)
		if !fhDeltaCarries(delta, snapshot.Cursor, b) {
			t.Fatalf("watch delta does not carry the create of %s from %s: %s", b, snapshot.Cursor, delta.Raw)
		}
		stream.close()

		// Q4: one ready item per page in priority order; agents read nothing.
		a := h.fhIssue("q4-create-a", h.fhCall("q4-create-a", "author", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "FH1 corpus a", "priority": 0}}, fhKey("fh1/create-a")))
		c := h.fhIssue("q4-create-c", h.fhCall("q4-create-c", "author", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "FH1 corpus c", "priority": 2}}, fhKey("fh1/create-c")))
		want := []string{a, b, c}
		var got []string
		cursor := ""
		for page := 1; ; page++ {
			if page > len(want)+1 {
				t.Fatalf("Q4 paging did not terminate after %d pages", page-1)
			}
			params := map[string]any{"limit": 1}
			if cursor != "" {
				params["cursor"] = cursor
			}
			mark := h.record.Mark()
			items, next := fhReadyPage(t, h.fhCall(fmt.Sprintf("q4-ready-page-%d", page), "reader", "bead.ready", params, ""))
			if page == 1 {
				h.requireReleased("q4-ready-page-1", mark, "bead.ready")
			}
			got = append(got, items...)
			if next == "" {
				break
			}
			if len(items) != 1 {
				t.Fatalf("Q4 page %d has %d items, want 1", page, len(items))
			}
			cursor = next
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("Q4 ready order %v, want %v", got, want)
		}
		if items, next := fhReadyPage(t, h.fhCall("q4-ready-agent-empty", "worker", "bead.ready", map[string]any{"limit": 10}, "")); len(items) != 0 || next != "" {
			t.Fatalf("agent ready page %v next %q, want empty", items, next)
		}

		// Q6: countOnly totals the ready corpus at the head.
		count := h.fhCall("q6-count-only", "reader", "bead.ready", map[string]any{"countOnly": true, "limit": 1000}, "")
		var counted map[string]json.RawMessage
		if err := json.Unmarshal(h.ok("q6-count-only", count), &counted); err != nil {
			t.Fatal(err)
		}
		var total int
		if err := json.Unmarshal(counted["count"], &total); err != nil || total != len(want) || string(counted["items"]) != "[]" {
			t.Fatalf("Q6 count %s, want %d with no items", count.Result, len(want))
		}

		// Q5: the sponsored worker claims a, then the exhausted selector
		// returns a durable null; both replay byte for byte.
		selector := map[string]any{"filter": map[string]any{"resources": []string{a}}}
		claim := h.fhCall("q5-claim", "worker", "bead.claimNext", selector, fhKey("fh1/q5-claim"))
		claimed := h.fhCommit("q5-claim", claim, -1)
		if len(claimed.Results) == 0 || claimed.Results[0].Ref.ID != a {
			t.Fatalf("Q5 claim result %s", claim.Result)
		}
		null := h.fhCall("q5-null", "worker", "bead.claimNext", selector, fhKey("fh1/q5-null"))
		if h.ok("q5-null", null); string(bytes.TrimSpace(null.Result)) != "null" {
			t.Fatalf("Q5 null result %s", null.Result)
		}
		h.fhReplay("q5-null-replay", "worker", "bead.claimNext", selector, fhKey("fh1/q5-null"), null)
		h.fhReplay("q5-claim-replay", "worker", "bead.claimNext", selector, fhKey("fh1/q5-claim"), claim)

		// The brief: create, then node.transition publish.
		brief := h.fhCommit("brief-create", h.fhCall("brief-create", "author", "bead.create", map[string]any{"type": "brief", "fields": map[string]any{"approved_text": true}}, fhKey("fh1/brief")), 1)
		briefID := fhRequireImage(t, "brief-create", brief.Results[0], "brief", "draft")
		mark := h.record.Mark()
		published := h.fhCommit("brief-publish", h.fhCall("brief-publish", "author", service.NodeTransitionMethod, map[string]any{"id": idObject(briefID), "action": "publish"}, fhKey("fh1/publish")), 1)
		fhRequireImage(t, "brief-publish", published.Results[0], "brief", "published")
		h.requireReleased("brief-publish", mark, service.NodeTransitionMethod)

		// The release: one create writes the subject, its private review
		// gate in pending, the protected review_gate edge and a sealed gate
		// instance; deploy refuses with the default refusing hook.
		subject, gate, created := h.fhRelease("release-create", "fh1/release", "ab")
		sealed := h.fhSealedInstance("release-sealed-gate", gate)
		if sealed.Gate.ID != gate || sealed.Subject.ID != subject || sealed.Epoch != 1 || sealed.Action != "deploy" || sealed.Policy != "deploy_review" || sealed.PolicyDigest != fhDeployReviewPolicyDigest {
			t.Fatalf("sealed gate instance %+v", sealed)
		}
		// Provenance: the gate and its sealed instance were created by the
		// release's own commit.
		if sealed.CreationRevision.String() != created.String() {
			t.Fatalf("sealed gate created at %s, the release committed at %s", sealed.CreationRevision, created)
		}
		before := h.digest()
		deploy := h.fhCall("release-deploy-without-decision", "author", service.NodeTransitionMethod, map[string]any{"id": idObject(subject), "action": "deploy"}, fhKey("fh1/deploy"))
		h.refused("release-deploy-without-decision", deploy, http.StatusOK, "precondition_failed", false)
		if deploy.Error.Data.Details["reason"] != "obligation_unsatisfied" {
			t.Fatalf("deploy refusal %s", deploy.Response)
		}
		h.conserve("release-deploy-without-decision", before)

		// Step-up bound to the release's sealed gate: begin and complete
		// through the owner fence by the approver's enrolled authenticator.
		gateBinding := map[string]any{"ref": idObject(gate), "epoch": sealed.Epoch, "statement": "approve",
			"policyDigest": sealed.PolicyDigest, "workloadDigest": sealed.WorkloadCommitment}
		operation := operation{Method: "gate.attest", Params: map[string]any{"ref": idObject(gate), "epoch": sealed.Epoch, "statement": "approve"}, Key: fhKey("fh1/attest")}
		mark = h.record.Mark()
		begun, r := h.begin("stepup-begin", "approver", operation, gateBinding)
		h.ok("stepup-begin", r)
		h.requireFencedCommit("stepup-begin", mark, "auth.stepUp.begin", h.keyOf("approver"))
		mark = h.record.Mark()
		done := h.complete("stepup-complete", "approver", begun.ChallengeID, h.assert("approver", begun.PublicKey))
		var confirmed struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(h.ok("stepup-complete", done), &confirmed); err != nil || confirmed.State != "confirmed" {
			t.Fatalf("step-up complete %s (%v)", done.Response, err)
		}
		h.requireFencedCommit("stepup-complete", mark, "auth.stepUp.complete", h.keyOf("approver"))
		challenge, generation := h.challenge("stepup-readback", begun.ChallengeID)
		if generation != 2 || challenge.State != presence.StateConfirmed || challenge.Binding.Gate == nil || challenge.Binding.Gate.Ref.ID != gate {
			t.Fatalf("step-up challenge generation %d state %s gate %+v", generation, challenge.State, challenge.Binding.Gate)
		}

		// identity.stop of the reader's own bearer; the stopped bearer is then
		// refused at admission with nothing durable changed.
		status, r := h.stop("identity-stop", "reader")
		h.ok("identity-stop", r)
		if status.Status != "stopped" && status.Status != "stop_effective_floor_pending" {
			t.Fatalf("identity.stop status %+v", status)
		}
		before = h.digest()
		refused := h.fhCall("after-stop", "reader", "bead.ready", map[string]any{"limit": 1}, "")
		h.refused("after-stop", refused, http.StatusUnauthorized, "unauthenticated", false)
		h.conserve("after-stop", before)
		if denied := h.eventsOf(0, publication.EventDenyInstalled, ""); len(denied) != 1 {
			t.Fatalf("deny_installed events %d, want 1", len(denied))
		}
		// Every route this cell dispatched was released through the owner
		// fence, not only the sampled ones above.
		h.requireAllReleased("all-dispatches-released", start, h.released-served)
		h.requireNoViolations()
	})
}

// fhIssue decodes a created issue and returns its ID.
func (h *host) fhIssue(step string, r reply) string {
	h.t.Helper()
	commit := h.fhCommit(step, r, 1)
	return fhRequireImage(h.t, step, commit.Results[0], "issue", "todo")
}

// fhRequireImage checks a result's type, project and status and returns its ID.
func fhRequireImage(t *testing.T, step string, result model.OpResult, typ, status string) string {
	t.Helper()
	doc, err := pipeline.DecodeDocument(result.Record)
	if err != nil || doc.Type != typ || doc.Project != fhProject || doc.Fields["status"] != status || result.Ref.ID == "" {
		t.Fatalf("%s: result image type %q project %q status %v (%v)", step, doc.Type, doc.Project, doc.Fields["status"], err)
	}
	return result.Ref.ID
}

// fhReadyPage decodes a bead.ready page.
func fhReadyPage(t *testing.T, r reply) ([]string, string) {
	t.Helper()
	if r.Error != nil || len(r.Result) == 0 {
		t.Fatalf("ready page: HTTP %d %s", r.Status, r.Response)
	}
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
		NextCursor *string `json:"nextCursor"`
	}
	if err := json.Unmarshal(r.Result, &page); err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, item := range page.Items {
		ids = append(ids, item.ID)
	}
	next := ""
	if page.NextCursor != nil {
		next = *page.NextCursor
	}
	return ids, next
}

// fhReplay resends a write with its key and requires the original result
// bytes, the replay marker and no durable change.
func (h *host) fhReplay(step, who, method string, params map[string]any, key string, original reply) reply {
	h.t.Helper()
	before := h.digest()
	r := h.fhCall(step, who, method, params, key)
	if r.Error != nil || !r.Replayed || !bytes.Equal(r.Result, original.Result) {
		h.t.Fatalf("%s: want a byte-identical replay, got replayed=%v HTTP %d %s (original %s)", step, r.Replayed, r.Status, r.Response, original.Result)
	}
	h.conserve(step, before)
	return r
}

// fhDeltaCarries reports whether a frame is the watch delta from cursor that
// carries the creation of the given bead.
func fhDeltaCarries(frame watchFrame, from, id string) bool {
	for _, event := range frame.Events {
		if event.Type != "watch.delta" {
			continue
		}
		if fromCursor, _ := event.Details["fromCursor"].(string); fromCursor != from {
			return false
		}
		encoded, err := json.Marshal(event.Details["events"])
		return err == nil && strings.Contains(string(encoded), id) && strings.Contains(string(encoded), string(model.EventBeadCreated))
	}
	return false
}

// fhRelease creates a guarded release as the permitted author: one create
// writes the subject and its private review gate, linked by the protected
// review_gate edge the host sets. It returns the subject and gate IDs and the
// release's commit revision after reading the gate back through the public
// route.
func (h *host) fhRelease(step, key, digestByte string) (string, string, model.Revision) {
	t := h.t
	t.Helper()
	release := h.fhCommit(step, h.fhCall(step, "author", "bead.create", map[string]any{"type": "release", "fields": map[string]any{"artifact_digest": "sha256:" + strings.Repeat(digestByte, 32)}}, fhKey(key)), 1)
	subject := fhRequireImage(t, step, release.Results[0], "release", "staged")
	// The private review gate is not a separate result: the subject
	// carries the protected review_gate edge to it, set by the host.
	doc, err := pipeline.DecodeDocument(release.Results[0].Record)
	if err != nil {
		t.Fatal(err)
	}
	gate := ""
	for _, link := range doc.Links {
		if link.Kind == "review_gate" {
			gate = link.To.ID
		}
	}
	if gate == "" || len(doc.Links) != 1 {
		t.Fatalf("%s: links %+v, want exactly the review_gate edge", step, doc.Links)
	}
	var gateImage struct {
		Bead struct {
			Type   string         `json:"type"`
			Status string         `json:"status"`
			Fields map[string]any `json:"fields"`
		} `json:"bead"`
	}
	if err := json.Unmarshal(h.ok(step+"/gate-get", h.fhCall(step+"/gate-get", "reader", "bead.get", map[string]any{"id": idObject(gate)}, "")), &gateImage); err != nil ||
		gateImage.Bead.Type != "review" || gateImage.Bead.Status != "pending" || gateImage.Bead.Fields["title"] != "review_gate deploy gate for "+subject {
		t.Fatalf("%s: generated gate image %+v (%v)", step, gateImage, err)
	}
	return subject, gate, release.Revision
}

//go:build v1ordinary_full

package v1ordinary_test

import (
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
)

// TestO1Brief: on the V1 extension host, the author creates a brief in
// draft through the public create route; node.transition publish is refused
// with the typed guard error while fields.approved_text is false (zero
// writes, no receipt); an ordinary bead.update makes the guard true;
// publish then commits with the same key (the refusal stored nothing);
// readback shows status, event and receipt; a same-key replay returns the
// original result bytes, a changed payload with that key refuses, an equal
// transition refuses, and after a cold reopen the replay still returns the
// original bytes. Status changes outside node.transition and a create with
// an explicit status are refused with their typed errors.
func TestO1Brief(t *testing.T) { runCell(t, cellO1, testO1Brief) }

func testO1Brief(f *fixture) {
	created := f.write("o1-create-brief", author, "bead.create", object{"type": typeBrief, "fields": object{"approved_text": false}}, key(f.cell+"/create"), model.EventBeadCreated)
	c := f.commitOf(created, 1)
	brief := c.Results[0].Ref.ID
	doc, err := pipeline.DecodeDocument(c.Results[0].Record)
	if err != nil || doc.Type != typeBrief || doc.Project != project || doc.Fields["status"] != "draft" || doc.Fields["approved_text"] != false {
		f.t.Fatalf("created brief image: type=%s status=%v err=%v", doc.Type, doc.Fields["status"], err)
	}

	// Typed creation and status exclusivity.
	// Owned types enter their workflow's initial status only; an explicit
	// non-initial target is refused with the typed reason.
	f.refuse("o1-create-with-target-status", author, "bead.create", object{"type": typeBrief, "targetStatus": "published", "fields": object{"approved_text": true}},
		key(f.cell+"/create-target"), refusal("invalid_params").with(object{"reason": "initial_status_required"}))
	f.refuse("o1-status-change-by-update", author, "bead.update", object{"id": idRef(brief), "fields": object{"status": "published"}},
		key(f.cell+"/status-update"), refusal("ontology_use_slot_verb").with(object{"reason": "typed_action_required"}))

	// The guard is false on the stored record: typed refusal, zero writes,
	// and no receipt for the key.
	publishKey := key(f.cell + "/publish")
	f.refuse("o1-publish-guard-false", author, "node.transition", transition(brief, "publish"), publishKey,
		refusal("ontology_guard_failed").with(object{"reason": "guard_failed", "guard": "brief_text_approved"}))

	// An ordinary update makes the guard true.
	f.write("o1-approve-text", author, "bead.update", object{"id": idRef(brief), "fields": object{"approved_text": true}}, key(f.cell+"/approve"), model.EventBeadUpdated)

	// The same key now commits: the refusal left no receipt.
	published := f.write("o1-publish", author, "node.transition", transition(brief, "publish"), publishKey, model.EventBeadUpdated)
	pc := f.commitOf(published, 1)
	if pc.Results[0].Ref.ID != brief {
		f.t.Fatalf("publish result addresses %s", pc.Results[0].Ref.ID)
	}
	pdoc, err := pipeline.DecodeDocument(pc.Results[0].Record)
	if err != nil || pdoc.Fields["status"] != "published" || pdoc.Fields["approved_text"] != true {
		f.t.Fatalf("published brief image: status=%v err=%v", pdoc.Fields["status"], err)
	}
	if bead := f.getBead("o1-readback-published", reader, brief); bead["status"] != "published" || bead["type"] != typeBrief {
		f.t.Fatalf("published brief readback: status=%v type=%v", bead["status"], bead["type"])
	}

	f.replay("o1-publish-replay", author, "node.transition", transition(brief, "publish"), publishKey, published)
	changed := transition(brief, "publish")
	changed["expect"] = []any{object{"ref": idRef(brief), "revision": pc.Revision}}
	f.refuse("o1-publish-changed-payload", author, "node.transition", changed, publishKey, refusal("idempotency_key_reused"))
	f.refuse("o1-publish-equal-transition", author, "node.transition", transition(brief, "publish"), key(f.cell+"/publish-again"),
		refusal("precondition_failed").with(object{"reason": "equal_transition"}))

	f.reopen("o1-cold-reopen")
	f.replay("o1-publish-cold-replay", author, "node.transition", transition(brief, "publish"), publishKey, published)
	if bead := f.getBead("o1-readback-after-reopen", reader, brief); bead["status"] != "published" {
		f.t.Fatalf("published brief after reopen: status=%v", bead["status"])
	}
}

package v1ordinary_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
)

// TestO2CloseAlias: on the installed host, bead.close on a stock issue keeps
// its original method, the installed fixed close authority refuses any
// explicit status selector (even the default one) with zero writes, the
// default User close commits, a replay after a lost response returns the
// original result bytes, a changed payload with the same key refuses, and a
// cold reopen replays the original.
func TestO2CloseAlias(t *testing.T) { runCell(t, cellO2, testO2CloseAlias) }

func testO2CloseAlias(f *fixture) {
	issue := f.createIssue("o2-create-issue", author, "V1 close alias issue", 2)

	// Explicit selectors, including the one equal to the close slot.
	for _, target := range []string{"done", "canceled"} {
		f.refuse("o2-explicit-selector-"+target, owner, "bead.close",
			object{"id": idRef(issue), "reason": "explicit selector " + target, "targetStatus": target}, key(f.cell+"/explicit-"+target), refusal("forbidden"))
		f.refuse("o2-explicit-batch-selector-"+target, owner, "tx.apply",
			object{"changeSet": object{"ops": []any{object{"kind": "close", "target": idRef(issue), "targetStatus": target, "reason": "explicit batch selector " + target}}}},
			key(f.cell+"/explicit-batch-"+target), refusal("forbidden"))
	}

	// Default close by the exact User grant. The client loses this response:
	// it is kept only as the evidence the replays must reproduce.
	reason := "V1 default close"
	params := object{"id": idRef(issue), "reason": reason}
	closeKey := key(f.cell + "/default-close")
	lost := f.write("o2-default-close-response-lost", owner, "bead.close", params, closeKey, model.EventBeadClosed)
	f.closeImage(lost, issue, reason)
	if bead := f.getBead("o2-readback-closed", reader, issue); bead["status"] != "done" {
		f.t.Fatalf("closed issue readback status = %v, want done", bead["status"])
	}
	f.replay("o2-replay-after-response-loss", owner, "bead.close", params, closeKey, lost)
	f.refuse("o2-changed-payload-same-key", owner, "bead.close", object{"id": idRef(issue), "reason": "a different reason"}, closeKey, refusal("idempotency_key_reused"))

	f.reopen("o2-cold-reopen")
	f.replay("o2-cold-replay", owner, "bead.close", params, closeKey, lost)
	if bead := f.getBead("o2-readback-after-reopen", reader, issue); bead["status"] != "done" {
		f.t.Fatalf("closed issue readback after reopen = %v, want done", bead["status"])
	}
}

// createIssue creates one stock issue through the public create route as a
// sponsored Agent (CP7 project membership through Hierarchy) and returns its
// immutable ID.
func (f *fixture) createIssue(step string, by model.PrincipalRef, title string, priority int) string {
	f.t.Helper()
	r := f.write(step, by, "bead.create", object{"type": "issue", "fields": object{"title": title, "priority": priority}}, key(f.cell+"/"+step), model.EventBeadCreated)
	c := f.commitOf(r, 1)
	id := c.Results[0].Ref.ID
	if id == "" {
		f.t.Fatalf("%s: create returned no immutable ID", step)
	}
	doc, err := pipeline.DecodeDocument(c.Results[0].Record)
	if err != nil || doc.Type != "issue" || doc.Project != project || doc.Fields["status"] != "todo" || doc.Fields["title"] != title {
		f.t.Fatalf("%s: created issue image differs: %v", step, err)
	}
	return id
}

// closeImage checks the close commit: every result addresses the issue, the
// final image is in the close slot with a close time and exactly one reason
// comment by the authenticated User.
func (f *fixture) closeImage(r reply, id, reason string) {
	f.t.Helper()
	c := f.commitOf(r, -1)
	if len(c.Results) == 0 {
		f.t.Fatalf("%s: close returned no image", r.step)
	}
	for _, result := range c.Results {
		if result.Ref.ID != id {
			f.t.Fatalf("%s: close result addresses %s", r.step, result.Ref.ID)
		}
	}
	doc, err := pipeline.DecodeDocument(c.Results[len(c.Results)-1].Record)
	if err != nil {
		f.t.Fatal(err)
	}
	if doc.Fields["status"] != "done" || doc.ClosedAt == nil || len(doc.Comments) != 1 || doc.Comments[0].Body != reason ||
		!reflect.DeepEqual(doc.Comments[0].Principal, owner) {
		f.t.Fatalf("%s: close image status=%v closedAt=%v comments=%d", r.step, doc.Fields["status"], doc.ClosedAt, len(doc.Comments))
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(r.result(), &result); err != nil || len(result["revision"]) == 0 || bytes.Equal(result["results"], []byte("null")) {
		f.t.Fatalf("%s: close commit shape: %v", r.step, err)
	}
}

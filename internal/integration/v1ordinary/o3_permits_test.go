//go:build v1ordinary_full

package v1ordinary_test

import (
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// TestO3Permits: CP7 alone grants no create. On a second host built on the
// same store with the same configuration but without the V1 extension (the
// extension host is stopped first), the author's release and brief creates
// are refused forbidden with zero allocation: head, changesets, records,
// versions, checkpoints, receipts and the SQL digest are unchanged, and no
// typed route is bound. With the extension and its explicit permits
// installed, the identical release request (same key) succeeds. A principal
// without the publish tuple is refused forbidden on node.transition; the
// author, who holds it, commits.
func TestO3Permits(t *testing.T) { runCell(t, cellO3, testO3Permits) }

func testO3Permits(f *fixture) {
	digest := artifactDigest("o3-release")
	releaseKey := key(f.cell + "/release")

	f.rebind(hostOptions{Extensions: false, Lifecycle: true})
	f.refuse("o3-cp7-alone-release-create", author, "bead.create", releaseFields(digest, nil), releaseKey, refusal("forbidden"))
	f.refuse("o3-cp7-alone-brief-create", author, "bead.create", object{"type": typeBrief, "fields": object{"approved_text": true}}, key(f.cell+"/cp7-brief"), refusal("forbidden"))
	f.refuse("o3-cp7-alone-no-typed-route", author, "node.transition", transition("pl-00000000000000000000000000000000", "publish"), key(f.cell+"/cp7-transition"), refusal("method_not_found"))

	f.rebind(installed)
	g := f.createRelease("o3-extension-release-create", digest, releaseKey)
	f.requireNewGateKeys("o3-extension-release-create", g, f.lastBefore, f.lastAfter)

	brief := f.commitOf(f.write("o3-create-brief", author, "bead.create", object{"type": typeBrief, "fields": object{"approved_text": true}}, key(f.cell+"/brief"), model.EventBeadCreated), 1).Results[0].Ref.ID
	f.refuse("o3-publish-without-tuple", worker, "node.transition", transition(brief, "publish"), key(f.cell+"/publish-worker"), refusal("forbidden"))
	published := f.write("o3-publish-with-tuple", author, "node.transition", transition(brief, "publish"), key(f.cell+"/publish-author"), model.EventBeadUpdated)
	if c := f.commitOf(published, 1); c.Results[0].Ref.ID != brief {
		f.t.Fatalf("publish result addresses %s", c.Results[0].Ref.ID)
	}
	if bead := f.getBead("o3-readback-published", reader, brief); bead["status"] != "published" {
		f.t.Fatalf("published brief readback: status=%v", bead["status"])
	}
}

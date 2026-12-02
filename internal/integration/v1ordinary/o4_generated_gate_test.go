package v1ordinary_test

import (
	"reflect"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

// TestO4GeneratedGate: a guarded release create by the permitted author
// generates, in the same transaction, exactly one pending review gate with
// the host-derived name in the release's project, one protected review_gate
// link, and the sealed instance (epoch 1, workload commitment, duty
// guarded_subject_author with the authenticated actor and exact sponsor,
// statement classes) plus the subject index in the checkpoint plane, with no
// presence or ceremony key. Eight concurrent same-key requests return
// identical result bytes and one subject and one gate. Deploy without a
// sealed decision refuses. Manual retargets and injected gates write nothing.
func TestO4GeneratedGate(t *testing.T) { runCell(t, cellO4, testO4GeneratedGate) }

func testO4GeneratedGate(f *fixture) {
	digest := artifactDigest("o4-release-1")
	createKey := key(f.cell + "/release-1")
	params := releaseFields(digest, nil)

	// Concurrent same-key retries: one subject, one gate, identical bytes.
	replies := f.concurrentSameKey(call{step: "o4-concurrent-same-key-create", by: author, method: "bead.create", params: params, key: createKey}, 8)
	var first reply
	for _, r := range replies {
		if !r.replayed {
			first = r
		}
	}
	g := f.guardedCreate(first, digest, f.lastAfter)
	f.requireNewGateKeys("o4-concurrent-same-key-create", g, f.lastBefore, f.lastAfter)
	if n := len(f.lastAfter.recordsOfType(typeRelease)); n != 1 {
		f.t.Fatalf("concurrent create stored %d releases, want 1", n)
	}
	if n := len(f.lastAfter.recordsOfType(typeReview)); n != 1 {
		f.t.Fatalf("concurrent create stored %d reviews, want 1", n)
	}
	scope := f.track(author, "bead.create", createKey)
	f.requireReceipt("o4-concurrent-same-key-create", scope, g.Commit, g.Change)

	// Readback: public projection, then the sealed checkpoint state.
	f.publicGate("o4-readback-public", g)
	sealed := f.sealedInstance("o4-readback-sealed", g)
	f.replay("o4-create-replay", author, "bead.create", params, createKey, first)

	// The generated gate blocks the obligated action: no sealed decision.
	f.refuse("o4-deploy-without-decision", author, "node.transition", transition(g.Subject, "deploy"), key(f.cell+"/deploy"),
		refusal("precondition_failed").with(object{"reason": "obligation_unsatisfied"}))

	// A second guarded subject supplies a foreign gate for retarget attempts.
	other := f.createRelease("o4-create-release-2", artifactDigest("o4-release-2"), key(f.cell+"/release-2"))
	f.requireNewGateKeys("o4-create-release-2", other, f.lastBefore, f.lastAfter)

	// Manual retarget of the protected edge or gate binding. On this host CP7
	// grants Modify on beads only for bead.claim, bead.claimNext and
	// bead.update, so no principal holds a bead.link, bead.unlink or tx.apply
	// link permit: authorization always refuses these first, with forbidden,
	// and writes nothing. The typed protected_relation refusal behind it is
	// therefore not reachable on this public wire; it is recorded NOT_RUN
	// below with its unit coverage.
	relation := refusal("forbidden")
	f.refuse("o4-retarget-bead-link", author, "bead.link", object{"from": idRef(g.Subject), "to": idRef(other.Gate), "kind": "review_gate"}, key(f.cell+"/link"), relation)
	f.refuse("o4-retarget-bead-unlink", author, "bead.unlink", object{"from": idRef(g.Subject), "to": idRef(g.Gate), "kind": "review_gate"}, key(f.cell+"/unlink"), relation)
	f.refuse("o4-retarget-tx-link", author, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "link", "from": idRef(g.Subject), "to": idRef(other.Gate), "linkKind": "review_gate"}}}}, key(f.cell+"/tx-link"), relation)
	f.refuse("o4-retarget-tx-unlink", author, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "unlink", "from": idRef(g.Subject), "to": idRef(g.Gate), "linkKind": "review_gate"}}}}, key(f.cell+"/tx-unlink"), relation)
	f.notRun("o4-protected-relation-at-public-wire",
		"authorization refuses every caller link and unlink first: CP7 grants no bead.link, bead.unlink or tx.apply link to any principal of this host",
		"internal/core/pipeline/generated_gate_test.go TestCallerOperationsCannotTouchGeneratedGateState and TestGateEndpointIsHiddenUntilAuthorized")
	f.refuse("o4-retarget-update-gate", author, "bead.update", object{"id": idRef(g.Gate), "fields": object{"title": "retargeted gate"}}, key(f.cell+"/update-gate"),
		refusal("protected_record").with(object{"reason": "protected_gate"}))
	f.refuse("o4-retarget-update-binding", author, "bead.update", object{"id": idRef(g.Subject), "fields": object{"gate": idRef(other.Gate)}}, key(f.cell+"/update-binding"),
		refusal("protected_record").with(object{"reason": "protected_field", "path": "fields.gate"}))

	// Injected gates: a caller review, a caller gate in a batch (with and
	// without a caller review_gate edge; the author holds the release and
	// review create permits, so the typed creates prepared up to the caller
	// review pass AuthorizeBefore and the parked generated_gate refusal is
	// released), and caller-supplied sealed members on the subject.
	f.refuse("o4-inject-review-create", author, "bead.create", object{"type": typeReview, "fields": object{}}, key(f.cell+"/inject-review"),
		refusal("protected_record").with(object{"reason": "generated_gate"}))
	f.refuse("o4-inject-batch-review", author, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "create", "key": "subject", "type": typeRelease, "fields": object{"artifact_digest": artifactDigest("o4-inject")}},
		object{"kind": "create", "key": "gate", "type": typeReview, "fields": object{}},
	}}}, key(f.cell+"/inject-batch"), refusal("protected_record").with(object{"reason": "generated_gate"}))
	f.refuse("o4-inject-batch-review-and-edge", author, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "create", "key": "subject", "type": typeRelease, "fields": object{"artifact_digest": artifactDigest("o4-inject-edge")}},
		object{"kind": "create", "key": "gate", "type": typeReview, "fields": object{}},
		object{"kind": "link", "from": object{"key": "subject"}, "to": object{"key": "gate"}, "linkKind": "review_gate"},
	}}}, key(f.cell+"/inject-batch-edge"), refusal("protected_record").with(object{"reason": "generated_gate"}))
	for _, member := range []struct {
		name  string
		value any
	}{
		{"gate", idRef(g.Gate)},
		{"epoch", 1},
		{"workload", object{"artifact_digest": digest}},
		{"duty", object{"name": "guarded_subject_author", "actor": object{"kind": "agent", "id": author.ID}}},
		{"decision", "accepted"},
	} {
		f.refuse("o4-inject-field-"+member.name, author, "bead.create", releaseFields(artifactDigest("o4-inject-"+member.name), object{member.name: member.value}),
			key(f.cell+"/inject-field-"+member.name), refusal("protected_record").with(object{"reason": "protected_field", "path": "fields." + member.name}))
	}

	// Nothing above moved the gate: the public link, the review node and the
	// sealed instance are unchanged.
	f.publicGate("o4-readback-public-after", g)
	if again := f.sealedInstance("o4-readback-sealed-after", g); !reflect.DeepEqual(again, sealed) {
		f.t.Fatal("sealed instance changed after refused retarget and injection attempts")
	}
	reader, err := gatestate.NewReader(f.store)
	if err != nil {
		f.t.Fatal(err)
	}
	if index, _, found, err := reader.Subject(f.ctx, model.RefByID(other.Subject, model.Natural64(0))); err != nil || !found || len(index.Bindings) != 1 || index.Bindings[0].Gate.ID != other.Gate {
		f.t.Fatalf("second subject index changed: found=%v err=%v", found, err)
	}
}

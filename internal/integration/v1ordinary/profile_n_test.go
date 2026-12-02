package v1ordinary_test

import (
	"reflect"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// TestO4GeneratedGateN (cell O4-generated-gate/N): the manual-retarget and
// injected-gate protections, shown on the public wire. The guarded subjects
// and their generated gates are created on Profile I by the permitted author
// (so every sealed duty is the verified author); the same store is then
// served by Profile N, the stock no-authorizer ordinary binding, where
// bead.link, bead.unlink and tx.apply reach the Writer for the named User
// user:v1-owner. A no-authorizer host admits no Agent (authn treats every
// Agent as scoped, and a scoped principal needs an installed authorization
// plugin), so the User is the named principal on this profile.
// Positive controls first show that the route admits those ordinary methods;
// then every retarget of the protected review_gate edge or the gate node and
// every injected gate is refused by the Writer's protection (protected_record
// with the designed reason) and writes nothing (complete driver state and SQL
// digests unchanged).
func TestO4GeneratedGateN(t *testing.T) { runCell(t, cellO4N, testO4GeneratedGateN) }

func testO4GeneratedGateN(f *fixture) {
	g := f.createRelease("o4n-create-release", artifactDigest("o4n-release"), key(f.cell+"/release"))
	f.requireNewGateKeys("o4n-create-release", g, f.lastBefore, f.lastAfter)
	other := f.createRelease("o4n-create-release-2", artifactDigest("o4n-release-2"), key(f.cell+"/release-2"))
	f.requireNewGateKeys("o4n-create-release-2", other, f.lastBefore, f.lastAfter)
	sealed := f.sealedInstance("o4n-readback-sealed", g)

	f.rebind(profileN)

	// Controls: Profile N admits ordinary link, unlink and tx.apply links.
	a := f.createIssue("o4n-control-create-issue-a", owner, "O4/N control a", 2)
	b := f.createIssue("o4n-control-create-issue-b", owner, "O4/N control b", 2)
	f.write("o4n-control-bead-link", owner, "bead.link", object{"from": idRef(a), "to": idRef(b), "kind": "blocks"}, key(f.cell+"/control-link"), model.EventBeadLinked)
	f.write("o4n-control-bead-unlink", owner, "bead.unlink", object{"from": idRef(a), "to": idRef(b), "kind": "blocks"}, key(f.cell+"/control-unlink"), model.EventBeadUnlinked)
	f.write("o4n-control-tx-link", owner, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "link", "from": idRef(a), "to": idRef(b), "linkKind": "related"}}}}, key(f.cell+"/control-tx-link"), model.EventBeadLinked)

	relation := refusal("protected_record").with(object{"reason": "protected_relation"})
	gateNode := refusal("protected_record").with(object{"reason": "protected_gate"})

	// Manual retarget of the protected edge: attach a second gate, detach
	// the generated gate, swap gates in one batch, re-kind the edge, and add
	// the relation from a foreign source.
	f.refuse("o4n-retarget-bead-link", owner, "bead.link", object{"from": idRef(g.Subject), "to": idRef(other.Gate), "kind": "review_gate"}, key(f.cell+"/link"), relation)
	f.refuse("o4n-retarget-bead-unlink", owner, "bead.unlink", object{"from": idRef(g.Subject), "to": idRef(g.Gate), "kind": "review_gate"}, key(f.cell+"/unlink"), relation)
	f.refuse("o4n-retarget-tx-link", owner, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "link", "from": idRef(g.Subject), "to": idRef(other.Gate), "linkKind": "review_gate"}}}}, key(f.cell+"/tx-link"), relation)
	f.refuse("o4n-retarget-tx-unlink", owner, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "unlink", "from": idRef(g.Subject), "to": idRef(g.Gate), "linkKind": "review_gate"}}}}, key(f.cell+"/tx-unlink"), relation)
	f.refuse("o4n-retarget-tx-swap", owner, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "unlink", "from": idRef(g.Subject), "to": idRef(g.Gate), "linkKind": "review_gate"},
		object{"kind": "link", "from": idRef(g.Subject), "to": idRef(other.Gate), "linkKind": "review_gate"}}}}, key(f.cell+"/tx-swap"), relation)
	f.refuse("o4n-retarget-rekind", owner, "bead.link", object{"from": idRef(g.Subject), "to": idRef(g.Gate), "kind": "blocks"}, key(f.cell+"/rekind"), relation)
	f.refuse("o4n-retarget-foreign-source", owner, "bead.link", object{"from": idRef(a), "to": idRef(g.Gate), "kind": "review_gate"}, key(f.cell+"/foreign-source"), relation)
	// Retarget through the gate node or by removing the subject.
	f.refuse("o4n-retarget-update-gate", owner, "bead.update", object{"id": idRef(g.Gate), "fields": object{"title": "retargeted gate"}}, key(f.cell+"/update-gate"), gateNode)
	f.refuse("o4n-retarget-close-gate", owner, "bead.close", object{"id": idRef(g.Gate), "reason": "manual decision"}, key(f.cell+"/close-gate"), gateNode)
	f.refuse("o4n-retarget-tx-patch-gate", owner, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "patch", "target": idRef(g.Gate), "fields": object{"title": "batch retarget"}}}}}, key(f.cell+"/tx-patch-gate"), gateNode)
	f.refuse("o4n-delete-gate", owner, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "delete", "target": idRef(g.Gate)}}}}, key(f.cell+"/delete-gate"), gateNode)
	f.refuse("o4n-delete-subject", owner, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "delete", "target": idRef(g.Subject)}}}}, key(f.cell+"/delete-subject"), relation)
	f.refuse("o4n-retarget-update-binding", owner, "bead.update", object{"id": idRef(g.Subject), "fields": object{"gate": idRef(other.Gate)}}, key(f.cell+"/update-binding"),
		refusal("protected_record").with(object{"reason": "protected_field", "path": "fields.gate"}))

	// Injected gates: a caller review, a caller gate and edge in one batch,
	// and caller-supplied sealed members on a new subject.
	f.refuse("o4n-inject-review-create", owner, "bead.create", object{"type": typeReview, "fields": object{}}, key(f.cell+"/inject-review"),
		refusal("protected_record").with(object{"reason": "generated_gate"}))
	f.refuse("o4n-inject-batch-review-and-edge", owner, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "create", "key": "subject", "type": typeRelease, "fields": object{"artifact_digest": artifactDigest("o4n-inject-edge")}},
		object{"kind": "create", "key": "gate", "type": typeReview, "fields": object{}},
		object{"kind": "link", "from": object{"key": "subject"}, "to": object{"key": "gate"}, "linkKind": "review_gate"},
	}}}, key(f.cell+"/inject-batch-edge"), refusal("protected_record").with(object{"reason": "generated_gate"}))
	f.refuse("o4n-inject-existing-gate-edge", owner, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "create", "key": "subject", "type": typeRelease, "fields": object{"artifact_digest": artifactDigest("o4n-inject-existing")}},
		object{"kind": "link", "from": object{"key": "subject"}, "to": idRef(g.Gate), "linkKind": "review_gate"},
	}}}, key(f.cell+"/inject-existing-gate"), relation)
	for _, member := range []struct {
		name  string
		value any
	}{
		{"gate", idRef(g.Gate)},
		{"epoch", 1},
		{"workload", object{"artifact_digest": artifactDigest("o4n-forged")}},
		{"duty", object{"name": "guarded_subject_author", "actor": object{"kind": "agent", "id": author.ID}}},
		{"decision", "accepted"},
	} {
		f.refuse("o4n-inject-field-"+member.name, owner, "bead.create", releaseFields(artifactDigest("o4n-inject-"+member.name), object{member.name: member.value}),
			key(f.cell+"/inject-field-"+member.name), refusal("protected_record").with(object{"reason": "protected_field", "path": "fields." + member.name}))
	}

	// Nothing above moved either gate: the public links and review nodes and
	// the sealed instances are unchanged.
	f.publicGate("o4n-readback-public-after", g)
	f.publicGate("o4n-readback-public-after-other", other)
	if again := f.sealedInstance("o4n-readback-sealed-after", g); !reflect.DeepEqual(again, sealed) {
		f.t.Fatal("sealed instance changed after refused retarget and injection attempts on Profile N")
	}
}

// TestO5ProtectedFieldsN (cell O5-protected-fields/N): ordinary create,
// update and tx.apply batch attempts at the protected gate fields, shown on
// the public wire. The guarded subject is created on Profile I; on Profile N
// (no authorizer; the named User user:v1-owner, since such a host admits no
// Agent) controls first show that ordinary updates and tx.apply patches of an
// ordinary field commit, then every create, update and batch
// touching a host-reserved gate path (decision, epoch, duty, workload, gate),
// the create-only workload field after creation, or the gate node's decision
// status is refused by the Writer's protection with zero writes, including a
// set-then-restore inside one batch whose final image equals the stored one.
func TestO5ProtectedFieldsN(t *testing.T) { runCell(t, cellO5N, testO5ProtectedFieldsN) }

func testO5ProtectedFieldsN(f *fixture) {
	digest := artifactDigest("o5n-release")
	g := f.createRelease("o5n-create-release", digest, key(f.cell+"/release"))
	f.requireNewGateKeys("o5n-create-release", g, f.lastBefore, f.lastAfter)
	sealed := f.sealedInstance("o5n-readback-sealed", g)

	f.rebind(profileN)

	// Controls: an ordinary field of the subject changes through bead.update
	// and through a tx.apply patch on Profile N.
	f.write("o5n-control-update-title", owner, "bead.update", object{"id": idRef(g.Subject), "fields": object{"title": "O5/N renamed"}}, key(f.cell+"/control-update"), model.EventBeadUpdated)
	f.write("o5n-control-tx-patch-title", owner, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "patch", "target": idRef(g.Subject), "fields": object{"title": "O5/N batch renamed"}}}}}, key(f.cell+"/control-tx-patch"), model.EventBeadUpdated)
	stored, _ := f.lastAfter.record(g.Subject)
	gateStored, _ := f.lastAfter.record(g.Gate)

	protectedField := func(name string) want {
		return refusal("protected_record").with(object{"reason": "protected_field", "path": "fields." + name})
	}
	createOnly := refusal("protected_record").with(object{"reason": "create_only_field", "path": "fields.artifact_digest"})
	for _, member := range []struct {
		name  string
		value any
	}{
		{"decision", "accepted"},
		{"epoch", 2},
		{"duty", object{"name": "guarded_subject_author", "actor": object{"kind": "user", "id": owner.ID}}},
		{"workload", object{"artifact_digest": artifactDigest("o5n-forged")}},
		{"gate", idRef(g.Gate)},
	} {
		f.refuse("o5n-create-"+member.name, owner, "bead.create", releaseFields(artifactDigest("o5n-create-"+member.name), map[string]any{member.name: member.value}),
			key(f.cell+"/create-"+member.name), protectedField(member.name))
		f.refuse("o5n-update-"+member.name, owner, "bead.update", object{"id": idRef(g.Subject), "fields": object{member.name: member.value}},
			key(f.cell+"/update-"+member.name), protectedField(member.name))
		f.refuse("o5n-batch-set-"+member.name, owner, "tx.apply", object{"changeSet": object{"ops": []any{
			object{"kind": "patch", "target": idRef(g.Subject), "fields": object{member.name: member.value}}}}},
			key(f.cell+"/batch-set-"+member.name), protectedField(member.name))
		f.refuse("o5n-batch-set-restore-"+member.name, owner, "tx.apply", object{"changeSet": object{"ops": []any{
			object{"kind": "patch", "target": idRef(g.Subject), "fields": object{member.name: member.value}},
			object{"kind": "patch", "target": idRef(g.Subject), "fields": object{member.name: nil}}}}},
			key(f.cell+"/batch-set-restore-"+member.name), protectedField(member.name))
		f.refuse("o5n-batch-create-"+member.name, owner, "tx.apply", object{"changeSet": object{"ops": []any{
			object{"kind": "create", "type": typeRelease, "fields": object{"artifact_digest": artifactDigest("o5n-batch-" + member.name), member.name: member.value}}}}},
			key(f.cell+"/batch-create-"+member.name), protectedField(member.name))
	}
	// The create-only workload field after creation, changed or unchanged,
	// directly and as a set-then-restore inside one batch.
	f.refuse("o5n-update-create-only", owner, "bead.update", object{"id": idRef(g.Subject), "fields": object{"artifact_digest": artifactDigest("o5n-changed")}},
		key(f.cell+"/update-create-only"), createOnly)
	f.refuse("o5n-update-create-only-unchanged", owner, "bead.update", object{"id": idRef(g.Subject), "fields": object{"artifact_digest": digest}},
		key(f.cell+"/update-create-only-unchanged"), createOnly)
	f.refuse("o5n-batch-set-restore-create-only", owner, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "patch", "target": idRef(g.Subject), "fields": object{"artifact_digest": artifactDigest("o5n-swap")}},
		object{"kind": "patch", "target": idRef(g.Subject), "fields": object{"artifact_digest": digest}}}}},
		key(f.cell+"/batch-set-restore-create-only"), createOnly)
	// The gate node's status is its visible decision: an ordinary update or
	// batch patch of it is refused before any typed rule runs.
	f.refuse("o5n-update-gate-decision-status", owner, "bead.update", object{"id": idRef(g.Gate), "fields": object{"status": "accepted"}},
		key(f.cell+"/update-gate-status"), refusal("protected_record").with(object{"reason": "protected_gate"}))
	f.refuse("o5n-batch-gate-decision-status", owner, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "patch", "target": idRef(g.Gate), "fields": object{"status": "declined"}}}}},
		key(f.cell+"/batch-gate-status"), refusal("protected_record").with(object{"reason": "protected_gate"}))

	// Nothing moved: the stored subject and gate rows and the sealed instance.
	after := f.state()
	if now, ok := after.record(g.Subject); !ok || !reflect.DeepEqual(now, stored) {
		f.t.Fatal("refused protected-field writes changed the stored subject on Profile N")
	}
	if now, ok := after.record(g.Gate); !ok || !reflect.DeepEqual(now, gateStored) {
		f.t.Fatal("refused protected-field writes changed the stored gate on Profile N")
	}
	if again := f.sealedInstance("o5n-readback-sealed-after", g); !reflect.DeepEqual(again, sealed) {
		f.t.Fatal("refused protected-field writes changed the sealed instance on Profile N")
	}
}

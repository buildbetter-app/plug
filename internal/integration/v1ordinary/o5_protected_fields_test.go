package v1ordinary_test

import (
	"reflect"
	"testing"
)

// TestO5ProtectedFields: ordinary bead.create, bead.update and an owned-create
// tx.apply that touch a host-reserved gate path (fields.decision, epoch,
// duty, workload, gate) or the create-only workload field after creation
// refuse protected_record with zero writes, including an update writing the
// unchanged value. A set-then-restore inside one tx.apply writes nothing too,
// but on this host it is refused forbidden: CP7 grants no principal a
// tx.apply patch, so authorization refuses before the typed touch rule runs,
// and that rule is recorded NOT_RUN at the public wire with its unit
// coverage. The stored subject, its gate and the sealed instance are
// unchanged afterwards.
func TestO5ProtectedFields(t *testing.T) { runCell(t, cellO5, testO5ProtectedFields) }

func testO5ProtectedFields(f *fixture) {
	digest := artifactDigest("o5-release")
	g := f.createRelease("o5-create-release", digest, key(f.cell+"/release"))
	f.requireNewGateKeys("o5-create-release", g, f.lastBefore, f.lastAfter)
	sealed := f.sealedInstance("o5-readback-sealed", g)
	stored, _ := f.lastAfter.record(g.Subject)

	reserved := []struct {
		name  string
		value any
	}{
		{"decision", "accepted"},
		{"epoch", 2},
		{"duty", object{"name": "guarded_subject_author", "actor": object{"kind": "user", "id": owner.ID}}},
		{"workload", object{"artifact_digest": artifactDigest("o5-forged")}},
		{"gate", idRef(g.Gate)},
	}
	protectedField := func(name string) want {
		return refusal("protected_record").with(object{"reason": "protected_field", "path": "fields." + name})
	}
	createOnly := refusal("protected_record").with(object{"reason": "create_only_field", "path": "fields.artifact_digest"})

	// bead.create: the permitted author may create a release, never with a
	// reserved member.
	for _, member := range reserved {
		f.refuse("o5-create-"+member.name, author, "bead.create", releaseFields(artifactDigest("o5-create-"+member.name), map[string]any{member.name: member.value}),
			key(f.cell+"/create-"+member.name), protectedField(member.name))
	}
	// bead.update by the CP7 Agent (who may update the release): reserved
	// members and the create-only field, including its unchanged value.
	for _, member := range reserved {
		f.refuse("o5-update-"+member.name, author, "bead.update", object{"id": idRef(g.Subject), "fields": object{member.name: member.value}},
			key(f.cell+"/update-"+member.name), protectedField(member.name))
	}
	f.refuse("o5-update-create-only", author, "bead.update", object{"id": idRef(g.Subject), "fields": object{"artifact_digest": artifactDigest("o5-changed")}},
		key(f.cell+"/update-create-only"), createOnly)
	f.refuse("o5-update-create-only-unchanged", author, "bead.update", object{"id": idRef(g.Subject), "fields": object{"artifact_digest": digest}},
		key(f.cell+"/update-create-only-unchanged"), createOnly)

	// tx.apply: an owned-create batch carrying a reserved member.
	f.refuse("o5-batch-create-gate", author, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "create", "type": typeRelease, "fields": object{"artifact_digest": artifactDigest("o5-batch"), "gate": idRef(g.Gate)}},
	}}}, key(f.cell+"/batch-create-gate"), protectedField("gate"))
	// tx.apply set-then-restore inside one batch. CP7 grants no principal of
	// this host a tx.apply patch, so authorization refuses first, with
	// forbidden, and nothing is written. The typed touch rule (the touch
	// refuses even though the final image equals the stored one) is not
	// reachable here and is recorded NOT_RUN.
	f.refuse("o5-batch-set-restore-create-only", author, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "patch", "target": idRef(g.Subject), "fields": object{"artifact_digest": artifactDigest("o5-swap")}},
		object{"kind": "patch", "target": idRef(g.Subject), "fields": object{"artifact_digest": digest}},
	}}}, key(f.cell+"/batch-set-restore-create-only"), refusal("forbidden"))
	f.refuse("o5-batch-set-restore-decision", author, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "patch", "target": idRef(g.Subject), "fields": object{"decision": "accepted"}},
		object{"kind": "patch", "target": idRef(g.Subject), "fields": object{"decision": nil}},
	}}}, key(f.cell+"/batch-set-restore-decision"), refusal("forbidden"))
	f.notRun("o5-touch-then-restore-at-public-wire",
		"authorization refuses every tx.apply patch first: CP7 grants no tx.apply patch to any principal of this host",
		"internal/core/service/edition2_ontology_test.go TestEdition2CreateAndProtectedFieldRefusals (set-then-restore of create_only_field and protected_field)")
	// A new subject touched and restored in the same batch as its create:
	// the authorization classifier refuses mixed typed creates and patches.
	f.refuse("o5-batch-create-set-restore", author, "tx.apply", object{"changeSet": object{"ops": []any{
		object{"kind": "create", "key": "subject", "type": typeRelease, "fields": object{"artifact_digest": artifactDigest("o5-batch-new")}},
		object{"kind": "patch", "target": object{"key": "subject"}, "fields": object{"epoch": 3}},
		object{"kind": "patch", "target": object{"key": "subject"}, "fields": object{"epoch": nil}},
	}}}, key(f.cell+"/batch-create-set-restore"), refusal("forbidden"))

	// Nothing moved: the stored subject row and the sealed instance.
	after := f.state()
	if now, ok := after.record(g.Subject); !ok || !reflect.DeepEqual(now, stored) {
		f.t.Fatal("refused protected-field writes changed the stored subject")
	}
	if again := f.sealedInstance("o5-readback-sealed-after", g); !reflect.DeepEqual(again, sealed) {
		f.t.Fatal("refused protected-field writes changed the sealed instance")
	}
}

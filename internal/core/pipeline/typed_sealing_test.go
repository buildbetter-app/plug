package pipeline_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// compiledLayer compiles the embedded V1 extension document after mutate
// edits its decoded form, exactly as a host would compile a configured
// document.
func compiledLayer(t *testing.T, mutate func(document map[string]any)) *edition2.Catalog {
	t.Helper()
	var document map[string]any
	decoder := json.NewDecoder(bytes.NewReader(edition2.V1ExtensionDocument()))
	decoder.UseNumber()
	if err := decoder.Decode(&document); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(document)
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	layer, err := edition2.Compile(raw)
	if err != nil {
		t.Fatalf("compile the edited V1 document: %v", err)
	}
	return layer
}

// member walks nested objects of a decoded document.
func member(t *testing.T, document map[string]any, path ...string) map[string]any {
	t.Helper()
	current := document
	for _, key := range path {
		next, ok := current[key].(map[string]any)
		if !ok {
			t.Fatalf("document has no object at %s", strings.Join(path, "."))
		}
		current = next
	}
	return current
}

// openCompiledHost is openTypedHost with a compiled layer.
func openCompiledHost(t *testing.T, engine string, layer *edition2.Catalog) *typedHost {
	t.Helper()
	h := openTypedHost(t, engine)
	h.layer = layer
	h.rules = typedOntology(t, layer)
	h.writer = h.newWriter(h.rules)
	return h
}

func compiledEngines(t *testing.T, layer *edition2.Catalog, run func(*testing.T, *typedHost)) {
	for _, engine := range []string{"memory", "sqlite"} {
		t.Run(engine, func(t *testing.T) { run(t, openCompiledHost(t, engine, layer)) })
	}
}

// sealedFor reads back the subject's generated gate and its sealed deploy
// instance through the checkpoint plane (labelled readback).
func (h *typedHost) sealedFor(subject model.Ref) (model.Ref, gatestate.Instance) {
	h.t.Helper()
	links := h.doc(subject).Links
	if len(links) != 1 || links[0].Kind != "review_gate" {
		h.t.Fatalf("subject links = %#v", links)
	}
	reader, err := gatestate.NewReader(h.store)
	if err != nil {
		h.t.Fatal(err)
	}
	instance, _, found, err := reader.InstanceForSubject(h.ctx, subject, "deploy")
	if err != nil || !found {
		h.t.Fatalf("sealed instance of %s: found=%v err=%v", subject.ID, found, err)
	}
	return model.Ref{ID: links[0].To.ID}, instance
}

// Sealed numeric workload values read back from the checkpoint plane with
// their exact sealed text, so the commitment recomputed from a read-back
// instance equals the sealed one (the hook contract verifies exactly that).
func TestSealedWorkloadNumbersReadBackExactly(t *testing.T) {
	layer := compiledLayer(t, func(document map[string]any) {
		fields := member(t, document, "types", "release", "fields")
		fields["artifact_size"] = map[string]any{"type": "integer", "required": true, "write": "create_only"}
		obligation := member(t, document, "workflows", "shipment", "actions", "deploy", "obligation")
		obligation["workload_fields"] = []any{"artifact_digest", "artifact_size"}
	})
	compiledEngines(t, layer, func(t *testing.T, h *typedHost) {
		for i, size := range []json.Number{"9007199254740993", "12345678901234567890", "1.0", "1e400", "42"} {
			create := createOp("release", "", map[string]any{"artifact_digest": fmt.Sprintf("sha256:size-%d", i), "artifact_size": size, "title": "sized release"})
			commit := h.commit(typedAuthor, "bead.create", typedKey(500+i), create)
			subject := commit.Results[0].Ref
			_, instance := h.sealedFor(subject)
			got, ok := instance.WorkloadInputs["artifact_size"].(json.Number)
			if !ok || got != size {
				t.Fatalf("%s: read-back workload = %#v (%T), want json.Number %s", size, instance.WorkloadInputs["artifact_size"], instance.WorkloadInputs["artifact_size"], size)
			}
			recomputed, err := pipeline.SealedWorkloadCommitment(instance)
			if err != nil || recomputed != instance.WorkloadCommitment {
				t.Fatalf("%s: recomputed commitment %s (%v), sealed %s", size, recomputed, err, instance.WorkloadCommitment)
			}
		}
	})
}

// A required or optional protected gate field with a typed default is left
// unset by the generated gate create, exactly as an ordinary create leaves
// it: the guarded create commits one gate and the field reads as its
// default. Ordinary and create-only defaults are still stored.
func TestGeneratedGateLeavesProtectedDefaultsUnset(t *testing.T) {
	layer := compiledLayer(t, func(document map[string]any) {
		member(t, document, "types", "review")["fields"] = map[string]any{
			"rubric": map[string]any{"type": "string", "required": true, "default": "standard", "write": "protected"},
			"notes":  map[string]any{"type": "string", "default": "none", "write": "protected"},
			"level":  map[string]any{"type": "string", "required": true, "default": "basic"},
			"track":  map[string]any{"type": "string", "required": true, "default": "main", "write": "create_only"},
		}
	})
	compiledEngines(t, layer, func(t *testing.T, h *typedHost) {
		before := h.state()
		commit, subject, gate := h.guardedRelease(typedKey(520), "sha256:defaults")
		after := h.state()
		if after.Changesets != before.Changesets+1 || len(after.Checkpoints) != len(before.Checkpoints)+2 || len(h.changeset(commit.Revision).Changes) != 2 {
			t.Fatalf("guarded create with protected gate defaults: %#v -> %#v", before, after)
		}
		fields := h.doc(gate).Fields
		for _, protected := range []string{"rubric", "notes"} {
			if value, present := fields[protected]; present {
				t.Fatalf("generated gate stored protected default %s = %v", protected, value)
			}
		}
		if fields["level"] != "basic" || fields["track"] != "main" || fields["status"] != "pending" {
			t.Fatalf("generated gate fields = %#v", fields)
		}
		truth, err := layer.EvalPredicate("review", edition2.Predicate{Op: edition2.OpFieldEquals, Path: "fields.rubric", Value: json.RawMessage(`"standard"`)}, edition2.Row{Status: "pending", Fields: fields})
		if err != nil || truth != edition2.True {
			t.Fatalf("absent protected field does not read as its default: %v %v", truth, err)
		}
		if bound, instance := h.sealedFor(subject); bound.ID != gate.ID || instance.Gate.ID != gate.ID {
			t.Fatalf("sealed gate %s / %s, want %s", bound.ID, instance.Gate.ID, gate.ID)
		}
	})
}

// sponsorlessCommitment spells the documented canonical JSON of a sealed
// deploy instance whose creator duty records explicit sponsor absence.
func sponsorlessCommitment(subject, gate model.Ref, policyDigest string, actor model.PrincipalRef, digest string) string {
	text := fmt.Sprintf(`{"subject":{"id":%q},"action":"deploy","gate":{"id":%q},"policy":"deploy_review","policyDigest":%q,"epoch":1,`+
		`"duties":[{"name":"guarded_subject_author","actor":{"kind":%q,"id":%q},"sponsorPresent":false}],`+
		`"workload":{"artifact_digest":%q}}`, subject.ID, gate.ID, policyDigest, actor.Kind, actor.ID, digest)
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// A creator without a sponsor seals the guarded_subject_author duty with an
// explicit absence: no sponsor, SponsorPresent false in the instance, the
// commitment and the stored payload, and never a caveat or an invented
// sponsor.
func TestSponsorlessCreatorSealsExplicitAbsence(t *testing.T) {
	creators := []model.PrincipalRef{
		{Kind: "user", ID: "user:v1-owner"},
		{Kind: "agent", ID: "agent:v1-unsponsored"},
		{Kind: "user", ID: "user:v1-caveated", Caveats: map[string]any{"actions": []any{"create"}}},
	}
	typedEngines(t, func(t *testing.T, h *typedHost) {
		for i, creator := range creators {
			digest := fmt.Sprintf("sha256:sponsorless-%d", i)
			commit := h.commit(creator, "bead.create", typedKey(540+i), createRelease("", digest))
			subject := commit.Results[0].Ref
			gate, instance := h.sealedFor(subject)
			want := gatestate.Duty{Name: "guarded_subject_author", Actor: model.PrincipalRef{Kind: creator.Kind, ID: creator.ID}}
			if len(instance.Duties) != 1 || !reflect.DeepEqual(instance.Duties[0], want) {
				t.Fatalf("%s duties = %#v, want exactly %#v", creator.ID, instance.Duties, want)
			}
			if commitment := sponsorlessCommitment(subject, gate, instance.PolicyDigest, creator, digest); instance.WorkloadCommitment != commitment {
				t.Fatalf("%s commitment = %s, want %s", creator.ID, instance.WorkloadCommitment, commitment)
			}
			key, err := gatestate.InstanceKey(gate)
			if err != nil {
				t.Fatal(err)
			}
			stored, err := h.store.(driver.CheckpointStore).LoadCheckpoint(h.ctx, key)
			if err != nil || stored.Generation != 1 {
				t.Fatalf("%s stored instance generation %d: %v", creator.ID, stored.Generation, err)
			}
			payload := string(stored.Payload)
			if !strings.Contains(payload, `"sponsorPresent":false`) || strings.Contains(payload, `"sponsor":`) || strings.Contains(payload, `"caveats"`) {
				t.Fatalf("%s stored instance payload %s", creator.ID, payload)
			}
		}
	})
}

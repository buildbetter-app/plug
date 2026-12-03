package ontologyops

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/gswitch"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

// formatGTestApplier implements pipeline.ProtectedApplier for Format-G
// Edition-2 source envelopes (pipeline.Writer itself is updated by the
// parallel G2 runtime slice).
type formatGTestApplier struct {
	store driver.Store
	lease driver.ActiveLease
}

func (a formatGTestApplier) ApplyProtected(ctx context.Context, by model.PrincipalRef, req pipeline.ProtectedApplyRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	if _, err := edition2.CompileEnvelopeG(req.Source.After); err != nil {
		return port.WriteOutcome{}, err
	}
	m, err := a.store.Meta(ctx)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	tx, err := a.store.Write(ctx, a.lease)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	defer tx.Close()
	ref := req.Source.Ref
	lk := driver.LockKey{Kind: driver.LockRecord, Ref: &ref}
	if _, err := tx.Lock(ctx, []driver.LockRequest{{Key: lk, Mode: driver.LockUpdate}}); err != nil {
		return port.WriteOutcome{}, err
	}
	if _, err := tx.Head(ctx); err != nil {
		return port.WriteOutcome{}, err
	}
	if err := tx.Put(ctx, driver.Record{Ref: ref, Kind: "ontology", Body: req.Source.After}); err != nil {
		return port.WriteOutcome{}, err
	}
	cs, err := tx.Commit(ctx, driver.ChangesetHeader{
		Branch:         model.Natural64(0),
		Incarnation:    m.Incarnation,
		Kind:           model.ChangesetWrite,
		Time:           time.Now().UTC(),
		Principal:      by,
		Method:         meta.Method,
		IdempotencyKey: meta.IdempotencyKey,
		RequestHash:    bytesDigest(req.Source.After),
		Changes:        []model.ChangeRecord{{Ref: ref, Op: req.Source.Operation, FromRevision: req.Source.FromRevision, ChangedPaths: req.Source.ChangedPaths}},
		LockKeys:       []driver.LockKey{lk},
	})
	if err != nil {
		return port.WriteOutcome{}, err
	}
	return port.WriteOutcome{Commit: model.Commit{Revision: cs.Revision, Results: []model.OpResult{{Ref: ref}}}}, nil
}

func TestFormatGEdition2ReadCheckPlanApplyAndTargets(t *testing.T) {
	ctx := context.Background()
	rawStore, err := (memory.Driver{}).Open(ctx, driver.Config{
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatalf("open Format-G memory store: %v", err)
	}
	defer rawStore.Close()
	lease, err := rawStore.Lease(ctx, "ontops-g-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)

	initialEnvelope := []byte(`{
		"format": "plug.ontology/2",
		"base": {
			"format": "plug.ontology/2",
			"statuses": {
				"todo": {"name": "Todo"},
				"done": {"name": "Done"}
			},
			"workflows": {
				"issue": {"statuses": ["todo", "done"], "initial": "todo"}
			},
			"types": {
				"issue": {
					"name": "Issue",
					"workflow": "issue",
					"fields": {
						"title": {"type": "string"},
						"priority": {"type": "integer", "minimum": 0, "maximum": 4, "default": 2}
					}
				}
			}
		},
		"overlays": {
			"team/eng": {
				"format": "plug.ontology/2",
				"types": {
					"issue": {
						"name": "Eng Issue",
						"workflow": "issue",
						"fields": {
							"title": {"type": "string"},
							"priority": {"type": "integer", "minimum": 0, "maximum": 4, "default": 1},
							"component": {"type": "string", "default": "core"}
						}
					}
				}
			}
		}
	}`)
	if _, _, err := gswitch.Genesis(ctx, rawStore, lease, gswitch.GenesisRequest{
		OntologyJSON: initialEnvelope,
		RequestKey:   "ontops-gen-1",
		Time:         time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("Genesis: %v", err)
	}

	writer := formatGTestApplier{store: rawStore, lease: lease}
	ontRef := model.RefByID("ontology", model.Natural64(0))
	svc, err := New(rawStore, lease, Config{
		Source:           service.StaticOntologySource(ontRef),
		ValidatingPre:    NoValidatingPre(),
		ProtectedApplier: writer,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Malformed ManagementTarget MUST fail closed BEFORE planning or reading!
	badTarget := &gedition.ManagementTarget{Kind: "scope"}
	if _, err := svc.GetTarget(ctx, caller, badTarget); !isCode(err, "invalid_params") {
		t.Fatalf("expected invalid_params on malformed GetTarget, got %v", err)
	}
	if _, err := svc.Plan(ctx, caller, PlanRequest{Target: badTarget, Document: initialEnvelope}); !isCode(err, "invalid_params") {
		t.Fatalf("expected invalid_params on malformed Plan target, got %v", err)
	}

	// 2. Explicit {kind:"base"} bypasses an ambient scope in ctx!
	ctxWithAmbientScope := model.WithScope(ctx, model.ScopeSelector{Type: "team", ID: "eng"})
	baseTarget := gedition.BaseTarget()
	baseRes, err := svc.GetTarget(ctxWithAmbientScope, caller, &baseTarget)
	if err != nil {
		t.Fatalf("GetTarget base with ambient scope: %v", err)
	}
	if len(baseRes.EnvelopeJSON) == 0 || bytes.Contains(baseRes.EnvelopeJSON, []byte(`"Eng Issue"`)) {
		t.Fatalf("expected base catalog (without Eng Issue overlay), got: %s", baseRes.EnvelopeJSON)
	}

	// 3. Explicit {kind:"scope", scope:{type:"team", id:"eng"}} reads the named overlay!
	engTarget := gedition.ScopeTarget(model.ScopeSelector{Type: "team", ID: "eng"})
	engRes, err := svc.DescribeTarget(ctx, caller, &engTarget, "issue")
	if err != nil {
		t.Fatalf("DescribeTarget eng: %v", err)
	}
	if !bytes.Contains(engRes.EnvelopeJSON, []byte(`"Eng Issue"`)) {
		t.Fatalf("expected Eng Issue overlay in DescribeTarget, got: %s", engRes.EnvelopeJSON)
	}

	// 4. SchemaTarget works on base target without legacy project_required error!
	schema, err := svc.SchemaTarget(ctx, caller, &baseTarget, "issue", "todo")
	if err != nil {
		t.Fatalf("SchemaTarget base: %v", err)
	}
	if schema["type"] != "issue" {
		t.Fatalf("unexpected schema: %+v", schema)
	}
	if _, err := svc.SchemaTarget(ctx, caller, &baseTarget, "issue", "nonexistent"); !isCode(err, "not_found") {
		t.Fatalf("expected not_found for nonexistent status, got %v", err)
	}

	// 5. CheckTarget passes cleanly on Format-G store.
	chk, err := svc.CheckTarget(ctx, caller, &baseTarget)
	if err != nil || !chk.OK {
		t.Fatalf("CheckTarget base: chk=%+v err=%v", chk, err)
	}

	// 6. M1 invariant: named scope target with NO declared overlay MUST refuse overlay edit!
	undeclaredTarget := gedition.ScopeTarget(model.ScopeSelector{Type: "team", ID: "no-overlay"})
	overlayPatch := []byte(`{"format":"plug.ontology/2","types":{"issue":{"name":"Other","workflow":"issue"}}}`)
	if _, err := svc.Plan(ctx, caller, PlanRequest{Target: &undeclaredTarget, Document: overlayPatch}); !isCode(err, "not_found") {
		t.Fatalf("expected not_found refusing overlay edit on scope without declared overlay, got %v", err)
	}

	// 7. Profile I members MUST be refused on G-without-I stores!
	profileICand := []byte(`{
		"format": "plug.ontology/2",
		"statuses": {"todo": {"name": "Todo"}, "done": {"name": "Done"}},
		"workflows": {"issue": {"statuses": ["todo", "done"], "initial": "todo"}},
		"types": {"issue": {"name": "Issue", "workflow": "issue"}},
		"attestation_policies": {"gate": {}}
	}`)
	if _, err := svc.Plan(ctx, caller, PlanRequest{Target: &baseTarget, Document: profileICand}); err == nil {
		t.Fatal("expected Profile I attestation_policies Plan to be rejected on G store")
	}

	// 8. Key continuity: removing an existing status key must be refused!
	deletedStatusCand := []byte(`{
		"format": "plug.ontology/2",
		"statuses": {"todo": {"name": "Todo"}},
		"workflows": {"issue": {"statuses": ["todo"], "initial": "todo"}},
		"types": {"issue": {"name": "Issue", "workflow": "issue"}}
	}`)
	if _, err := svc.Plan(ctx, caller, PlanRequest{Target: &baseTarget, Document: deletedStatusCand}); !isCode(err, "invalid_params") {
		t.Fatalf("expected invalid_params refusing deleted status key, got %v", err)
	}

	// 9. Plan + Apply a valid named-scope overlay edit on "team/eng", then verify DiffTarget & HistoryTarget!
	validEngPatch := []byte(`{
		"format": "plug.ontology/2",
		"types": {
			"issue": {
				"name": "Eng Issue v2",
				"workflow": "issue",
				"fields": {
					"title": {"type": "string"},
					"priority": {"type": "integer", "minimum": 0, "maximum": 4, "default": 1},
					"component": {"type": "string", "default": "platform"}
				}
			}
		}
	}`)
	planRes, err := svc.Plan(ctx, caller, PlanRequest{
		Target:   &engTarget,
		Document: validEngPatch,
	})
	if err != nil {
		t.Fatalf("Plan valid eng overlay edit: %v", err)
	}
	if !planRes.Changes.Ready || len(planRes.Changes.Edition2Body) == 0 {
		t.Fatalf("expected ready Edition-2 plan, got ready=%v bodyLen=%d", planRes.Changes.Ready, len(planRes.Changes.Edition2Body))
	}
	applyRes, err := svc.Apply(ctx, caller, ApplyRequest{PlanDigest: planRes.PlanDigest}, model.WriteMeta{
		IdempotencyKey: "11111111111111111111111111111111",
	})
	if err != nil {
		t.Fatalf("Apply Edition-2 plan: %v", err)
	}

	// Read back updated overlay and diff from revision 1 to revision 2!
	updatedEng, err := svc.DescribeTarget(ctx, caller, &engTarget, "issue")
	if err != nil {
		t.Fatalf("DescribeTarget after apply: %v", err)
	}
	if !bytes.Contains(updatedEng.EnvelopeJSON, []byte(`"Eng Issue v2"`)) {
		t.Fatalf("expected Eng Issue v2 after apply, got: %s", updatedEng.EnvelopeJSON)
	}
	diffRes, err := svc.DiffTarget(ctx, caller, &engTarget, model.Natural64(1), applyRes.Commit.Revision)
	if err != nil {
		t.Fatalf("DiffTarget: %v", err)
	}
	if len(diffRes.Patch) != 1 || !bytes.Contains(diffRes.Patch[0].EnvelopeJSON, []byte(`"Eng Issue v2"`)) {
		rawDiff, _ := json.Marshal(diffRes)
		t.Fatalf("unexpected DiffTarget result: %s", rawDiff)
	}
	histRes, err := svc.HistoryTarget(ctx, caller, &engTarget, model.Natural64(0), 10)
	if err != nil || len(histRes.Revisions) != 2 {
		t.Fatalf("HistoryTarget: len=%d err=%v", len(histRes.Revisions), err)
	}
	_ = ontology.DefaultDocument
}

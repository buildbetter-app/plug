package ontologymigration

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

type formatGTestRowSource struct {
	inv  Inventory
	rows []Row
}

func (s formatGTestRowSource) Inventory(context.Context) (Inventory, error) { return s.inv, nil }
func (s formatGTestRowSource) Scan(_ context.Context, _ Inventory, fn func(Row) error) error {
	for _, r := range s.rows {
		if err := fn(r); err != nil {
			return err
		}
	}
	return nil
}

type formatGTestPre struct{}

func (formatGTestPre) Inventory(_ context.Context, cand Reference) (PreInventory, error) {
	d, err := BindingsDigest(cand, []Binding{})
	if err != nil {
		return PreInventory{}, err
	}
	return PreInventory{Candidate: cand, Bindings: []Binding{}, Digest: d}, nil
}
func (formatGTestPre) Validate(context.Context, Binding, Change) ([]ontology.Violation, error) {
	return nil, nil
}

func compileEdition2SnapshotForTest(t *testing.T, raw []byte) ontology.Snapshot {
	t.Helper()
	env, err := edition2.CompileEnvelopeG(raw)
	if err != nil {
		t.Fatalf("CompileEnvelopeG: %v", err)
	}
	snap, problems := ontology.CompileEdition2G(env)
	if len(problems) != 0 {
		t.Fatalf("CompileEdition2G: %+v", problems)
	}
	return snap
}

func TestFormatGManagementTargetValidationAndEdition2Build(t *testing.T) {
	ctx := context.Background()

	curEnv := []byte(`{
		"format": "plug.ontology/2",
		"base": {
			"format": "plug.ontology/2",
			"statuses": {
				"open": {"name": "Open"},
				"closed": {"name": "Closed"}
			},
			"workflows": {
				"task": {"statuses": ["open", "closed"], "initial": "open"}
			},
			"types": {
				"task": {
					"name": "Task",
					"workflow": "task",
					"fields": {
						"title": {"type": "string"},
						"priority": {"type": "integer", "minimum": 0, "maximum": 4, "default": 2}
					}
				}
			}
		}
	}`)
	candEnv := []byte(`{
		"format": "plug.ontology/2",
		"base": {
			"format": "plug.ontology/2",
			"statuses": {
				"open": {"name": "Open"},
				"closed": {"name": "Closed"}
			},
			"workflows": {
				"task": {"statuses": ["open", "closed"], "initial": "open"}
			},
			"types": {
				"task": {
					"name": "Task",
					"workflow": "task",
					"archived": true,
					"fields": {
						"title": {"type": "string"},
						"priority": {"type": "integer", "minimum": 0, "maximum": 4, "default": 2}
					}
				},
				"work_item": {
					"name": "Work Item",
					"workflow": "task",
					"fields": {
						"title": {"type": "string"},
						"priority": {"type": "integer", "minimum": 0, "maximum": 4, "default": 2},
						"severity": {"type": "string", "default": "normal"}
					}
				}
			}
		}
	}`)

	curSnap := compileEdition2SnapshotForTest(t, curEnv)
	candSnap := compileEdition2SnapshotForTest(t, candEnv)

	rows := []Row{
		{
			BaseOverlay: true,
			Revision:    model.Natural64(1),
			State: ontology.BeadState{
				ID:     "item-1",
				Type:   "task",
				Status: "open",
				Fields: map[string]any{"title": "hello"},
			},
		},
	}
	rd, err := RowsDigest(rows)
	if err != nil {
		t.Fatal(err)
	}
	inv := Inventory{
		DataRevision: model.Natural64(1),
		Ontology:     Reference{Revision: model.Natural64(1), Digest: curSnap.Digest()},
		Count:        model.Natural64(1),
		RowsDigest:   rd,
	}

	// 1. Malformed ManagementTarget MUST fail closed BEFORE planning with invalid_params!
	badTarget := &gedition.ManagementTarget{Kind: "scope"} // missing Scope selector
	badPlan, err := Build(ctx, Request{
		Current:   Version{Revision: model.Natural64(1), Snapshot: curSnap},
		Candidate: Version{Revision: model.Natural64(2), Snapshot: candSnap},
		Target:    badTarget,
	}, formatGTestRowSource{inv: inv, rows: rows}, formatGTestPre{})
	if err != nil {
		t.Fatalf("unexpected error on malformed target: %v", err)
	}
	if badPlan.Ready() || len(badPlan.Report().Refusals) == 0 || badPlan.Report().Refusals[0].Code != "invalid_params" {
		t.Fatalf("expected invalid_params refusal on malformed ManagementTarget, got %+v", badPlan.Report().Refusals)
	}

	// 2. Explicit Base ManagementTarget + Edition-2 map_type directive succeeds and populates Edition-2 defaults!
	baseTarget := gedition.BaseTarget()
	plan, err := Build(ctx, Request{
		Current:   Version{Revision: model.Natural64(1), Snapshot: curSnap},
		Candidate: Version{Revision: model.Natural64(2), Snapshot: candSnap},
		Target:    &baseTarget,
		Directives: []Directive{
			{
				ID:   "d-map-task",
				Kind: MapType,
				Target: Target{
					ManagementTarget: &baseTarget,
					Type:             "task",
				},
				From: "task",
				To:   "work_item",
			},
		},
	}, formatGTestRowSource{inv: inv, rows: rows}, formatGTestPre{})
	if err != nil {
		t.Fatalf("Build Edition-2 base target: %v", err)
	}
	rep := plan.Report()
	if !plan.Ready() {
		rawRep, _ := json.MarshalIndent(rep, "", "  ")
		t.Fatalf("expected ready Edition-2 plan, got:\n%s", rawRep)
	}
	if rep.Target == nil || rep.Target.Kind != gedition.TargetKindBase {
		t.Fatalf("expected report.Target base, got %+v", rep.Target)
	}
	if len(rep.Rows) != 1 || rep.Rows[0].After.State.Type != "work_item" {
		t.Fatalf("unexpected planned row: %+v", rep.Rows)
	}
	if rep.Rows[0].After.State.Fields["severity"] != "normal" {
		t.Fatalf("expected Edition-2 default severity=normal, got %+v", rep.Rows[0].After.State.Fields)
	}

	// 3. Explicit Scope ManagementTarget binds cleanly on a scope-owned row!
	scopeTarget := gedition.ScopeTarget(model.ScopeSelector{Type: "team", ID: "eng"})
	scopeKey := scopeTarget.CanonicalKey()
	scopeRows := []Row{
		{
			BaseOverlay: false,
			Revision:    model.Natural64(1),
			State: ontology.BeadState{
				ID:      "item-scope-1",
				Project: scopeKey,
				Type:    "task",
				Status:  "open",
				Fields:  map[string]any{"title": "scoped"},
			},
		},
	}
	scopeRD, err := RowsDigest(scopeRows)
	if err != nil {
		t.Fatal(err)
	}
	scopeInv := Inventory{
		DataRevision: model.Natural64(1),
		Ontology:     Reference{Revision: model.Natural64(1), Digest: curSnap.Digest()},
		Count:        model.Natural64(1),
		RowsDigest:   scopeRD,
	}
	scopePlan, err := Build(ctx, Request{
		Current:   Version{Revision: model.Natural64(1), Snapshot: curSnap},
		Candidate: Version{Revision: model.Natural64(2), Snapshot: candSnap},
		Target:    &scopeTarget,
		Directives: []Directive{
			{
				ID:   "d-map-scoped",
				Kind: MapType,
				Target: Target{
					ManagementTarget: &scopeTarget,
					Type:             "task",
				},
				From: "task",
				To:   "work_item",
			},
		},
	}, formatGTestRowSource{inv: scopeInv, rows: scopeRows}, formatGTestPre{})
	if err != nil {
		t.Fatalf("Build Edition-2 scope target: %v", err)
	}
	if !scopePlan.Ready() || scopePlan.Report().Target == nil || scopePlan.Report().Target.CanonicalKey() != scopeKey {
		t.Fatalf("unexpected scoped Edition-2 plan: ready=%v report=%+v", scopePlan.Ready(), scopePlan.Report())
	}
}

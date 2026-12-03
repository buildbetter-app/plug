package service

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
)

func newPureGFixture(t *testing.T, baseDocJSON string, opts ...OntologyOption) *fixture {
	t.Helper()
	envJSON := `{"format":"plug.ontology/2","base":` + baseDocJSON + `}`
	env, err := edition2.CompileEnvelopeG([]byte(envJSON))
	if err != nil {
		t.Fatalf("CompileEnvelopeG: %v", err)
	}
	snap, problems := ontology.CompileEdition2G(env)
	if len(problems) != 0 {
		t.Fatalf("CompileEdition2G: %v", problems)
	}
	if !snap.Effective("").Edition2Mode() {
		t.Fatal("expected Edition2Mode() == true")
	}
	var f *fixture
	allOpts := append([]OntologyOption{WithOntologyClock(func() time.Time { return f.now })}, opts...)
	ont := NewOntology(snap.Effective, allOpts...)
	f = setup(t, pipeline.WithOntology(ont))
	f.now = time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	f.svc = New(f.store, f.lease, f.writer, WithOntology(ont), WithClock(func() time.Time { return f.now }))
	return f
}

func TestEdition2GBareOneStateMinimalAndRenamed(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name      string
		docJSON   string
		typeKey   string
		statusKey string
	}{
		{
			name: "minimal_document",
			docJSON: `{
				"format": "plug.ontology/2",
				"statuses": {"saved": {"name": "Saved"}},
				"workflows": {"note": {"statuses": ["saved"], "initial": "saved"}},
				"types": {"note": {"name": "Note", "workflow": "note"}}
			}`,
			typeKey:   "note",
			statusKey: "saved",
		},
		{
			name: "renamed_equivalent",
			docJSON: `{
				"format": "plug.ontology/2",
				"statuses": {"stored": {"name": "Stored"}},
				"workflows": {"memo_flow": {"statuses": ["stored"], "initial": "stored"}},
				"types": {"memo": {"name": "Memo", "workflow": "memo_flow"}}
			}`,
			typeKey:   "memo",
			statusKey: "stored",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPureGFixture(t, tc.docJSON)
			out, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: tc.typeKey, Fields: map[string]any{}}, meta(t))
			if err != nil {
				t.Fatalf("create %s: %v", tc.typeKey, err)
			}
			ref := out.Commit.Results[0].Ref
			got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: ref})
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			if got.Bead.Status != tc.statusKey || got.Lease != nil {
				t.Fatalf("unexpected bead: status=%q lease=%+v", got.Bead.Status, got.Lease)
			}
			// Legacy slot verbs must refuse on pure-G bare workflow!
			if _, err := f.svc.CloseWithOutcome(ctx, anonymous, CloseRequest{ID: ref}, meta(t)); errorCode(err) != "ontology_use_slot_verb" {
				t.Fatalf("expected ontology_use_slot_verb on legacy close, got %v", err)
			}
			// Legacy gate verbs must refuse on pure-G!
			if _, err := f.svc.ApproveGate(ctx, anonymous, GateApproveRequest{ID: ref}, meta(t)); errorCode(err) != model.CodeUnsupported {
				t.Fatalf("expected unsupported on legacy gate.approve, got %v", err)
			}
			// Undeclared field refused with ontology_unknown_field!
			if _, err := f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{ID: ref, Fields: map[string]any{"extra": "bad"}}, meta(t)); errorCode(err) != "ontology_unknown_field" {
				t.Fatalf("expected ontology_unknown_field, got %v", err)
			}
		})
	}
}

func TestEdition2GMultiStateNodeTransitionDefaultAndExplicitTargetsAndEffects(t *testing.T) {
	ctx := context.Background()
	docJSON := `{
		"format": "plug.ontology/2",
		"statuses": {
			"draft": {"name": "Draft"},
			"review": {"name": "In Review"},
			"published": {"name": "Published"},
			"rejected": {"name": "Rejected"}
		},
		"guards": {
			"has_summary": {"op": "field_present", "path": "fields.summary"},
			"has_evidence": {"op": "evidence", "kinds": ["link"]},
			"min_score": {"op": "field_compare", "path": "fields.score", "cmp": "ge", "value": 80}
		},
		"workflows": {
			"article": {
				"statuses": ["draft", "review", "published", "rejected"],
				"initial": "draft",
				"state_sets": {
					"open": ["draft", "review"],
					"terminal": ["published", "rejected"],
					"success": ["published"]
				},
				"creation": {
					"targets": ["draft", "review"],
					"guards": ["has_summary"]
				},
				"target_guards": [
					{"to": "published", "guards": ["min_score", "has_evidence"]}
				],
				"actions": {
					"submit": {
						"from": ["draft"],
						"targets": ["review"],
						"default": "review",
						"guards": ["has_summary"],
						"effects": [
							{"op": "stamp_start", "when": "changed"},
							{"op": "acquire_lease", "when": "changed"}
						]
					},
					"decide": {
						"from": ["review"],
						"targets": ["published", "rejected"],
						"default": "published",
						"effects": [
							{"op": "stamp_close", "when": "changed"},
							{"op": "release_lease", "when": "admitted"}
						]
					}
				}
			}
		},
		"types": {
			"article": {
				"name": "Article",
				"workflow": "article",
				"fields": {
					"title": {"type": "string", "required": true},
					"summary": {"type": "string"},
					"score": {"type": "integer", "minimum": 0, "maximum": 100}
				}
			}
		}
	}`
	f := newPureGFixture(t, docJSON)

	// Noninitial create into "review" without summary fails creation guard!
	revTarget := "review"
	if _, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "article", Fields: map[string]any{"title": "T1"}, TargetStatus: &revTarget}, meta(t)); errorCode(err) != "ontology_guard_failed" {
		t.Fatalf("expected ontology_guard_failed on noninitial create without summary, got %v", err)
	}
	// Noninitial create into "review" with summary succeeds even with no target_guard for "review"!
	outRev, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "article", Fields: map[string]any{"title": "T2", "summary": "Ready"}, TargetStatus: &revTarget}, meta(t))
	if err != nil {
		t.Fatalf("noninitial create with summary: %v", err)
	}
	gotRev, _ := f.svc.Get(ctx, anonymous, GetRequest{ID: outRev.Commit.Results[0].Ref})
	if gotRev.Bead.Status != "review" {
		t.Fatalf("expected review, got %q", gotRev.Bead.Status)
	}

	// Explicit targetStatus="rejected" on multi-target action "decide" succeeds without published's target_guards!
	rejTarget := "rejected"
	if _, err := f.svc.TransitionWithOutcome(ctx, anonymous, TransitionRequest{
		ID:           outRev.Commit.Results[0].Ref,
		Action:       "decide",
		TargetStatus: &rejTarget,
	}, meta(t)); err != nil {
		t.Fatalf("explicit targetStatus rejected: %v", err)
	}
	gotRej, _ := f.svc.Get(ctx, anonymous, GetRequest{ID: outRev.Commit.Results[0].Ref})
	if gotRej.Bead.Status != "rejected" {
		t.Fatalf("expected rejected, got %q", gotRej.Bead.Status)
	}

	// Invalid targetStatus refused.
	badTarget := "draft"
	if _, err := f.svc.TransitionWithOutcome(ctx, anonymous, TransitionRequest{
		ID:           outRev.Commit.Results[0].Ref,
		Action:       "decide",
		TargetStatus: &badTarget,
	}, meta(t)); errorCode(err) != "invalid_params" {
		t.Fatalf("expected invalid_params on invalid targetStatus, got %v", err)
	}

	// Full workflow with effects (stamp_start, acquire_lease, target_guards, stamp_close, release_lease).
	out, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "article", Fields: map[string]any{"title": "Main", "summary": "Good", "score": json.Number("90")}}, meta(t))
	if err != nil {
		t.Fatal(err)
	}
	id := out.Commit.Results[0].Ref
	m1 := meta(t)
	m1.Agent = "editor-1"
	m1.AgentLabel = "editor-1"
	if _, err := f.svc.TransitionWithOutcome(ctx, anonymous, TransitionRequest{ID: id, Action: "submit"}, m1); err != nil {
		t.Fatalf("submit transition: %v", err)
	}
	gotSub, _ := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
	if gotSub.Bead.Status != "review" || gotSub.Lease == nil {
		t.Fatalf("expected review with acquired lease, got status=%q lease=%+v", gotSub.Bead.Status, gotSub.Lease)
	}
	// Equal transition refused (fresh idempotency key, same holder!).
	mEq := meta(t)
	mEq.Agent = "editor-1"
	mEq.AgentLabel = "editor-1"
	if _, err := f.svc.TransitionWithOutcome(ctx, anonymous, TransitionRequest{ID: id, Action: "submit"}, mEq); errorCode(err) != "precondition_failed" {
		t.Fatalf("expected precondition_failed on equal transition, got %v", err)
	}
	// Default target ("published") fails evidence target_guard before attachment!
	m2 := meta(t)
	m2.Agent = "editor-1"
	m2.AgentLabel = "editor-1"
	if _, err := f.svc.TransitionWithOutcome(ctx, anonymous, TransitionRequest{ID: id, Action: "decide"}, m2); errorCode(err) != "ontology_guard_failed" {
		t.Fatalf("expected ontology_guard_failed without doc_link attachment, got %v", err)
	}
	// Attach doc_link evidence via tx.apply, then decide (default -> published) succeeds and releases lease!
	m3 := meta(t)
	m3.Agent = "editor-1"
	m3.AgentLabel = "editor-1"
	if _, err := f.svc.ApplyWithOutcome(ctx, anonymous, model.ChangeSet{Ops: []model.Op{
		{Kind: model.OpAttach, Attach: &model.AttachOp{Target: id, Attachment: model.Attachment{Kind: "link", MediaType: "text/plain", URI: "https://example.com/spec"}}},
	}}, m3); err != nil {
		t.Fatalf("attach: %v", err)
	}
	m4 := meta(t)
	m4.Agent = "editor-1"
	m4.AgentLabel = "editor-1"
	if _, err := f.svc.TransitionWithOutcome(ctx, anonymous, TransitionRequest{ID: id, Action: "decide"}, m4); err != nil {
		t.Fatalf("decide default->published: %v", err)
	}
	gotPub, _ := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
	if gotPub.Bead.Status != "published" || gotPub.Lease != nil {
		t.Fatalf("expected published with released lease, got status=%q lease=%+v", gotPub.Bead.Status, gotPub.Lease)
	}
}

func TestEdition2GAll13FieldKindsNullabilityAnd5WriteClasses(t *testing.T) {
	ctx := context.Background()
	docJSON := `{
		"format": "plug.ontology/2",
		"statuses": {"active": {"name": "Active"}},
		"workflows": {"rec": {"statuses": ["active"], "initial": "active"}},
		"types": {
			"rec": {
				"name": "Record",
				"workflow": "rec",
				"fields": {
					"f_str": {"type": "string", "max_scalars": 10, "pattern": "^[a-z]+$"},
					"f_enum": {"type": "enum", "values": ["low", "high"], "default": "low"},
					"f_bool": {"type": "boolean", "default": true},
					"f_int": {"type": "integer", "minimum": 1, "maximum": 100},
					"f_num": {"type": "number", "minimum": 0, "maximum": 1000},
					"f_strs": {"type": "strings", "max_items": 3, "unique": true, "nullable": true, "null_normalization": "empty_list"},
					"f_list": {"type": "list", "items": {"type": "integer", "minimum": 0}, "max_items": 5, "unique": true},
					"f_date": {"type": "date"},
					"f_ts": {"type": "timestamp"},
					"f_ref": {"type": "node_ref", "target_types": ["rec"]},
					"f_refs": {"type": "node_ref", "many": true, "target_types": ["rec"], "max_items": 3},
					"f_dur": {"type": "duration", "minimum": 0},
					"f_obj": {"type": "object", "properties": {"k": {"type": "string", "required": true}, "v": {"type": "integer", "default": 7}}},
					"f_json": {"type": "json", "max_bytes": 128},
					"f_null_preserve": {"type": "strings", "nullable": true, "null_normalization": "preserve"},
					"f_null_str": {"type": "string", "nullable": true},
					"f_create_only": {"type": "string", "write": "create_only"},
					"f_immutable": {"type": "string", "write": "immutable"},
					"f_server": {"type": "string", "write": "server"},
					"f_protected": {"type": "string", "write": "protected"}
				}
			}
		}
	}`
	f := newPureGFixture(t, docJSON)

	// 1. Server and protected fields refused on ordinary create.
	if _, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "rec", Fields: map[string]any{"f_server": "x"}}, meta(t)); errorCode(err) != "protected_record" {
		t.Fatalf("expected protected_record for write:server on create, got %v", err)
	}
	if _, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "rec", Fields: map[string]any{"f_protected": "x"}}, meta(t)); errorCode(err) != "protected_record" {
		t.Fatalf("expected protected_record for write:protected on create, got %v", err)
	}

	// 2. Create with ALL 13 field kinds + nullable preserve + null_normalization empty_list + absent defaults!
	targetOut, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "rec", Fields: map[string]any{}}, meta(t))
	if err != nil {
		t.Fatalf("create target rec: %v", err)
	}
	targetID := targetOut.Commit.Results[0].Ref.ID

	fields := map[string]any{
		"f_str":           "hello",
		"f_int":           json.Number("42"),
		"f_num":           json.Number("12.5"),
		"f_strs":          nil, // null_normalization: empty_list -> []
		"f_list":          []any{json.Number("1"), json.Number("2")},
		"f_date":          "2026-07-01",
		"f_ts":            "2026-07-01T10:00:00Z",
		"f_ref":           map[string]any{"id": targetID},
		"f_refs":          []any{map[string]any{"id": targetID}},
		"f_dur":           json.Number("5000000000"),
		"f_obj":           map[string]any{"k": "alpha"},
		"f_json":          map[string]any{"nested": []any{json.Number("1"), true}},
		"f_null_preserve": nil, // null_normalization: preserve -> explicit nil retained!
		"f_null_str":      nil, // nullable scalar preserves explicit nil!
		"f_create_only":   "born",
	}
	out, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "rec", Fields: fields}, meta(t))
	if err != nil {
		t.Fatalf("create full 13-kind record: %v", err)
	}
	id := out.Commit.Results[0].Ref
	got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
	if err != nil {
		t.Fatal(err)
	}
	// Defaults populated on absent fields only.
	if got.Bead.Fields["f_enum"] != "low" || got.Bead.Fields["f_bool"] != true {
		t.Fatalf("expected absent defaults populated, got enum=%v bool=%v", got.Bead.Fields["f_enum"], got.Bead.Fields["f_bool"])
	}
	// null_normalization: preserve retains explicit key with nil value!
	if val, present := got.Bead.Fields["f_null_preserve"]; !present || val != nil {
		t.Fatalf("expected f_null_preserve present=true val=nil, got present=%v val=%v", present, val)
	}
	// null_normalization: empty_list normalized nil -> []!
	if strs, ok := got.Bead.Fields["f_strs"].([]any); !ok || len(strs) != 0 {
		t.Fatalf("expected f_strs normalized to empty list [], got %#v", got.Bead.Fields["f_strs"])
	}

	// 3. Write classes on update:
	// create_only refused on update (even same value!).
	if _, err := f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{ID: id, Fields: map[string]any{"f_create_only": "changed"}}, meta(t)); errorCode(err) != "invalid_params" {
		t.Fatalf("expected invalid_params mutating create_only, got %v", err)
	}
	// immutable: allowed ONCE when absent, then refused on second update!
	if _, err := f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{ID: id, Fields: map[string]any{"f_immutable": "first"}}, meta(t)); err != nil {
		t.Fatalf("first set of absent immutable field should succeed: %v", err)
	}
	if _, err := f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{ID: id, Fields: map[string]any{"f_immutable": "second"}}, meta(t)); errorCode(err) != "invalid_params" {
		t.Fatalf("second change to immutable field should fail, got %v", err)
	}
	// server & protected refused on ordinary update.
	if _, err := f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{ID: id, Fields: map[string]any{"f_server": "x"}}, meta(t)); errorCode(err) != "protected_record" {
		t.Fatalf("expected protected_record on server field update, got %v", err)
	}
	if _, err := f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{ID: id, Fields: map[string]any{"f_protected": "x"}}, meta(t)); errorCode(err) != "protected_record" {
		t.Fatalf("expected protected_record on protected field update, got %v", err)
	}
	// Pattern / max_scalars / unique / bounds validation failures.
	if _, err := f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{ID: id, Fields: map[string]any{"f_str": "UPPER123"}}, meta(t)); errorCode(err) != "invalid_params" {
		t.Fatalf("expected invalid_params on pattern mismatch, got %v", err)
	}
	if _, err := f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{ID: id, Fields: map[string]any{"f_strs": []string{"dup", "dup"}}}, meta(t)); errorCode(err) != "invalid_params" {
		t.Fatalf("expected invalid_params on non-unique strings, got %v", err)
	}
	// null_normalization: empty_list on update too!
	if _, err := f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{ID: id, Fields: map[string]any{"f_strs": []string{"a"}}}, meta(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{ID: id, Fields: map[string]any{"f_strs": nil}}, meta(t)); err != nil {
		t.Fatalf("update f_strs=nil with null_normalization:empty_list: %v", err)
	}
	got2, _ := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
	if strs, ok := got2.Bead.Fields["f_strs"].([]any); !ok || len(strs) != 0 {
		t.Fatalf("expected updated f_strs=nil normalized to [], got %#v", got2.Bead.Fields["f_strs"])
	}
}

func TestEdition2GStructuralEdgeKindsAndSatisfactionPropagation(t *testing.T) {
	ctx := context.Background()
	docJSON := `{
		"format": "plug.ontology/2",
		"statuses": {
			"open": {"name": "Open"},
			"done": {"name": "Done"}
		},
		"guards": {
			"is_done": {"op": "status_in", "set": "terminal"},
			"deps_satisfied": {"op": "satisfied", "relation": "dep_a"},
			"no_open_deps": {"op": "satisfied", "relation": "dep_a"}
		},
		"workflows": {
			"item": {
				"statuses": ["open", "done"],
				"initial": "open",
				"state_sets": {"ready": ["open"], "terminal": ["done"]},
				"actions": {
					"finish": {
						"from": ["open"],
						"targets": ["done"],
						"default": "done",
						"guards": ["deps_satisfied"]
					}
				}
			}
		},
		"types": {
			"task": {"name": "Task", "workflow": "item"},
			"epic": {"name": "Epic", "workflow": "item"}
		},
		"edge_kinds": {
			"tree_parent": {
				"name": "Single Parent",
				"source_types": ["task"],
				"target_types": ["epic"],
				"target_arms": ["local"],
				"hierarchy": "single_parent",
				"acyclic": true,
				"pair_unique": "kind",
				"on_delete": "restrict"
			},
			"dag_parent": {
				"name": "DAG Parent",
				"source_types": ["task", "epic"],
				"target_types": ["task", "epic"],
				"target_arms": ["local"],
				"hierarchy": "dag",
				"acyclic": true,
				"pair_unique": "kind",
				"on_delete": "detach"
			},
			"dep_a": {
				"name": "Dep A",
				"target_arms": ["local"],
				"acyclic": "sched_group",
				"pair_unique": "excl_pair",
				"on_delete": "detach",
				"satisfaction": "is_done",
				"propagation": [{"hierarchy": "dag_parent", "guard": "no_open_deps", "max_depth": 3}]
			},
			"dep_b": {
				"name": "Dep B",
				"target_arms": ["local", "external"],
				"acyclic": "sched_group",
				"pair_unique": "excl_pair",
				"on_delete": "restrict"
			},
			"soft_ref": {
				"name": "Soft Ref",
				"target_arms": ["local"],
				"pair_unique": "none",
				"on_delete": "detach"
			}
		}
	}`
	f := newPureGFixture(t, docJSON)

	mk := func(typ string) model.Ref {
		out, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: typ, Fields: map[string]any{}}, meta(t))
		if err != nil {
			t.Fatalf("create %s: %v", typ, err)
		}
		return out.Commit.Results[0].Ref
	}
	t1, t2, e1, e2 := mk("task"), mk("task"), mk("epic"), mk("epic")

	// 1. source_types / target_types enforcement.
	if _, err := f.svc.LinkWithOutcome(ctx, anonymous, LinkRequest{From: e1, To: e2, Kind: "tree_parent"}, meta(t)); errorCode(err) != "ontology_guard_failed" {
		t.Fatalf("expected source_types refusal for epic->epic tree_parent, got %v", err)
	}
	if _, err := f.svc.LinkWithOutcome(ctx, anonymous, LinkRequest{From: t1, To: t2, Kind: "tree_parent"}, meta(t)); errorCode(err) != "ontology_guard_failed" {
		t.Fatalf("expected target_types refusal for task->task tree_parent, got %v", err)
	}
	// 2. target_arms enforcement: tree_parent only allows local.
	if _, err := f.svc.LinkWithOutcome(ctx, anonymous, LinkRequest{From: t1, To: model.Ref{ID: "ext:1"}, TargetKind: model.LinkTargetExternal, Kind: "tree_parent"}, meta(t)); errorCode(err) != "ontology_guard_failed" {
		t.Fatalf("expected target_arms refusal for external tree_parent, got %v", err)
	}
	// 3. single_parent hierarchy allows 1 parent, rejects 2nd parent.
	if _, err := f.svc.LinkWithOutcome(ctx, anonymous, LinkRequest{From: t1, To: e1, Kind: "tree_parent"}, meta(t)); err != nil {
		t.Fatalf("first single_parent link: %v", err)
	}
	if _, err := f.svc.LinkWithOutcome(ctx, anonymous, LinkRequest{From: t1, To: e2, Kind: "tree_parent"}, meta(t)); errorCode(err) != "ontology_guard_failed" {
		t.Fatalf("expected single_parent refusal for 2nd parent, got %v", err)
	}
	// 4. dag hierarchy allows multiple parents AND rejects cycle.
	if _, err := f.svc.LinkWithOutcome(ctx, anonymous, LinkRequest{From: t1, To: e1, Kind: "dag_parent"}, meta(t)); err != nil {
		t.Fatalf("dag parent 1: %v", err)
	}
	if _, err := f.svc.LinkWithOutcome(ctx, anonymous, LinkRequest{From: t1, To: e2, Kind: "dag_parent"}, meta(t)); err != nil {
		t.Fatalf("dag parent 2 (multiple parents allowed!): %v", err)
	}
	if _, err := f.svc.LinkWithOutcome(ctx, anonymous, LinkRequest{From: e1, To: t1, Kind: "dag_parent"}, meta(t)); errorCode(err) != "ontology_guard_failed" {
		t.Fatalf("expected dag cycle refusal, got %v", err)
	}
	// 5. pair_unique: named group "excl_pair" rejects dep_b on same pair as dep_a, while pair_unique:"none" (soft_ref) coexists!
	if _, err := f.svc.LinkWithOutcome(ctx, anonymous, LinkRequest{From: e1, To: t2, Kind: "dep_a"}, meta(t)); err != nil {
		t.Fatalf("dep_a link: %v", err)
	}
	if _, err := f.svc.LinkWithOutcome(ctx, anonymous, LinkRequest{From: e1, To: t2, Kind: "dep_b"}, meta(t)); errorCode(err) != "ontology_guard_failed" {
		t.Fatalf("expected excl_pair pair_unique refusal for dep_b, got %v", err)
	}
	if _, err := f.svc.LinkWithOutcome(ctx, anonymous, LinkRequest{From: e1, To: t2, Kind: "soft_ref"}, meta(t)); err != nil {
		t.Fatalf("soft_ref with pair_unique:none should coexist alongside dep_a: %v", err)
	}
	// 6. Named acyclic group "sched_group": e1 -dep_a-> t2, so t2 -dep_b-> e1 forms a cross-kind cycle and must refuse!
	if _, err := f.svc.LinkWithOutcome(ctx, anonymous, LinkRequest{From: t2, To: e1, Kind: "dep_b"}, meta(t)); errorCode(err) != "ontology_guard_failed" {
		t.Fatalf("expected named acyclic group sched_group cycle refusal, got %v", err)
	}
	// 7. Satisfaction + Propagation: t1 has dag_parent e1, e1 has dep_a -> t2 (open)!
	// Attempting to finish t1 fails because dep_a propagates through dag_parent!
	if _, err := f.svc.TransitionWithOutcome(ctx, anonymous, TransitionRequest{ID: t1, Action: "finish"}, meta(t)); errorCode(err) != "ontology_guard_failed" {
		t.Fatalf("expected propagated dep_a satisfaction guard to block t1 finish, got %v", err)
	}
	// Finishing t2 satisfies e1's dep_a -> now t1 finish succeeds!
	if _, err := f.svc.TransitionWithOutcome(ctx, anonymous, TransitionRequest{ID: t2, Action: "finish"}, meta(t)); err != nil {
		t.Fatalf("finish t2: %v", err)
	}
	if _, err := f.svc.TransitionWithOutcome(ctx, anonymous, TransitionRequest{ID: t1, Action: "finish"}, meta(t)); err != nil {
		t.Fatalf("finish t1 after propagated blocker satisfied: %v", err)
	}
	// 8. on_delete: restrict vs detach!
	// e1 has incoming tree_parent (restrict) from t1 -> deleting e1 MUST refuse!
	if _, err := f.svc.ApplyWithOutcome(ctx, anonymous, model.ChangeSet{Ops: []model.Op{
		{Kind: model.OpDelete, Delete: &model.DeleteOp{Target: e1}},
	}}, meta(t)); errorCode(err) != "ontology_guard_failed" {
		t.Fatalf("expected on_delete:restrict refusal deleting e1, got %v", err)
	}
	// e2 has ONLY incoming dag_parent (on_delete: detach) from t1 -> deleting e2 SUCCEEDS and detaches the link on t1!
	if _, err := f.svc.ApplyWithOutcome(ctx, anonymous, model.ChangeSet{Ops: []model.Op{
		{Kind: model.OpDelete, Delete: &model.DeleteOp{Target: e2}},
	}}, meta(t)); err != nil {
		t.Fatalf("expected on_delete:detach to succeed deleting e2: %v", err)
	}
	gotT1, _ := f.svc.Get(ctx, anonymous, GetRequest{ID: t1})
	for _, l := range gotT1.Bead.Links {
		if l.To.ID == e2.ID {
			t.Fatalf("expected incoming dag_parent to deleted e2 to be detached, still found %+v", l)
		}
	}
}

func TestEdition2GCustomQueuesAgeCaseTuplesAndScopes(t *testing.T) {
	ctx := context.Background()
	docJSON := `{
		"format": "plug.ontology/2",
		"statuses": {
			"queued": {"name": "Queued"},
			"active": {"name": "Active"},
			"closed": {"name": "Closed"}
		},
		"workflows": {
			"work": {
				"statuses": ["queued", "active", "closed"],
				"initial": "queued",
				"state_sets": {
					"ready": ["queued"],
					"started": ["active"],
					"terminal": ["closed"]
				},
				"actions": {
					"start": {
						"from": ["queued"],
						"targets": ["active"],
						"default": "active",
						"effects": [{"op": "acquire_lease", "when": "changed"}]
					}
				}
			}
		},
		"types": {
			"ticket": {
				"name": "Ticket",
				"workflow": "work",
				"fields": {
					"title": {"type": "string"},
					"rank": {"type": "integer", "default": 5}
				}
			},
			"chore": {
				"name": "Chore",
				"workflow": "work",
				"fields": {
					"title": {"type": "string"},
					"rank": {"type": "integer", "default": 5}
				}
			},
			"team": {
				"name": "Team",
				"workflow": "work"
			}
		},
		"scope_types": {
			"active_team": {"node_type": "team", "active": {"status_in": ["queued", "active"]}},
			"empty_scope": {"node_type": "chore", "active": {"status_in": []}}
		},
		"queues": {
			"triage": {
				"candidate_types": ["ticket", "chore"],
				"predicate": {"op": "status_in", "set": "ready"},
				"order": {
					"age_case": {
						"instant": "createdAt",
						"window_ns": 3600000000000,
						"recent": [{"field": "fields.rank", "direction": "asc"}, {"field": "createdAt", "direction": "asc"}],
						"older": [{"field": "createdAt", "direction": "asc"}]
					}
				},
				"consumers": {
					"list": {"selection_defaults": {"excluded_types": ["chore"]}},
					"count": {"selection_defaults": {"excluded_types": ["chore"]}},
					"claim": {"action": "start"}
				}
			}
		}
	}`
	f := newPureGFixture(t, docJSON)
	base := f.now

	// Verify literal scope_types.active.status_in (including empty []).
	eff := f.svc.ontology.effective("local")
	if !eff.ActiveScope("active_team", "team", "queued") || !eff.ActiveScope("active_team", "team", "active") || eff.ActiveScope("active_team", "team", "closed") {
		t.Fatal("literal status_in active_team mismatch")
	}
	if eff.ActiveScope("empty_scope", "chore", "queued") {
		t.Fatal("empty status_in [] must admit NO active status")
	}

	// Seed items testing 1h age_case ±1ns boundary + excluded_types default on list/count vs claim!
	mkAt := func(typ, title string, at time.Time, rank int) model.Ref {
		f.now = at
		out, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: typ, Fields: map[string]any{"title": title, "rank": json.Number(jsonInt(rank))}}, meta(t))
		if err != nil {
			t.Fatal(err)
		}
		return out.Commit.Results[0].Ref
	}
	mkAt("ticket", "OlderR0", base.Add(-time.Hour-time.Nanosecond), 0) // older (1h + 1ns) -> bucket 1
	mkAt("ticket", "Exact1hR4", base.Add(-time.Hour), 4)                // exact 1h -> recent bucket 0, rank 4
	mkAt("ticket", "RecentR1", base.Add(-30*time.Minute), 1)            // recent bucket 0, rank 1
	mkAt("chore", "ChoreR0", base.Add(-10*time.Minute), 0)              // excluded by default on list/count, eligible on claim!
	f.now = base

	// QueueList excludes chore by default and orders RecentR1 -> Exact1hR4 -> OlderR0!
	page, err := f.svc.QueueList(ctx, anonymous, QueueRequest{Queue: "triage", Project: "local"})
	if err != nil {
		t.Fatalf("QueueList: %v", err)
	}
	gotTitles := make([]string, len(page.Items))
	for i, b := range page.Items {
		gotTitles[i], _ = b.Fields["title"].(string)
	}
	wantTitles := []string{"RecentR1", "Exact1hR4", "OlderR0"}
	if !reflect.DeepEqual(gotTitles, wantTitles) {
		t.Fatalf("QueueList order=%v want %v", gotTitles, wantTitles)
	}

	// QueueCount with groupByType.
	cnt, err := f.svc.QueueCount(ctx, anonymous, QueueRequest{Queue: "triage", Project: "local", GroupByType: true})
	if err != nil {
		t.Fatalf("QueueCount: %v", err)
	}
	if cnt.Count != 3 || cnt.Groups["ticket"] != 3 {
		t.Fatalf("QueueCount=%+v want count=3 ticket=3", cnt)
	}

	// QueueClaim skips list's excluded_types and claims ChoreR0 (rank 0 recent) via action "start"!
	claimed, err := f.svc.QueueClaim(ctx, anonymous, QueueRequest{Queue: "triage", Project: "local"}, meta(t))
	if err != nil || claimed == nil {
		t.Fatalf("QueueClaim: %+v err=%v", claimed, err)
	}
	gotClaimed, _ := f.svc.Get(ctx, anonymous, GetRequest{ID: claimed.Commit.Results[0].Ref})
	if gotClaimed.Bead.Fields["title"] != "ChoreR0" || gotClaimed.Bead.Status != "active" || gotClaimed.Lease == nil {
		t.Fatalf("QueueClaim expected ChoreR0 active with lease, got %+v lease=%+v", gotClaimed.Bead, gotClaimed.Lease)
	}
}

func jsonInt(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

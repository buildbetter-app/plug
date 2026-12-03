package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
)

func e2CompiledLayer(t *testing.T, edit func(document map[string]any)) *edition2.Catalog {
	t.Helper()
	raw := edition2.V1ExtensionDocument()
	if edit != nil {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var document map[string]any
		if err := decoder.Decode(&document); err != nil {
			t.Fatal(err)
		}
		edit(document)
		var err error
		if raw, err = json.Marshal(document); err != nil {
			t.Fatal(err)
		}
	}
	layer, err := edition2.Compile(raw)
	if err != nil {
		t.Fatal(err)
	}
	return layer
}

// e2BriefFieldLayer adds an optional create-only field and an optional
// protected field to the V1 brief. brief declares no obligation, so its
// creates never generate a gate.
func e2BriefFieldLayer(t *testing.T) *edition2.Catalog {
	return e2CompiledLayer(t, func(document map[string]any) {
		fields := document["types"].(map[string]any)["brief"].(map[string]any)["fields"].(map[string]any)
		fields["origin"] = map[string]any{"type": "string", "write": "create_only"}
		fields["seal"] = map[string]any{"type": "string", "write": "protected"}
	})
}

func e2LayeredOntology(t *testing.T, layer *edition2.Catalog) *Ontology {
	t.Helper()
	document, err := ontology.MergeEdition2Projection(ontology.DefaultDocument(), layer)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, problems := ontology.Compile(document, nil, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	snapshot, problems = snapshot.WithEdition2(layer)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	return NewOntology(snapshot.Effective)
}

// e2Fixture composes the V1 catalog shape on the memory store: one
// layered runtime shared by the ordinary Writer and the Service.
func e2Fixture(t *testing.T, layer *edition2.Catalog, options ...pipeline.Option) *fixture {
	t.Helper()
	f := setup(t)
	runtime := e2LayeredOntology(t, layer)
	clock := pipeline.WithClock(func() time.Time { return f.now })
	f.writer = pipeline.New(f.store, f.lease, append([]pipeline.Option{pipeline.WithOntology(runtime), clock}, options...)...)
	f.svc = New(f.store, f.lease, f.writer, WithOntology(runtime), WithClock(func() time.Time { return f.now }))
	return f
}

// e2Transition lowers node.transition exactly as the route does: one empty
// patch of the target under the trusted method and action.
func e2Transition(t *testing.T, f *fixture, ref model.Ref, action string) (port.WriteOutcome, error) {
	t.Helper()
	m := meta(t)
	m.Method, m.Action = ontology.TransitionMethod, action
	cs := model.ChangeSet{Ops: []model.Op{{Kind: model.OpPatch, Patch: &model.PatchOp{Target: ref, Fields: map[string]any{}}}}}
	return f.writer.ApplyWithOutcome(context.Background(), anonymous, cs, m)
}

func e2Head(t *testing.T, f *fixture) model.Revision {
	t.Helper()
	m, err := f.store.Meta(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return m.Head
}

func e2Read(t *testing.T, f *fixture, ref model.Ref) Bead {
	t.Helper()
	result, err := f.svc.Get(context.Background(), anonymous, GetRequest{ID: ref})
	if err != nil {
		t.Fatal(err)
	}
	return result.Bead
}

// e2WantRefusal asserts the typed code and that the public details carry each
// wanted member (details are open objects).
func e2WantRefusal(t *testing.T, err error, code model.ErrorCode, want map[string]any) {
	t.Helper()
	var typed *model.Error
	if !errors.As(err, &typed) || typed.Data.Code != code {
		t.Fatalf("got %T %v, want %s", err, err, code)
	}
	for key, value := range want {
		if got := typed.Data.Details[key]; !reflect.DeepEqual(got, value) {
			t.Fatalf("details[%s] = %#v, want %#v (details %#v)", key, got, value, typed.Data.Details)
		}
	}
	if _, err := json.Marshal(typed.Data); err != nil {
		t.Fatalf("typed error does not encode: %v", err)
	}
}

// e2RefusedWithoutWrites runs a write that must refuse, asserting that the
// store head and the target's stored image are unchanged.
func e2RefusedWithoutWrites(t *testing.T, f *fixture, ref model.Ref, code model.ErrorCode, details map[string]any, write func() error) {
	t.Helper()
	head := e2Head(t, f)
	var before Bead
	if ref.ID != "" {
		before = e2Read(t, f, ref)
	}
	e2WantRefusal(t, write(), code, details)
	if got := e2Head(t, f); got != head {
		t.Fatalf("refused write advanced head %s -> %s", head, got)
	}
	if ref.ID != "" {
		if after := e2Read(t, f, ref); after.Status != before.Status || after.Revision != before.Revision || !reflect.DeepEqual(after.Fields, before.Fields) {
			t.Fatalf("refused write changed the node: %#v -> %#v", before, after)
		}
	}
}

func e2WithoutStatus(fields map[string]any) map[string]any {
	out := make(map[string]any, len(fields))
	for key, value := range fields {
		if key != "status" {
			out[key] = value
		}
	}
	return out
}

func e2Create(t *testing.T, f *fixture, typ string, fields map[string]any) model.Ref {
	t.Helper()
	created, err := f.svc.Create(context.Background(), anonymous, CreateRequest{Type: typ, Fields: fields}, meta(t))
	if err != nil {
		t.Fatalf("create %s: %#v", typ, err)
	}
	return created.Results[0].Ref
}

func TestEdition2BriefPublishThroughTheWriter(t *testing.T) {
	f := e2Fixture(t, e2CompiledLayer(t, nil))
	ctx := context.Background()
	ref := e2Create(t, f, edition2.V1BriefType, map[string]any{"approved_text": false, "title": "Launch brief"})
	created := e2Read(t, f, ref)
	if created.Status != "draft" || created.Fields["approved_text"] != false {
		t.Fatalf("created brief %#v", created)
	}
	for _, legacy := range []string{"priority", "template"} {
		if _, present := created.Fields[legacy]; present {
			t.Fatalf("owned type received the legacy %s field: %#v", legacy, created.Fields)
		}
	}

	// The guard is evaluated on the stored record: false refuses.
	e2RefusedWithoutWrites(t, f, ref, "ontology_guard_failed", map[string]any{"reason": "guard_failed", "guard": "brief_text_approved"}, func() error {
		_, err := e2Transition(t, f, ref, edition2.V1PublishAction)
		return err
	})
	e2RefusedWithoutWrites(t, f, ref, "invalid_params", map[string]any{"reason": "unknown_action", "action": "retract"}, func() error {
		_, err := e2Transition(t, f, ref, "retract")
		return err
	})
	// An absent guard field is Unknown and refuses too.
	unset := e2Create(t, f, edition2.V1BriefType, map[string]any{})
	e2RefusedWithoutWrites(t, f, unset, "ontology_guard_failed", map[string]any{"reason": "guard_failed", "guard": "brief_text_approved"}, func() error {
		_, err := e2Transition(t, f, unset, edition2.V1PublishAction)
		return err
	})

	// An ordinary update makes the guard true; publish then commits the
	// dispatched status and nothing else.
	if _, err := f.svc.Update(ctx, anonymous, UpdateRequest{ID: ref, Fields: map[string]any{"approved_text": true}}, meta(t)); err != nil {
		t.Fatal(err)
	}
	approved := e2Read(t, f, ref)
	head := e2Head(t, f)
	outcome, err := e2Transition(t, f, ref, edition2.V1PublishAction)
	if err != nil {
		t.Fatalf("publish: %#v", err)
	}
	if outcome.Replayed || len(outcome.Commit.Results) != 1 || e2Head(t, f) == head {
		t.Fatalf("publish outcome %#v", outcome)
	}
	published := e2Read(t, f, ref)
	if published.Status != "published" || !reflect.DeepEqual(e2WithoutStatus(published.Fields), e2WithoutStatus(approved.Fields)) {
		t.Fatalf("published brief %#v (approved %#v)", published, approved)
	}
	e2RefusedWithoutWrites(t, f, ref, "precondition_failed", map[string]any{"reason": "equal_transition"}, func() error {
		_, err := e2Transition(t, f, ref, edition2.V1PublishAction)
		return err
	})
}

func TestEdition2TransitionRefusesAWrongSourceThroughTheWriter(t *testing.T) {
	// A test layer with an extra action whose sources exclude draft.
	f := e2Fixture(t, e2CompiledLayer(t, func(document map[string]any) {
		document["statuses"].(map[string]any)["archived"] = map[string]any{"name": "Archived"}
		flow := document["workflows"].(map[string]any)["editorial"].(map[string]any)
		flow["statuses"] = []any{"draft", "published", "archived"}
		flow["actions"].(map[string]any)["archive"] = map[string]any{"from": []any{"published"}, "targets": []any{"archived"}, "default": "archived"}
	}))
	ref := e2Create(t, f, edition2.V1BriefType, map[string]any{"approved_text": true})
	e2RefusedWithoutWrites(t, f, ref, "precondition_failed", map[string]any{"reason": "wrong_source_state"}, func() error {
		_, err := e2Transition(t, f, ref, "archive")
		return err
	})
	if _, err := e2Transition(t, f, ref, edition2.V1PublishAction); err != nil {
		t.Fatalf("publish: %#v", err)
	}
	if _, err := e2Transition(t, f, ref, "archive"); err != nil {
		t.Fatalf("archive: %#v", err)
	}
	if node := e2Read(t, f, ref); node.Status != "archived" {
		t.Fatalf("archived brief %#v", node)
	}
	e2RefusedWithoutWrites(t, f, ref, "precondition_failed", map[string]any{"reason": "equal_transition"}, func() error {
		_, err := e2Transition(t, f, ref, "archive")
		return err
	})
	e2RefusedWithoutWrites(t, f, ref, "precondition_failed", map[string]any{"reason": "wrong_source_state"}, func() error {
		_, err := e2Transition(t, f, ref, edition2.V1PublishAction)
		return err
	})
}

func TestEdition2OwnedStatusRefusesSlotVerbsAndPatches(t *testing.T) {
	f := e2Fixture(t, e2CompiledLayer(t, nil))
	ctx := context.Background()
	ref := e2Create(t, f, edition2.V1BriefType, map[string]any{"approved_text": true})
	typed := map[string]any{"reason": "typed_action_required"}
	verbs := map[string]func() error{
		"close": func() error {
			_, err := f.svc.Close(ctx, anonymous, CloseRequest{ID: ref}, meta(t))
			return err
		},
		"close with reason": func() error {
			_, err := f.svc.Close(ctx, anonymous, CloseRequest{ID: ref, Reason: "done"}, meta(t))
			return err
		},
		"reopen": func() error {
			_, err := f.svc.Reopen(ctx, anonymous, ReopenRequest{ID: ref}, meta(t))
			return err
		},
		"fail": func() error {
			_, err := f.svc.Fail(ctx, anonymous, FailRequest{ID: ref}, meta(t))
			return err
		},
		"cancel": func() error {
			_, err := f.svc.Cancel(ctx, anonymous, CancelRequest{ID: ref}, meta(t))
			return err
		},
		"defer": func() error {
			_, err := f.svc.Defer(ctx, anonymous, DeferRequest{ID: ref}, meta(t))
			return err
		},
		"claim": func() error {
			_, err := f.svc.Claim(ctx, anonymous, ClaimRequest{ID: ref}, meta(t))
			return err
		},
		"update status": func() error {
			_, err := f.svc.Update(ctx, anonymous, UpdateRequest{ID: ref, Fields: map[string]any{"status": "published"}}, meta(t))
			return err
		},
		"update same status": func() error {
			_, err := f.svc.Update(ctx, anonymous, UpdateRequest{ID: ref, Fields: map[string]any{"status": "draft"}}, meta(t))
			return err
		},
		"batch status patch": func() error {
			cs := model.ChangeSet{Ops: []model.Op{{Kind: model.OpPatch, Patch: &model.PatchOp{Target: ref, Fields: map[string]any{"approved_text": false}}}, {Kind: model.OpPatch, Patch: &model.PatchOp{Target: ref, Fields: map[string]any{"status": "published"}}}}}
			_, err := f.svc.ApplyWithOutcome(ctx, anonymous, cs, meta(t))
			return err
		},
		"batch typed close": func() error {
			cs := model.ChangeSet{Ops: []model.Op{{Kind: model.OpClose, Close: &model.CloseOp{Target: ref}}}}
			_, err := f.svc.ApplyWithOutcome(ctx, anonymous, cs, meta(t))
			return err
		},
	}
	for name, write := range verbs {
		t.Run(name, func(t *testing.T) {
			e2RefusedWithoutWrites(t, f, ref, "ontology_use_slot_verb", typed, write)
		})
	}
}

func TestEdition2CreateAndProtectedFieldRefusals(t *testing.T) {
	f := e2Fixture(t, e2BriefFieldLayer(t))
	ctx := context.Background()
	none := model.Ref{}
	create := func(request CreateRequest) func() error {
		return func() error {
			request.Type = edition2.V1BriefType
			_, err := f.svc.Create(ctx, anonymous, request, meta(t))
			return err
		}
	}
	published, initial := "published", "draft"
	e2RefusedWithoutWrites(t, f, none, "invalid_params", map[string]any{"reason": "initial_status_required"}, create(CreateRequest{TargetStatus: &published, Fields: map[string]any{}}))
	e2RefusedWithoutWrites(t, f, none, "invalid_params", map[string]any{"reason": "initial_status_required"}, create(CreateRequest{TargetStatus: &initial, Fields: map[string]any{}}))
	e2RefusedWithoutWrites(t, f, none, "invalid_params", map[string]any{"reason": "initial_status_required"}, create(CreateRequest{Fields: map[string]any{"status": "draft"}}))
	e2RefusedWithoutWrites(t, f, none, "protected_record", map[string]any{"reason": "protected_field", "path": "fields.seal"}, create(CreateRequest{Fields: map[string]any{"seal": "forged"}}))
	for _, reserved := range []string{"decision", "duty", "epoch", "gate", "workload"} {
		e2RefusedWithoutWrites(t, f, none, "protected_record", map[string]any{"reason": "protected_field", "path": "fields." + reserved}, create(CreateRequest{Fields: map[string]any{reserved: "forged"}}))
	}
	e2RefusedWithoutWrites(t, f, none, "ontology_unknown_field", map[string]any{"reason": "unknown_field", "field": "priority"}, create(CreateRequest{Fields: map[string]any{"priority": 3}}))
	e2RefusedWithoutWrites(t, f, none, "invalid_params", map[string]any{"reason": "invalid_field_value", "field": "approved_text"}, create(CreateRequest{Fields: map[string]any{"approved_text": "yes"}}))
	// A batch-created node is still created in its initial status, and a set
	// then restore of a protected path refuses.
	keyed := func(fields map[string]any, patches ...map[string]any) func() error {
		return func() error {
			ops := []model.Op{{Kind: model.OpCreate, Create: &model.CreateOp{Key: "fresh", Type: edition2.V1BriefType, Fields: fields}}}
			for _, patch := range patches {
				ops = append(ops, model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: model.RefByKey("fresh"), Fields: patch}})
			}
			_, err := f.svc.ApplyWithOutcome(ctx, anonymous, model.ChangeSet{Ops: ops}, meta(t))
			return err
		}
	}
	e2RefusedWithoutWrites(t, f, none, "invalid_params", map[string]any{"reason": "initial_status_required"}, keyed(map[string]any{}, map[string]any{"status": "published"}))
	e2RefusedWithoutWrites(t, f, none, "protected_record", map[string]any{"reason": "protected_field", "path": "fields.seal"}, keyed(map[string]any{"seal": "x"}, map[string]any{"seal": nil}))
	e2RefusedWithoutWrites(t, f, none, "protected_record", map[string]any{"reason": "protected_field", "path": "fields.epoch"}, keyed(map[string]any{}, map[string]any{"epoch": 1}, map[string]any{"epoch": nil}))

	// Create-only fields are written by the creating request only.
	ref := e2Create(t, f, edition2.V1BriefType, map[string]any{"origin": "import", "approved_text": false})
	update := func(fields map[string]any) func() error {
		return func() error {
			_, err := f.svc.Update(ctx, anonymous, UpdateRequest{ID: ref, Fields: fields}, meta(t))
			return err
		}
	}
	batch := func(patches ...map[string]any) func() error {
		return func() error {
			ops := make([]model.Op, 0, len(patches))
			for _, patch := range patches {
				ops = append(ops, model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: ref, Fields: patch}})
			}
			_, err := f.svc.ApplyWithOutcome(ctx, anonymous, model.ChangeSet{Ops: ops}, meta(t))
			return err
		}
	}
	createOnly := map[string]any{"reason": "create_only_field", "path": "fields.origin"}
	e2RefusedWithoutWrites(t, f, ref, "protected_record", createOnly, update(map[string]any{"origin": "other"}))
	e2RefusedWithoutWrites(t, f, ref, "protected_record", createOnly, update(map[string]any{"origin": "import"}))
	e2RefusedWithoutWrites(t, f, ref, "protected_record", createOnly, update(map[string]any{"origin": nil}))
	e2RefusedWithoutWrites(t, f, ref, "protected_record", createOnly, batch(map[string]any{"origin": "other"}, map[string]any{"origin": "import"}))
	e2RefusedWithoutWrites(t, f, ref, "protected_record", map[string]any{"reason": "protected_field", "path": "fields.seal"}, update(map[string]any{"seal": "forged"}))
	for _, reserved := range []string{"decision", "duty", "epoch", "gate", "workload"} {
		path := "fields." + reserved
		e2RefusedWithoutWrites(t, f, ref, "protected_record", map[string]any{"reason": "protected_field", "path": path}, update(map[string]any{reserved: 1}))
		e2RefusedWithoutWrites(t, f, ref, "protected_record", map[string]any{"reason": "protected_field", "path": path}, batch(map[string]any{reserved: 1}, map[string]any{reserved: nil}))
		e2RefusedWithoutWrites(t, f, ref, "protected_record", map[string]any{"reason": "protected_field", "path": path}, update(map[string]any{reserved: nil}))
	}
	// Ordinary fields stay writable.
	if _, err := f.svc.Update(ctx, anonymous, UpdateRequest{ID: ref, Fields: map[string]any{"approved_text": true, "title": "Renamed"}}, meta(t)); err != nil {
		t.Fatal(err)
	}
	if node := e2Read(t, f, ref); node.Fields["origin"] != "import" || node.Fields["approved_text"] != true || node.Status != "draft" {
		t.Fatalf("updated brief %#v", node)
	}
}

// A tx.apply batch with a typed close validates every ordered prefix image
// (ValidateOrdered); owned-type rules hold there too.
func TestEdition2OwnedRulesHoldInOrderedCloseBatches(t *testing.T) {
	f := e2Fixture(t, e2BriefFieldLayer(t))
	ctx := context.Background()
	issue, _ := create(t, f, "closing issue")
	ref := e2Create(t, f, edition2.V1BriefType, map[string]any{"origin": "import", "approved_text": false})
	batch := func(patch map[string]any) func() error {
		return func() error {
			cs := model.ChangeSet{Ops: []model.Op{
				{Kind: model.OpClose, Close: &model.CloseOp{Target: issue}},
				{Kind: model.OpPatch, Patch: &model.PatchOp{Target: ref, Fields: patch}},
			}}
			_, err := f.svc.ApplyWithOutcome(ctx, anonymous, cs, meta(t))
			return err
		}
	}
	e2RefusedWithoutWrites(t, f, ref, "protected_record", map[string]any{"reason": "create_only_field", "path": "fields.origin"}, batch(map[string]any{"origin": "other"}))
	e2RefusedWithoutWrites(t, f, ref, "protected_record", map[string]any{"reason": "protected_field", "path": "fields.decision"}, batch(map[string]any{"decision": "x"}))
	e2RefusedWithoutWrites(t, f, ref, "ontology_use_slot_verb", map[string]any{"reason": "typed_action_required"}, batch(map[string]any{"status": "published"}))
	if err := batch(map[string]any{"approved_text": true})(); err != nil {
		t.Fatalf("ordered batch with an ordinary owned update: %#v", err)
	}
	if node := e2Read(t, f, ref); node.Status != "draft" || node.Fields["approved_text"] != true {
		t.Fatalf("updated brief %#v", node)
	}
	if closed := e2Read(t, f, issue); closed.Status != "done" {
		t.Fatalf("closed issue %#v", closed)
	}
}

// e2OriginStamp is a mutator (not the caller's request) that writes the
// create-only field of an existing brief.
type e2OriginStamp struct{ value string }

func (m e2OriginStamp) Mutate(_ context.Context, p port.ProposedChange, _ port.SnapshotReader) ([]port.Patch, error) {
	var patches []port.Patch
	for _, change := range p.Changes {
		if change.Resource.Kind != "bead" || !hasDocument(change.Before) {
			continue
		}
		raw, err := json.Marshal(m.value)
		if err != nil {
			return nil, err
		}
		patches = append(patches, port.Patch{Resource: change.Resource, Paths: map[string]json.RawMessage{"fields.origin": raw}})
	}
	return patches, nil
}

func TestEdition2NonRequestWritersAreNotCallerTouches(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		value string
		code  model.ErrorCode
	}{{"import", ""}, {"rewritten", "invalid_params"}} {
		f := e2Fixture(t, e2BriefFieldLayer(t), pipeline.WithMutators(pipeline.MutatorBinding{ID: "x.stamp", Owns: []string{"fields.origin"}, Mutator: e2OriginStamp{value: tc.value}}))
		ref := e2Create(t, f, edition2.V1BriefType, map[string]any{"origin": "import"})
		write := func() error {
			_, err := f.svc.Update(ctx, anonymous, UpdateRequest{ID: ref, Fields: map[string]any{"approved_text": true}}, meta(t))
			return err
		}
		if tc.code == "" {
			// Rewriting the stored value is not a caller touch.
			if err := write(); err != nil {
				t.Fatalf("mutator same-value write refused: %#v", err)
			}
			continue
		}
		// A changed value is still refused by the layer's field rules.
		e2RefusedWithoutWrites(t, f, ref, tc.code, map[string]any{"reason": "create_only_field", "field": "origin"}, write)
	}
}

func TestEdition2IssueUnchangedOnTheLayeredHost(t *testing.T) {
	f := e2Fixture(t, e2CompiledLayer(t, nil))
	ctx := context.Background()
	ref, _ := create(t, f, "stock issue")
	stored := e2Read(t, f, ref)
	if stored.Status != "todo" || stored.Fields["priority"] != json.Number("2") || stored.Fields["template"] != false {
		t.Fatalf("issue lost its stock defaults: %#v", stored)
	}
	head := e2Head(t, f)
	_, err := f.svc.Update(ctx, anonymous, UpdateRequest{ID: ref, Fields: map[string]any{"status": "done"}}, meta(t))
	var typed *model.Error
	if !errors.As(err, &typed) || typed.Data.Code != "ontology_use_slot_verb" || len(typed.Data.Details) != 1 || typed.Data.Details["violations"] == nil || e2Head(t, f) != head {
		t.Fatalf("issue status patch: %#v", err)
	}
	e2RefusedWithoutWrites(t, f, ref, "invalid_params", map[string]any{"reason": "unknown_action", "action": "close"}, func() error {
		_, err := e2Transition(t, f, ref, "close")
		return err
	})
	if _, err := f.svc.Close(ctx, anonymous, CloseRequest{ID: ref}, meta(t)); err != nil {
		t.Fatalf("stock close: %#v", err)
	}
	if closed := e2Read(t, f, ref); closed.Status != "done" {
		t.Fatalf("closed issue %#v", closed)
	}
	targetStatus := "done"
	_, err = f.svc.Create(ctx, anonymous, CreateRequest{Type: "issue", Fields: map[string]any{"title": "x"}, TargetStatus: &targetStatus}, meta(t))
	if !errors.As(err, &typed) || typed.Data.Code != "invalid_params" || typed.Data.Details != nil {
		t.Fatalf("issue terminal create target: %#v", err)
	}
}

func e2TransitionProposal(t *testing.T, doc pipeline.Document, method, action string, fields map[string]any) port.ProposedChange {
	t.Helper()
	raw, err := doc.Body()
	if err != nil {
		t.Fatal(err)
	}
	ref := model.RefByID(doc.ID, "")
	return port.ProposedChange{
		Meta: model.WriteMeta{Method: method, Action: action},
		Changes: []port.Change{{
			Resource: model.ResourceRef{Kind: "bead", Ref: ref},
			Op:       model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: ref, Fields: fields}},
			Before:   raw, After: raw,
		}},
	}
}

func TestEdition2NormalizeDispatchesOnlyCallerActions(t *testing.T) {
	o := e2LayeredOntology(t, e2CompiledLayer(t, nil))
	ctx := context.Background()
	review := pipeline.Document{ID: "pl-review", Type: edition2.V1ReviewType, Project: "local", Fields: map[string]any{"status": "pending"}}
	for _, action := range []string{edition2.V1AuthorizeAction, edition2.V1RejectAction} {
		_, err := o.Normalize(ctx, e2TransitionProposal(t, review, ontology.TransitionMethod, action, map[string]any{}), nil)
		e2WantRefusal(t, err, "protected_record", map[string]any{"reason": "settlement_action"})
	}
	brief := pipeline.Document{ID: "pl-brief", Type: edition2.V1BriefType, Project: "local", Fields: map[string]any{"status": "draft", "approved_text": true}}
	patches, err := o.Normalize(ctx, e2TransitionProposal(t, brief, ontology.TransitionMethod, edition2.V1PublishAction, map[string]any{}), nil)
	if err != nil || len(patches) != 1 || len(patches[0].Paths) != 1 || string(patches[0].Paths["fields.status"]) != `"published"` {
		t.Fatalf("publish lowering %#v %v", patches, err)
	}
	_, err = o.Normalize(ctx, e2TransitionProposal(t, brief, ontology.TransitionMethod, edition2.V1PublishAction, map[string]any{"approved_text": true}), nil)
	e2WantRefusal(t, err, "invalid_params", map[string]any{"reason": "transition_scope"})
	_, err = o.Normalize(ctx, e2TransitionProposal(t, brief, "bead.update", edition2.V1PublishAction, map[string]any{}), nil)
	e2WantRefusal(t, err, "invalid_params", map[string]any{"reason": "typed_action_context"})
	issue := pipeline.Document{ID: "pl-issue", Type: "issue", Project: "local", Fields: map[string]any{"status": "todo"}}
	_, err = o.Normalize(ctx, e2TransitionProposal(t, issue, ontology.TransitionMethod, "close", map[string]any{}), nil)
	e2WantRefusal(t, err, "invalid_params", map[string]any{"reason": "unknown_action", "action": "close"})
}

// issue lowering and refusals on the layered host equal the same catalog
// compiled without the layer and the stock built-in runtime, byte for byte.
func TestEdition2LeavesIssueLoweringAndRefusalsUnchanged(t *testing.T) {
	ctx := context.Background()
	layer := e2CompiledLayer(t, nil)
	document, err := ontology.MergeEdition2Projection(ontology.DefaultDocument(), layer)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, problems := ontology.Compile(document, nil, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	runtimes := map[string]*Ontology{"layered": e2LayeredOntology(t, layer), "plain": NewOntology(snapshot.Effective), "stock": NewOntology(nil)}
	ref := model.RefByID("pl-issue", "")
	body := func(status string, fields map[string]any) []byte {
		doc := pipeline.Document{ID: ref.ID, Type: "issue", Project: "local", Fields: map[string]any{}}
		for key, value := range fields {
			doc.Fields[key] = value
		}
		if status != "" {
			doc.Fields["status"] = status
		}
		raw, err := doc.Body()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	stored := map[string]any{"title": "A", "priority": json.Number("2"), "template": false}
	proposals := []port.ProposedChange{
		{Meta: model.WriteMeta{Method: "bead.create"}, Changes: []port.Change{{Resource: model.ResourceRef{Kind: "bead", Ref: ref}, Op: model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Type: "issue", Fields: map[string]any{"title": "A"}}}, After: body("", map[string]any{"title": "A"}), SetBy: map[string]string{"fields.title": "request"}}}},
		{Meta: model.WriteMeta{Method: "bead.create"}, Changes: []port.Change{{Resource: model.ResourceRef{Kind: "bead", Ref: ref}, Op: model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Type: "issue", Fields: map[string]any{"approved_text": true}}}, After: body("", map[string]any{"approved_text": true}), SetBy: map[string]string{"fields.approved_text": "request"}}}},
		{Meta: model.WriteMeta{Method: "bead.close"}, Changes: []port.Change{{Resource: model.ResourceRef{Kind: "bead", Ref: ref}, Op: model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: ref, Fields: map[string]any{}}}, Before: body("todo", stored), After: body("todo", stored)}}},
		{Meta: model.WriteMeta{Method: "bead.update"}, Changes: []port.Change{{Resource: model.ResourceRef{Kind: "bead", Ref: ref}, Op: model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: ref, Fields: map[string]any{"approved_text": true}}}, Before: body("todo", stored), After: body("todo", map[string]any{"title": "A", "priority": json.Number("2"), "template": false, "approved_text": true}), SetBy: map[string]string{"fields.approved_text": "request"}}}},
		{Meta: model.WriteMeta{Method: "bead.update"}, Changes: []port.Change{{Resource: model.ResourceRef{Kind: "bead", Ref: ref}, Op: model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: ref, Fields: map[string]any{"priority": "high"}}}, Before: body("todo", stored), After: body("todo", map[string]any{"title": "A", "priority": "high", "template": false}), SetBy: map[string]string{"fields.priority": "request"}}}},
	}
	for i, proposal := range proposals {
		results := map[string]string{}
		for name, runtime := range runtimes {
			patches, normalizeErr := runtime.Normalize(ctx, proposal, nil)
			var validateErr error
			if !hasDocument(proposal.Changes[0].Before) || proposal.Meta.Method == "bead.update" {
				// These proposals need no tracked graph read.
				validateErr = runtime.Validate(ctx, proposal, nil)
			}
			encoded, err := json.Marshal(struct {
				Patches   []port.Patch
				Normalize any
				Validate  any
			}{patches, normalizeErr, validateErr})
			if err != nil {
				t.Fatal(err)
			}
			results[name] = string(encoded)
		}
		if results["layered"] != results["plain"] || results["layered"] != results["stock"] {
			t.Fatalf("proposal %d diverges: %#v", i, results)
		}
	}
}

// The Writer's create selector seam never refuses an owned type before
// authorization: it keeps the initial status and Validate refuses the
// selector afterwards. Unowned types keep their exact selection.
func TestEdition2CreateStatusDefersOwnedSelectors(t *testing.T) {
	o := e2LayeredOntology(t, e2CompiledLayer(t, nil))
	for _, requested := range []string{"published", "draft", "no-such-status"} {
		if status, ok := o.CreateStatus("local", edition2.V1BriefType, &requested); !ok || status != "draft" {
			t.Fatalf("owned selector %q: %q %v", requested, status, ok)
		}
	}
	if status, ok := o.CreateStatus("local", edition2.V1BriefType, nil); !ok || status != "draft" {
		t.Fatalf("owned initial: %q %v", status, ok)
	}
	stock := NewOntology(nil)
	for _, requested := range []string{"todo", "in_progress", "done", "draft", "nope"} {
		gotStatus, gotOK := o.CreateStatus("local", "issue", &requested)
		wantStatus, wantOK := stock.CreateStatus("local", "issue", &requested)
		if gotStatus != wantStatus || gotOK != wantOK {
			t.Fatalf("issue selector %q: layered %q %v, stock %q %v", requested, gotStatus, gotOK, wantStatus, wantOK)
		}
	}
}

func TestEdition2RequestTouchedExcludesHostAndLoweringWrites(t *testing.T) {
	target := "draft"
	for _, tc := range []struct {
		change port.Change
		want   model.FieldSet
	}{
		{port.Change{SetBy: map[string]string{"fields.a": "request", "fields.b": "host.gate", "fields.status": "request", "createdAt": "core"}, Op: model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Fields: map[string]any{"c": nil}}}}, model.FieldSet{"fields.a", "fields.c"}},
		{port.Change{SetBy: map[string]string{"fields.status": "request"}, Op: model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Fields: map[string]any{"status": "x"}}}}, model.FieldSet{"fields.status"}},
		{port.Change{SetBy: map[string]string{"fields.status": "request"}, Op: model.Op{Kind: model.OpCreate, Create: &model.CreateOp{TargetStatus: &target}}}, model.FieldSet{"fields.status"}},
		{port.Change{SetBy: map[string]string{"fields.status": "request", "fields.title": "host.gate"}, Op: model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Fields: map[string]any{"title": "gate"}}}}, model.FieldSet{}},
	} {
		if got := edition2RequestTouched(tc.change); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("edition2RequestTouched %#v = %#v, want %#v", tc.change, got, tc.want)
		}
	}
}

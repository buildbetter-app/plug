package ontologyops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologymigration"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/service"
	serverevents "github.com/buildbetter-app/plugs/internal/server/events"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

var caller = model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}

type fixture struct {
	store *memory.Store
	lease driver.ActiveLease
	svc   *Service
	base  ontology.Document
	ref   model.Ref
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithSource(t, "ontology/test", ontology.DefaultDocument())
}

func newFixtureWithSource(t *testing.T, id string, base ontology.Document) *fixture {
	t.Helper()
	s := memory.New()
	t.Cleanup(func() { _ = s.Close() })
	lease, err := s.Lease(context.Background(), "ontologyops-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{store: s, lease: lease, base: base, ref: model.Ref{ID: id}}
	f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpCreate, Body: marshalSource(t, service.OntologySource{Base: f.base})})
	f.svc, err = New(s, lease, Config{Source: service.StaticOntologySource(f.ref), ValidatingPre: NoValidatingPre()})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestOntologyHistoryProjectsActorCaveatsWithoutChangingAudit(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	hidden := model.RefByID("hidden-member", "0")
	visible := model.RefByID("visible-member", "0")
	actor := model.PrincipalRef{Kind: "agent", ID: "author", Sponsor: &model.PrincipalRef{
		Kind: "user", ID: "sponsor", Caveats: map[string]any{"refs": []model.Ref{hidden, visible}},
	}}
	_, err := conformance.Seed(ctx, f.store, f.lease, driver.ChangesetHeader{Principal: actor}, []conformance.FixtureChange{{
		Ref: f.ref, Kind: "ontology", Op: model.OpPatch, Body: marshalSource(t, service.OntologySource{Base: f.base}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	granted := true
	f.svc.cfg.AuthorizeDisclosure = func(_ context.Context, _ model.PrincipalRef, refs []model.ResourceRef) error {
		for _, resource := range refs {
			if !granted && resource.Ref.ID == hidden.ID {
				return failure("forbidden", "denied")
			}
		}
		return nil
	}
	for _, allow := range []bool{true, false, true} {
		granted = allow
		page, err := f.svc.History(ctx, caller, "", model.Natural64(1), 1)
		if err != nil || len(page.Revisions) != 1 {
			t.Fatalf("history after grant change: %+v, %v", page, err)
		}
		raw, err := json.Marshal(page.Revisions[0].Principal)
		if err != nil || strings.Contains(string(raw), hidden.ID) != allow || !strings.Contains(string(raw), visible.ID) {
			t.Fatalf("projected actor: %s, %v", raw, err)
		}
	}
}

func marshalSource(t *testing.T, source service.OntologySource) []byte {
	t.Helper()
	raw, err := service.MarshalOntologySource(source)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f *fixture) seed(t *testing.T, changes ...conformance.FixtureChange) model.Changeset {
	t.Helper()
	entry, err := conformance.Seed(context.Background(), f.store, f.lease, driver.ChangesetHeader{Time: time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC), Principal: caller}, changes)
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

func bead(t *testing.T, id, project string, fields map[string]any) conformance.FixtureChange {
	t.Helper()
	if fields == nil {
		fields = map[string]any{"status": "todo", "title": id}
	}
	raw, err := json.Marshal(pipeline.Document{ID: id, Project: project, Type: "issue", Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	return conformance.FixtureChange{Ref: model.Ref{ID: id}, Kind: "bead", Op: model.OpPatch, Body: raw}
}

func withField(t *testing.T, doc ontology.Document, field ontology.Field) json.RawMessage {
	t.Helper()
	raw, _ := json.Marshal(doc)
	copy, err := ontology.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	typ := copy.Types["issue"]
	typ.Fields["reviewed"] = field
	copy.Types["issue"] = typ
	raw, err = json.Marshal(copy)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func wantCode(t *testing.T, err error, code model.ErrorCode) {
	t.Helper()
	var got *model.Error
	if !errors.As(err, &got) || got.Data.Code != code {
		t.Fatalf("error = %v, want %s", err, code)
	}
}

func TestProtectedSourceEffectiveReadsSchemasAndIntegrity(t *testing.T) {
	f := newFixture(t)
	overlayType := f.base.Types["issue"]
	overlayType.Name = "Project task"
	overlayType.Fields["reviewed"] = ontology.Field{Type: "boolean", Required: true}
	overlay := ontology.Document{Types: map[string]ontology.Type{"issue": overlayType}}
	f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpPatch, Body: marshalSource(t, service.OntologySource{Base: ontology.DefaultDocument(), Overlays: map[string]ontology.Document{"p": overlay}})}, bead(t, "a", "p", nil))
	ctx := context.Background()
	got, err := f.svc.Get(ctx, caller, "p")
	if err != nil || got.Revision.String() != "2" || got.Document.Types["issue"].Name != "Project task" {
		t.Fatalf("get = %+v, %v", got, err)
	}
	got.Document.Types["issue"] = ontology.Type{Name: "caller mutation"}
	described, err := f.svc.Describe(ctx, caller, "p", "issue")
	if err != nil || described.Document.Types["issue"].Name != "Project task" || len(described.Document.Types) != 1 {
		t.Fatalf("describe = %+v, %v", described, err)
	}
	schema, err := f.svc.Schema(ctx, caller, "p", "issue", "todo")
	if err != nil || schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Fatalf("schema = %v, %v", schema, err)
	}
	encoded, _ := json.Marshal(schema)
	if !strings.Contains(string(encoded), `"required":["reviewed"]`) || !strings.Contains(string(encoded), `"const":"issue"`) {
		t.Fatalf("schema does not expose actual fields: %s", encoded)
	}
	check, err := f.svc.Check(ctx, caller, "p")
	if err != nil || check.OK || !check.Drifted || len(check.Problems) != 1 || !strings.Contains(check.Problems[0].Path, "a") {
		t.Fatalf("check = %+v, %v", check, err)
	}
	f.seed(t, bead(t, "a", "p", map[string]any{"status": "todo", "title": "fixed", "reviewed": true}))
	check, err = f.svc.Check(ctx, caller, "p")
	if err != nil || !check.OK || check.Drifted {
		t.Fatalf("fixed check = %+v, %v", check, err)
	}
	_, err = f.svc.Describe(ctx, caller, "p", "missing")
	wantCode(t, err, "not_found")
	_, err = f.svc.Schema(ctx, caller, "", "issue", "")
	wantCode(t, err, "project_required")
}

func TestWorkflowOnlyEdgePreventsUncertifiedSchemaChange(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	checkpoints, err := driver.RequireWorkflowCheckpointStore(f.store, f.lease)
	if err != nil {
		t.Fatal(err)
	}
	state, err := pluginhost.NewWorkflowRuntimeState(checkpoints, f.lease)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := workflowplugin.New(state)
	if err != nil {
		t.Fatal(err)
	}
	meta := model.WriteMeta{Method: "x.workflow.invoke", Project: "p", AgentLabel: "tester", IdempotencyKey: strings.Repeat("1", 64)}
	run, err := provider.Invoke(ctx, caller, workflowplugin.InvokeRequest{Template: "review", Project: "p", Mode: "ephemeral", Checklist: []workflowplugin.ChecklistItem{{Label: "a", Title: "A"}, {Label: "b", Title: "B"}}}, meta)
	if err != nil {
		t.Fatal(err)
	}
	left, right := model.Ref{ID: run.Items[0].ID}, model.Ref{ID: run.Items[1].ID}
	meta.Method, meta.IdempotencyKey = "bead.link", strings.Repeat("2", 64)
	if _, err := provider.Link(ctx, caller, workflowplugin.LinkRequest{From: left, To: right, Kind: "review", Properties: model.LinkProperties{"verified": json.RawMessage(`"yes"`)}}, meta); err != nil {
		t.Fatal(err)
	}
	before, err := f.store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	overlay := ontology.Document{EdgeKinds: map[string]ontology.EdgeKind{"review": {Properties: map[string]ontology.Field{"verified": {Type: "boolean", Required: true}}}}}
	raw, err := json.Marshal(overlay)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := f.svc.Plan(ctx, caller, PlanRequest{Project: "p", Document: raw})
	wantCode(t, err, model.CodeUnsupported)
	var typed *model.Error
	if !errors.As(err, &typed) || !strings.Contains(typed.Data.Hint, "workflow checkpoint inventory") || plan.PlanDigest != "" || len(f.svc.plans) != 0 {
		t.Fatalf("unexpected plan/refusal: %+v, %v", plan, err)
	}
	after, err := f.store.Meta(ctx)
	if err != nil || before.Head != after.Head {
		t.Fatalf("refused plan changed head: %v -> %v (%v)", before.Head, after.Head, err)
	}
	for _, ref := range []model.Ref{left, right} {
		item, err := provider.Get(ctx, caller, ref, meta)
		if err != nil || len(item.Links) != 1 || string(item.Links[0].Properties["verified"]) != `"yes"` {
			t.Fatalf("refused plan changed workflow edge: %+v, %v", item.Links, err)
		}
	}
	// Simulate reopening archived data under a separately supplied protected
	// catalog. Validation must use the item's project override on admission.
	snapshot, problems := ontology.Compile(f.base, map[string]ontology.Document{"p": overlay}, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	runtime := service.NewOntology(nil)
	runtime.Refresh(snapshot)
	reopened, err := workflowplugin.New(state)
	if err != nil {
		t.Fatal(err)
	}
	host := service.New(f.store, f.lease, nil, service.WithWorkflow(reopened), service.WithOntology(runtime))
	const namespace = "plugin/workflow/default/durable"
	stored, err := checkpoints.LoadCheckpoint(ctx, namespace)
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, host.ValidateWorkflowCheckpoint(ctx), "invalid_params")
	afterRead, err := checkpoints.LoadCheckpoint(ctx, namespace)
	if err != nil || !reflect.DeepEqual(stored, afterRead) {
		t.Fatalf("checking a reopened invalid checkpoint changed it: %v", err)
	}

}

func TestRelationKeyContinuityPreservesTombstonesAcrossOverlays(t *testing.T) {
	for _, test := range []struct {
		name      string
		old, next map[string]ontology.EdgeKind
		project   string
		want      model.ErrorCode
	}{
		{"remove", map[string]ontology.EdgeKind{"review": {}}, nil, "", "invalid_params"},
		{"remove_archived", map[string]ontology.EdgeKind{"review": {Archived: true}}, nil, "", "invalid_params"},
		{"resurrect", map[string]ontology.EdgeKind{"review": {Archived: true}}, map[string]ontology.EdgeKind{"review": {}}, "", "invalid_params"},
		{"retire_before_certification", map[string]ontology.EdgeKind{"review": {}}, map[string]ontology.EdgeKind{"review": {Archived: true}}, "", model.CodeUnsupported},
		{"change_property_contract", map[string]ontology.EdgeKind{"review": {Properties: map[string]ontology.Field{"checked": {Type: "boolean"}}}}, map[string]ontology.EdgeKind{"review": {Properties: map[string]ontology.Field{"checked": {Type: "string"}}}}, "", model.CodeUnsupported},
		{"overlay_fallback_would_resurrect", map[string]ontology.EdgeKind{"review": {}}, nil, "p", "invalid_params"},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := ontology.DefaultDocument()
			base.EdgeKinds = test.old
			f := newFixtureWithSource(t, "ontology/test", base)
			next := base
			next.EdgeKinds = test.next
			if test.project != "" {
				source := service.OntologySource{Base: base, Overlays: map[string]ontology.Document{"p": {EdgeKinds: map[string]ontology.EdgeKind{"review": {Archived: true}}}}}
				f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpPatch, Body: marshalSource(t, source)})
				next = ontology.Document{EdgeKinds: test.next}
			}
			raw, err := json.Marshal(next)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := f.svc.Plan(context.Background(), caller, PlanRequest{Project: test.project, Document: raw})
			wantCode(t, err, test.want)
			if plan.PlanDigest != "" || len(f.svc.plans) != 0 {
				t.Fatal("an invalid edge plan received an apply permit")
			}
		})
	}
}

func TestPropertyIndexRequiresDurableCoverageBeforePlanAndApply(t *testing.T) {
	ctx := context.Background()
	for _, marked := range []bool{false, true} {
		for _, project := range []string{"", "p"} {
			t.Run(fmt.Sprintf("marked=%t/project=%s", marked, project), func(t *testing.T) {
				f := newFixture(t)
				base := f.base
				source := service.OntologySource{Base: base}
				if marked {
					marker := model.Natural64(1)
					base = ontology.DeclaredDefaultDocument()
					source = service.OntologySource{Base: base, MigrationRevision: &marker}
					f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpPatch, Body: marshalSource(t, source)})
				}
				before, err := f.store.Meta(ctx)
				if err != nil {
					t.Fatal(err)
				}
				base.EdgeKinds = map[string]ontology.EdgeKind{
					"review": {Properties: map[string]ontology.Field{"verified": {Type: "boolean"}}, Indexes: []ontology.EdgePropertyIndex{{Name: "verification", Property: "verified"}}},
				}
				if project == "" {
					source.Base = base
				} else {
					source.Overlays = map[string]ontology.Document{project: base}
				}
				if _, problems := ontology.Compile(source.Base, source.Overlays, nil); len(problems) != 0 {
					t.Fatalf("index declaration itself is invalid: %+v", problems)
				}
				raw, err := json.Marshal(base)
				if err != nil {
					t.Fatal(err)
				}
				plan, err := f.svc.Plan(ctx, caller, PlanRequest{Project: project, Document: raw})
				wantCode(t, err, model.CodeUnsupported)
				var typed *model.Error
				if !errors.As(err, &typed) || !strings.Contains(typed.Data.Hint, "durable edge property index coverage") || plan.PlanDigest != "" {
					t.Fatalf("unexpected plan/refusal: %+v, %v", plan, err)
				}
				// The apply path recompiles the stored candidate before passing
				// a protected request to the Writer.
				_, _, err = candidateSnapshot(PlannedRevision{Document: source, Source: SourceGuard{Revision: before.Head}})
				wantCode(t, err, "ontology_plan_stale")
				after, err := f.store.Meta(ctx)
				if err != nil || after.Head != before.Head || len(f.svc.plans) != 0 {
					t.Fatalf("refusal changed ledger or retained an apply permit: before=%v after=%v err=%v", before, after, err)
				}
			})
		}
	}
}

func TestPlanUsesActualRowsDefaultsAndDetachedRetainedRevision(t *testing.T) {
	f := newFixture(t)
	f.seed(t, bead(t, "a", "p", nil))
	before, _ := f.store.Meta(context.Background())
	result, err := f.svc.Plan(context.Background(), caller, PlanRequest{Project: "p", Document: withField(t, f.base, ontology.Field{Type: "boolean", Default: false}), Expect: []model.Precondition{model.PreconditionByRevision(f.ref, model.Natural64(1))}})
	if err != nil || !result.Changes.Ready || len(result.Violations) != 0 || !result.RequiresHuman {
		t.Fatalf("plan = %+v, %v", result, err)
	}
	if len(result.Changes.Migration.Rows) != 1 || result.Changes.Migration.Affected != 1 || result.Changes.Migration.Rows[0].After.State.Fields["reviewed"] != false {
		t.Fatalf("actual row/default missing: %+v", result.Changes.Migration)
	}
	after, _ := f.store.Meta(context.Background())
	if after.Head.String() != before.Head.String() {
		t.Fatal("planning wrote a revision")
	}
	result.Changes.Migration.Rows[0].After.State.Fields["reviewed"] = "tampered"
	result.Changes.Source.BodyHash = "tampered"
	retained, err := f.svc.Planned(context.Background(), caller, result.PlanDigest)
	if err != nil || retained.Migration.Rows[0].After.State.Fields["reviewed"] != false || retained.Source.BodyHash == "tampered" {
		t.Fatalf("retained plan was mutable: %+v, %v", retained, err)
	}
	_, err = f.svc.Planned(context.Background(), model.PrincipalRef{Kind: "user", ID: "other"}, result.PlanDigest)
	wantCode(t, err, "ontology_plan_stale")
	f.seed(t, bead(t, "a", "p", map[string]any{"status": "todo", "title": "changed"}))
	_, err = f.svc.Planned(context.Background(), caller, result.PlanDigest)
	wantCode(t, err, "ontology_plan_stale")
}

func TestUnmarkedBeadsEditPreservesWritesAndRestoreAfterApply(t *testing.T) {
	ctx := context.Background()
	f := newFixtureWithSource(t, "ontology/beads-import", ontology.LegacyDefaultDocument())
	current := service.OntologySource{Base: f.base}
	compiled, problems := current.Compile("1")
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	runtime := service.NewOntology(compiled.Effective)
	writer := pipeline.New(f.store, f.lease, pipeline.WithOntology(runtime))
	f.svc.cfg.ProtectedApplier, f.svc.cfg.OntologyRefresher = writer, runtime
	beads := service.New(f.store, f.lease, writer, service.WithOntology(runtime))
	existing := bead(t, "imported", "p", map[string]any{"status": "todo", "priority": 1, "template": false})
	f.seed(t, existing)

	// A matching historical declaration on an unrelated type is harmless.
	doc := ontology.LegacyDefaultDocument()
	doc.Types["other"] = ontology.Type{Name: "Other", Workflow: "issue", Fields: map[string]ontology.Field{
		"priority": ontology.DefaultDocument().Types["issue"].Fields["priority"],
	}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := f.svc.Plan(ctx, caller, PlanRequest{Document: raw})
	if err != nil || !plan.Changes.Ready || plan.Changes.Document.MigrationRevision != nil ||
		plan.Changes.Migration.MigrationRevision != "" || plan.Changes.Migration.Affected != 0 {
		t.Fatalf("unmarked plan changed the imported row's rules: %+v, %v", plan, err)
	}
	meta := func(key string) model.WriteMeta {
		return model.WriteMeta{Project: "p", IdempotencyKey: strings.Repeat(key, 32)}
	}
	if _, err := f.svc.Apply(ctx, caller, ApplyRequest{PlanDigest: plan.PlanDigest}, meta("a")); err != nil {
		t.Fatal(err)
	}
	created, err := beads.Create(ctx, caller, service.CreateRequest{Type: "issue", Fields: map[string]any{"title": "fresh"}}, meta("b"))
	if err != nil || len(created.Results) != 1 {
		t.Fatalf("create after apply: %+v, %v", created, err)
	}
	if _, err := beads.Update(ctx, caller, service.UpdateRequest{ID: existing.Ref, Fields: map[string]any{"title": "updated"}}, meta("c")); err != nil {
		t.Fatalf("update imported row after apply: %v", err)
	}
	head, err := f.store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := f.store.Read(ctx, driver.View{Incarnation: head.Incarnation, At: &head.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	records, err := reader.Get(ctx, []model.Ref{f.ref, existing.Ref, created.Results[0].Ref})
	if err != nil || len(records) != 3 {
		t.Fatalf("stored records: %d, %v", len(records), err)
	}
	for _, record := range records {
		if record.Ref.ID == f.ref.ID {
			source, err := service.DecodeOntologySource(record.Body)
			if err != nil || source.MigrationRevision != nil || source.Base.Types["other"].Name != "Other" {
				t.Fatalf("stored ontology after apply: %+v, %v", source, err)
			}
			continue
		}
		wantPriority := json.Number("2")
		if record.Ref.ID == existing.Ref.ID {
			wantPriority = json.Number("1")
		}
		state, err := pipeline.DecodeDocument(record.Body)
		if err != nil || state.Fields["priority"] != wantPriority || state.Fields["template"] != false {
			t.Fatalf("stored %s after apply: %+v, %v", record.Ref.ID, state, err)
		}
	}
	if err := service.ValidateNativeRestoreRecords(records); err != nil {
		t.Fatalf("restore refused ordinary post-apply writes: %v", err)
	}
}

func TestUnmarkedPlanRefusesReservedFieldRedefinitions(t *testing.T) {
	ctx := context.Background()
	for _, project := range []string{"", "p"} {
		for _, name := range []string{"priority", "template"} {
			t.Run("project="+project+"/field="+name, func(t *testing.T) {
				f := newFixtureWithSource(t, "ontology/beads-import", ontology.LegacyDefaultDocument())
				doc := ontology.LegacyDefaultDocument()
				doc.Types["issue"].Fields[name] = ontology.Field{Type: "string", Default: "changed"}
				raw, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				plan, err := f.svc.Plan(ctx, caller, PlanRequest{Project: project, Document: raw})
				wantCode(t, err, "invalid_params")
				head, err := f.store.Meta(ctx)
				if err != nil || plan.PlanDigest != "" || head.Head.String() != "1" {
					t.Fatalf("refused edit changed state: %s, plan=%s, %v", head.Head, plan.PlanDigest, err)
				}
			})
		}
	}
}

func TestUnmarkedPlanRefusesDeclaredOrderingAndFieldGuards(t *testing.T) {
	ctx := context.Background()
	order := []ontology.SortField{{Field: "fields.title", Direction: "asc"}}
	for _, kind := range []string{"type-order", "workflow-order", "field-guard"} {
		for _, project := range []string{"", "p"} {
			t.Run(kind+"/project="+project, func(t *testing.T) {
				f := newFixture(t)
				doc := ontology.DefaultDocument()
				typ := doc.Types["issue"]
				workflow := doc.Workflows["issue"]
				workflow.Transitions = []ontology.Rule{{To: "done"}}
				switch kind {
				case "type-order":
					typ.ReadyOrder = order
				case "workflow-order":
					workflow.ReadyOrder = order
				case "field-guard":
					rule := &workflow.Transitions[0]
					rule.Guards = append(rule.Guards, ontology.Guard{Kind: ontology.FieldEquals, Field: "fields.title", Value: "reviewed"})
				}
				doc.Types["issue"], doc.Workflows["issue"] = typ, workflow
				// Both inputs compile once the trusted source declares the cutover.
				marker := model.Revision("1")
				source := service.OntologySource{Base: doc, MigrationRevision: &marker}
				if project != "" {
					source.Base, source.Overlays = ontology.DeclaredDefaultDocument(), map[string]ontology.Document{project: doc}
				}
				if _, problems := source.Compile("1"); len(problems) != 0 {
					t.Fatal(problems)
				}
				raw, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				plan, err := f.svc.Plan(ctx, caller, PlanRequest{Project: project, Document: raw})
				wantCode(t, err, "invalid_params")
				head, err := f.store.Meta(ctx)
				if err != nil || head.Head.String() != "1" || plan.PlanDigest != "" {
					t.Fatalf("unmarked behavior edit changed state: %+v, %v", plan, err)
				}
			})
		}
	}
}

func TestIntegrityCheckUsesStoredRowEpochAndReportsInvalidHistoricalValues(t *testing.T) {
	f := newFixtureWithSource(t, "ontology/beads-import", ontology.LegacyDefaultDocument())
	f.seed(t, bead(t, "old-valid", "p", map[string]any{"status": "todo", "priority": 1}),
		bead(t, "old-invalid", "p", map[string]any{"status": "todo", "priority": 5}))
	doc := ontology.LegacyDefaultDocument()
	workflow := doc.Workflows["issue"]
	workflow.Transitions = nil
	doc.Workflows["issue"] = workflow
	marker := model.Revision("3")
	f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpPatch, Body: marshalSource(t, service.OntologySource{Base: doc, MigrationRevision: &marker})},
		bead(t, "at-marker", "p", map[string]any{"status": "todo", "priority": 1}))
	check, err := f.svc.Check(context.Background(), caller, "p")
	if err != nil || check.OK || !check.Drifted || len(check.Problems) != 2 {
		t.Fatalf("integrity check: %+v, %v", check, err)
	}
	if check.Problems[0].Path != "beads.at-marker.fields.priority" || check.Problems[0].Code != "ontology_unknown_field" ||
		check.Problems[1].Path != "beads.old-invalid.fields.priority" {
		t.Fatalf("incorrectly attributed field drift: %+v", check.Problems)
	}
}

func TestPlanCountsSparseRowWhenOptionalFieldRulesChange(t *testing.T) {
	f := newFixture(t)
	f.seed(t, bead(t, "sparse", "p", map[string]any{"status": "todo", "priority": 2, "template": false}))
	pre := &validatingPre{violations: []ontology.Violation{{Code: "ontology_guard_failed", Message: "review required"}}}
	f.svc.cfg.ValidatingPre = pre
	result, err := f.svc.Plan(context.Background(), caller, PlanRequest{Project: "p", Document: withField(t, f.base, ontology.Field{Type: "string"})})
	if err != nil || result.Changes.Ready || result.Changes.Migration.Affected != 1 || pre.calls != 1 || len(result.Changes.Migration.Rows) != 1 {
		t.Fatalf("optional field change missed sparse subscriber: %+v, calls=%d, %v", result, pre.calls, err)
	}
	row := result.Changes.Migration.Rows[0]
	if !row.Affected || !equalJSON(row.Before, row.After) || len(row.Findings) != 1 || row.Findings[0].Subscriber != "actual-validator" {
		t.Fatalf("sparse row changed or missed its validator: %+v", row)
	}
}

func TestPlanUsesStoredCutoverForUndeclaredOverlayFields(t *testing.T) {
	revision := model.Revision("1")
	for _, tc := range []struct {
		name   string
		marker *model.Revision
	}{
		{"pre-cutover", nil},
		{"post-cutover", &revision},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			if tc.marker != nil {
				workflow := f.base.Workflows["issue"]
				workflow.Transitions = nil
				f.base.Workflows["issue"] = workflow
			}
			f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpPatch,
				Body: marshalSource(t, service.OntologySource{Base: f.base, MigrationRevision: tc.marker})},
				bead(t, "ticket", "p", map[string]any{"status": "todo", "priority": 1, "template": true}))

			// Replacing the project's whole type removes both declarations.
			overlay := ontology.Document{Types: map[string]ontology.Type{"issue": {Name: "Project issue", Workflow: "issue"}}}
			raw, err := json.Marshal(overlay)
			if err != nil {
				t.Fatal(err)
			}
			result, err := f.svc.Plan(context.Background(), caller, PlanRequest{Project: "p", Document: raw})
			if err != nil {
				t.Fatal(err)
			}
			migration := result.Changes.Migration
			if len(migration.Rows) != 1 {
				t.Fatalf("got %d planned rows", len(migration.Rows))
			}
			row := migration.Rows[0]
			if row.After.State.Fields["priority"] != json.Number("1") || row.After.State.Fields["template"] != true {
				t.Fatalf("lost stored fields in planned image: %+v", row.After)
			}
			if tc.marker == nil {
				if !result.Changes.Ready || len(row.Findings) != 0 || migration.MigrationRevision != "" {
					t.Fatalf("pre-cutover row refused or marked: %+v", migration)
				}
				return
			}
			missing := map[string]bool{"fields.priority": true, "fields.template": true}
			for _, finding := range row.Findings {
				v := finding.Violation
				if v.Code != "ontology_unknown_field" || !missing[v.Field] {
					t.Fatalf("unexpected finding: %+v", v)
				}
				delete(missing, v.Field)
			}
			if result.Changes.Ready || len(missing) != 0 || migration.MigrationRevision != *tc.marker {
				t.Fatalf("marked plan omitted its boundary or field findings: %+v", migration)
			}
		})
	}
}

type validatingPre struct {
	calls      int
	mutate     func()
	violations []ontology.Violation
	version    string
}

func (p *validatingPre) Inventory(_ context.Context, candidate ontologymigration.Reference) (ontologymigration.PreInventory, error) {
	version := p.version
	if version == "" {
		version = strings.Repeat("ab", 32)
	}
	bindings := []ontologymigration.Binding{{ID: "actual-validator", Type: "issue", Digest: version}}
	digest, err := ontologymigration.BindingsDigest(candidate, bindings)
	return ontologymigration.PreInventory{Candidate: candidate, Bindings: bindings, Digest: digest}, err
}

func (p *validatingPre) Validate(_ context.Context, _ ontologymigration.Binding, change ontologymigration.Change) ([]ontology.Violation, error) {
	p.calls++
	if p.mutate != nil {
		p.mutate()
	}
	// Mutate callback input to prove the planner owns detached images.
	change.After.State.Fields["reviewed"] = "callback mutation"
	return p.violations, nil
}

func TestPlanInvokesRealValidatorAndRetainsRefusal(t *testing.T) {
	f := newFixture(t)
	f.seed(t, bead(t, "a", "p", nil))
	pre := &validatingPre{violations: []ontology.Violation{{Code: "ontology_guard_failed", Message: "actual validator rejects candidate"}}}
	f.svc.cfg.ValidatingPre = pre
	result, err := f.svc.Plan(context.Background(), caller, PlanRequest{Project: "p", Document: withField(t, f.base, ontology.Field{Type: "boolean", Default: false})})
	if err != nil || pre.calls != 1 || result.Changes.Ready || len(result.Violations) != 1 || !strings.Contains(result.Violations[0].Message, "actual validator") || result.Changes.Migration.Rows[0].After.State.Fields["reviewed"] != false {
		t.Fatalf("validator plan = %+v, calls=%d, %v", result, pre.calls, err)
	}
	_, err = f.svc.Planned(context.Background(), caller, result.PlanDigest)
	wantCode(t, err, "ontology_plan_stale")
}

func TestPlanRefusesSourceMutationDuringCallbacksAndAfterRetention(t *testing.T) {
	for _, during := range []bool{true, false} {
		t.Run(fmt.Sprint("during=", during), func(t *testing.T) {
			f := newFixture(t)
			f.seed(t, bead(t, "a", "p", nil))
			update := func() {
				// Same bytes at a new row revision must still invalidate the plan.
				f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpPatch, Body: marshalSource(t, service.OntologySource{Base: f.base})})
			}
			if during {
				f.svc.cfg.ValidatingPre = &validatingPre{mutate: update}
			}
			result, err := f.svc.Plan(context.Background(), caller, PlanRequest{Project: "p", Document: withField(t, f.base, ontology.Field{Type: "boolean", Default: false})})
			if during {
				wantCode(t, err, "ontology_plan_stale")
				return
			}
			if err != nil || !result.Changes.Ready {
				t.Fatalf("plan = %+v, %v", result, err)
			}
			update()
			_, err = f.svc.Planned(context.Background(), caller, result.PlanDigest)
			wantCode(t, err, "ontology_plan_stale")
		})
	}
}

func TestActualHistoricalVersionsDiffAndIntegerContinuation(t *testing.T) {
	f := newFixture(t)
	f.seed(t, bead(t, "a", "p", nil))
	doc := ontology.DefaultDocument()
	typ := doc.Types["issue"]
	typ.Name = "Renamed type"
	doc.Types["issue"] = typ
	f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpPatch, Body: marshalSource(t, service.OntologySource{Base: doc})}, bead(t, "a", "p", nil))
	ctx := context.Background()
	history, err := f.svc.History(ctx, caller, "p", model.Natural64(0), 1)
	if err != nil || len(history.Revisions) != 1 || history.Revisions[0].Revision.String() != "1" {
		t.Fatalf("history = %+v, %v", history, err)
	}
	more, err := f.svc.History(ctx, caller, "p", history.Revisions[0].Revision, 1)
	if err != nil || len(more.Revisions) != 1 || more.Revisions[0].Revision.String() != "3" || len(more.Revisions[0].Changes) != 1 || more.Revisions[0].Changes[0].Ref.ID != f.ref.ID {
		t.Fatalf("continued source-only history = %+v, %v", more, err)
	}
	diff, err := f.svc.Diff(ctx, caller, "p", model.Natural64(1), model.Natural64(3))
	if err != nil || len(diff.Patch) != 1 || diff.Patch[0].Op != "replace" || diff.Patch[0].Path != "" || diff.Patch[0].Value.Types["issue"].Name != "Renamed type" {
		t.Fatalf("historical diff = %+v, %v", diff, err)
	}
	empty, err := f.svc.Diff(ctx, caller, "p", model.Natural64(1), model.Natural64(2))
	if err != nil || len(empty.Patch) != 0 {
		t.Fatalf("unchanged source diff = %+v, %v", empty, err)
	}
}

func TestSourceAndBoundaryRefusals(t *testing.T) {
	for _, raw := range []string{`{"base":{},"digest":"client assertion"}`, `{"base":{},"base":{}}`, `{} {}`, `{"base":{},"plugins":{"x":"true"}}`} {
		t.Run(raw, func(t *testing.T) {
			f := newFixture(t)
			if !json.Valid([]byte(raw)) {
				// Seed requires valid JSON. Decoder trailing refusal is already
				// exercised by the adopted service dependency's real tests.
				_, err := service.DecodeOntologySource([]byte(raw))
				if err == nil {
					t.Fatal("source accepted trailing JSON")
				}
				return
			}
			f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpPatch, Body: []byte(raw)})
			_, err := f.svc.Get(context.Background(), caller, "p")
			wantCode(t, err, "invalid_params")
		})
	}
	f := newFixture(t)
	f.svc.cfg.Source = service.StaticOntologySource(model.Ref{ID: "ordinary-record"})
	_, err := f.svc.Get(context.Background(), caller, "p")
	wantCode(t, err, "invalid_params")
	f.svc.cfg.Source = service.StaticOntologySource(f.ref)
	f.svc.cfg.AuthorizeRead = func(context.Context, model.PrincipalRef, model.ResourceRef, string) error {
		return failure("forbidden", "actual authorizer denies")
	}
	_, err = f.svc.Get(context.Background(), caller, "p")
	wantCode(t, err, "forbidden")
	f.svc.cfg.AuthorizeRead = nil
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = f.svc.Get(ctx, caller, "p")
	wantCode(t, err, "busy")
	_ = f.lease.Release(context.Background())
	_, err = f.svc.Get(context.Background(), caller, "p")
	wantCode(t, err, "busy")
}

func TestPlanCASBindingChangesAndBoundedRetention(t *testing.T) {
	f := newFixture(t)
	f.seed(t, bead(t, "a", "p", nil))
	ctx := context.Background()
	document := withField(t, f.base, ontology.Field{Type: "boolean", Default: false})
	_, err := f.svc.Plan(ctx, caller, PlanRequest{Project: "p", Document: document, Expect: []model.Precondition{model.PreconditionByRevision(f.ref, model.Natural64(0))}})
	wantCode(t, err, "ontology_plan_stale")
	hash, _ := pipeline.FieldHash("a")
	pre := &validatingPre{}
	f.svc.cfg.ValidatingPre = pre
	result, err := f.svc.Plan(ctx, caller, PlanRequest{Project: "p", Document: document, Expect: []model.Precondition{model.PreconditionByHash(model.Ref{ID: "a"}, "fields.title", hash)}})
	if err != nil || !result.Changes.Ready {
		t.Fatalf("field CAS plan = %+v, %v", result, err)
	}
	pre.version = strings.Repeat("cd", 32)
	_, err = f.svc.Planned(ctx, caller, result.PlanDigest)
	wantCode(t, err, "ontology_plan_stale")
	f.svc.cfg.ValidatingPre = NoValidatingPre()
	f.svc.cfg.MaxPlans = 1
	f.svc.plans, f.svc.order = map[string]retainedPlan{}, nil
	first, err := f.svc.Plan(ctx, caller, PlanRequest{Project: "p", Document: document})
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.svc.Plan(ctx, caller, PlanRequest{Project: "p", Document: withField(t, f.base, ontology.Field{Type: "boolean", Default: true})})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.Planned(ctx, caller, first.PlanDigest)
	wantCode(t, err, "ontology_plan_stale")
	retained, err := f.svc.Planned(ctx, caller, second.PlanDigest)
	if err != nil || retained.Document.Overlays["p"].Types["issue"].Fields["reviewed"].Default != true {
		t.Fatalf("retained candidate = %+v, %v", retained, err)
	}
}

func TestCompleteRowInventoryCrossesStoragePages(t *testing.T) {
	f := newFixture(t)
	changes := make([]conformance.FixtureChange, 0, 1003)
	for i := 0; i < 1003; i++ {
		id := fmt.Sprintf("page-%04d", i)
		changes = append(changes, bead(t, id, "p", map[string]any{
			"status": "todo", "title": id, "priority": ontology.DefaultPriority, "template": false,
		}))
	}
	f.seed(t, changes...)
	doc := ontology.DefaultDocument()
	doc.Types["extra"] = ontology.Type{Name: "New type", Workflow: "issue"}
	raw, _ := json.Marshal(doc)
	plan, err := f.svc.Plan(context.Background(), caller, PlanRequest{Document: raw})
	if err != nil || !plan.Changes.Ready || plan.Changes.Migration.Inventory.Count.String() != "1003" || plan.Changes.Migration.ObservedRowCount != 1003 || len(plan.Changes.Migration.Rows) != 1003 || plan.Changes.Migration.Affected != 0 {
		t.Fatalf("complete inventory: ready=%t count=%s observed=%d rows=%d affected=%d, %v", plan.Changes.Ready, plan.Changes.Migration.Inventory.Count, plan.Changes.Migration.ObservedRowCount, len(plan.Changes.Migration.Rows), plan.Changes.Migration.Affected, err)
	}
}

func TestPlansUseStoredGraphEvidenceAndRefuseUnavailableFacts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ready bool
	}{
		{"blocked", false}, {"satisfied", true}, {"missing-gate", false},
		{"unknown-incoming-relation", false}, {"installed-authorizer", false},
		{"missing-evidence", false}, {"real-evidence", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			doc := pipeline.Document{ID: "target", Project: "p", Type: "issue", Fields: map[string]any{"status": "done", "title": "Closed target"}}
			blockerStatus := "failed"
			if tc.name == "blocked" {
				blockerStatus = "todo"
			}
			doc.Links = []pipeline.Link{{To: model.Ref{ID: "blocker"}, Kind: "blocks"}}
			if tc.name == "real-evidence" {
				doc.Attachments = []model.Attachment{{Kind: "link", URI: "https://example.test/review", MediaType: "text/uri-list", Summary: "Actual stored review"}}
			}
			raw, _ := json.Marshal(doc)
			changes := []conformance.FixtureChange{{Ref: model.Ref{ID: doc.ID}, Kind: "bead", Op: model.OpPatch, Body: raw}, bead(t, "blocker", "p", map[string]any{"status": blockerStatus})}
			if tc.name == "unknown-incoming-relation" {
				child, _ := json.Marshal(pipeline.Document{ID: "child", Project: "p", Type: "issue", Fields: map[string]any{"status": "todo"}, Links: []pipeline.Link{{To: model.Ref{ID: doc.ID}, Kind: "parent-child"}}})
				changes = append(changes, conformance.FixtureChange{Ref: model.Ref{ID: "child"}, Kind: "bead", Op: model.OpPatch, Body: child})
			}
			f.seed(t, changes...)
			candidate := ontology.DefaultDocument()
			workflow := candidate.Workflows["issue"]
			if tc.name == "missing-gate" {
				workflow.Transitions = append(workflow.Transitions, ontology.Rule{To: "done", Guards: []ontology.Guard{{Kind: ontology.GatesResolved, Kinds: []string{"manual"}}}})
			}
			if strings.Contains(tc.name, "evidence") {
				workflow.Transitions = append(workflow.Transitions, ontology.Rule{To: "done", Guards: []ontology.Guard{{Kind: ontology.EvidenceRequired, Kinds: []string{"link"}}}})
			}
			candidate.Workflows["issue"] = workflow
			if tc.name == "installed-authorizer" {
				f.svc.cfg.AuthorizeRead = func(context.Context, model.PrincipalRef, model.ResourceRef, string) error { return nil }
			}
			result, err := f.svc.Plan(context.Background(), caller, PlanRequest{Project: "p", Document: withField(t, candidate, ontology.Field{Type: "boolean", Default: false})})
			if err != nil || result.Changes.Ready != tc.ready || (!tc.ready && len(result.Violations) == 0) {
				t.Fatalf("stored facts plan: ready=%t violations=%+v, %v", result.Changes.Ready, result.Violations, err)
			}
		})
	}
}

func TestSourceCompilationAndReadAuthorizationAreNeverSilentlyFiltered(t *testing.T) {
	f := newFixture(t)
	f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpPatch, Body: []byte(`{"base":{}}`)})
	check, err := f.svc.Check(context.Background(), caller, "p")
	if err != nil || check.OK || !check.Drifted || len(check.Problems) == 0 {
		t.Fatalf("compiler problems = %+v, %v", check, err)
	}
	overlay := ontology.Document{Types: map[string]ontology.Type{"issue": f.base.Types["issue"]}}
	f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpPatch, Body: marshalSource(t, service.OntologySource{Base: f.base, Overlays: map[string]ontology.Document{"private": overlay}})}, bead(t, "a", "p", nil))
	f.svc.cfg.AuthorizeRead = func(_ context.Context, _ model.PrincipalRef, _ model.ResourceRef, project string) error {
		if project == "private" {
			return failure("forbidden", "unreadable project source")
		}
		return nil
	}
	raw, _ := json.Marshal(f.base)
	_, err = f.svc.Plan(context.Background(), caller, PlanRequest{Project: "p", Document: raw})
	wantCode(t, err, "forbidden")
	_, err = f.svc.History(context.Background(), caller, "p", model.Natural64(0), 100)
	wantCode(t, err, "forbidden")
	f.svc.cfg.AuthorizeRead = func(_ context.Context, _ model.PrincipalRef, resource model.ResourceRef, _ string) error {
		if resource.Kind == "bead" {
			return failure("forbidden", "unreadable stored row")
		}
		return nil
	}
	_, err = f.svc.Plan(context.Background(), caller, PlanRequest{Project: "p", Document: raw})
	wantCode(t, err, "forbidden")
	f.svc.cfg.AuthorizeRead = nil
	f.svc.cfg.ValidatingPre = nil
	_, err = f.svc.Plan(context.Background(), caller, PlanRequest{Project: "p", Document: raw})
	wantCode(t, err, "invalid_params")
}

func TestCrossOverlayDiagnosticsAndHistoricalPathsRequireCurrentAccess(t *testing.T) {
	denyPrivate := func(_ context.Context, _ model.PrincipalRef, _ model.ResourceRef, project string) error {
		if project == "private" {
			return failure("forbidden", "unreadable project source")
		}
		return nil
	}
	t.Run("compiler diagnostics", func(t *testing.T) {
		f := newFixture(t)
		overlay := ontology.Document{Types: map[string]ontology.Type{"secret": {Workflow: "private-missing-workflow"}}}
		f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpPatch, Body: marshalSource(t, service.OntologySource{Base: f.base, Overlays: map[string]ontology.Document{"private": overlay}})})
		f.svc.cfg.AuthorizeRead = denyPrivate
		_, err := f.svc.Get(context.Background(), caller, "p")
		wantCode(t, err, "forbidden")
		_, err = f.svc.Check(context.Background(), caller, "p")
		wantCode(t, err, "forbidden")
	})
	t.Run("removed historical overlay", func(t *testing.T) {
		f := newFixture(t)
		overlay := ontology.Document{Types: map[string]ontology.Type{"issue": f.base.Types["issue"]}}
		f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpPatch, Body: marshalSource(t, service.OntologySource{Base: f.base, Overlays: map[string]ontology.Document{"private": overlay}}), ChangedPaths: []string{"overlays.private"}})
		f.seed(t, conformance.FixtureChange{Ref: f.ref, Kind: "ontology", Op: model.OpPatch, Body: marshalSource(t, service.OntologySource{Base: f.base}), ChangedPaths: []string{"overlays.private"}})
		f.svc.cfg.AuthorizeRead = denyPrivate
		for _, after := range []model.Revision{model.Natural64(1), model.Natural64(2)} {
			_, err := f.svc.History(context.Background(), caller, "p", after, 1)
			wantCode(t, err, "forbidden")
		}
		f.svc.cfg.AuthorizeRead = func(context.Context, model.PrincipalRef, model.ResourceRef, string) error { return nil }
		history, err := f.svc.History(context.Background(), caller, "p", model.Natural64(0), 100)
		if err != nil || len(history.Revisions) != 3 || history.Revisions[2].Changes[0].ChangedPaths[0] != "overlays.private" {
			t.Fatalf("authorized actual source history = %+v, %v", history, err)
		}
	})
}

func TestCertifiedRelationPublicationAndPinnedReadback(t *testing.T) {
	ctx := context.Background()
	for _, race := range []bool{false, true} {
		t.Run(fmt.Sprintf("phantom=%t", race), func(t *testing.T) {
			f := newFixture(t)
			build := NewCoverageBuilder(f.store, func(context.Context) (*workflowplugin.ScopeSourceAdmission, error) { return nil, nil })
			f.svc.cfg.Coverage = build
			writerBuild := build
			if race {
				writerBuild = func(ctx context.Context, req pipeline.ProtectedApplyRequest) (*scopecoverage.Publication, error) {
					p, err := build(ctx, req)
					if err != nil {
						return nil, err
					}
					if _, err = f.store.SaveCheckpoint(ctx, f.lease, "plugin/late/default/durable", 0, []byte("{}")); err != nil {
						return nil, err
					}
					return p, nil
				}
			}
			f.svc.cfg.ProtectedApplier = pipeline.New(f.store, f.lease, pipeline.WithProtectedCoverage(writerBuild))
			doc := f.base
			doc.EdgeKinds = map[string]ontology.EdgeKind{"review": {Properties: map[string]ontology.Field{"verified": {Type: "boolean"}}, Indexes: []ontology.EdgePropertyIndex{{Name: "verification", Property: "verified"}}}}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := f.svc.Plan(ctx, caller, PlanRequest{Document: raw})
			if err != nil || !plan.Changes.Ready || len(plan.Changes.CoverageDigest) != 64 {
				t.Fatalf("certified plan = %+v, %v", plan, err)
			}
			before, err := f.store.Meta(ctx)
			if err != nil {
				t.Fatal(err)
			}
			meta := model.WriteMeta{IdempotencyKey: strings.Repeat("b", 32)}
			outcome, applyErr := f.svc.Apply(ctx, caller, ApplyRequest{PlanDigest: plan.PlanDigest}, meta)
			after, err := f.store.Meta(ctx)
			if err != nil {
				t.Fatal(err)
			}
			r, err := f.store.Read(ctx, driver.View{Incarnation: after.Incarnation, At: &after.Head})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			rows, err := r.Get(ctx, []model.Ref{f.ref})
			if err != nil || len(rows) != 1 {
				t.Fatalf("read source: %v, %v", rows, err)
			}
			if race {
				publications, err := r.DerivedRows(ctx, driver.DerivedOntology, "coverage/")
				if err != nil || len(publications) != 0 || applyErr == nil || before.Head != after.Head || rows[0].Revision != before.Head {
					t.Fatalf("namespace phantom published a partial plan: head=%v, %v, rows=%v, err=%v", after.Head, applyErr, publications, err)
				}
				return
			}
			if applyErr != nil || outcome.Commit.Revision != after.Head || before.Head == after.Head {
				t.Fatalf("certified apply: %+v, %v", outcome, applyErr)
			}
			source, err := service.DecodeOntologySource(rows[0].Body)
			if err != nil {
				t.Fatal(err)
			}
			if _, issues := source.Compile(rows[0].Revision); len(issues) == 0 {
				t.Fatal("body-only source admitted unverified declarations")
			}
			installed, issues := service.CompileStoredOntology(ctx, r, rows[0], source)
			if len(issues) != 0 {
				t.Fatal(issues)
			}
			image, err := scopecoverage.ReadClosure(ctx, r, rows[0], installed, "")
			if err != nil || image.Binding.Revision != after.Head {
				t.Fatalf("closure readback: %+v, %v", image, err)
			}
			replay, err := f.svc.Apply(ctx, caller, ApplyRequest{PlanDigest: plan.PlanDigest}, meta)
			if err != nil || !replay.Replayed || replay.Commit.Revision != outcome.Commit.Revision {
				t.Fatalf("certified replay: %+v, %v", replay, err)
			}
		})
	}
}

// Supply one inconsistent derived row through a detached read adapter. The
// protected source and property certificate remain the genuine SQLite data.
type damagedClosureReader struct{ driver.Reader }

func (r damagedClosureReader) EdgePropertyCoverage(ctx context.Context, digest string) (driver.EdgePropertyCertificate, error) {
	return r.Reader.(driver.EdgePropertyIndexReader).EdgePropertyCoverage(ctx, digest)
}
func (r damagedClosureReader) Observe(ctx context.Context, keys []driver.LockKey) ([]driver.LockState, error) {
	states, err := r.Reader.Observe(ctx, keys)
	if err != nil {
		return nil, err
	}
	for i := range states {
		if states[i].Derived != nil && strings.Contains(states[i].Derived.Key, "/closure/") {
			row := states[i].Derived.Clone()
			row.Value = []byte("{}")
			states[i].Derived = &row
		}
	}
	return states, nil
}
func TestCertifiedScopeSourceReopensAndRejectsDamagedImage(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "scope.db")
	open := func() driver.Store {
		store, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: path})
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	store := open()
	lease, err := store.Lease(ctx, "scope-reopen", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	ref := model.Ref{ID: "ontology/test"}
	doc := ontology.DefaultDocument()
	_, err = conformance.Seed(ctx, store, lease, driver.ChangesetHeader{Time: time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC), Principal: caller}, []conformance.FixtureChange{{Ref: ref, Kind: "ontology", Op: model.OpCreate, Body: marshalSource(t, service.OntologySource{Base: doc})}})
	if err != nil {
		t.Fatal(err)
	}
	builder := NewCoverageBuilder(store, func(context.Context) (*workflowplugin.ScopeSourceAdmission, error) { return nil, nil })
	writer := pipeline.New(store, lease, pipeline.WithProtectedCoverage(builder))
	svc, err := New(store, lease, Config{Source: service.StaticOntologySource(ref), ValidatingPre: NoValidatingPre(), ProtectedApplier: writer, Coverage: builder})
	if err != nil {
		t.Fatal(err)
	}
	doc.ScopeTypes = map[string]ontology.ScopeType{"team": {NodeType: "issue", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := svc.Plan(ctx, caller, PlanRequest{Document: raw})
	if err != nil {
		t.Fatal(err)
	}
	out, err := svc.Apply(ctx, caller, ApplyRequest{PlanDigest: plan.PlanDigest}, model.WriteMeta{IdempotencyKey: strings.Repeat("c", 32)})
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := open()
	defer reopened.Close()
	meta, err := reopened.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := reopened.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &out.Commit.Revision})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	rows, err := reader.Get(ctx, []model.Ref{ref})
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	source, err := service.DecodeOntologySource(rows[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	if _, p := service.CompileStoredOntology(ctx, reader, rows[0], source); len(p) != 0 {
		t.Fatal(p)
	}
	if _, p := service.CompileStoredOntology(ctx, damagedClosureReader{reader}, rows[0], source); len(p) == 0 {
		t.Fatal("damaged scope closure admitted on restart")
	}
}

// Leave every claimed identity and generation intact but substitute another
// syntactically valid SHA-256 in the protected derived row.
type alteredCertificateReader struct{ driver.Reader }

func (r alteredCertificateReader) EdgePropertyCoverage(ctx context.Context, digest string) (driver.EdgePropertyCertificate, error) {
	return r.Reader.(driver.EdgePropertyIndexReader).EdgePropertyCoverage(ctx, digest)
}
func (r alteredCertificateReader) EdgePropertyInstallation(ctx context.Context, digest string, generation model.Revision) (driver.EdgePropertyCertificate, error) {
	return r.Reader.(driver.EdgePropertyInstallReader).EdgePropertyInstallation(ctx, digest, generation)
}
func (r alteredCertificateReader) Observe(ctx context.Context, keys []driver.LockKey) ([]driver.LockState, error) {
	states, err := r.Reader.Observe(ctx, keys)
	if err != nil {
		return nil, err
	}
	for i, state := range states {
		if state.Derived == nil || !strings.Contains(state.Derived.Key, "/certificate/") {
			continue
		}
		row := state.Derived.Clone()
		var cert scopecoverage.Certificate
		if err := json.Unmarshal(row.Value, &cert); err != nil {
			return nil, err
		}
		cert.ProviderDigest = strings.Repeat("f", 64)
		row.Value, err = json.Marshal(cert)
		if err != nil {
			return nil, err
		}
		states[i].Derived = &row
	}
	return states, nil
}

func TestPlainRelationEditRequiresStoredEvidenceAfterCertification(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	build := NewCoverageBuilder(f.store, func(context.Context) (*workflowplugin.ScopeSourceAdmission, error) { return nil, nil })
	f.svc.cfg.Coverage = build
	f.svc.cfg.ProtectedApplier = pipeline.New(f.store, f.lease, pipeline.WithProtectedCoverage(build))
	doc := f.base
	doc.EdgeKinds = map[string]ontology.EdgeKind{"review": {Properties: map[string]ontology.Field{"verified": {Type: "boolean"}}}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := f.svc.Plan(ctx, caller, PlanRequest{Document: raw})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Changes.Document.CoverageRevision == nil || plan.Changes.Document.MigrationRevision != nil {
		t.Fatal("plain edit did not independently bind coverage", plan.Changes.Document)
	}
	out, err := f.svc.Apply(ctx, caller, ApplyRequest{PlanDigest: plan.PlanDigest}, model.WriteMeta{IdempotencyKey: strings.Repeat("d", 32)})
	if err != nil {
		t.Fatal(err)
	}
	if *plan.Changes.Document.CoverageRevision != out.Commit.Revision {
		t.Fatal("wrong source publication revision")
	}
	if _, issues := plan.Changes.Document.Compile(out.Commit.Revision); len(issues) == 0 {
		t.Fatal("published plain schema admitted solely from source bytes")
	}
	checked, err := f.svc.Check(ctx, caller, "")
	if err != nil || !checked.OK {
		t.Fatalf("certified plain edit: %+v %v", checked, err)
	}
	checkProof := func(stale bool) {
		t.Helper()
		meta, err := f.store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r, err := f.store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		rows, err := r.Get(ctx, []model.Ref{f.ref})
		if err != nil || len(rows) != 1 {
			t.Fatal(rows, err)
		}
		compiled, issues := plan.Changes.Document.Candidate(rows[0].Revision)
		if len(issues) != 0 {
			t.Fatal(issues)
		}
		damaged := alteredCertificateReader{r}
		_, err = scopecoverage.Read(ctx, r, rows[0], compiled)
		if (err != nil) != stale {
			t.Fatalf("dynamic coverage stale=%t: %v", stale, err)
		}
		if _, err := scopecoverage.Read(ctx, damaged, rows[0], compiled); err == nil {
			t.Fatal("altered certificate admitted")
		}
		if err := scopecoverage.VerifyForRebuild(ctx, r, meta.StoreID, rows[0], compiled); err != nil {
			t.Fatalf("original install proof stale=%t: %v", stale, err)
		}
		if err := scopecoverage.VerifyForRebuild(ctx, damaged, meta.StoreID, rows[0], compiled); err == nil {
			t.Fatal("altered install certificate admitted for recertification")
		}
	}
	checkProof(false)
	if _, err := f.store.SaveCheckpoint(ctx, f.lease, driver.SourcePlaneWorkflowNamespaceV1, 0, []byte(`{"values":{}}`)); err != nil {
		t.Fatal(err)
	}
	invalid, err := f.svc.Check(ctx, caller, "")
	if err != nil || invalid.OK {
		t.Fatalf("drift exposed stale coverage: %+v, %v", invalid, err)
	}
	checkProof(true)
	repair, err := f.svc.Plan(ctx, caller, PlanRequest{Document: raw})
	if err != nil || repair.Changes.CoverageDigest == plan.Changes.CoverageDigest {
		t.Fatalf("repair reused stale coverage: %+v, %v", repair, err)
	}
	repaired, err := f.svc.Apply(ctx, caller, ApplyRequest{PlanDigest: repair.PlanDigest}, model.WriteMeta{IdempotencyKey: strings.Repeat("e", 32)})
	if err != nil || repaired.Commit.Revision == out.Commit.Revision {
		t.Fatalf("repair publication: %+v %v", repaired, err)
	}
	checked, err = f.svc.Check(ctx, caller, "")
	if err != nil || !checked.OK {
		t.Fatalf("rebuilt source: %+v %v", checked, err)
	}

}

func TestCheckpointInventoryRequiresOwnedMetadataCodec(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	meta, err := f.store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key := "plug/heartbeat/" + strings.Repeat("1", 64)
	good := []byte(`{"id":"issue-a","requestHash":"` + strings.Repeat("2", 64) + `","leaseExpiresAt":"2026-11-29T00:00:00Z"}`)
	check := func() (map[string]uint64, error) {
		inv, err := f.store.ReadCheckpointInventory(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
		if err != nil {
			return nil, err
		}
		defer inv.Close()
		return CheckpointGenerations(ctx, inv, driver.CheckpointExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Key: driver.SourcePlaneWorkflowNamespaceV1})
	}
	if _, err = f.store.SaveCheckpoint(ctx, f.lease, key, 0, good); err != nil {
		t.Fatal(err)
	}
	gens, err := check()
	if err != nil || len(gens) != 2 || gens[key] != 1 || gens[driver.SourcePlaneWorkflowNamespaceV1] != 0 {
		t.Fatal(gens, err)
	}
	if _, err = f.store.SaveCheckpoint(ctx, f.lease, key, 1, []byte(`{"relations":[]}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := check(); !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("non-metadata payload admitted: %v", err)
	}
	if _, err = f.store.SaveCheckpoint(ctx, f.lease, key, 2, good); err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.SaveCheckpoint(ctx, f.lease, "plugin/custom/default/durable", 0, good); err != nil {
		t.Fatal(err)
	}
	if _, err := check(); !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("unknown namespace admitted: %v", err)
	}
}

func TestSameDocumentRefreshesClosureOnlyAfterHeadAdvances(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	member := bead(t, "member", "west", nil)
	target := bead(t, "team", "west", nil)
	member.Op, target.Op = model.OpCreate, model.OpCreate
	f.seed(t, member, target)
	build := NewCoverageBuilder(f.store, func(context.Context) (*workflowplugin.ScopeSourceAdmission, error) { return nil, nil })
	f.svc.cfg.Coverage = build
	f.svc.cfg.ProtectedApplier = pipeline.New(f.store, f.lease, pipeline.WithProtectedCoverage(build))
	doc := f.base
	doc.ScopeTypes = map[string]ontology.ScopeType{"team": {NodeType: "issue", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	doc.EdgeKinds = map[string]ontology.EdgeKind{"attachment": {}}
	doc.ScopeRelations = map[string]ontology.ScopeRelation{"assigned": {
		EdgeKind: "attachment", Directed: true, SourceTypes: []string{"issue"}, TargetScopeTypes: []string{"team"},
		Membership: ontology.ScopeMembership{AllowNestedScopes: true, Overlay: ontology.ScopeOverlay{Mode: ontology.ScopeOverlaySelected}},
	}}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	apply := func(key string) model.Revision {
		t.Helper()
		plan, err := f.svc.Plan(ctx, caller, PlanRequest{Document: body})
		if err != nil {
			t.Fatal(err)
		}
		result, err := f.svc.Apply(ctx, caller, ApplyRequest{PlanDigest: plan.PlanDigest}, model.WriteMeta{IdempotencyKey: strings.Repeat(key, 32)})
		if err != nil {
			t.Fatal(err)
		}
		return result.Commit.Revision
	}
	read := func() (scopeclosure.Image, error) {
		t.Helper()
		meta, err := f.store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r, err := f.store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		rows, err := r.Get(ctx, []model.Ref{f.ref})
		if err != nil || len(rows) != 1 {
			t.Fatal(rows, err)
		}
		source, err := service.DecodeOntologySource(rows[0].Body)
		if err != nil {
			t.Fatal(err)
		}
		// Isolate closure expiry from property/provider invalidation. The
		// independent source and property installation must still authenticate.
		compiled, issues := service.CompileStoredOntology(ctx, r, rows[0], source)
		if len(issues) != 0 {
			t.Fatal(issues)
		}
		covered, err := scopecoverage.ClosureCovers(ctx, r, rows[0], compiled)
		if err != nil {
			t.Fatalf("check closure coverage at %s: %v", meta.Head, err)
		}
		image, err := scopecoverage.ReadClosure(ctx, r, rows[0], compiled, "")
		if covered != (err == nil) {
			t.Fatalf("closure planner and reader differ at %s: covered=%t, read error=%v", meta.Head, covered, err)
		}
		return image, err
	}
	first := apply("1")
	if image, err := read(); err != nil || image.Binding.Revision != first || len(image.Rows) != 0 {
		t.Fatalf("initial empty closure at %s: %+v %v", first, image, err)
	}
	if got := apply("2"); got != first {
		t.Fatalf("already covered closure advanced %s -> %s", first, got)
	}
	neutral := f.seed(t, conformance.FixtureChange{Ref: model.Ref{ID: "audit-marker"}, Kind: "instance_config", Op: model.OpCreate, Body: []byte(`{"note":"scope-neutral revision"}`)})
	if image, err := read(); err != nil || image.Binding.Revision != first || len(image.Rows) != 0 {
		t.Fatalf("scope-neutral write at %s invalidated the closure: %+v %v", neutral.Revision, image, err)
	}
	if got := apply("3"); got != neutral.Revision {
		t.Fatalf("maintained closure caused an unnecessary publication: %s -> %s", neutral.Revision, got)
	}

	// Add a membership with its ordinary property projection while leaving
	// the closure image at the earlier certified publication.
	addMembership := func() model.Revision {
		t.Helper()
		head, err := neutral.Revision.Uint64()
		if err != nil {
			t.Fatal(err)
		}
		edge := recordimage.Edge{Kind: "attachment", Relation: "assigned", Revision: head + 1,
			Source: recordimage.NodeRef{Type: "issue", ID: member.Ref.ID},
			Target: recordimage.NodeRef{Type: "issue", ID: target.Ref.ID}}
		raw, err := json.Marshal(edge)
		if err != nil {
			t.Fatal(err)
		}
		ref := model.RefByID(edge.StorageID(), "0")
		meta, err := f.store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := f.store.Write(ctx, f.lease)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Close()
		keys := driver.ProviderIdentityLocks(nil, driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, driver.GraphBlockingSentinelLock)
		locks := make(driver.LockSet, len(keys))
		for i, key := range keys {
			locks[i] = driver.LockRequest{Key: key, Mode: driver.LockUpdate}
		}
		if _, err := tx.Lock(ctx, locks); err != nil {
			t.Fatal(err)
		}
		if at, err := tx.Head(ctx); err != nil || at != neutral.Revision {
			t.Fatalf("membership publication head: %s %v", at, err)
		}
		if err := tx.Put(ctx, driver.Record{Ref: ref, Kind: "edge", Body: raw}); err != nil {
			t.Fatal(err)
		}
		if err := tx.(driver.EdgePropertyIndexWriter).StageEdgePropertySource(ctx, driver.EdgePropertySource{
			Anchor: ref, Source: member.Ref, Project: "west", BodyDigest: driver.EdgePropertyBodyDigest(raw), Relation: edge.Relation,
			Links: []driver.SourceLink{{To: target.Ref, Kind: edge.Kind, Relation: edge.Relation, Active: true}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := tx.BumpSentinels(ctx, []driver.Sentinel{driver.SentinelGraphBlocking}); err != nil {
			t.Fatal(err)
		}
		entry, err := tx.Commit(ctx, driver.ChangesetHeader{
			Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Principal: caller, LockKeys: keys,
			Changes: []model.ChangeRecord{{Ref: ref, Op: model.OpCreate, FromRevision: "0"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return entry.Revision
	}
	changed := addMembership()
	if _, err := read(); !errors.Is(err, scopeclosure.ErrCoverage) {
		t.Fatalf("closure admitted an uncertified membership change at %s: %v", changed, err)
	}
	later := f.seed(t, conformance.FixtureChange{Ref: model.Ref{ID: "audit-marker"}, Kind: "instance_config", Op: model.OpPatch, Body: []byte(`{"note":"after the membership change"}`)})
	if _, err := read(); !errors.Is(err, scopeclosure.ErrCoverage) {
		t.Fatalf("scope-neutral write at %s bridged an uncertified membership change: %v", later.Revision, err)
	}
	refresh := apply("4")
	if cmp, err := refresh.Compare(later.Revision); err != nil || cmp <= 0 {
		t.Fatalf("missing closure refresh: %s -> %s", later.Revision, refresh)
	}
	if image, err := read(); err != nil || image.Binding.Revision != refresh || len(image.Rows) != 1 ||
		image.Rows[0].Member != member.Ref.ID || image.Rows[0].Ancestor != target.Ref.ID {
		t.Fatalf("refreshed closure at %s: %+v %v", refresh, image, err)
	}
	if got := apply("5"); got != refresh {
		t.Fatalf("covered refresh advanced %s -> %s", refresh, got)
	}
}
func TestPublicPlanApplyPreservesUnchangedLegacyBodyBytes(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.svc.cfg.ProtectedApplier = pipeline.New(f.store, f.lease)
	ref := model.Ref{ID: "legacy-1"}
	body := []byte(`{ "fields":{ "template":false,"priority":2,"status":"todo","title":"Legacy" },"project":"west","type":"issue","id":"legacy-1" }`)
	entry := f.seed(t, conformance.FixtureChange{Ref: ref, Kind: "bead", Op: model.OpCreate, Body: body})
	doc := withField(t, f.base, ontology.Field{Type: "boolean"})
	plan, err := f.svc.Plan(ctx, caller, PlanRequest{Document: doc})
	if err != nil || !plan.Changes.Ready {
		t.Fatalf("legacy plan %+v, %v", plan, err)
	}
	out, err := f.svc.Apply(ctx, caller, ApplyRequest{PlanDigest: plan.PlanDigest}, model.WriteMeta{IdempotencyKey: strings.Repeat("c", 32)})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := f.store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := f.store.Read(ctx, driver.View{At: &out.Commit.Revision, Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rows, err := r.Get(ctx, []model.Ref{ref})
	if err != nil || len(rows) != 1 || rows[0].Revision != entry.Revision || string(rows[0].Body) != string(body) {
		t.Fatalf("legacy row was rewritten: %+v, %v", rows, err)
	}
}

func TestPreCutoverOntologySurvivesOwnedEventCursorAdvances(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	build := NewCoverageBuilder(f.store, func(context.Context) (*workflowplugin.ScopeSourceAdmission, error) { return nil, nil })
	f.svc.cfg.Coverage = build
	f.svc.cfg.ProtectedApplier = pipeline.New(f.store, f.lease, pipeline.WithProtectedCoverage(build))
	owner, err := serverevents.NewCheckpoints(f.store, f.lease)
	if err != nil {
		t.Fatal(err)
	}
	base, err := f.store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	position := coreevents.State{Class: coreevents.Projection, Position: coreevents.Position{Incarnation: base.Incarnation, Revision: base.Head, Index: "0"}}
	gen, err := owner.Save(ctx, "view-refresh", 0, position)
	if err != nil {
		t.Fatal(err)
	}
	doc := f.base
	doc.EdgeKinds = map[string]ontology.EdgeKind{"review": {Properties: map[string]ontology.Field{"verified": {Type: "boolean"}}, Indexes: []ontology.EdgePropertyIndex{{Name: "verification", Property: "verified"}}}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := f.svc.Plan(ctx, caller, PlanRequest{Document: raw})
	if err != nil || !plan.Changes.Ready || plan.Changes.Document.MigrationRevision != nil {
		t.Fatalf("precutover plan: %+v %v", plan, err)
	}
	out, err := f.svc.Apply(ctx, caller, ApplyRequest{PlanDigest: plan.PlanDigest}, model.WriteMeta{IdempotencyKey: strings.Repeat("f", 32)})
	if err != nil {
		t.Fatal(err)
	}
	position.Position.Revision = out.Commit.Revision
	if _, err := owner.Save(ctx, "view-refresh", gen, position); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Save(ctx, "new-view", 0, position); err != nil {
		t.Fatal(err)
	}
	check, err := f.svc.Check(ctx, caller, "")
	if err != nil || !check.OK {
		t.Fatalf("valid event cursors blocked public ontology.check: %+v %v", check, err)
	}
	r, err := f.store.Read(ctx, driver.View{Incarnation: base.Incarnation, At: &out.Commit.Revision})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	comp, issues := plan.Changes.Document.Candidate(out.Commit.Revision)
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	cert, err := r.(driver.EdgePropertyIndexReader).EdgePropertyCoverage(ctx, comp.Digest())
	if err != nil || cert.Revision != out.Commit.Revision || len(cert.ProviderGenerations) != 1 || cert.ObservedInventory["events:view-refresh"] != gen+1 || cert.ObservedInventory["events:new-view"] != 1 {
		t.Fatalf("graph contributors and commit fence: %+v %v", cert, err)
	}
	for _, bad := range []struct {
		key        string
		generation uint64
		raw        []byte
	}{{"events:view-refresh", gen + 1, []byte(`{"graph":{}}`)}, {"plugin/unknown/relations", 0, []byte("{}")}} {
		if _, err := f.store.SaveCheckpoint(ctx, f.lease, bad.key, bad.generation, bad.raw); err != nil {
			t.Fatal(err)
		}
		check, err := f.svc.Check(ctx, caller, "")
		if err != nil || check.OK {
			t.Fatalf("unverified namespace %s passed check: %+v %v", bad.key, check, err)
		}
		if bad.key == "events:view-refresh" {
			if _, err := owner.Save(ctx, "view-refresh", bad.generation+1, position); err != nil {
				t.Fatal(err)
			}
		}
	}
}

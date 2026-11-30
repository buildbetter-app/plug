package scoperehearsal

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/cli"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologyops"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/restore"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/claimrpc"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/server/transport/inprocess"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

func testJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func openSQLite(t *testing.T, path string) driver.Store {
	t.Helper()
	s, err := (sqlite.Driver{}).Open(context.Background(), driver.Config{DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func migratedShadow(t *testing.T, maxMemberships int, configure ...func(*ontology.Source)) (string, report, ontology.Document) {
	t.Helper()
	return migratedShadowWithSeed(t, maxMemberships, nil, configure...)
}

// A seed may add retained graph history before sealing the shadow. It reports
// its additional live memberships and commits for the exact receipt checks.
func migratedShadowWithSeed(t *testing.T, maxMemberships int, seed func(driver.Store, driver.ActiveLease) (int, uint64), configure ...func(*ontology.Source)) (string, report, ontology.Document) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	input := filepath.Join(dir, "input.sqlite")
	source := openSQLite(t, input)
	l, err := source.Lease(ctx, "seed", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	base := ontology.DefaultDocument()
	src := model.RefByID("ontology/test", "0")
	task := model.RefByID("task-1", "0")
	gone := model.RefByID("gone-1", "0")
	// Create and delete through the Writer so the legacy store contains the
	// ancestor closure and source indexes that a later reparent must verify.
	ids := []string{task.ID, gone.ID}
	writer := pipeline.New(source, l, pipeline.WithOntology(service.NewOntology(nil)), pipeline.WithIDGenerator(func() (string, error) {
		if len(ids) == 0 {
			return "", fmt.Errorf("unexpected fixture ID allocation")
		}
		id := ids[0]
		ids = ids[1:]
		return id, nil
	}))
	by := model.PrincipalRef{Kind: "user", ID: "fixture"}
	create := func(ref model.Ref, project string) model.Op {
		return model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Type: "issue", Project: project, Fields: map[string]any{"title": ref.ID}}}
	}
	if _, err := writer.Apply(ctx, by, model.ChangeSet{Ops: []model.Op{create(task, "Former"), create(gone, "Retired")}}, model.WriteMeta{Method: "tx.apply", IdempotencyKey: strings.Repeat("c", 32)}); err != nil {
		t.Fatal(err)
	}
	current := conformance.FixtureChange{Ref: task, Kind: "bead", Op: model.OpPatch, Graph: &conformance.FixtureGraphSource{}, Body: testJSON(t, map[string]any{"type": "issue", "id": task.ID, "project": "Current", "fields": map[string]any{"title": task.ID, "status": "todo"}})}
	if _, err := conformance.Seed(ctx, source, l, driver.ChangesetHeader{}, []conformance.FixtureChange{
		{Ref: src, Kind: "ontology", Op: model.OpCreate, Body: testJSON(t, ontology.Source{Base: base})}, current,
	}); err != nil {
		t.Fatal(err)
	}
	labels := map[string]any{"labels": []string{"urgent", "stable"}}
	patch := model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: task, Fields: labels}}
	remove := model.Op{Kind: model.OpDelete, Delete: &model.DeleteOp{Target: gone}}
	commit, err := writer.Apply(ctx, by, model.ChangeSet{Ops: []model.Op{patch, remove}}, model.WriteMeta{Method: "tx.apply", IdempotencyKey: strings.Repeat("d", 32)})
	if err != nil {
		t.Fatal(err)
	}
	atRecord := func(store driver.Store, rev model.Revision) []byte {
		t.Helper()
		meta, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		view, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &rev})
		if err != nil {
			t.Fatal(err)
		}
		defer view.Close()
		rows, err := view.Get(ctx, []model.Ref{task})
		if err != nil || len(rows) != 1 {
			t.Fatalf("read real pipeline image: %v", err)
		}
		return rows[0].Body
	}
	legacy := atRecord(source, commit.Revision)
	doc, err := pipeline.DecodeDocument(legacy)
	if err != nil || !slices.Equal(doc.Labels, []string{"stable", "urgent"}) || string(testJSON(t, doc.Fields["labels"])) != `["stable","urgent"]` {
		t.Fatalf("pipeline label mirrors missing: %s, %v", legacy, err)
	}
	wantMembers, wantRevision := 1, uint64(4)
	if seed != nil {
		members, revisions := seed(source, l)
		wantMembers += members
		wantRevision += revisions
	}
	if err := l.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}

	base = ontology.DefaultDocument()
	workflow := base.Workflows["issue"]
	workflow.Transitions = nil
	base.Workflows["issue"] = workflow
	base.Types["team"] = ontology.Type{Name: "Team", Workflow: "issue"}
	base.ScopeTypes = map[string]ontology.ScopeType{"group": {NodeType: "team", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	base.EdgeKinds = map[string]ontology.EdgeKind{"attachment": {Properties: map[string]ontology.Field{"primary": {Type: "boolean", Required: true}}}}
	one := 1
	base.ScopeRelations = map[string]ontology.ScopeRelation{"assigned": {SourceTypes: []string{"issue"}, TargetScopeTypes: []string{"group"}, EdgeKind: "attachment", Directed: true, Membership: ontology.ScopeMembership{Active: ontology.ScopeCardinality{Min: 1, Max: &maxMemberships}, Predicates: []ontology.ScopePredicate{{Property: "primary", Equals: true, Min: 1, Max: &one}}, Overlay: ontology.ScopeOverlay{Mode: "from_predicate", Property: "primary", Equals: true}}, Indexes: []ontology.EdgePropertyIndex{{Name: "current-owner", Key: []string{"source_ref"}, Predicate: map[string]any{"active": true, "properties.primary": true}, Include: []string{"target_ref"}}}}}
	candidate := ontology.Source{Base: base}
	for _, configureSource := range configure {
		configureSource(&candidate)
	}
	spec := specification{OntologyID: src.ID, Candidate: testJSON(t, candidate), Membership: scopemigration.Config{Time: time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC), Principal: model.PrincipalRef{Kind: "system", ID: "rehearsal"}, Relation: "assigned", EdgeKind: "attachment", TargetType: "team", SourceTypes: []string{"issue"}, Properties: model.LinkProperties{"primary": json.RawMessage("true")}, Targets: map[string]scopemigration.Target{"Former": {ID: "scope-old"}, "Current": {ID: "scope-now", Slug: "current-team"}, "Retired": {ID: "scope-gone"}}}}
	specPath := filepath.Join(dir, "spec.json")
	if err := os.WriteFile(specPath, testJSON(t, spec), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-sqlite-backup", input, "-spec", specPath, "-out", filepath.Join(dir, "trial")}
	var stdout bytes.Buffer
	if err := Run(ctx, args, &stdout); err != nil {
		t.Fatal(err)
	}
	var verified report
	if err := json.Unmarshal(stdout.Bytes(), &verified); err != nil {
		t.Fatal(err)
	}
	if verified.Scopes != 3 || verified.Memberships != wantMembers || verified.Commitment.Revision != wantRevision || verified.RetainedHistorySHA256 == "" {
		t.Fatalf("unexpected receipt: %+v", verified)
	}
	if err := Run(ctx, args, io.Discard); err == nil {
		t.Fatal("reused a prior shadow")
	}
	after, err := os.ReadFile(input)
	if err != nil || !bytes.Equal(original, after) {
		t.Fatalf("source backup changed: %v", err)
	}
	shadowPath := filepath.Join(dir, "trial", "shadow.sqlite")
	shadow := openSQLite(t, shadowPath)
	defer shadow.Close()
	if !bytes.Equal(atRecord(shadow, commit.Revision), legacy) {
		t.Fatal("migration changed the historical pipeline label image")
	}
	return shadowPath, verified, candidate.Base
}

func TestShadowCommandPreservesOriginalAndReopensCertifiedMigration(t *testing.T) {
	ctx := context.Background()
	path, verified, _ := migratedShadow(t, 1)
	task := model.Ref{ID: "task-1"}
	shadow := openSQLite(t, path)
	defer shadow.Close()
	meta, err := shadow.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := shadow.Read(ctx, driver.View{At: &meta.Head, Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if verified.Commitment.Pins.IndexRoots["identity"] == "" {
		t.Fatal("unsealed ID and slug registry")
	}
	names := reader.(driver.NameRegistryReader)
	for spelling, want := range map[string]string{"current-team": "scope-now", "gone-1": "gone-1"} {
		claim, err := names.NameReservation(ctx, spelling)
		if err != nil || claim.ID != want {
			t.Fatalf("migrated spelling %q: %+v %v", spelling, claim, err)
		}
	}
	before := model.Natural64(verified.Commitment.Revision - 1)
	history, err := shadow.Read(ctx, driver.View{At: &before, Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer history.Close()
	prior, err := history.(driver.NameRegistryReader).NameReservation(ctx, "current-team")
	if err != nil || prior.Kind != driver.NameFree {
		t.Fatalf("new scope slug visible before cutover: %+v %v", prior, err)
	}
	indexed := reader.(driver.EdgePropertyIndexReader)
	matches, more, err := indexed.LookupEdgeProperty(ctx, driver.EdgePropertyQuery{OntologyDigest: verified.Commitment.Pins.OntologyDigest, Relation: "assigned", Kind: "attachment", Index: "current-owner", Source: &task, Limit: 2})
	if err != nil || more || len(matches) != 1 || matches[0].Target.ID != "scope-now" {
		t.Fatalf("certified current membership: %v more=%v err=%v", matches, more, err)
	}
}

func TestMigrationCreatesUsableHierarchyRoots(t *testing.T) {
	ctx := t.Context()
	path, proof, _ := migratedShadow(t, 1)
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "migrated-hierarchy", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	before := model.Natural64(proof.Commitment.Revision - 1)
	prior, err := service.ReadAsOf(ctx, store, &service.AsOf{Revision: before})
	if err != nil {
		t.Fatal(err)
	}
	defer prior.Close()
	parent := model.RefByID("scope-now", "0")
	prefix, err := pipeline.AncestorPrefix(parent.ID)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := prior.DerivedRows(ctx, driver.DerivedAncestorClosure, prefix)
	if err != nil || len(previous) != 0 {
		t.Fatalf("root closure before migration: %+v, %v", previous, err)
	}
	runtime := identityOntology(t, store)
	writer := pipeline.New(store, lease, append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(runtime))...)
	child := model.RefByID("task-1", "0")
	op := model.Op{Kind: model.OpReparent, Reparent: &model.ReparentOp{Target: child, Parent: &parent}}
	_, err = writer.Apply(ctx, model.PrincipalRef{Kind: "user", ID: "fixture"}, model.ChangeSet{Ops: []model.Op{op}}, model.WriteMeta{Method: "tx.apply", IdempotencyKey: strings.Repeat("31", 16)})
	if err != nil {
		t.Fatalf("reparent under a new migration root: %v", err)
	}
	current, err := service.ReadAsOf(ctx, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Close()
	childPrefix, err := pipeline.AncestorPrefix(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := current.DerivedRows(ctx, driver.DerivedAncestorClosure, childPrefix)
	if err != nil || len(rows) != 2 {
		t.Fatalf("child closure after reparent: %+v, %v", rows, err)
	}
	for _, row := range rows {
		id, ancestor, depth, err := pipeline.DecodeAncestorRow(row)
		if err != nil || id != child.ID || !(ancestor == parent.ID && depth == 1 || ancestor == child.ID && depth == 0) {
			t.Fatalf("unexpected child ancestor row: %+v, %v", row, err)
		}
	}
}

func TestPublicPlanApplyOnMigratedScopeMember(t *testing.T) {
	ctx := context.Background()
	path, _, base := migratedShadow(t, 1)
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "post-migration-edit", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	task := model.Ref{ID: "task-1"}
	scope := model.Ref{ID: "scope-now"}
	read := func(ref model.Ref) driver.Record {
		t.Helper()
		meta, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		rows, err := r.Get(ctx, []model.Ref{ref})
		if err != nil || len(rows) != 1 {
			t.Fatalf("read %v: %v, %v", ref, rows, err)
		}
		return rows[0]
	}
	oldScope := read(scope)
	original := read(task)
	admission := func(context.Context) (*workflow.ScopeSourceAdmission, error) { return nil, nil }
	build := ontologyops.NewCoverageBuilder(store, admission)
	by := model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}
	edit, err := ontologyops.New(store, lease, ontologyops.Config{
		Source:         service.StaticOntologySource(model.Ref{ID: "ontology/test"}),
		ScopeAdmission: admission, ValidatingPre: ontologyops.NoValidatingPre(), Coverage: build,
		ProtectedApplier: pipeline.New(store, lease, pipeline.WithProtectedCoverage(build)),
		AuthorizeRead: func(_ context.Context, _ model.PrincipalRef, resource model.ResourceRef, project string) error {
			if resource.Kind == "bead" && resource.Ref.ID == task.ID && project != "Current" {
				t.Fatalf("authorized member in %q", project)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	invalid := ontology.Document{Types: map[string]ontology.Type{"unused": {Name: "Unused", Workflow: "issue", Fields: map[string]ontology.Field{"title": {Type: "integer"}}}}}
	checkAliasRefusal := func(err error) {
		t.Helper()
		var refusal *model.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != "invalid_params" || !strings.Contains(refusal.Data.Hint, "projects.Current.types.unused.fields.title") {
			t.Fatalf("incompatible overlay title: %v", err)
		}
	}
	_, err = edit.Plan(ctx, by, ontologyops.PlanRequest{Project: "Current", Document: testJSON(t, invalid)})
	checkAliasRefusal(err)
	// Exercise the Writer's coverage recheck independently of the plan API.
	installed := read(model.Ref{ID: "ontology/test"})
	forged, err := ontology.DecodeSource(installed.Body)
	if err != nil {
		t.Fatal(err)
	}
	forged.Overlays = map[string]ontology.Document{"Current": invalid}
	_, err = build(ctx, pipeline.ProtectedApplyRequest{BaseRevision: installed.Revision, Source: pipeline.ProtectedRecordChange{
		Ref: installed.Ref, Kind: installed.Kind, FromRevision: installed.Revision, Before: installed.Body, After: testJSON(t, forged),
	}})
	checkAliasRefusal(err)
	issue := base.Types["issue"]
	issue.Fields["reviewed"] = ontology.Field{Type: "boolean", Default: true}
	// Only the selected overlay supplies this field. Planning against the
	// base would leave this row untouched.
	doc := ontology.Document{Types: map[string]ontology.Type{"issue": issue}}
	hash, err := pipeline.FieldHash("todo")
	if err != nil {
		t.Fatal(err)
	}
	nameHash, err := pipeline.FieldHash("Current")
	if err != nil {
		t.Fatal(err)
	}
	expect := []model.Precondition{model.PreconditionByHash(task, "status", hash), model.PreconditionByHash(scope, "fields.title", nameHash)}
	plan, err := edit.Plan(ctx, by, ontologyops.PlanRequest{Project: "Current", Document: testJSON(t, doc), Expect: expect})
	if err != nil || !plan.Changes.Ready {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	found := false
	for _, row := range plan.Changes.Migration.Rows {
		if row.Before.State.ID == task.ID {
			found = true
			if row.Before.State.Project != "Current" || row.Before.State.Status != "todo" || row.Before.State.Fields["title"] != task.ID || row.After.State.Fields["reviewed"] != true {
				t.Fatalf("wrong member view %+v", row)
			}
		}
	}
	if !found {
		t.Fatal("plan omitted migrated member")
	}
	result, err := edit.Apply(ctx, by, ontologyops.ApplyRequest{PlanDigest: plan.PlanDigest, Expect: expect}, model.WriteMeta{IdempotencyKey: strings.Repeat("e", 32)})
	if err != nil {
		t.Fatal(err)
	}
	now := read(task)
	if now.Revision != result.Commit.Revision || now.Revision == original.Revision {
		t.Fatal("migration row not published at receipt revision")
	}
	var before, after map[string]json.RawMessage
	if err := json.Unmarshal(original.Body, &before); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(now.Body, &after); err != nil {
		t.Fatal(err)
	}
	for key, v := range before {
		if key != "fields" && key != "revision" && !bytes.Equal(after[key], v) {
			t.Fatalf("core or opaque member %s changed: %s -> %s", key, v, after[key])
		}
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(after["fields"], &fields); err != nil {
		t.Fatal(err)
	}
	if before["labels"] != nil || after["labels"] != nil || string(fields["labels"]) != `["stable","urgent"]` {
		t.Fatalf("candidate apply lost or duplicated the migrated labels: %s", now.Body)
	}
	if string(after["name"]) != `"task-1"` || string(after["status"]) != `"todo"` || string(after["revision"]) != now.Revision.String() || after["project"] != nil || fields["status"] != nil || fields["title"] != nil || string(fields["reviewed"]) != "true" {
		t.Fatalf("stored migrated row: %s", now.Body)
	}
	if got := read(scope); got.Revision != oldScope.Revision || !bytes.Equal(got.Body, oldScope.Body) {
		t.Fatal("unaffected scope was rewritten")
	}
	check, err := edit.Check(ctx, by, "Current")
	if err != nil || !check.OK {
		t.Fatalf("checking applied member: %+v, %v", check, err)
	}

	t.Run("creation authenticates the applied source revision", func(t *testing.T) {
		current, problems := plan.Changes.Document.Candidate(result.Commit.Revision)
		if len(problems) != 0 {
			t.Fatal(problems)
		}
		runtime := service.NewOntology(nil)
		runtime.Refresh(current)
		opts := append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(runtime))
		writer := pipeline.New(store, lease, opts...)
		domain := service.New(store, lease, writer, service.WithOntology(runtime))
		caller := model.PrincipalRef{Kind: "user", ID: "fixture"}
		request := service.CreateRequest{Type: "team", Name: "After apply", Fields: map[string]any{}}
		minted, err := domain.Create(ctx, caller, request, model.WriteMeta{IdempotencyKey: strings.Repeat("1a", 16)})
		if err != nil || len(minted.Results) != 1 || minted.Results[0].PrefixDecision == nil || minted.Results[0].PrefixDecision.PolicyDigest != current.Digest() {
			t.Fatalf("allocation against the installed ontology.apply revision: %+v, %#v", minted, err)
		}
		// Copy a valid source to a new revision and give it a matching
		// coverage marker without the corresponding protected publication.
		next, _ := minted.Revision.Uint64()
		forgedRevision := model.Natural64(next + 1)
		forged := plan.Changes.Document
		forged.CoverageRevision = &forgedRevision
		onto := model.RefByID("ontology/test", "0")
		_, err = conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{Ref: onto, Kind: "ontology", Op: model.OpPatch, Body: testJSON(t, forged)}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = domain.Create(ctx, caller, request, model.WriteMeta{IdempotencyKey: strings.Repeat("1b", 16)})
		var refusal *model.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != model.CodeUnsupported || !strings.Contains(refusal.Data.Hint, "installation certificate") {
			t.Fatalf("uninstalled source supplied creation policy: %#v", err)
		}
		meta, err := store.Meta(ctx)
		if err != nil || meta.Head != forgedRevision {
			t.Fatalf("refused create consumed a revision: %+v, %v", meta, err)
		}
	})
}

func TestPublicPlanRefusesReboundMemberAndApplyPreservesInstalledOverlay(t *testing.T) {
	ctx := context.Background()
	path, _, base := migratedShadow(t, 2)
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "verify-overlay-rebind", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	ref := model.Ref{ID: "ontology/test"}
	task := model.Ref{ID: "task-1"}
	by := model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}
	admission := func(context.Context) (*workflow.ScopeSourceAdmission, error) { return nil, nil }
	build := ontologyops.NewCoverageBuilder(store, admission)
	edit, err := ontologyops.New(store, lease, ontologyops.Config{
		Source: service.StaticOntologySource(ref), ScopeAdmission: admission,
		ValidatingPre: ontologyops.NoValidatingPre(), Coverage: build,
		ProtectedApplier: pipeline.New(store, lease, pipeline.WithProtectedCoverage(build)),
	})
	if err != nil {
		t.Fatal(err)
	}
	read := func() (driver.Meta, []driver.Record) {
		t.Helper()
		meta, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		rows, err := r.Get(ctx, []model.Ref{ref, task})
		if err != nil || len(rows) != 2 {
			t.Fatalf("reading catalog and member: %v", err)
		}
		return meta, rows
	}
	current, records := read()
	var originalSource driver.Record
	for _, r := range records {
		if r.Kind == "ontology" {
			originalSource = r
		}
	}
	// Prepare a valid public plan while the installation still has one scope.
	// A second, conflicting scope is introduced before Apply.
	relation := base.ScopeRelations["assigned"]
	relation.Membership.Overlay = ontology.ScopeOverlay{Mode: ontology.ScopeOverlayAllAgree}
	base.ScopeRelations["assigned"] = relation
	held, err := edit.Plan(ctx, by, ontologyops.PlanRequest{Document: testJSON(t, base)})
	if err != nil || !held.Changes.Ready || held.PlanDigest == "" {
		t.Fatalf("safe selector edit: %+v, %v", held, err)
	}
	n, err := current.Head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	edge := scopemigration.Edge{
		Kind: "attachment", Relation: "assigned", Source: scopemigration.NodeRef{ID: task.ID, Type: "issue"}, Target: scopemigration.NodeRef{ID: "scope-old", Type: "team"},
		Properties: model.LinkProperties{"primary": json.RawMessage("false")}, Revision: n + 1,
	}
	seedCertifiedEdge(t, ctx, store, lease, current, originalSource, edge)
	before, beforeRows := read()
	// The candidate selects Former by flipping the predicate, although the
	// installed rule still selects Current on precisely the same two edges.
	relation.Membership.Overlay = ontology.ScopeOverlay{Mode: ontology.ScopeOverlayFromPredicate, Property: "primary", Equals: false}
	one := 1
	relation.Membership.Predicates = []ontology.ScopePredicate{{Property: "primary", Equals: false, Min: 1, Max: &one}}
	base.ScopeRelations["assigned"] = relation
	denied, err := edit.Plan(ctx, by, ontologyops.PlanRequest{Document: testJSON(t, base)})
	var rpc *model.Error
	if !errors.As(err, &rpc) || rpc.Data.Code != model.CodeUnsupported || !strings.Contains(rpc.Data.Hint, "would change a member") || denied.PlanDigest != "" {
		t.Fatalf("rebound member obtained a plan %+v, error %+v", denied, rpc)
	}
	if _, err = edit.Apply(ctx, by, ontologyops.ApplyRequest{PlanDigest: held.PlanDigest}, model.WriteMeta{IdempotencyKey: strings.Repeat("a", 32)}); err == nil {
		t.Fatal("published a previously valid selector after membership changed")
	}
	after, afterRows := read()
	if after.Head != before.Head {
		t.Fatalf("refusal advanced head %s to %s", before.Head, after.Head)
	}
	for i, row := range afterRows {
		if row.Revision != beforeRows[i].Revision || !bytes.Equal(row.Body, beforeRows[i].Body) {
			t.Fatal("refusal changed protected source or member bytes")
		}
		if row.Kind == "ontology" && !bytes.Equal(row.Body, originalSource.Body) {
			t.Fatal("original selector disappeared")
		}
	}
}

// Stage one standalone membership using the ordinary physical anchor and the
// same final-graph source descriptor used by complete protected publication.
func seedCertifiedEdge(t *testing.T, ctx context.Context, store driver.Store, lease driver.ActiveLease, meta driver.Meta, source driver.Record, edge scopemigration.Edge) {
	t.Helper()
	inv, err := store.(driver.CheckpointInventoryStore).ReadCheckpointInventory(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer inv.Close()
	head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}
	provider, err := workflow.ScanScopeCheckpoint(ctx, inv, head, nil)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := ontology.DecodeSource(source.Body)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, problems := doc.Candidate(source.Revision)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	members, targets, err := scopemigration.ReadPinnedOverlayBindings(ctx, store, inv, snapshot, provider)
	if err != nil {
		t.Fatal(err)
	}
	physical := driver.Record{Ref: model.Ref{ID: "edge/alternate"}, Kind: "edge", Body: testJSON(t, edge), Revision: model.Natural64(edge.Revision)}
	records := []driver.Record{physical}
	if err := visitRecords(ctx, inv, func(row driver.Record) error {
		if row.Kind == "bead" || row.Kind == "edge" {
			records = append(records, row)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	graph, err := scopeprojection.CollectWithBindings(snapshot, records, provider, members, targets)
	if err != nil {
		t.Fatal(err)
	}
	var projection *driver.EdgePropertySource
	for i := range graph.Sources {
		s := &graph.Sources[i]
		if s.Namespace == "" && s.Anchor.ID == physical.Ref.ID {
			projection = s
			break
		}
	}
	if projection == nil || projection.Source.ID != edge.Source.ID || len(projection.Links) != 1 {
		t.Fatal("missing physical membership projection")
	}
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	key := driver.LockKey{Kind: driver.LockRecord, Ref: &physical.Ref}
	states, err := tx.Lock(ctx, driver.LockSet{{Key: key, Mode: driver.LockUpdate}, {Key: driver.GraphBlockingSentinelLock, Mode: driver.LockUpdate}})
	if err != nil || len(states) != 2 || states[0].Present {
		t.Fatalf("lock fresh edge: %v, %v", states, err)
	}
	at, err := tx.Head(ctx)
	if err != nil || at != meta.Head {
		t.Fatalf("unbound setup head: %v, %v", at, err)
	}
	if err := tx.Put(ctx, physical); err != nil {
		t.Fatal(err)
	}
	if err := tx.(driver.EdgePropertyIndexWriter).StageEdgePropertySource(ctx, *projection); err != nil {
		t.Fatal(err)
	}
	if err := tx.BumpSentinels(ctx, []driver.Sentinel{driver.SentinelGraphBlocking}); err != nil {
		t.Fatal(err)
	}
	entry, err := tx.Commit(ctx, driver.ChangesetHeader{
		Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "system", ID: "scope-fixture"}, Time: time.Date(2026, 11, 29, 0, 0, 1, 0, time.UTC),
		LockKeys: []driver.LockKey{key, driver.GraphBlockingSentinelLock}, Changes: []model.ChangeRecord{{Ref: physical.Ref, Op: model.OpCreate, FromRevision: states[0].Revision}},
	})
	if err != nil || entry.Revision != physical.Revision {
		t.Fatalf("commit indexed edge: revision %v, %v", entry.Revision, err)
	}
	r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &entry.Revision})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// The fixture index admits only primary=true. The newly added false
	// edge is stored but excluded, and coverage advances to this revision.
	index := r.(driver.EdgePropertyIndexReader)
	cert, err := index.EdgePropertyCoverage(ctx, snapshot.Digest())
	if err != nil || cert.Revision != entry.Revision {
		t.Fatalf("index coverage %+v, %v", cert, err)
	}
	ref := model.Ref{ID: edge.Source.ID}
	matches, more, err := index.LookupEdgeProperty(ctx, driver.EdgePropertyQuery{OntologyDigest: snapshot.Digest(), Project: members[ref.ID], Relation: edge.Relation, Kind: edge.Kind, Index: "current-owner", Source: &ref, Limit: 2})
	if err != nil || more || len(matches) != 1 || matches[0].Target.ID != "scope-now" {
		t.Fatalf("index after alternate scope: %+v, more=%t, %v", matches, more, err)
	}
}

func identityOntology(t *testing.T, store driver.Store) *service.Ontology {
	t.Helper()
	return identityOntologyAt(t, store, nil)
}

func identityOntologyAt(t *testing.T, store driver.Store, at *service.AsOf) *service.Ontology {
	t.Helper()
	ctx := t.Context()
	ref := model.RefByID("ontology/test", "0")
	r, err := service.ReadAsOf(ctx, store, at)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rows, err := r.Get(ctx, []model.Ref{ref})
	if err != nil || len(rows) != 1 {
		t.Fatalf("protected source: %v", err)
	}
	source, err := ontology.DecodeSource(rows[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	snap, problems := service.CompileStoredOntology(ctx, r, rows[0], source)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	runtime := service.NewOntology(nil)
	runtime.Refresh(snap)
	return runtime
}

type titleEditor struct{}

func (titleEditor) Mutate(_ context.Context, p port.ProposedChange, _ port.SnapshotReader) ([]port.Patch, error) {
	return []port.Patch{{Resource: p.Changes[0].Resource, Paths: map[string]json.RawMessage{"fields.title": json.RawMessage(`"Editor rename"`)}}}, nil
}

func TestMarkedTitleCASUsesCommittedAndOrderedCoreName(t *testing.T) {
	ctx := t.Context()
	path, _, base := migratedShadow(t, 1, func(source *ontology.Source) {
		team := source.Base.Types["team"]
		team.Fields = map[string]ontology.Field{"title": {Type: "string", Owner: "editor"}}
		source.Base.Types["team"] = team
		source.Base.Types["studio"] = ontology.Type{Name: "Studio", Workflow: "issue", Fields: map[string]ontology.Field{"title": {Type: "string", Default: "Other"}}}
		source.Plugins = ontology.PluginCatalog{"editor": true}
		w := source.Base.Workflows["issue"]
		w.Transitions = []ontology.Rule{{To: w.Slots[ontology.Close]}}
		source.Base.Workflows["issue"] = w
	})
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "title-cas", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	runtime := identityOntology(t, store)
	opts := append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(runtime))
	svc := service.New(store, lease, pipeline.New(store, lease, opts...), service.WithOntology(runtime))
	by := model.PrincipalRef{Kind: "user", ID: "fixture"}
	counter := 0
	meta := func() model.WriteMeta {
		counter++
		return model.WriteMeta{Project: "ignored", IdempotencyKey: fmt.Sprintf("%032x", counter)}
	}
	var refusal *model.Error
	_, err = svc.Create(ctx, by, service.CreateRequest{Type: "team", Name: "Editor only"}, meta())
	if !errors.As(err, &refusal) || refusal.Data.Code != "field_owned" {
		t.Fatalf("name bypassed optional declared title ownership: %v", err)
	}
	minted, err := svc.Create(ctx, by, service.CreateRequest{Type: "studio", Name: "Initial"}, meta())
	if err != nil || len(minted.Results) != 1 {
		t.Fatalf("create: %+v %v", minted, err)
	}
	ref := minted.Results[0].Ref
	expect := func(value any) []model.Precondition {
		t.Helper()
		hash, err := pipeline.FieldHash(value)
		if err != nil {
			t.Fatal(err)
		}
		return []model.Precondition{model.PreconditionByHash(ref, "fields.title", hash)}
	}
	verify := func(revision model.Revision, name, status string) {
		t.Helper()
		metadata, err := store.Meta(ctx)
		if err != nil || metadata.Head != revision {
			t.Fatalf("want head %s, got %s, %v", revision, metadata.Head, err)
		}
		version, err := svc.HistoryGet(ctx, by, service.HistoryVersionRequest{Ref: ref, AsOf: service.AsOf{Revision: revision}})
		if err != nil {
			t.Fatal(err)
		}
		fields, ok := version.Body["fields"].(map[string]any)
		_, duplicate := fields["title"]
		if !ok || version.Body["name"] != name || version.Body["status"] != status || duplicate {
			t.Fatalf("wrong stored title or status at %s: %+v", revision, version.Body)
		}
	}
	checkRefusal := func(err error) {
		t.Helper()
		var refusal *model.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != "precondition_failed" {
			t.Fatalf("want precondition_failed, got %v", err)
		}
	}
	w := base.Workflows["issue"]
	verify(minted.Revision, "Initial", w.Initial)
	update := func(value any) (model.Commit, error) {
		return svc.Update(ctx, by, service.UpdateRequest{ID: ref, Name: "Renamed", Expect: expect(value)}, meta())
	}
	for _, wrong := range []any{nil, "Stale"} {
		_, err := update(wrong)
		checkRefusal(err)
		verify(minted.Revision, "Initial", w.Initial)
	}
	renamed, err := update("Initial")
	if err != nil {
		t.Fatal(err)
	}
	verify(renamed.Revision, "Renamed", w.Initial)
	diff, err := svc.HistoryDiff(ctx, by, service.HistoryDiffRequest{Ref: ref, FromRevision: minted.Revision, ToRevision: renamed.Revision})
	if err != nil || !slices.Contains(diff.ChangedPaths, "/name") || slices.Contains(diff.ChangedPaths, "/fields/title") {
		t.Fatalf("renamed node history: %+v %v", diff, err)
	}
	ordered := func(value any) (model.Commit, error) {
		return svc.Apply(ctx, by, model.ChangeSet{Ops: []model.Op{
			{Kind: model.OpPatch, Patch: &model.PatchOp{Target: ref, Name: "Batch rename", Fields: map[string]any{}}},
			{Kind: model.OpClose, Close: &model.CloseOp{Target: ref, Expect: expect(value)}},
		}}, meta())
	}
	for _, wrong := range []any{nil, "Renamed"} {
		_, err := ordered(wrong)
		checkRefusal(err)
		verify(renamed.Revision, "Renamed", w.Initial)
	}
	closed, err := ordered("Batch rename")
	if err != nil {
		t.Fatal(err)
	}
	verify(closed.Revision, "Batch rename", w.Slots[ontology.Close])
	owned := model.RefByID("scope-gone", "0")
	for _, update := range []service.UpdateRequest{{ID: owned, Name: "Direct rename"}, {ID: owned, Fields: map[string]any{"title": "Direct rename"}}} {
		_, err := svc.Update(ctx, by, update, meta())
		if !errors.As(err, &refusal) || refusal.Data.Code != "field_owned" {
			t.Fatalf("owned rename: %v", err)
		}
		verify(closed.Revision, "Batch rename", w.Slots[ontology.Close])
	}
	editor := pipeline.WithMutators(pipeline.MutatorBinding{ID: "editor", Owns: []string{"fields.title"}, Mutator: titleEditor{}})
	editorService := service.New(store, lease, pipeline.New(store, lease, append(opts, editor)...), service.WithOntology(runtime))
	edited, err := editorService.Apply(ctx, by, model.ChangeSet{Ops: []model.Op{{Kind: model.OpClose, Close: &model.CloseOp{Target: owned}}}}, meta())
	if err != nil {
		t.Fatalf("owner editing through the title alias: %v", err)
	}
	history, err := svc.HistoryGet(ctx, by, service.HistoryVersionRequest{Ref: owned, AsOf: service.AsOf{Revision: edited.Revision}})
	if err != nil || history.Body["name"] != "Editor rename" {
		t.Fatalf("owned title history: %v, %v", history.Body, err)
	}

}

func TestMarkedMemberTitleEditsRefuseAmbiguousOverlayOwnership(t *testing.T) {
	ctx := t.Context()
	path, report, _ := migratedShadow(t, 1, func(source *ontology.Source) {
		issue := source.Base.Types["issue"]
		issue.Fields = maps.Clone(issue.Fields)
		issue.Fields["title"] = ontology.Field{Type: "string", Owner: "editor"}
		source.Overlays = map[string]ontology.Document{"Current": {Types: map[string]ontology.Type{"issue": issue}}}
		source.Plugins = ontology.PluginCatalog{"editor": true}
		w := source.Base.Workflows["issue"]
		w.Transitions = []ontology.Rule{{To: w.Slots[ontology.Close]}}
		source.Base.Workflows["issue"] = w
	})
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "overlay-name-ownership", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	task := model.RefByID("task-1", "0")
	origin, err := service.ReadAsOf(ctx, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	matches, more, err := origin.(driver.EdgePropertyIndexReader).LookupEdgeProperty(ctx, driver.EdgePropertyQuery{
		OntologyDigest: report.Commitment.Pins.OntologyDigest, Relation: "assigned", Kind: "attachment", Index: "current-owner", Source: &task, Limit: 2,
	})
	if err != nil || more || len(matches) != 1 || matches[0].Target.ID != "scope-now" {
		t.Fatalf("fixture membership: %v, %v", matches, err)
	}
	start := *origin.Snapshot().At
	rows, err := origin.Get(ctx, []model.Ref{task})
	if err != nil || len(rows) != 1 {
		t.Fatalf("fixture member: %v, %v", rows, err)
	}
	before := rows[0]
	runtime := identityOntology(t, store)
	opts := append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(runtime))
	normal := service.New(store, lease, pipeline.New(store, lease, opts...), service.WithOntology(runtime))
	foreign := pipeline.WithMutators(pipeline.MutatorBinding{ID: "other", Owns: []string{"fields.title"}, Mutator: titleEditor{}})
	plugin := service.New(store, lease, pipeline.New(store, lease, append(opts, foreign)...), service.WithOntology(runtime))
	by := model.PrincipalRef{Kind: "user", ID: "fixture"}
	patch := func(name string, fields map[string]any) model.Op {
		return model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: task, Name: name, Fields: fields}}
	}
	closeOp := model.Op{Kind: model.OpClose, Close: &model.CloseOp{Target: task}}
	key := func(n int) model.WriteMeta {
		return model.WriteMeta{IdempotencyKey: fmt.Sprintf("%032x", n), Project: "unrelated"}
	}
	for i, tc := range []struct {
		name string
		svc  *service.Service
		ops  []model.Op
	}{
		{"name", normal, []model.Op{patch("Unauthorized", map[string]any{})}},
		{"title", normal, []model.Op{patch("", map[string]any{"title": "Unauthorized"})}},
		{"indirect mutator", plugin, []model.Op{patch("", map[string]any{"description": "Change"})}},
		{"ordered rename", normal, []model.Op{patch("Unauthorized", map[string]any{}), closeOp}},
		{"ordered mutator", plugin, []model.Op{closeOp}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if len(tc.ops) == 1 && tc.ops[0].Patch != nil {
				op := tc.ops[0].Patch
				_, err = tc.svc.Update(ctx, by, service.UpdateRequest{ID: task, Name: op.Name, Fields: op.Fields}, key(i+1))
			} else {
				_, err = tc.svc.Apply(ctx, by, model.ChangeSet{Ops: tc.ops}, key(i+1))
			}
			var refusal *model.Error
			if !errors.As(err, &refusal) || refusal.Data.Code != model.CodeUnsupported || !strings.Contains(refusal.Data.Hint, "title owner") {
				t.Fatalf("overlay-owned rename: %v", err)
			}
			reader, err := service.ReadAsOf(ctx, store, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			rows, err := reader.Get(ctx, []model.Ref{task})
			if err != nil || *reader.Snapshot().At != start || len(rows) != 1 || rows[0].Revision != before.Revision || !bytes.Equal(rows[0].Body, before.Body) {
				t.Fatalf("refusal changed member or head: %+v, %v", rows, err)
			}
		})
	}
	if _, err := normal.Update(ctx, by, service.UpdateRequest{ID: task, Fields: map[string]any{"description": "Allowed"}}, key(6)); err != nil {
		t.Fatalf("unrelated field edit: %v", err)
	}
}

// SQLite writes the node and its slug history under an ordinary allocated ID.
// This fixture projects just that ID as a retained slash-bearing spelling on
// point reads. The registry supplies all slug owners and retirement intervals.
type slashIDReadStore struct {
	driver.Store
	storedID string
}

const retainedSlashID = "legacy/7"

func (s slashIDReadStore) Read(ctx context.Context, view driver.View) (driver.Reader, error) {
	reader, err := s.Store.Read(ctx, view)
	if err != nil {
		return nil, err
	}
	return slashIDReader{Reader: reader, storedID: s.storedID}, nil
}

type slashIDReader struct {
	driver.Reader
	storedID string
}

func (r slashIDReader) NameReservation(ctx context.Context, spelling string) (driver.NameReservation, error) {
	if spelling == retainedSlashID {
		spelling = r.storedID
	}
	claim, err := r.Reader.(driver.NameRegistryReader).NameReservation(ctx, spelling)
	if err == nil && claim.ID == r.storedID {
		claim.ID = retainedSlashID
	}
	return claim, err
}

func (r slashIDReader) Get(ctx context.Context, refs []model.Ref) ([]driver.Record, error) {
	if len(refs) != 1 || refs[0].ID != retainedSlashID {
		return r.Reader.Get(ctx, refs)
	}
	ref := refs[0]
	ref.ID = r.storedID
	rows, err := r.Reader.Get(ctx, []model.Ref{ref})
	if err != nil || len(rows) == 0 {
		return rows, err
	}
	var body map[string]json.RawMessage
	if len(rows) != 1 || rows[0].Ref.ID != r.storedID {
		return nil, fmt.Errorf("unexpected stored node in slash ID fixture")
	}
	if err := json.Unmarshal(rows[0].Body, &body); err != nil {
		return nil, err
	}
	var id string
	if err := json.Unmarshal(body["id"], &id); err != nil || id != r.storedID {
		return nil, fmt.Errorf("unexpected stored document ID in slash ID fixture")
	}
	rows[0].Ref.ID = retainedSlashID
	body["id"], _ = json.Marshal(retainedSlashID)
	rows[0].Body, err = json.Marshal(body)
	return rows, err
}

func TestPublicRPCAndCLIRetiredSlugWithSlashIDReadFixture(t *testing.T) {
	const id = retainedSlashID
	const authority = "plug.example.com"
	ctx := t.Context()
	path, _, _ := migratedShadow(t, 1)
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "retired-slug", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	ontology := identityOntology(t, store)
	options := append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(ontology))
	writer := pipeline.New(store, lease, options...)
	fixture := service.New(store, lease, writer, service.WithOntology(ontology))
	reader := model.PrincipalRef{Kind: "user", ID: "user:reader"}
	writeMeta := func(key string) model.WriteMeta {
		return model.WriteMeta{Project: "Current", IdempotencyKey: strings.Repeat(key, 32)}
	}
	created, err := fixture.Create(ctx, reader, service.CreateRequest{Type: "team", Name: "Legacy", Slug: json.RawMessage(`"old-name"`)}, writeMeta("a"))
	if err != nil || len(created.Results) != 1 {
		t.Fatalf("create fixture node: %+v, %v", created, err)
	}
	storedRef := created.Results[0].Ref
	updateSlug := func(value, key string) {
		t.Helper()
		if _, err := fixture.Update(ctx, reader, service.UpdateRequest{ID: storedRef, Slug: json.RawMessage(value)}, writeMeta(key)); err != nil {
			t.Fatal(err)
		}
	}
	access := func(_ context.Context, by model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
		if by.ID != reader.ID || ref.ID != id {
			return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
		}
		return nil
	}
	domain := service.New(slashIDReadStore{Store: store, storedID: storedRef.ID}, lease, writer, service.WithOntology(ontology), service.WithNodeReferenceAccess(authority, access))
	registry, err := rpc.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := rpc.BindService(registry, domain); err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	server, err := rpc.New(registry, rpc.Config{Incarnation: meta.Incarnation, DefaultProject: "Current", AuthMode: "authenticated"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.NewScoped(inprocess.New(server), model.ScopeSelector{Type: "group", ID: "scope-now"}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	read := rpc.WithPrincipal(ctx, reader)
	denied := rpc.WithPrincipal(ctx, model.PrincipalRef{Kind: "user", ID: "user:other"})
	var output bytes.Buffer
	session := cli.Session{Client: c, Authority: authority, Out: &output, Err: io.Discard, JSON: true}
	check := func(slug, destination string) {
		t.Helper()
		_, err := c.Call(read, "node.resolve", map[string]any{"value": slug}, "")
		var retired *wire.Error
		if !errors.As(err, &retired) || retired.Data.Code != "slug_retired" || retired.Data.Details["id"] != id {
			t.Fatalf("authorized %s: %v", slug, err)
		}
		canonical, present := retired.Data.Details["canonicalURI"]
		if present != (destination != "") || present && canonical != destination {
			t.Fatalf("%s: unexpected tombstone %+v", slug, retired.Data)
		}
		err = session.Run(read, []string{"get", slug})
		want := destination
		if want == "" {
			want = "no current flat node URI"
		}
		if !errors.As(err, &retired) || retired.Data.Code != "slug_retired" || !strings.Contains(err.Error(), want) {
			t.Fatalf("CLI %s: %v", slug, err)
		}
		for _, value := range []string{slug, "unknown-name"} {
			_, err = c.Call(denied, "node.resolve", map[string]any{"value": value}, "")
			var hidden *wire.Error
			if !errors.As(err, &hidden) || hidden.Data.Code != "not_found" || len(hidden.Data.Details) != 0 {
				t.Fatalf("denied %s: %v", value, err)
			}
		}
	}
	updateSlug(`"current-name"`, "b")
	check("old-name", "plug://"+authority+"/current-name")
	for _, value := range []string{id, "current-name"} {
		output.Reset()
		if err := session.Run(read, []string{"get", value}); err != nil || !strings.Contains(output.String(), id) {
			t.Fatalf("CLI get %s: %v, %q", value, err, output.String())
		}
	}
	updateSlug("null", "e")
	check("old-name", "")
	updateSlug(`"final-name"`, "f")
	del := model.Op{Kind: model.OpDelete, Delete: &model.DeleteOp{Target: storedRef}}
	if _, err := fixture.Apply(ctx, reader, model.ChangeSet{Ops: []model.Op{del}}, writeMeta("8")); err != nil {
		t.Fatal(err)
	}
	check("final-name", "")
}

func TestReopenedCutoverAllocatesAndResolvesNodeNames(t *testing.T) {
	ctx := context.Background()
	path, report, _ := migratedShadow(t, 1, func(source *ontology.Source) {
		workflow := source.Base.Workflows["issue"]
		workflow.Transitions = []ontology.Rule{{From: []string{"todo"}, To: "in_progress"}}
		source.Base.Workflows["issue"] = workflow
	})
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "identity-check", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	runtime := identityOntology(t, store)
	opts := service.NodeIdentityOptions(store, nil)
	writer := pipeline.New(store, lease, append(opts, pipeline.WithOntology(runtime))...)
	authorized := true
	access := func(_ context.Context, _ model.PrincipalRef, _ driver.Reader, _ model.Ref) error {
		if !authorized {
			return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
		}
		return nil
	}
	svc := service.New(store, lease, writer, service.WithOntology(runtime), service.WithNodeReferenceAccess("plug.example.com", access))
	by := model.PrincipalRef{Kind: "user", ID: "fixture"}
	if active, err := svc.NodeReferencesEnabled(ctx); err != nil || !active {
		t.Fatalf("verified epoch %d: %t %v", report.Commitment.Revision, active, err)
	}
	meta := model.WriteMeta{Project: "ignored", IdempotencyKey: strings.Repeat("a", 32)}
	create := service.CreateRequest{Type: "team", Name: "Studio", Slug: json.RawMessage(`"studio"`), Fields: map[string]any{}}
	minted, err := svc.Create(ctx, by, create, meta)
	if err != nil || len(minted.Results) != 1 || minted.Results[0].Ref.ID != "0000000001" {
		t.Fatalf("create: %+v %v", minted, err)
	}
	id := minted.Results[0].Ref
	if _, mf, err := restore.Dump(ctx, store, "full"); err != nil || mf.Files["allocator/node-identities.json"].Size == 0 {
		t.Fatalf("full archive after allocation with retained receipt: member=%+v err=%v", mf.Files["allocator/node-identities.json"], err)
	}
	for _, fault := range []string{"missing decision", "receipt decision"} {
		bad := identityDumpFault{Store: store, fault: fault}
		if data, _, err := restore.Dump(ctx, bad, "full"); err == nil || data != nil {
			t.Fatalf("full dump published with %s: err=%v", fault, err)
		}
	}
	first := &service.AsOf{Revision: minted.Revision}
	current := func(name string) (model.Ref, error) { return svc.ResolveScalarNodeReference(ctx, by, name, nil) }
	got, err := current("studio")
	if err != nil || got.ID != id.ID {
		t.Fatalf("initial slug: %v %v", got, err)
	}
	expectCode := func(err error, want string) *model.Error {
		t.Helper()
		var cause *model.Error
		if !errors.As(err, &cause) || string(cause.Data.Code) != want {
			t.Fatalf("expected %s, got %v", want, err)
		}
		return cause
	}
	meta.IdempotencyKey = strings.Repeat("b", 32)
	_, err = svc.Update(ctx, by, service.UpdateRequest{ID: id, Slug: json.RawMessage(`"studio-north"`)}, meta)
	if err != nil {
		t.Fatal(err)
	}
	_, err = current("studio")
	retired := expectCode(err, "slug_retired")
	if retired.Data.Details["canonicalURI"] != "plug://plug.example.com/"+id.ID {
		t.Fatal(retired.Data)
	}
	for _, spelling := range []string{id.ID, "studio-north"} {
		got, err = current(spelling)
		if err != nil || got.ID != id.ID {
			t.Fatalf("current %q: %v %v", spelling, got, err)
		}
	}
	got, err = svc.ResolveNodeReference(ctx, by, model.NodeRefBySlug("studio"), first)
	if err != nil || got.ID != id.ID {
		t.Fatalf("historical slug: %v %v", got, err)
	}
	_, err = svc.ResolveNodeReference(ctx, by, model.NodeRefByID("studio-north"), nil)
	expectCode(err, "not_found")
	authorized = false
	_, err = current("studio")
	denied := expectCode(err, "not_found")
	if len(denied.Data.Details) != 0 {
		t.Fatal("denied tombstone disclosed its owner")
	}
	_, err = svc.ResolveNodeReference(ctx, by, model.NodeRefBySlug("studio"), first)
	expectCode(err, "not_found")

	t.Run("modify-only CLI writes", func(t *testing.T) {
		// The heartbeat holds a real claim through the end of this scenario.
		// Give that principal its own node so the backup case can clear and
		// delete the original studio node under its creating principal.
		// Creating a node with a mandatory membership still refuses. It
		// cannot derive an edge from this metadata-only policy read.
		refused := service.CreateRequest{Type: "issue", Name: "Unscoped", Fields: map[string]any{}}
		_, err := svc.Create(ctx, by, refused, model.WriteMeta{IdempotencyKey: strings.Repeat("0e", 16)})
		if why := expectCode(err, "unsupported"); !strings.Contains(why.Data.Hint, "atomic membership") {
			t.Fatalf("unscoped issue refused for the wrong reason: %+v", why.Data)
		}
		request := service.CreateRequest{Type: "team", Name: "Workshop", Slug: json.RawMessage(`"workshop-north"`), Fields: map[string]any{}}
		write := meta
		write.IdempotencyKey = strings.Repeat("01", 16)
		workshop, err := svc.Create(ctx, by, request, write)
		if err != nil || len(workshop.Results) != 1 || workshop.Results[0].Ref.ID != "0000000002" || workshop.Results[0].PrefixDecision == nil || workshop.Results[0].PrefixDecision.Counter != "2" {
			t.Fatalf("second allocation after relation coverage expired: %+v, %#v", workshop, err)
		}
		checkModifyOnlyNodeWrites(t, store, lease, runtime, workshop.Results[0].Ref)
	})
	t.Run("full and head backups retain every slug interval", func(t *testing.T) {
		authorized = true
		// Keep the acquisition offset inside a valid interval even when this
		// subtest runs alone and the CLI edits above are skipped.
		meta.IdempotencyKey = strings.Repeat("4", 32)
		if _, err := svc.Update(ctx, by, service.UpdateRequest{ID: id, Name: "Studio backup fixture"}, meta); err != nil {
			t.Fatal(err)
		}
		for _, edit := range []struct{ slug, key string }{{`"studio-south"`, "5"}, {"null", "e"}, {`"studio-final"`, "f"}} {
			meta.IdempotencyKey = strings.Repeat(edit.key, 32)
			if _, err := svc.Update(ctx, by, service.UpdateRequest{ID: id, Slug: json.RawMessage(edit.slug)}, meta); err != nil {
				t.Fatal(err)
			}
		}
		del := model.Op{Kind: model.OpDelete, Delete: &model.DeleteOp{Target: id}}
		if _, err := writer.Apply(ctx, by, model.ChangeSet{Ops: []model.Op{del}}, model.WriteMeta{Method: "tx.apply", IdempotencyKey: strings.Repeat("8", 32)}); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"full", "head"} {
			raw, mf, err := restore.Dump(ctx, store, mode)
			if err != nil || len(raw) == 0 || mf.Files["allocator/node-identities.json"].Size == 0 {
				t.Fatalf("healthy %s dump after rename, clear and delete: %v", mode, err)
			}
			for _, fault := range []string{"omit retired studio", "omit cleared studio-south", "omit deleted studio-final", "later studio retirement", "later studio-north acquisition", "wrong retired owner", "invented retired slug", "missing retained slug version"} {
				out, _, err := restore.Dump(ctx, identityDumpFault{store, fault}, mode)
				if err == nil || len(out) != 0 {
					t.Fatalf("%s published archive with %s", mode, fault)
				}
				want := "permanent slug intervals"
				if fault == "missing retained slug version" {
					want = "matching retained version"
				}
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("%s/%s refused for unrelated reason: %v", mode, fault, err)
				}
			}
		}
	})
	t.Run("retired workflow selector", func(t *testing.T) {
		checkRetiredWorkflowSelector(t, store, lease, runtime, model.RefByID("scope-now", model.Natural64(0)))
	})
}

func TestPostMigrationWorkflowItemResolvesWithoutOrdinaryIdentity(t *testing.T) {
	ctx := t.Context()
	path, _, _ := migratedShadow(t, 1, func(source *ontology.Source) {
		source.Base.Types["task"] = ontology.Type{Name: "Task", Workflow: "issue"}
	})
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "provider-after-r", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	cp, err := driver.RequireWorkflowCheckpointStore(store, lease)
	if err != nil {
		t.Fatal(err)
	}
	state, err := pluginhost.NewWorkflowRuntimeState(cp, lease)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := workflow.New(state)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	provider.WithIdentity(workflow.Alias, "default", meta.Incarnation)
	allowed := true
	domain := service.New(store, lease, pipeline.New(store, lease), service.WithWorkflow(provider), service.WithNodeReferenceAccess("", func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error {
		if !allowed {
			return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
		}
		return nil
	}))
	reg, err := rpc.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := rpc.BindService(reg, domain); err != nil {
		t.Fatal(err)
	}
	server, err := rpc.New(reg, rpc.Config{Incarnation: meta.Incarnation, DefaultProject: "Current", AuthMode: "authenticated"})
	if err != nil {
		t.Fatal(err)
	}
	const project = "Current"
	client, err := client.NewScoped(inprocess.New(server), model.ScopeSelector{Type: "group", ID: "scope-now"}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	owner := model.PrincipalRef{Kind: "user", ID: "user:owner"}
	ownerCtx := rpc.WithPrincipal(ctx, owner)
	foreignCtx := rpc.WithPrincipal(ctx, model.PrincipalRef{Kind: "user", ID: "user:visitor"})
	const invokeKey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	t.Run("ephemeral checklist requires atomic membership", func(t *testing.T) {
		// The portable identity member binds every spelling, retirement and
		// node allocation counter. The workflow checkpoint owns the run,
		// checklist, idempotency receipt and provider audit.
		type snapshot struct {
			head       string
			graph      string
			identities string
			allocator  string
			generation uint64
			checkpoint string
		}
		observe := func() snapshot {
			t.Helper()
			_, manifest, err := restore.Dump(ctx, store, "full")
			if err != nil {
				t.Fatal(err)
			}
			identities := manifest.Files["allocator/node-identities.json"]
			if identities.Size == 0 || identities.SHA256 == "" || manifest.NativeAllocatorDigest == "" || manifest.NativeDigest == "" {
				t.Fatalf("missing graph or allocation commitments at %s", manifest.NativeHead)
			}
			checkpoint, err := cp.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
			if err != nil {
				t.Fatal(err)
			}
			return snapshot{
				head: manifest.NativeHead, graph: manifest.NativeDigest, identities: identities.SHA256,
				allocator: manifest.NativeAllocatorDigest, generation: checkpoint.Generation, checkpoint: hashBytes(checkpoint.Payload),
			}
		}
		before := observe()
		// The configured 'assigned' relation requires exactly one active
		// membership for issue. Even the preceding unrestricted item must
		// remain unissued if the second checklist item cannot be published.
		checklist := []workflow.ChecklistItem{
			{Label: "first", Title: "Allowed", Type: "team"},
			{Label: "second", Title: "Needs a membership", Type: "issue"},
		}
		_, err := client.Call(ownerCtx, "x.workflow.invoke", map[string]any{"mode": "ephemeral", "template": "fixture", "checklist": checklist}, invokeKey)
		var refusal *wire.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != string(model.CodeUnsupported) || !strings.Contains(refusal.Data.Hint, "membership") {
			t.Errorf("expected membership refusal, got %+v (%v)", refusal, err)
		}
		if after := observe(); before != after {
			t.Fatalf("refused checklist changed durable state: before=%+v after=%+v", before, after)
		}
	})
	unknownType := map[string]any{"mode": "ephemeral", "template": "fixture", "checklist": []any{
		map[string]string{"label": "one", "title": "Undeclared type", "type": "missing-type"},
	}}
	if _, err := client.Call(ownerCtx, "x.workflow.invoke", unknownType, invokeKey); err == nil {
		t.Fatal("marked provider created an item that the installed ontology cannot project")
	} else {
		var refusal *wire.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != string(model.CodeUnsupported) || !strings.Contains(refusal.Data.Hint, "active ontology declaration") {
			t.Fatalf("undeclared workflow item type: %v", err)
		}
	}

	// A permitted invocation under the same principal and key must still
	// create its item and return the original result on retry.
	invoke := map[string]any{"mode": "ephemeral", "template": "fixture", "checklist": []any{map[string]string{"label": "one", "title": "Scoped workflow item"}}}
	result, err := client.Call(ownerCtx, "x.workflow.invoke", invoke, invokeKey)
	var created workflow.InvokeResult
	if err != nil || json.Unmarshal(result.JSON, &created) != nil || len(created.Items) != 1 {
		t.Fatalf("invoke: %s %v", result.JSON, err)
	}
	id := created.Items[0].ID
	issued, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if issued.Head == meta.Head {
		t.Fatal("workflow creation did not publish its spelling")
	}
	allowed = false
	if _, err := client.Call(ownerCtx, "x.workflow.invoke", invoke, invokeKey); err == nil {
		t.Fatal("retained invocation replay bypassed scope authorization")
	} else {
		var refusal *wire.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != "not_found" {
			t.Fatalf("revoked scope retry: %v", err)
		}
	}
	allowed = true
	again, err := client.Call(ownerCtx, "x.workflow.invoke", invoke, invokeKey)
	if err != nil || !bytes.Equal(again.JSON, result.JSON) {
		t.Fatalf("invoke retry: %s %v", again.JSON, err)
	}
	retryHead, err := store.Meta(ctx)
	if err != nil || retryHead.Head != issued.Head {
		t.Fatalf("retry advanced graph head: %v %v", retryHead.Head, err)
	}
	ref := model.RefByID(id, model.Natural64(0))
	verifyProviderOnly := func() {
		t.Helper()
		r, err := service.ReadAsOf(ctx, store, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		claim, err := r.(driver.NameRegistryReader).NameReservation(ctx, id)
		if err != nil || claim.Kind != driver.NameID || claim.Native || claim.ID != id || claim.ProviderSeal == "" {
			t.Fatalf("provider ID lacks its permanent reservation: %+v %v", claim, err)
		}
		rows, err := r.Get(ctx, []model.Ref{ref})
		if err != nil || len(rows) != 0 {
			t.Fatalf("provider ID acquired an ordinary twin: %+v %v", rows, err)
		}
	}
	verifyProviderOnly()
	requireWireCode := func(err error, code string) {
		t.Helper()
		var refusal *wire.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != code {
			t.Fatalf("expected %s, got %v", code, err)
		}
	}
	scalar := map[string]any{"value": id}
	typed := map[string]any{"id": map[string]string{"id": id}}
	answer, err := client.Call(ownerCtx, "node.resolve", scalar, "")
	var resolved struct{ ID string }
	if err != nil || json.Unmarshal(answer.JSON, &resolved) != nil || resolved.ID != id {
		t.Fatalf("resolve: %s %v", answer.JSON, err)
	}
	var output bytes.Buffer
	cliSession := cli.Session{Client: client, Out: &output, Err: io.Discard, JSON: true}
	if err := cliSession.Run(ownerCtx, []string{"get", id}); err != nil || !strings.Contains(output.String(), id) {
		t.Fatalf("bare CLI: %s %v", output.String(), err)
	}
	for _, caller := range []context.Context{ownerCtx, foreignCtx} {
		output.Reset()
		err := cliSession.Run(caller, []string{"get", "plug:///" + url.PathEscape(id)})
		var refusal *model.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != model.CodeUnsupported ||
			!strings.Contains(refusal.Data.Hint, "slug") || len(refusal.Data.Details) != 0 || output.Len() != 0 {
			t.Fatalf("encoded provider ID: %v, output %q", err, output.String())
		}
	}
	answer, err = client.Call(ownerCtx, "bead.get", typed, "")
	var read struct{ Bead struct{ ID string } }
	if err != nil || json.Unmarshal(answer.JSON, &read) != nil || read.Bead.ID != id {
		t.Fatalf("typed get: %s %v", answer.JSON, err)
	}
	_, err = client.Call(foreignCtx, "node.resolve", scalar, "")
	requireWireCode(err, "not_found")
	_, err = client.Call(foreignCtx, "bead.get", typed, "")
	requireWireCode(err, "forbidden")
	_, err = client.Call(ownerCtx, "node.resolve", map[string]any{"value": id, "asOf": map[string]any{"revision": meta.Head}}, "")
	requireWireCode(err, "not_found")
	_, err = client.Call(ownerCtx, "node.resolve", map[string]any{"value": id, "asOf": map[string]any{"revision": issued.Head}}, "")
	requireWireCode(err, "unsupported")
	if _, err = domain.ResolveNodeReference(ctx, owner, model.NodeRefBySlug(id), nil); err == nil {
		t.Fatal("provider ID accepted as a slug")
	}
	allowed = false
	_, err = client.Call(ownerCtx, "node.resolve", scalar, "")
	requireWireCode(err, "not_found")
	allowed = true
	closeParams := map[string]any{"id": id, "reason": "done"}
	closeKey := strings.Repeat("b", 32)
	closed, err := client.Call(ownerCtx, "bead.close", closeParams, closeKey)
	if err != nil {
		t.Fatalf("scalar close: %v", err)
	}
	replay, err := client.Call(ownerCtx, "bead.close", closeParams, closeKey)
	if err != nil || !bytes.Equal(replay.JSON, closed.JSON) {
		t.Fatalf("scalar close retry: %s %v", replay.JSON, err)
	}
	_, err = client.Call(foreignCtx, "bead.close", closeParams, closeKey)
	requireWireCode(err, "not_found")
	_, err = client.Call(ownerCtx, "bead.close", closeParams, strings.Repeat("c", 32))
	requireWireCode(err, "not_found")
	_, err = client.Call(ownerCtx, "bead.close", map[string]any{"id": id, "reason": "changed"}, closeKey)
	requireWireCode(err, "idempotency_key_reused")
	_, err = client.Call(ownerCtx, "node.resolve", scalar, "")
	requireWireCode(err, "not_found")
	_, err = client.Call(ownerCtx, "bead.get", typed, "")
	requireWireCode(err, "not_found")
	verifyProviderOnly()
	provider.WithClock(func() time.Time { return time.Now().Add(2 * driver.IdempotencyWindow) })
	_, err = client.Call(ownerCtx, "bead.close", closeParams, closeKey)
	requireWireCode(err, "not_found")
	verifyProviderOnly()
	checkProviderCollision(ctx, t, store, lease, id, false)
	checkProviderCollision(ctx, t, store, lease, "workflow:item/"+strings.Repeat("e", 32), true)
	for _, mode := range []string{"head", "full"} {
		raw, _, err := restore.Dump(ctx, store, mode)
		if err != nil || len(raw) == 0 {
			t.Fatalf("%s provider identity dump: %v", mode, err)
		}
		for _, fault := range []string{"omit provider spelling", "omit provider allocation", "alter provider generation"} {
			out, _, err := restore.Dump(ctx, identityDumpFault{store, fault}, mode)
			if err == nil || out != nil {
				t.Fatalf("%s accepted %s", mode, fault)
			}
		}
	}
	reopened := openSQLite(t, path)
	defer reopened.Close()
	r, err := service.ReadAsOf(ctx, reopened, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c, err := r.(driver.NameRegistryReader).NameReservation(ctx, id)
	if err != nil || c.Kind != driver.NameID || c.Native || c.ProviderSeal == "" {
		t.Fatalf("reopened provider spelling: %+v %v", c, err)
	}
}

// Exercise the raw storage publication port too. A real but unrelated
// checkpoint and a well-formed fresh ID must never authorize each other.
func checkProviderCollision(ctx context.Context, t *testing.T, store driver.Store, lease driver.ActiveLease, id string, fresh bool) {
	t.Helper()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cpstore := store.(driver.CheckpointStore)
	ns := driver.SourcePlaneWorkflowNamespaceV1
	before, err := cpstore.LoadCheckpoint(ctx, ns)
	if err != nil {
		t.Fatal(err)
	}
	m := driver.CheckpointMutation{Key: ns, Expected: before.Generation, Payload: before.Payload, ProviderIDs: []string{id}}
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	keys := driver.ProviderIdentityLocks(m.ProviderIDs)
	locks := make(driver.LockSet, len(keys))
	for i, k := range keys {
		locks[i] = driver.LockRequest{Key: k, Mode: driver.LockUpdate}
	}
	if _, err := tx.Lock(ctx, locks); err != nil {
		t.Fatal(err)
	}
	at, err := tx.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.(driver.CheckpointWriteTx).StageCheckpoint(ctx, m.Key, m.Expected, m.Payload); err != nil {
		t.Fatal(err)
	}
	proof, err := driver.StageProviderIdentities(ctx, tx, m, at)
	if fresh {
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Commit(ctx, driver.ChangesetHeader{Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "plugin", ID: "workflow"}, Incarnation: meta.Incarnation, LockKeys: keys, ProviderAllocation: proof})
	}
	if !errors.Is(err, driver.ErrConflict) {
		t.Fatalf("invalid allocation for %s accepted or wrong refusal: %v", id, err)
	}
	tx.Rollback(ctx)
	after, err := cpstore.LoadCheckpoint(ctx, ns)
	if err != nil || after.Generation != before.Generation || !bytes.Equal(after.Payload, before.Payload) {
		t.Fatalf("refused provider allocation changed checkpoint: %v", err)
	}
	head, err := store.Meta(ctx)
	if err != nil || head.Head != meta.Head {
		t.Fatalf("refused provider allocation changed head: %v", err)
	}
}

func TestClosedWorkflowDemotionReservesItsTerminalIDWithTheOrdinaryDelete(t *testing.T) {
	ctx := t.Context()
	path, _, _ := migratedShadow(t, 1)
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "demote-after-r", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	runtime := identityOntology(t, store)
	writer := pipeline.New(store, lease, append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(runtime))...)
	svc := service.New(store, lease, writer, service.WithOntology(runtime))
	owner := model.PrincipalRef{Kind: "user", ID: "fixture"}
	meta := model.WriteMeta{Project: "Current", IdempotencyKey: strings.Repeat("b", 32)}
	const sourceType = "team"
	ordinary, err := svc.Create(ctx, owner, service.CreateRequest{Type: sourceType, Name: "Finished", Fields: map[string]any{}}, meta)
	if err != nil {
		t.Fatal(err)
	}
	source := ordinary.Results[0].Ref
	cp, err := driver.RequireWorkflowCheckpointStore(store, lease)
	if err != nil {
		t.Fatal(err)
	}
	state, err := pluginhost.NewWorkflowRuntimeState(cp, lease)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := workflow.New(state)
	if err != nil {
		t.Fatal(err)
	}
	head, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	provider.WithIdentity(workflow.Alias, "default", head.Incarnation)
	meta.IdempotencyKey = strings.Repeat("f", 32)
	meta.Method = "x.workflow.run.demote"
	req := workflow.DemoteRequest{Source: source, Project: meta.Project, Label: "done"}
	publishCount := 0
	demote := func() (workflow.DemoteResult, error) {
		return provider.DemoteAtomic(ctx, owner, req, meta, func() (workflow.DemoteRequest, error) {
			image := req
			// Match the service hydrator, which copies the ordinary source type.
			image.Type = sourceType
			image.Title = "Finished"
			image.Status = "closed"
			return image, nil
		}, func(_ workflow.DemoteResult, prepared workflow.PreparedState) error {
			m, err := prepared.Checkpoint(ctx)
			if err != nil {
				return err
			}
			if len(m.ProviderIDs) != 1 {
				t.Fatal("terminal demotion lost its new identity")
			}
			cs := model.ChangeSet{Ops: []model.Op{{Kind: model.OpDelete, Delete: &model.DeleteOp{Target: source}}}}
			_, err = writer.ApplyWorkflowMove(ctx, owner, cs, meta, m, nil)
			publishCount++
			return err
		})
	}
	result, err := demote()
	if err != nil || result.Item.Status != "closed" {
		t.Fatalf("terminal demotion: %+v %v", result, err)
	}
	replay, err := demote()
	if err != nil || replay.Item.ID != result.Item.ID || publishCount != 1 {
		t.Fatalf("terminal demotion retry: %+v %v", replay, err)
	}
	r, err := service.ReadAsOf(ctx, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	claim, err := r.(driver.NameRegistryReader).NameReservation(ctx, result.Item.ID)
	if err != nil || claim.Kind != driver.NameID || claim.Native || claim.ProviderSeal == "" {
		t.Fatalf("terminal spelling: %+v %v", claim, err)
	}
	rows, err := r.Get(ctx, []model.Ref{source, model.RefByID(claim.ID, "0")})
	if err != nil || len(rows) != 0 {
		t.Fatalf("ordinary/terminal images: %v %v", rows, err)
	}
	log, err := r.Changesets(ctx, &driver.Cursor{Incarnation: head.Incarnation, Revision: head.Head}, 1)
	if err != nil || len(log) != 1 || log[0].Revision != claim.From || log[0].ProviderAllocation == nil || log[0].ProviderAllocation.Seal() != claim.ProviderSeal || len(log[0].Changes) != 1 || log[0].Changes[0].Op != model.OpDelete {
		t.Fatalf("joint changeset: %+v %v", log, err)
	}
	receipt, err := r.IdempotencyByKey(ctx, "user:fixture", "", meta.Method, meta.IdempotencyKey)
	if err != nil || receipt == nil || receipt.Changeset.AllocationReceiptDigest == "" {
		t.Fatalf("keyed demotion receipt: %+v %v", receipt, err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	t.Run("retained receipt proof in offline backups", func(t *testing.T) {
		// Publish genuine no-ops with the same response revision. Match even
		// the request hash and attempt so only the physical G4 scope differs.
		otherMethod := "bead.update"
		for _, h := range []driver.ChangesetHeader{
			{Method: meta.Method, IdempotencyKey: strings.Repeat("7", 32)},
			{Method: otherMethod, IdempotencyKey: meta.IdempotencyKey},
		} {
			tx, err := store.Write(ctx, lease)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Close()
			if _, err = tx.Lock(ctx, nil); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Head(ctx); err != nil {
				t.Fatal(err)
			}
			h.Incarnation, h.Principal, h.Kind = head.Incarnation, owner, model.ChangesetWrite
			h.AttemptID, h.RequestHash = receipt.AttemptID, receipt.RequestHash
			noop, err := tx.(driver.NoopCommitter).CommitNoop(ctx, h)
			if err != nil || noop.Revision != claim.From {
				t.Fatalf("no-op at issuance revision %s: %+v %v", claim.From, noop, err)
			}
		}
		if err := lease.Release(ctx); err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}

		// Alter just the receipt's stored changeset, leaving its physical key,
		// response, log, registry and checkpoint exactly as the writer left them.
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		issuer := string(driver.ReceiptScopeKey("user:fixture", "", meta.Method, meta.IdempotencyKey))
		noop := string(driver.ReceiptScopeKey("user:fixture", "", otherMethod, meta.IdempotencyKey))
		var original []byte
		if err := db.QueryRowContext(ctx, "SELECT changeset FROM replays WHERE scope=?", issuer).Scan(&original); err != nil || len(original) == 0 {
			t.Fatalf("stored issuing changeset: %v", err)
		}
		write := func(t *testing.T, scope string, data []byte) {
			t.Helper()
			res, err := db.ExecContext(ctx, "UPDATE replays SET changeset=? WHERE scope=?", data, scope)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				t.Fatalf("modified %d receipt rows: %v", n, err)
			}
		}
		forged := receipt.Changeset
		a := *forged.ProviderAllocation
		a.CheckpointDigest = strings.Repeat("9", 64)
		forged.ProviderAllocation = &a
		withoutAllocation := receipt.Changeset
		withoutAllocation.ProviderAllocation = nil
		withoutAllocation.AllocationReceiptDigest = ""
		for _, tc := range []struct {
			name, scope, want string
			changeset         []byte
		}{
			{"valid same-head no-ops", issuer, "", original},
			{"absent issuing proof", issuer, "missing its issuing changeset", nil},
			{"empty issuing proof", issuer, "missing its issuing changeset", []byte{}},
			{"forged ordinary write", issuer, "differs from its issuing changeset", testJSON(t, withoutAllocation)},
			{"forged issuing allocation", issuer, "differs from its issuing changeset", testJSON(t, forged)},
			{"issuing proof on a no-op", noop, "wrong issuing identity", original},
		} {
			t.Run(tc.name, func(t *testing.T) {
				write(t, tc.scope, tc.changeset)
				if tc.scope == issuer {
					defer write(t, issuer, original)
				} else {
					defer write(t, noop, nil)
				}
				offline := openSQLite(t, path)
				defer offline.Close()
				for _, mode := range []string{"head", "full"} {
					data, _, err := restore.Dump(ctx, offline, mode)
					if tc.want == "" {
						if len(data) == 0 || err != nil {
							t.Fatalf("%s rejected valid same-head receipts: %v", mode, err)
						}
					} else if len(data) != 0 || err == nil || !strings.Contains(err.Error(), tc.want) {
						t.Fatalf("%s exported %d bytes, error %v, want %q", mode, len(data), err, tc.want)
					}
				}
			})
		}
	})
}

// Seed the provider's terminal null through its real SQLite checkpoint owner.
// Its public queue walk has separate cutover readiness gates; recovery of a
// retained result must never enter that walk.
func checkRetiredWorkflowSelector(t *testing.T, store driver.Store, lease driver.ActiveLease, runtime *service.Ontology, ref model.Ref) {
	ctx := t.Context()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := workflow.New(pluginhost.NewDurableState(store.(driver.CheckpointStore), lease, workflow.Alias, "default"))
	if err != nil {
		t.Fatal(err)
	}
	provider.WithIdentity(workflow.Alias, "default", meta.Incarnation)
	writer := pipeline.New(store, lease, append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(runtime))...)
	domain := service.New(store, lease, writer, service.WithOntology(runtime), service.WithWorkflow(provider), service.WithNodeReferenceAccess("", nil))
	by := model.PrincipalRef{Kind: "user", ID: "queue-reader"}
	write := model.WriteMeta{Project: "Current", IdempotencyKey: strings.Repeat("6", 32)}
	req := service.ClaimNextRequest{Project: write.Project, Filter: &service.Filter{Resources: []string{ref.ID}}}
	write.ClaimNextIdentity, err = service.ClaimNextRequestIdentity(req)
	if err != nil {
		t.Fatal(err)
	}
	_, found, replayed, err := provider.ClaimNextWithResources(ctx, by, write.Project, nil, req.Filter.Resources, write)
	if err != nil || found || replayed {
		t.Fatalf("seed provider null: found=%v replay=%v err=%v", found, replayed, err)
	}
	reg, err := rpc.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := rpc.BindService(reg, domain); err != nil {
		t.Fatal(err)
	}
	server, err := rpc.New(reg, rpc.Config{Incarnation: meta.Incarnation, DefaultProject: write.Project, AuthMode: "authenticated"})
	if err != nil {
		t.Fatal(err)
	}
	call := func(key string) map[string]any {
		t.Helper()
		raw := testJSON(t, map[string]any{"jsonrpc": "2.0", "id": "retry", "method": "bead.claimNext", "params": map[string]any{"filter": map[string]any{"resources": []any{map[string]any{"slug": "current-team"}}}, "_meta": map[string]any{"scope": map[string]any{"type": "group", "id": "scope-now"}, "idempotencyKey": key}}})
		var reply map[string]any
		if err := json.Unmarshal(server.Dispatch(rpc.WithPrincipal(ctx, by), raw), &reply); err != nil {
			t.Fatal(err)
		}
		return reply
	}
	requireNull := func(key string) {
		t.Helper()
		reply := call(key)
		metadata, _ := reply["_meta"].(map[string]any)
		if result, exists := reply["result"]; !exists || result != nil || metadata["replayed"] != true {
			t.Fatalf("retained provider null: %+v", reply)
		}
	}
	requireNull(write.IdempotencyKey)
	rename := model.WriteMeta{Project: write.Project, IdempotencyKey: strings.Repeat("4", 32)}
	_, err = domain.Update(ctx, by, service.UpdateRequest{ID: ref, Slug: json.RawMessage(`"queue-renamed"`)}, rename)
	if err != nil {
		t.Fatal(err)
	}
	requireNull(write.IdempotencyKey)
	fresh := call(strings.Repeat("3", 32))
	errorValue, _ := fresh["error"].(map[string]any)
	data, _ := errorValue["data"].(map[string]any)
	if data["code"] != "slug_retired" {
		t.Fatalf("fresh retired selector: %+v", fresh)
	}
}

// The address check and all Writer stages share one sponsored agent's
// bead.update grant on a single immutable node.
type nodeUpdateGrant struct {
	agent, target    string
	revoked          atomic.Bool
	replays          atomic.Uint32
	maintenance      atomic.Bool
	heartbeatReplays atomic.Uint32
}

func (g *nodeUpdateGrant) check(by model.PrincipalRef, ref model.Ref, method string) error {
	if !g.revoked.Load() && by.Kind == "agent" && by.ID == g.agent && ref.ID == g.target && (method == "bead.update" || g.maintenance.Load() && (method == "bead.claim" || method == "bead.heartbeat")) {
		return nil
	}
	return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
}

func (g *nodeUpdateGrant) Authorize(_ context.Context, stage port.AuthorizationStage, proposal port.ProposedChange, _ port.SnapshotReader) error {
	if len(proposal.Changes) == 0 && len(proposal.Expect) == 0 {
		return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
	}
	for _, change := range proposal.Changes {
		if err := g.check(proposal.Principal, change.Resource.Ref, proposal.Meta.Method); err != nil {
			return err
		}
	}
	for _, expect := range proposal.Expect {
		if err := g.check(proposal.Principal, expect.Ref, proposal.Meta.Method); err != nil {
			return err
		}
	}
	if stage == port.AuthorizeReplay {
		g.replays.Add(1)
		if proposal.Meta.Method == "bead.heartbeat" {
			g.heartbeatReplays.Add(1)
		}
	}
	return nil
}

type modifyOnlyNodeService struct{ *service.Service }

func (modifyOnlyNodeService) Get(context.Context, model.PrincipalRef, service.GetRequest) (service.GetResult, error) {
	return service.GetResult{}, &model.Error{Data: model.ErrorData{Code: "not_found"}}
}

// lostHeartbeatReply records the real successful public response, then
// reports a transport failure as if the connection closed before delivery.
type lostHeartbeatReply struct {
	client.Transport
	response []byte
}

func (t *lostHeartbeatReply) RoundTrip(ctx context.Context, req []byte) ([]byte, error) {
	reply, err := t.Transport.RoundTrip(ctx, req)
	if err != nil {
		return nil, err
	}
	t.response = reply
	return nil, io.ErrUnexpectedEOF
}

func checkModifyOnlyNodeWrites(t *testing.T, store driver.Store, lease driver.ActiveLease, runtime *service.Ontology, target model.Ref) {
	t.Helper()
	ctx := t.Context()
	agent := model.PrincipalRef{Kind: "agent", ID: "agent:writer", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:fixture"}}
	grant := &nodeUpdateGrant{agent: agent.ID, target: target.ID}
	var clockOffset atomic.Int64
	now := func() time.Time { return time.Now().Add(time.Duration(clockOffset.Load())) }
	opts := append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(runtime), pipeline.WithAuthorizer(grant), pipeline.WithClock(now))
	writer := pipeline.New(store, lease, opts...)
	installed := func() bool { return true }
	domain := service.New(store, lease, writer, service.WithOntology(runtime), service.WithAuthorizationInstalled(installed),
		service.WithNodeReferenceAccess("plug.example.com", func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error {
			return &model.Error{Data: model.ErrorData{Code: "not_found"}}
		}),
		service.WithNodeWriteReferenceAccess(func(_ context.Context, by model.PrincipalRef, _ driver.Reader, ref model.Ref, method string) error {
			return grant.check(by, ref, method)
		}))
	registry, err := rpc.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := claimrpc.Bind(registry, domain); err != nil {
		t.Fatal(err)
	}
	if err := rpc.BindService(registry, modifyOnlyNodeService{domain}); err != nil {
		t.Fatal(err)
	}
	storeMeta := func() driver.Meta {
		t.Helper()
		meta, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return meta
	}
	server, err := rpc.New(registry, rpc.Config{Incarnation: storeMeta().Incarnation, AuthMode: "authenticated"})
	if err != nil {
		t.Fatal(err)
	}
	keys := authnapikey.New(authnapikey.Config{AuthorizationInstalled: installed})
	key, err := keys.Issue(agent, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	admission, err := authn.New(authn.Config{Provider: keys, AuthorizationInstalled: installed})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := httpjson.New(server, admission, httpjson.Config{})
	if err != nil {
		t.Fatal(err)
	}
	host := httptest.NewServer(handler)
	defer host.Close()
	transport, err := client.NewHTTP(client.HTTPConfig{Server: host.URL, Token: key.Token})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	core, err := client.NewScoped(transport, model.ScopeSelector{Type: "group", ID: "scope-now"}, "cli-test")
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	session := cli.Session{Client: core, Out: &output, Err: io.Discard, JSON: true}
	wantRefusal := func(err error, code string) {
		t.Helper()
		var refusal *wire.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != code {
			t.Fatalf("want %s, got %v", code, err)
		}
		encoded := string(testJSON(t, refusal))
		if strings.Contains(encoded, target.ID) || strings.Contains(encoded, "scope-now") || strings.Contains(encoded, "plug://") || code == "not_found" && len(refusal.Data.Details) != 0 {
			t.Fatalf("refusal disclosed a node: %s", encoded)
		}
	}
	_, err = core.Call(ctx, "node.resolve", map[string]any{"value": "workshop-north"}, "")
	wantRefusal(err, "not_found")
	_, err = core.Call(ctx, "bead.get", map[string]any{"id": map[string]any{"id": target.ID}}, "")
	wantRefusal(err, "not_found")
	_, err = core.Call(ctx, "bead.update", map[string]any{"id": map[string]string{"id": target.ID}, "name": "Edited by RPC"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, edit := range []struct{ address, name string }{{target.ID, "Edited by ID"}, {`{"slug":"workshop-north"}`, "Edited by slug"}} {
		if err := session.Run(ctx, []string{"update", edit.address, "--name", edit.name}); err != nil {
			t.Fatalf("update %s: %v", edit.address, err)
		}
	}
	stale := []string{"update", "workshop-north", "--name", "Unexpected stale update", "--expect", "1"}
	wantRefusal(session.Run(ctx, stale), "precondition_failed")
	grant.maintenance.Store(true)
	if _, err := core.Call(ctx, "bead.claim", map[string]any{"id": target.ID}, ""); err != nil {
		t.Fatal(err)
	}
	heartbeatKey := strings.Repeat("7", 32)
	heartbeatParams := map[string]any{"id": map[string]string{"slug": "workshop-north"}}
	loss := &lostHeartbeatReply{Transport: transport}
	lossClient, err := client.NewScoped(loss, model.ScopeSelector{Type: "group", ID: "scope-now"}, "cli-test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = lossClient.Call(ctx, "bead.heartbeat", heartbeatParams, heartbeatKey); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("lost response: %v", err)
	}
	var published struct {
		Result map[string]string
		Error  *wire.Error
	}
	if err := json.Unmarshal(loss.response, &published); err != nil || published.Error != nil || published.Result["leaseExpiresAt"] == "" {
		t.Fatalf("heartbeat did not publish before connection loss: %s %v", loss.response, err)
	}
	rename := []string{"update", "workshop-north", "--slug", "workshop-west", "--expect", storeMeta().Head.String(), "--idempotency-key", strings.Repeat("c", 32)}
	output.Reset()
	if err := session.Run(ctx, rename); err != nil || session.LastID != target.ID {
		t.Fatalf("modify-only rename: %s %v", output.String(), err)
	}
	receipt := output.String()
	head := storeMeta().Head
	output.Reset()
	if err := session.Run(ctx, rename); err != nil || output.String() != receipt || storeMeta().Head != head || grant.replays.Load() == 0 {
		t.Fatalf("rename replay from retired spelling: %s %v", output.String(), err)
	}
	beforeHeartbeatReplays := grant.heartbeatReplays.Load()
	recovered, err := core.Call(ctx, "bead.heartbeat", heartbeatParams, heartbeatKey)
	var heartbeat map[string]string
	if err != nil || !recovered.Replayed || json.Unmarshal(recovered.JSON, &heartbeat) != nil || heartbeat["leaseExpiresAt"] != published.Result["leaseExpiresAt"] || grant.heartbeatReplays.Load() <= beforeHeartbeatReplays {
		t.Fatalf("retired heartbeat did not recover and reauthorize the stored response: %+v %v", recovered, err)
	}
	newKey := strings.Repeat("8", 32)
	_, err = core.Call(ctx, "bead.heartbeat", heartbeatParams, newKey)
	wantRefusal(err, "not_found")
	// A retired name cannot reserve the new key or advance the lease. The
	// same key is still available for a fresh heartbeat by its current slug.
	current, err := core.Call(ctx, "bead.heartbeat", map[string]any{"id": "workshop-west"}, newKey)
	if err != nil || current.Replayed {
		t.Fatalf("fresh key spent on retired spelling: %+v %v", current, err)
	}
	_, err = core.Call(ctx, "bead.heartbeat", heartbeatParams, newKey)
	wantRefusal(err, "not_found")
	for _, address := range []string{"workshop-north", "current-team", "never-allocated", `{"slug":"never-allocated"}`} {
		wantRefusal(session.Run(ctx, []string{"update", address, "--name", "Unauthorized"}), "not_found")
	}
	wantRefusal(session.Run(ctx, []string{"close", "workshop-west"}), "not_found")
	grant.revoked.Store(true)
	_, err = core.Call(ctx, "bead.heartbeat", heartbeatParams, heartbeatKey)
	wantRefusal(err, "not_found")
	wantRefusal(session.Run(ctx, rename), "not_found")
	wantRefusal(session.Run(ctx, []string{"update", target.ID, "--name", "After revocation"}), "forbidden")
	if got := storeMeta().Head; got != head {
		t.Fatalf("refused writes moved the head from %s to %s", head, got)
	}
	grant.revoked.Store(false)
	clockOffset.Store(int64(48 * time.Hour))
	_, err = core.Call(ctx, "bead.heartbeat", heartbeatParams, heartbeatKey)
	wantRefusal(err, "lease_expired")
	// Inspect the durable value independently of the agent's public read policy.
	read, err := service.ReadAsOf(ctx, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	rows, err := read.Get(ctx, []model.Ref{target})
	if err != nil || len(rows) != 1 {
		t.Fatalf("stored target: %v", err)
	}
	doc, err := pipeline.DecodeDocument(rows[0].Body)
	if err != nil || doc.Name != "Edited by slug" || doc.Slug == nil || *doc.Slug != "workshop-west" || rows[0].Revision != head {
		t.Fatalf("stored edit at %s: %s %v", head, rows[0].Body, err)
	}
}

// These reader decorators corrupt only the exported enumeration or the
// retained duplicate response. The origin point reads still see the database.
type identityDumpFault struct {
	driver.Store
	fault string
}
type identityDumpReader struct {
	driver.Reader
	driver.AllocatorSnapshotReader
	driver.NameRegistryReader
	driver.NativeAllocationReceiptReader
	fault string
}

func (s identityDumpFault) Read(ctx context.Context, v driver.View) (driver.Reader, error) {
	r, err := s.Store.Read(ctx, v)
	if err != nil {
		return nil, err
	}
	return identityDumpReader{r, r.(driver.AllocatorSnapshotReader), r.(driver.NameRegistryReader), r.(driver.NativeAllocationReceiptReader), s.fault}, nil
}
func (r identityDumpReader) Query(ctx context.Context, q driver.Query) (driver.Page[driver.Record], error) {
	p, err := r.Reader.Query(ctx, q)
	if err == nil && r.fault == "current slug" {
		for i, row := range p.Items {
			if row.Ref.ID == "scope-now" {
				p.Items[i].Body = bytes.Replace(row.Body, []byte(`"current-team"`), []byte(`"plausible"`), 1)
			}
		}
	}
	return p, err
}
func (r identityDumpReader) DerivedRows(ctx context.Context, table driver.DerivedTable, prefix string) ([]driver.DerivedRow, error) {
	rows, err := r.Reader.DerivedRows(ctx, table, prefix)
	if err != nil || table != driver.DerivedReferenceIndex || prefix != "identity/v1/" {
		return rows, err
	}
	out := make([]driver.DerivedRow, 0, len(rows))
	for _, row := range rows {
		if strings.HasPrefix(row.Key, driver.NameRegistryPrefix) {
			name, claim, err := driver.DecodeNameReservation(row)
			if err != nil {
				return nil, err
			}
			if claim.ProviderSeal != "" && r.fault == "omit provider spelling" {
				continue
			}
			if claim.Kind == driver.NameSlug && !claim.Retired.IsZero() {
				switch {
				case r.fault == "omit retired studio" && name == "studio", r.fault == "omit cleared studio-south" && name == "studio-south", r.fault == "omit deleted studio-final" && name == "studio-final":
					continue
				case r.fault == "later studio retirement" && name == "studio":
					n, _ := claim.Retired.Uint64()
					claim.Retired = model.Natural64(n + 1)
				case r.fault == "later studio-north acquisition" && name == "studio-north":
					n, _ := claim.From.Uint64()
					claim.From = model.Natural64(n + 1)
				case r.fault == "wrong retired owner" && name == "studio":
					claim.ID = "scope-now"
				case r.fault == "invented retired slug" && name == "studio":
					out = append(out, driver.DerivedRow{Key: driver.NameRegistryKey("never-observed").Key, Value: row.Value})
				}
				row.Value, err = json.Marshal(claim)
				if err != nil {
					return nil, err
				}
			}
		}
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b driver.DerivedRow) int { return strings.Compare(a.Key, b.Key) })
	return out, nil
}
func (r identityDumpReader) Versions(ctx context.Context, ref model.Ref, q driver.PageReq) (driver.Page[driver.Version], error) {
	page, err := r.Reader.Versions(ctx, ref, q)
	if err == nil && r.fault == "missing retained slug version" {
		page.Items = slices.DeleteFunc(page.Items, func(v driver.Version) bool {
			return bytes.Contains(v.Body, []byte(`"studio-final"`)) || bytes.Contains(v.Patch, []byte(`"studio-final"`))
		})
	}
	return page, err
}
func (r identityDumpReader) Changesets(ctx context.Context, c *driver.Cursor, limit int) ([]model.Changeset, error) {
	log, err := r.Reader.Changesets(ctx, c, limit)
	if err != nil {
		return nil, err
	}
	if c == nil {
		for i, cs := range log {
			if r.fault == "cutover receipt" && cs.Kind == model.ChangesetMigration {
				log[i].Chain = []string{"incorrect"}
			}
			if cs.ProviderAllocation != nil {
				if r.fault == "omit provider allocation" {
					log[i].ProviderAllocation = nil
				}
				if r.fault == "alter provider generation" {
					copy := *cs.ProviderAllocation
					copy.Generation = model.Natural64(982)
					log[i].ProviderAllocation = &copy
				}
			}
			if r.fault == "missing decision" && len(cs.Allocations) > 0 {
				log[i].Allocations = nil
			}
		}
	}
	return log, nil
}
func (r identityDumpReader) VisitRetainedAllocationReceipts(ctx context.Context, at model.Revision, visit func(string, driver.IdempotencyRecord) error) error {
	return r.NativeAllocationReceiptReader.VisitRetainedAllocationReceipts(ctx, at, func(digest string, entry driver.IdempotencyRecord) error {
		if r.fault == "receipt decision" && len(entry.Changeset.Allocations) > 0 {
			entry.Commit.Results = slices.Clone(entry.Commit.Results)
			for i := range entry.Commit.Results {
				entry.Commit.Results[i].PrefixDecision = nil
			}
		}
		return visit(digest, entry)
	})
}
func TestMigratedNativeDumpReadAndRestore(t *testing.T) {
	ctx := t.Context()
	path, proof, _ := migratedShadow(t, 1, func(source *ontology.Source) {
		workflow := source.Base.Workflows["issue"]
		workflow.Transitions = []ontology.Rule{{From: []string{"todo"}, To: "in_progress"}}
		source.Base.Workflows["issue"] = workflow
	})
	by := model.PrincipalRef{Kind: "user", ID: "fixture"}
	open := func() (driver.Store, *service.Service, func()) {
		t.Helper()
		store := openSQLite(t, path)
		lease, err := store.Lease(ctx, "native-backup", driver.LeaseTTL)
		if err != nil {
			t.Fatal(err)
		}
		closeStore := func() {
			lease.Release(ctx)
			store.Close()
		}
		// The fixture edits node names only. Load the unchanged protected source
		// at its certified revision on both opens. Receipt replay exercises the
		// reopened store independently of current-head selection coverage.
		runtime := identityOntologyAt(t, store, &service.AsOf{Revision: model.Natural64(proof.Commitment.Revision)})
		writer := pipeline.New(store, lease, append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(runtime))...)
		access := func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error { return nil }
		svc := service.New(store, lease, writer, service.WithOntology(runtime), service.WithNodeReferenceAccess("plug.example.com", access))
		if marked, err := svc.NodeReferencesEnabled(ctx); err != nil || !marked {
			closeStore()
			t.Fatalf("reopened node reference service: marked=%t, %v", marked, err)
		}
		return store, svc, closeStore
	}

	create := service.CreateRequest{Type: "team", Name: "Studio", Slug: json.RawMessage(`"studio"`), Fields: map[string]any{}}
	write := model.WriteMeta{Project: "ignored", IdempotencyKey: strings.Repeat("ab", 16)}
	var minted, renamed model.Commit
	func() {
		_, svc, closeStore := open()
		defer closeStore()
		var err error
		minted, err = svc.Create(ctx, by, create, write)
		if err != nil || len(minted.Results) != 1 || minted.Results[0].PrefixDecision == nil || minted.Results[0].PrefixDecision.Counter != "1" {
			t.Fatalf("create: %+v, %v", minted, err)
		}
		renamed, err = svc.Update(ctx, by, service.UpdateRequest{ID: minted.Results[0].Ref, Slug: json.RawMessage(`"studio-north"`)}, model.WriteMeta{Project: write.Project, IdempotencyKey: strings.Repeat("ba", 16)})
		if err != nil {
			t.Fatal(err)
		}
	}()
	store, svc, closeStore := open()
	defer closeStore()
	replay, err := svc.Create(ctx, by, create, write)
	if err != nil || !bytes.Equal(testJSON(t, replay), testJSON(t, minted)) {
		t.Fatalf("allocation receipt on reopen: %+v, %v", replay, err)
	}
	meta, err := store.Meta(ctx)
	if err != nil || meta.Head != renamed.Revision {
		t.Fatalf("reopened head: %+v, %v", meta, err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	changes, err := reader.Changesets(ctx, nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	var history bytes.Buffer
	var cutover, issuing bool
	for _, cs := range changes {
		history.Write(testJSON(t, cs))
		history.WriteByte('\n')
		if cs.Revision == model.Natural64(proof.Commitment.Revision) {
			cutover = cs.Kind == model.ChangesetMigration && len(cs.Chain) > 0
		}
		if cs.Revision == minted.Revision {
			issuing = cs.Allocations[minted.Results[0].Ref.ID].Counter == "1" && cs.AllocationReceiptDigest != ""
		}
	}
	if !cutover || !issuing {
		t.Fatalf("source receipt coverage: migration=%t allocation=%t", cutover, issuing)
	}
	versions, err := reader.Versions(ctx, minted.Results[0].Ref, driver.PageReq{Limit: 100})
	if err != nil || len(versions.Items) != 2 {
		t.Fatalf("source versions: %v, %v", versions.Items, err)
	}
	for _, mode := range []string{"full", "head"} {
		raw, mf, err := restore.Dump(ctx, store, mode)
		if err != nil {
			t.Fatalf("%s dump: %v", mode, err)
		}
		t.Run(mode+" reader", func(t *testing.T) {
			archive, err := dumpformat.Read(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			defer archive.ReleaseNativeDecoded()
			if !archive.Native() || archive.SHA256() != hashBytes(raw) || !bytes.Equal(testJSON(t, archive.Manifest()), testJSON(t, mf)) {
				t.Fatal("portable reader changed the native archive commitment")
			}
			registry, ok := archive.NativeMember("allocator/node-identities.json")
			if !ok || hashBytes(registry) != mf.Files["allocator/node-identities.json"].SHA256 {
				t.Fatal("missing or altered identity registry")
			}
			var rows []driver.DerivedRow
			if err := json.Unmarshal(registry, &rows); err != nil {
				t.Fatal(err)
			}
			actual, err := reader.DerivedRows(ctx, driver.DerivedReferenceIndex, "identity/v1/")
			if err != nil || !slices.EqualFunc(rows, actual, func(a, b driver.DerivedRow) bool { return a.Key == b.Key && bytes.Equal(a.Value, b.Value) }) {
				t.Fatalf("archive differs from reopened identity rows: %v", err)
			}
			names := map[string]driver.NameReservation{}
			var counter uint64
			for _, row := range rows {
				if row.Key == "identity/v1/counter/" && len(row.Value) == 8 {
					counter = binary.BigEndian.Uint64(row.Value)
				}
				if strings.HasPrefix(row.Key, driver.NameRegistryPrefix) {
					name, claim, err := driver.DecodeNameReservation(row)
					if err != nil {
						t.Fatal(err)
					}
					names[name] = claim
				}
			}
			id := minted.Results[0].Ref.ID
			if counter != 1 || names[id].CurrentSlug != "studio-north" || names["studio"].ID != id || names["studio"].From != minted.Revision || names["studio"].Retired != renamed.Revision || names["studio-north"].From != renamed.Revision {
				t.Fatalf("archived identity intervals: counter=%d, claims=%+v", counter, names)
			}
			if mode == "full" {
				log, present := archive.NativeMember("changesets.ndjson")
				if !present || !bytes.Equal(log, history.Bytes()) {
					t.Fatal("native archive differs from the reopened changesets and allocation receipt binding")
				}
				archived, present := archive.NativeMember("versions.ndjson")
				lines := bytes.Split(bytes.TrimSuffix(archived, []byte{'\n'}), []byte{'\n'})
				for _, v := range versions.Items {
					if !present || !slices.ContainsFunc(lines, func(line []byte) bool { return bytes.Equal(line, testJSON(t, v)) }) {
						t.Fatalf("absent version at revision %v", v.Revision)
					}
				}
			}
		})
		t.Run(mode+" restore admission", func(t *testing.T) {
			checkMigratedRestoreRefusal(t, raw, mf, by)
		})
	}
}

func checkMigratedRestoreRefusal(t *testing.T, raw []byte, mf dumpformat.Manifest, by model.PrincipalRef) {
	t.Helper()
	ctx := t.Context()
	target := openSQLite(t, filepath.Join(t.TempDir(), "target.sqlite"))
	defer target.Close()
	lease, err := target.Lease(ctx, "restore", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	before, err := target.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var admitted map[string]any
	canonical := testJSON(t, mf)
	if err := json.Unmarshal(canonical, &admitted); err != nil {
		t.Fatal(err)
	}
	verifier := restore.PresenceVerifierFunc(func(context.Context, string, string, restore.Presence) error { return nil })
	manager := restore.NewManager(target, lease, verifier)
	presence := restore.Presence{"mode": "presence_check", "challenge": "fixture", "proof": "fixture"}
	s, err := manager.BeginAs(ctx, by, admitted, mf.History, presence)
	var refusal *model.Error
	if mf.History == "full" {
		if !errors.As(err, &refusal) || refusal.Data.Code != "restore_violation" || refusal.Data.Details["reason"] != string(driver.RestoreHistoryReasonNotYetSupported) || refusal.Data.Details["mode"] != "full" {
			t.Fatalf("full restore admission: %#v, %v", refusal, err)
		}
	} else {
		if err != nil {
			t.Fatal(err)
		}
		if _, err := manager.ChunkAs(ctx, by, s.RestoreID, 0, raw, hashBytes(raw), presence); err != nil {
			t.Fatal(err)
		}
		status, err := manager.Finish(ctx, s.RestoreID, hashBytes(canonical), by, model.WriteMeta{Method: "admin.restore.finish", IdempotencyKey: strings.Repeat("bc", 16)}, presence)
		if !errors.As(err, &refusal) || refusal.Data.Code != "restore_violation" || !strings.Contains(refusal.Data.Hint, "node identity registry") || status.State != "failed" {
			t.Fatalf("marked head restore: state=%s, refusal=%#v, err=%v", status.State, refusal, err)
		}
	}
	after, err := target.Meta(ctx)
	if err != nil || before != after {
		t.Fatalf("restore refusal changed target metadata: before=%+v after=%+v err=%v", before, after, err)
	}
	view, err := target.Read(ctx, driver.View{Incarnation: after.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	rows, err := view.DerivedRows(ctx, driver.DerivedReferenceIndex, "identity/v1/")
	if err != nil || len(rows) != 0 {
		t.Fatalf("restore refusal wrote registry: %+v, %v", rows, err)
	}
	page, err := view.Query(ctx, driver.Query{Limit: 1})
	if err != nil || len(page.Items) != 0 {
		t.Fatalf("restore refusal wrote records: %+v, %v", page.Items, err)
	}
}

func TestNativeDumpAtCutoverBindsReceiptAndCurrentSlug(t *testing.T) {
	ctx := context.Background()
	path, proof, _ := migratedShadow(t, 1)
	store := openSQLite(t, path)
	defer store.Close()
	for _, mode := range []string{"head", "full"} {
		data, mf, err := restore.Dump(ctx, store, mode)
		if err != nil || len(data) == 0 || mf.Files["allocator/node-identities.json"].Size == 0 {
			t.Fatalf("dump %s at R: member=%+v err=%v", mode, mf.Files["allocator/node-identities.json"], err)
		}
		archive, err := dumpformat.Read(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("read %s dump at cutover: %v", mode, err)
		}
		defer archive.ReleaseNativeDecoded()
		if got := archive.Manifest().NativeHead; got != model.Natural64(proof.Commitment.Revision).String() {
			t.Fatalf("read %s head %s, want cutover %d", mode, got, proof.Commitment.Revision)
		}
		data, _, err = restore.Dump(ctx, identityDumpFault{store, "current slug"}, mode)
		if err == nil || data != nil {
			t.Fatalf("dump %s accepted mismatched slug: %v", mode, err)
		}
	}
	data, _, err := restore.Dump(ctx, identityDumpFault{store, "cutover receipt"}, "full")
	if err == nil || data != nil {
		t.Fatalf("dump at R accepted wrong exported receipt: %v", err)
	}
}

func TestGetAndGraphReadsEnforceStoredEnvelopeEpoch(t *testing.T) {
	ctx := context.Background()
	ref := model.Ref{ID: "task-1"}
	ontologyRef := model.Ref{ID: "ontology/test"}
	by := model.PrincipalRef{Kind: "user", ID: "fixture"}
	legacy := testJSON(t, pipeline.Document{ID: ref.ID, Type: "issue", Project: "Current", Fields: map[string]any{"title": ref.ID, "status": "todo"}})
	for _, migrated := range []bool{false, true} {
		name := "named_before_migration"
		if migrated {
			name = "legacy_at_migration"
		}
		t.Run(name, func(t *testing.T) {
			var revision model.Revision
			path := filepath.Join(t.TempDir(), "unmarked.sqlite")
			if migrated {
				var receipt report
				path, receipt, _ = migratedShadow(t, 1)
				revision = model.Natural64(receipt.Commitment.Revision)
			}
			store := openSQLite(t, path)
			defer store.Close()
			lease, err := store.Lease(ctx, "read-envelope", driver.LeaseTTL)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Release(ctx)
			if !migrated {
				entry, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{
					{Ref: ontologyRef, Kind: "ontology", Op: model.OpCreate, Body: testJSON(t, ontology.Source{Base: ontology.DefaultDocument()})},
					{Ref: ref, Kind: "bead", Op: model.OpCreate, Graph: &conformance.FixtureGraphSource{}, Body: legacy},
				})
				if err != nil {
					t.Fatal(err)
				}
				revision = entry.Revision
			}
			svc := func() *service.Service {
				return service.New(store, lease, pipeline.New(store, lease), service.WithHistoricalOntology(service.StaticOntologySource(ontologyRef)))
			}
			check := func(t *testing.T, valid bool) {
				t.Helper()
				s := svc()
				// Use a different project so a read cannot fail on missing legacy
				// ordering inputs. The graph must still authenticate all its rows.
				req := service.ReadyRequest{Project: "Other"}
				for _, read := range []struct {
					name string
					run  func() error
				}{
					{"get", func() error { _, err := s.Get(ctx, by, service.GetRequest{ID: ref}); return err }},
					{"ready", func() error { _, err := s.Ready(ctx, by, req); return err }},
					{"guarded_ready", func() error { _, err := s.ReadyWithFilter(ctx, by, req, nil); return err }},
					{"blocked", func() error { _, err := s.Blocked(ctx, by, req); return err }},
					{"gate_list", func() error { _, err := s.GateList(ctx, by, service.GateListRequest{Project: req.Project}); return err }},
				} {
					t.Run(read.name, func(t *testing.T) {
						err := read.run()
						if valid {
							if err != nil {
								t.Fatal(err)
							}
							return
						}
						var rpc *model.Error
						if !errors.As(err, &rpc) || rpc.Data.Code != "internal_error" {
							t.Fatalf("accepted the wrong stored envelope or returned the wrong error: %v", err)
						}
					})
				}
			}
			t.Run("valid_image", func(t *testing.T) { check(t, true) })

			// Corrupt only the disposable current post-image. Keep its identity,
			// record revision, migration receipt, index certificates and history.
			// Otherwise a damaged prerequisite could mask a missing envelope check.
			wrong := legacy
			if !migrated {
				wrong = testJSON(t, pipeline.Document{ID: ref.ID, Type: "issue", Name: ref.ID, Status: "todo", Revision: revision, Fields: map[string]any{}})
			}
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
			if err != nil {
				t.Fatal(err)
			}
			row := driver.Record{Ref: ref, Kind: "bead", Revision: revision, Body: wrong}
			res, err := db.ExecContext(ctx, "UPDATE records SET data=? WHERE key=?", testJSON(t, row), key)
			if err != nil {
				t.Fatal(err)
			}
			if changed, err := res.RowsAffected(); err != nil || changed != 1 {
				t.Fatalf("changed %d fixture records: %v", changed, err)
			}
			t.Run("wrong_image", func(t *testing.T) { check(t, false) })
			if migrated {
				r, err := revision.Uint64()
				if err != nil {
					t.Fatal(err)
				}
				prior := &service.AsOf{Revision: model.Natural64(r - 1)}
				got, err := svc().Get(ctx, by, service.GetRequest{ID: ref, AsOf: prior})
				if err != nil || got.Bead.ID != ref.ID || got.Bead.Project != "Current" || got.Bead.Name != "" {
					t.Fatalf("legacy historical read at R-1: %+v, %v", got.Bead, err)
				}
			}
		})
	}
}

func TestWorkflowIssuanceFencesProtectedMembershipEdit(t *testing.T) {
	for _, route := range []string{"native invoke", "joined demotion"} {
		t.Run(route, func(t *testing.T) {
			ctx := t.Context()
			path, _, base := migratedShadow(t, 1, func(source *ontology.Source) {
				source.Base.Types["task"] = ontology.Type{Name: "Task", Workflow: "issue"}
			})
			store := openSQLite(t, path)
			defer store.Close()
			lease, err := store.Lease(ctx, "workflow-policy", driver.LeaseTTL)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Release(ctx)
			runtime := identityOntology(t, store)
			writer := pipeline.New(store, lease, append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(runtime))...)
			owner := model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}
			cp, err := driver.RequireWorkflowCheckpointStore(store, lease)
			if err != nil {
				t.Fatal(err)
			}
			state, err := pluginhost.NewWorkflowRuntimeState(cp, lease)
			if err != nil {
				t.Fatal(err)
			}
			provider, err := workflow.New(state)
			if err != nil {
				t.Fatal(err)
			}
			domain := service.New(store, lease, writer, service.WithOntology(runtime), service.WithWorkflow(provider))
			sourceAdmission := func(context.Context) (*workflow.ScopeSourceAdmission, error) { return nil, nil }
			build := ontologyops.NewCoverageBuilder(store, sourceAdmission)
			edit, err := ontologyops.New(store, lease, ontologyops.Config{Source: service.StaticOntologySource(model.Ref{ID: "ontology/test"}), ScopeAdmission: sourceAdmission, ValidatingPre: ontologyops.NoValidatingPre(), Coverage: build, ProtectedApplier: pipeline.New(store, lease, pipeline.WithProtectedCoverage(build))})
			if err != nil {
				t.Fatal(err)
			}
			relation := base.ScopeRelations["assigned"]
			relation.SourceTypes = append(relation.SourceTypes, "task")
			base.ScopeRelations["assigned"] = relation
			plan, err := edit.Plan(ctx, owner, ontologyops.PlanRequest{Document: testJSON(t, base)})
			if err != nil || !plan.Changes.Ready {
				t.Fatalf("plan: %+v %v", plan, err)
			}
			var applied model.Revision
			provider.WithUserContentGuard(func([]string) error {
				if applied != "" {
					t.Fatal("unexpected second mint")
				}
				result, err := edit.Apply(ctx, owner, ontologyops.ApplyRequest{PlanDigest: plan.PlanDigest}, model.WriteMeta{IdempotencyKey: strings.Repeat("3", 32)})
				if err != nil {
					t.Fatal(err)
				}
				applied = result.Commit.Revision
				return nil
			})
			before, err := cp.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
			if err != nil {
				t.Fatal(err)
			}
			write := model.WriteMeta{Method: "x.workflow.invoke", Project: "Current", IdempotencyKey: strings.Repeat("7", 32)}
			req := workflow.InvokeRequest{Template: "fixture", Project: write.Project, Mode: "ephemeral", Checklist: []workflow.ChecklistItem{{Label: "one", Title: "Default task"}}}
			target := model.RefByID("scope-gone", "0")
			if route == "native invoke" {
				_, err = provider.Invoke(ctx, owner, req, write)
			} else {
				move := workflow.DemoteRequest{Source: target, Project: write.Project, Label: "team"}
				write.Method = "x.workflow.run.demote"
				_, err = provider.DemoteAtomic(ctx, owner, move, write, func() (workflow.DemoteRequest, error) {
					move.Title, move.Type = "Retired", "team"
					return move, nil
				}, func(_ workflow.DemoteResult, prepared workflow.PreparedState) error {
					mutation, err := prepared.Checkpoint(ctx)
					if err != nil {
						return err
					}
					cs := model.ChangeSet{Ops: []model.Op{{Kind: model.OpDelete, Delete: &model.DeleteOp{Target: target}}}}
					_, err = writer.ApplyWorkflowMove(ctx, owner, cs, write, mutation, nil)
					return err
				})
			}
			var refusal *model.Error
			if applied == "" || !(errors.Is(err, driver.ErrCheckpointConflict) || errors.As(err, &refusal) && refusal.Data.Code == "write_conflict") {
				t.Fatalf("stale membership admission: edit=%s err=%v", applied, err)
			}
			verify := func() {
				t.Helper()
				r, err := service.ReadAsOf(ctx, store, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				rows, err := r.Get(ctx, []model.Ref{target})
				if err != nil || len(rows) != 1 || *r.Snapshot().At != applied {
					t.Fatalf("source or graph changed: %+v %v", rows, err)
				}
				after, err := cp.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
				if err != nil || after.Generation != before.Generation || !bytes.Equal(after.Payload, before.Payload) {
					t.Fatalf("checkpoint changed: %d -> %d (%v)", before.Generation, after.Generation, err)
				}
			}
			verify()
			// The service still holds the original runtime. A fresh admission
			// must use the just-committed declarations, including the provider's
			// implicit task type, before reaching the mint guard above.
			_, err = domain.WorkflowInvoke(ctx, owner, req, write)
			if !errors.As(err, &refusal) || refusal.Data.Code != model.CodeUnsupported || !strings.Contains(refusal.Data.Hint, "atomic membership") {
				t.Fatalf("implicit type accepted stale policy: %v", err)
			}
			verify()
			demote := workflow.DemoteRequest{Source: target, Project: write.Project, Label: "demoted", Title: "Recheck typed membership", Type: "issue"}
			_, err = provider.Demote(ctx, owner, demote, write)
			if !errors.As(err, &refusal) || refusal.Data.Code != model.CodeUnsupported || !strings.Contains(refusal.Data.Hint, "atomic membership") {
				t.Fatalf("direct demotion bypassed typed membership: %v", err)
			}
			verify()
			provider.WithUserContentGuard(nil)
			req.Checklist[0].Type = "team"
			if _, err = domain.WorkflowInvoke(ctx, owner, req, write); err != nil {
				t.Fatalf("permitted type could not issue at new ontology revision: %v", err)
			}
		})
	}
}

func TestWorkflowReceiptCleanupOnConflictingIssuanceReplay(t *testing.T) {
	for _, marker := range []string{"unmarked", "marked"} {
		for _, route := range []string{"invoke", "demote"} {
			t.Run(marker+"/"+route, func(t *testing.T) {
				ctx := t.Context()
				path := filepath.Join(t.TempDir(), "receipts.sqlite")
				if marker == "marked" {
					path, _, _ = migratedShadow(t, 1)
				}
				store := openSQLite(t, path)
				defer store.Close()
				lease, err := store.Lease(ctx, "receipt-cleanup", driver.LeaseTTL)
				if err != nil {
					t.Fatal(err)
				}
				defer lease.Release(ctx)
				cp, err := driver.RequireWorkflowCheckpointStore(store, lease)
				if err != nil {
					t.Fatal(err)
				}
				state, err := pluginhost.NewWorkflowRuntimeState(cp, lease)
				if err != nil {
					t.Fatal(err)
				}
				provider, err := workflow.New(state)
				if err != nil {
					t.Fatal(err)
				}
				meta, err := store.Meta(ctx)
				if err != nil {
					t.Fatal(err)
				}
				now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
				provider.WithIdentity(workflow.Alias, "default", meta.Incarnation).WithClock(func() time.Time { now = now.Add(time.Nanosecond); return now })
				owner := model.PrincipalRef{Kind: "user", ID: "fixture"}
				write := model.WriteMeta{Method: "x.workflow.invoke", Project: "test", IdempotencyKey: strings.Repeat("1", 32)}
				req := workflow.InvokeRequest{Mode: "ephemeral", Template: "template", Project: write.Project, Checklist: []workflow.ChecklistItem{{Label: "one", Title: "First", Type: "team"}}}
				terminal, err := provider.Invoke(ctx, owner, req, write)
				if err != nil || len(terminal.Items) != 1 {
					t.Fatalf("seed completed run: %+v %v", terminal, err)
				}
				write.Method, write.IdempotencyKey = "bead.close", strings.Repeat("2", 32)
				if _, err = provider.Close(ctx, owner, model.RefByID(terminal.Items[0].ID, "0"), "complete", write); err != nil {
					t.Fatal(err)
				}
				write.IdempotencyKey = strings.Repeat("3", 32)
				// The request label is part of the receipt digest on both routes.
				// Demotion derives the title from the ordinary source.
				var replay func(string) error
				if route == "invoke" {
					write.Method = "x.workflow.invoke"
					replay = func(label string) error {
						req.Checklist[0].Label = label
						_, err := provider.Invoke(ctx, owner, req, write)
						return err
					}
				} else {
					write.Method = "x.workflow.run.demote"
					replay = func(label string) error {
						_, err := provider.Demote(ctx, owner, workflow.DemoteRequest{Source: model.RefByID("ref-1", "0"), Project: write.Project, Type: "team", Label: label, Title: "Source"}, write)
						return err
					}
				}
				if err := replay("initial"); err != nil {
					t.Fatal(err)
				}
				read := func(ns string) driver.Checkpoint {
					t.Helper()
					saved, err := cp.LoadCheckpoint(ctx, ns)
					if err != nil {
						t.Fatal(err)
					}
					return saved
				}
				before := read(driver.SourcePlaneWorkflowNamespaceV1)
				type receipt struct {
					Terminal  bool
					ExpiresAt time.Time
				}
				type image struct {
					Values map[string]struct {
						Revision uint64
						Value    struct {
							Receipts map[string]receipt
							Audit    []struct{ Event string }
						}
					}
				}
				var original image
				if err := json.Unmarshal(before.Payload, &original); err != nil {
					t.Fatal(err)
				}
				saved := original.Values["workflow/state"]
				// The real close sanitizes both terminal receipts. Position the
				// clock exactly at the first expiry so a single audit append
				// has byte-deterministic order, even across independent stores.
				var expiries []time.Time
				for _, r := range saved.Value.Receipts {
					if r.Terminal {
						expiries = append(expiries, r.ExpiresAt)
					}
				}
				if len(saved.Value.Receipts) != 3 || len(expiries) != 2 || expiries[0].Equal(expiries[1]) {
					t.Fatalf("expected distinct terminal and retained receipts: %+v", saved.Value.Receipts)
				}
				now = expiries[0]
				if expiries[1].Before(now) {
					now = expiries[1]
				}
				fixed := func() time.Time { return now }
				provider.WithClock(fixed)
				var want []byte
				if marker == "unmarked" {
					// Ordinary GC uses the same load-and-clean sequence that
					// the deployed provider ran before checking replay.
					const control = "plugin/workflow/control/durable"
					if _, err = cp.SaveCheckpoint(ctx, lease, control, 0, before.Payload); err != nil {
						t.Fatal(err)
					}
					legacy, err := workflow.New(pluginhost.NewDurableState(cp, lease, workflow.Alias, "control"))
					if err != nil {
						t.Fatal(err)
					}
					legacy.WithIdentity(workflow.Alias, "default", meta.Incarnation).WithClock(fixed)
					if err = legacy.GC(ctx); err != nil {
						t.Fatal(err)
					}
					want = read(control).Payload
				}
				head, err := store.Meta(ctx)
				if err != nil {
					t.Fatal(err)
				}
				var refusal *model.Error
				if err = replay("revised"); !errors.As(err, &refusal) || refusal.Data.Code != "idempotency_key_reused" {
					t.Fatalf("conflicting replay: %v", err)
				}
				after := read(driver.SourcePlaneWorkflowNamespaceV1)
				end, err := store.Meta(ctx)
				if err != nil || end.Head != head.Head {
					t.Fatalf("conflicting replay changed graph head: %v %v", end.Head, err)
				}
				if marker == "marked" {
					if after.Generation != before.Generation || !bytes.Equal(after.Payload, before.Payload) {
						t.Fatal("marked refusal wrote the checkpoint")
					}
					return
				}
				var got image
				if err := json.Unmarshal(after.Payload, &got); err != nil {
					t.Fatal(err)
				}
				cleanup := got.Values["workflow/state"]
				if after.Generation != before.Generation+1 || cleanup.Revision != saved.Revision+1 || !bytes.Equal(after.Payload, want) ||
					len(cleanup.Value.Receipts) != len(saved.Value.Receipts)-1 || len(cleanup.Value.Audit) != len(saved.Value.Audit)+1 || cleanup.Value.Audit[len(saved.Value.Audit)].Event != "workflow.receipt.gc" {
					t.Fatalf("pre-marker refusal omitted legacy receipt maintenance: generation %d -> %d, revision %d -> %d, receipts %d, audits %d", before.Generation, after.Generation, saved.Revision, cleanup.Revision, len(cleanup.Value.Receipts), len(cleanup.Value.Audit))
				}
			})
		}
	}
}

package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

func TestScopeSelectorRequiresTypedAddress(t *testing.T) {
	for _, tc := range []struct {
		scope ScopeSelector
		valid bool
	}{
		{ScopeSelector{}, false},
		{ScopeSelector{Type: "project", ID: "p"}, true},
		{ScopeSelector{Type: "project", ID: "p", Nested: true}, false},
		{ScopeSelector{Type: "project", Relation: "scope"}, false},
		{ScopeSelector{Type: "project", ID: "p", Relation: "scope", Nested: true}, true},
	} {
		if err := tc.scope.Validate(); (err == nil) != tc.valid {
			t.Fatalf("selector %+v: valid=%t error=%v", tc.scope, tc.valid, err)
		}
	}
}

func TestAuthoredMigrationRevisionCannotAdmitPublicScope(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	one := model.Natural64(1)
	source := ontology.Source{Base: ontology.DeclaredDefaultDocument(), MigrationRevision: &one, CoverageRevision: &one}
	body, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	ref := model.RefByID("ontology/declared", model.Natural64(0))
	commit, err := conformance.Seed(ctx, f.store, f.lease, driver.ChangesetHeader{Time: f.now},
		[]conformance.FixtureChange{{Ref: ref, Kind: "ontology", Op: model.OpCreate, Body: body}})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := BindNodeIdentity(ctx, f.store, commit.Incarnation)
	if err != nil {
		t.Fatal(err)
	}
	_, bind := identity.Options(nil)
	s := New(f.store, f.lease, f.writer, bind, WithHistoricalOntology(StaticOntologySource(ref)), WithNodeReferenceAccess("", nil))
	if marked, err := s.NodeReferencesEnabled(ctx); marked || err != nil {
		t.Fatalf("authored revision marked the lease: %t, %v", marked, err)
	}
	_, err = s.ScopeProject(ctx, "team")
	wantCode(t, err, model.CodeUnsupported)
}

func TestScopeBudgetDefaultsAndBounds(t *testing.T) {
	got, err := (ScopeBudget{}).normalized()
	if err != nil || got.MaxCandidates != defaultScopeCandidates || got.MaxDepth != defaultScopeDepth || got.MaxWork != defaultScopeWork {
		t.Fatalf("defaults=%+v err=%v", got, err)
	}
	if _, err := (ScopeBudget{MaxCandidates: defaultScopeCandidates + 1}).normalized(); err == nil {
		t.Fatal("accepted candidate budget above certified bound")
	}
}

func TestScopedReadyHydratesWithTheCertifiedOrderingOverlay(t *testing.T) {
	base := ontology.DeclaredDefaultDocument()
	base.Types["issue"].Fields["urgency"] = ontology.Field{Type: "integer"}
	issue := ontology.DeclaredDefaultDocument().Types["issue"]
	issue.Fields["urgency"] = ontology.Field{Type: "string"}
	migration := model.Natural64(3)
	snapshot, problems := (ontology.Source{
		Base: base, Overlays: map[string]ontology.Document{"selected": {Types: map[string]ontology.Type{"issue": issue}}},
		MigrationRevision: &migration,
	}).Candidate(migration)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	row := driver.Record{
		Ref: model.RefByID("member", "0"), Kind: "bead", Revision: migration,
		Body: []byte(`{"id":"member","type":"issue","name":"Member","status":"todo","revision":3,"createdAt":"2026-01-01T00:00:00Z","fields":{"urgency":"high","template":false}}`),
	}
	retainedCalls, checked := 0, false
	retained := func(row driver.Record) (pipeline.Document, error) {
		retainedCalls++
		return decodeBeadWithContract(row, func(project string) (ontology.Effective, error) { return snapshot.Effective(project), nil })
	}
	selected := snapshot.Effective("selected")
	decode := scopeRecordDecoder(selected, retained, func(name string, at model.Revision) error {
		checked = name == "Member" && at == migration
		return nil
	})
	doc, err := decode(row)
	if err != nil || !checked || retainedCalls != 0 {
		t.Fatalf("scoped hydration at migration: checked=%t retainedCalls=%d err=%v", checked, retainedCalls, err)
	}
	inputs := doc.ReadyInputs(row.Revision)
	if entry, ok := inputs.ScopeReadyEntry(selected); !ok || len(entry.OrderKey) == 0 {
		t.Fatal("selected overlay did not certify the hydrated member")
	}
	if _, ok := inputs.ScopeReadyEntry(snapshot.Effective("")); ok {
		t.Fatal("base overlay accepted the incompatible field")
	}
	row.Revision = model.Natural64(2)
	row.Body = []byte(`{"id":"member","type":"issue","project":"historical","fields":{"status":"todo"}}`)
	if _, err := decode(row); err != nil || retainedCalls != 1 {
		t.Fatalf("pre-migration member: retainedCalls=%d err=%v", retainedCalls, err)
	}
}

func TestScopeCommitmentBindsSelectorOntologyAndMembers(t *testing.T) {
	marker := model.Natural64(1)
	snapshot, issues := ontology.Source{Base: ontology.DeclaredDefaultDocument(), MigrationRevision: &marker}.Candidate(marker)
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	selector := ScopeSelector{Type: "project", ID: "p", Relation: "scope"}
	one := scopeCommitment(selector, snapshot, "1", []string{"a", "b"})
	two := scopeCommitment(selector, snapshot, "1", []string{"a", "c"})
	if !strings.HasPrefix(one, "scope:v1:") || len(one) != len("scope:v1:")+64 || one == two {
		t.Fatalf("commitments one=%q two=%q", one, two)
	}
}

func TestScopeReadyExpandsLegacyParentOutsideMembership(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	parent, _ := create(t, f, "out-of-scope parent")
	storeMeta, err := f.store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := f.store.Read(ctx, driver.View{Incarnation: storeMeta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	// A retained legacy member has only a link, with no canonical parent field.
	row := guardRecord(t, "member", "", pipeline.Link{Kind: "parent-child", To: parent})
	doc, err := pipeline.DecodeDocument(row.Body)
	if err != nil {
		t.Fatal(err)
	}
	selected := map[string]storedBead{doc.ID: {record: row, doc: doc}}
	graph, err := f.svc.expandScopeDependencies(ctx, reader, selected, ScopeBudget{MaxWork: 2}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(graph) != 2 || graph[parent.ID].doc.ID != parent.ID || len(selected) != 1 {
		t.Fatalf("selected %d members and loaded %d rows including parent %q", len(selected), len(graph), graph[parent.ID].doc.ID)
	}
	ready, err := f.svc.ontology.readyDependencies(doc, graph)
	if err != nil || !ready {
		t.Fatalf("member with ready legacy parent: ready=%v err=%v", ready, err)
	}
	_, err = f.svc.expandScopeDependencies(ctx, reader, selected, ScopeBudget{MaxWork: 1}, false)
	wantCode(t, err, "scope_too_large")
}

func TestScopedWaitsForUsesChildrenOutsideMembership(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	spawner, _ := create(t, f, "spawner")
	canonical, err := f.svc.Create(ctx, anonymous, CreateRequest{Type: "issue", Parent: &spawner, Fields: map[string]any{"title": "canonical child"}}, meta(t))
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := create(t, f, "legacy child")
	if _, err := f.svc.Link(ctx, anonymous, LinkRequest{From: legacy, To: spawner, Kind: "parent-child"}, meta(t)); err != nil {
		t.Fatal(err)
	}
	head, err := f.store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := f.store.Read(ctx, driver.View{Incarnation: head.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	record := guardRecord(t, "member", "", pipeline.Link{Kind: "waits-for", To: spawner})
	doc, err := pipeline.DecodeDocument(record.Body)
	if err != nil {
		t.Fatal(err)
	}
	selected := map[string]storedBead{doc.ID: {record: record, doc: doc}}
	graph, err := f.svc.expandScopeDependencies(ctx, reader, selected, ScopeBudget{MaxWork: 4}, false)
	if err != nil {
		t.Fatal(err)
	}
	if graph[canonical.Results[0].Ref.ID].doc.ID == "" || graph[legacy.ID].doc.ID == "" || len(selected) != 1 {
		t.Fatalf("missing spawner child or changed selected membership: graph=%v selected=%v", sortedIDs(graph), sortedIDs(selected))
	}
	ready, err := f.svc.ontology.readyDependencies(doc, graph)
	if err != nil || ready {
		t.Fatalf("waiter with open spawner children: ready=%t err=%v", ready, err)
	}
	_, err = f.svc.expandScopeDependencies(ctx, reader, selected, ScopeBudget{MaxWork: 3}, false)
	wantCode(t, err, "scope_too_large")
	// A reader without certified child coverage must not report an empty child set.
	_, err = f.svc.expandScopeDependencies(ctx, struct{ driver.Reader }{reader}, selected, ScopeBudget{}, false)
	wantCode(t, err, "unsupported")
}

func TestScopedWorkflowClaimResolvesDurableBlockerOutsideMembership(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	closed, _ := create(t, f, "closed dependency")
	open, _ := create(t, f, "open dependency")
	if _, err := f.svc.Close(ctx, anonymous, CloseRequest{ID: closed}, meta(t)); err != nil {
		t.Fatal(err)
	}
	reader, err := f.svc.reader(ctx, anonymous, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	selected := map[string]storedBead{}
	resolver, err := f.svc.workflowBlockerResolverForGraph(ctx, anonymous, reader, selected, f.svc.readyRules(ctx, reader, f.svc.ontology))
	if err != nil {
		t.Fatal(err)
	}
	resolver.scopeBudget = &ScopeBudget{MaxWork: 2}
	for _, tc := range []struct {
		ref         model.Ref
		wantBlocked bool
	}{{closed, false}, {open, true}} {
		blocked, err := resolver.IsBlocked(ctx, anonymous, model.WriteMeta{}, tc.ref, "blocks", nil)
		if err != nil || blocked != tc.wantBlocked {
			t.Fatalf("dependency %s blocked=%t err=%v", tc.ref.ID, blocked, err)
		}
	}
	if len(selected) != 0 {
		t.Fatal("workflow dependencies mutated the retained member graph")
	}
	_, err = resolver.IsBlocked(ctx, anonymous, model.WriteMeta{}, model.RefByID("third", "0"), "blocks", nil)
	wantCode(t, err, "scope_too_large")
}

func TestScopedParentFilterFollowsOnlyVisibleProviderAncestors(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	root, _ := create(t, f, "outside scope")
	reader, err := f.svc.reader(ctx, anonymous, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	member := workflowplugin.ItemPrefix + strings.Repeat("1", 32)
	bridge := workflowplugin.ItemPrefix + strings.Repeat("2", 32)
	bridgeRef := model.RefByID(bridge, "0")
	visible := true
	snapshot := workflowplugin.ReadySnapshot{ScopeParent: func(id string) (*model.Ref, bool, error) {
		switch id {
		case member:
			return &bridgeRef, true, nil
		case bridge:
			if visible {
				return &root, true, nil
			}
		}
		return nil, false, nil
	}}
	check := func(limits ScopeBudget) (mixedReadyParents, error) {
		resolver := &workflowCoreResolver{service: f.svc, reader: reader, graph: map[string]storedBead{}, scopeBudget: &limits}
		return scopedReadyParentFilter(ctx, reader, root.ID, snapshot, resolver, map[string]bool{member: true}, true, limits)
	}
	result, err := check(ScopeBudget{MaxDepth: 2, MaxWork: 3})
	if err != nil || len(result.workflow) != 1 || !result.workflow[member] {
		t.Fatalf("mixed parent filter selected %v, error %v", result.workflow, err)
	}
	_, err = check(ScopeBudget{MaxDepth: 1})
	wantCode(t, err, "scope_too_large")
	_, err = check(ScopeBudget{MaxWork: 2})
	wantCode(t, err, "scope_too_large")
	visible = false
	result, err = check(ScopeBudget{})
	if err != nil || len(result.workflow) != 0 {
		t.Fatalf("unreadable parent treated as ancestry: %v, %v", result.workflow, err)
	}

	visible = true
	bridge = workflowplugin.ItemPrefix + "restored"
	bridgeRef = model.RefByID(bridge, "0")
	_, err = check(ScopeBudget{})
	wantCode(t, err, "unsupported")
	f.svc.source.Store(&sourceWorkflow{active: map[string]string{bridge: "original-project"}})
	for _, invalid := range []model.Ref{model.RefByID(bridge, "1"), model.RefByKey(bridge), model.RefByID(bridge+"\xff", "0")} {
		if f.svc.acceptsSourceParentFilter(invalid) || f.svc.validScopedParentFact(invalid) {
			t.Fatalf("invalid source parent accepted: %+v", invalid)
		}
	}
	result, err = check(ScopeBudget{})
	if err != nil || !result.workflow[member] {
		t.Fatalf("restored parent did not supply the scoped ancestry: %v, %v", result.workflow, err)
	}
}

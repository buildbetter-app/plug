package events

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"

	core "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func seedScopeHistory(t *testing.T, f *fixture, mutate ...func(*scopemigration.Commitment)) (core.ScopeSelector, scopemigration.Edge) {
	t.Helper()
	encode := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	row := func(id, kind string, op model.OpKind, path string, body []byte) conformance.FixtureChange {
		return conformance.FixtureChange{Ref: model.RefByID(id, model.Natural64(0)), Kind: kind, Op: op, Body: body, ChangedPaths: []string{path}}
	}
	meta, err := f.store.Meta(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	legacy := encode(ontology.Source{Base: ontology.DefaultDocument()})
	_, err = conformance.Seed(f.ctx, f.store, f.lease, driver.ChangesetHeader{}, []conformance.FixtureChange{
		row("ontology", "ontology", model.OpCreate, "", legacy),
		row("item", "bead", model.OpCreate, "", []byte(`{"id":"item","type":"issue","project":"Legacy","fields":{"status":"open","title":"One"}}`)),
		row("other", "bead", model.OpCreate, "", []byte(`{"id":"other","type":"issue","project":"Elsewhere","fields":{"status":"open","title":"Two"}}`)),
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := core.ScopeSelector{Type: "workspace", ID: "workspace~node"}
	edge := scopemigration.Edge{Kind: "affiliation", Relation: "assignment",
		Source: scopemigration.NodeRef{Type: "issue", ID: "item"}, Target: scopemigration.NodeRef{Type: "team", ID: scope.ID},
		Revision: 2, SourceName: "Legacy", Properties: model.LinkProperties{"role": json.RawMessage(`"primary"`)}}
	rev := model.Natural64(2)
	source := ontology.Source{Base: ontology.DeclaredDefaultDocument(), MigrationRevision: &rev}
	snapshot, problems := source.Candidate(rev)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	target := encode(source)
	mapping := encode(scopemigration.MappingImage{Relation: edge.Relation, EdgeKind: edge.Kind, Bindings: []scopemigration.Binding{{SourceName: "Legacy", Target: edge.Target}}})
	digest := model.CanonicalDigest([]byte("scope-history-fixture"))
	commitment := scopemigration.Commitment{
		Class: scopemigration.Class, Revision: 2, PlanDigest: digest, SourceDigest: digest, ConfigDigest: digest,
		MappingDigest: model.CanonicalDigest(mapping), EdgesDigest: model.CanonicalDigest(encode([]scopemigration.Edge{edge})), TargetOntologyDigest: model.CanonicalDigest(target),
		Pins: scopemigration.Pins{
			StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, Head: 1, OntologyRevision: 1,
			ArchiveDigest: digest, SourceOntologyID: "ontology", SourceOntologyDigest: model.CanonicalDigest(legacy),
			OntologyDigest: snapshot.Digest(), IndexRoots: map[string]string{"membership": digest},
		},
	}
	for _, fn := range mutate {
		fn(&commitment)
	}
	marker := encode(commitment)
	_, err = conformance.Seed(f.ctx, f.store, f.lease, driver.ChangesetHeader{
		Kind: model.ChangesetMigration, Chain: []string{scopemigration.Class, "plug/migration/commitment/1/" + model.CanonicalDigest(marker)},
	}, []conformance.FixtureChange{
		row("item", "bead", model.OpPatch, "*", []byte(`{"id":"item","type":"issue","name":"One","status":"open","revision":2,"fields":{}}`)),
		row(scope.ID, "bead", model.OpCreate, "*", []byte(`{"id":"workspace~node","type":"team","name":"Workspace","status":"open","revision":2,"fields":{}}`)),
		row(scopemigration.EdgeID(edge), "edge", model.OpCreate, "*", encode(edge)),
		row(scopemigration.MappingID, "migration", model.OpCreate, "*", mapping),
		row("ontology", "ontology", model.OpPatch, "*", target),
		row(scopemigration.MarkerID, "migration", model.OpCreate, "*", marker),
	})
	if err != nil {
		t.Fatal(err)
	}
	return scope, edge
}

type scopeEndpointPolicy struct {
	core.AllowAll
	deny             string
	redactProperties bool
}

func (a scopeEndpointPolicy) Read(ctx context.Context, by model.PrincipalRef, event model.DurableEvent) (core.Visibility, error) {
	visibility, err := a.AllowAll.Read(ctx, by, event)
	if a.redactProperties && core.IsScopeEdgeEvent(event) {
		delete(visibility.Before, "properties")
		delete(visibility.After, "properties")
		visibility.Redacted = true
	}
	return visibility, err
}

func (a scopeEndpointPolicy) ReadResource(_ context.Context, _ model.PrincipalRef, r model.AuditResource) (core.ResourceVisibility, error) {
	return core.ResourceVisibility{Readable: r.Ref.ID != a.deny}, nil
}

func replayCommitment() core.ScopeCommitment {
	return core.ScopeCommitment{RelationDigest: "relation", ClosureDigest: "closure", MembershipDigest: "members", AuthorizationDigest: "authority"}
}

func TestScopedReplayAcrossCutoverAndWatchTransitions(t *testing.T) {
	f := newFixture(t)
	scope, edge := seedScopeHistory(t, f)
	edgeID := scopemigration.EdgeID(edge)
	var nestedTypes []string
	commitment := replayCommitment()
	f.reader.Scopes = NewScopeHistory(f.store, func(_ context.Context, _ model.PrincipalRef, _ driver.Reader, got core.ScopeSelector) (ScopeDependencies, error) {
		if got != scope {
			t.Fatalf("selector = %+v", got)
		}
		return ScopeDependencies{Relations: []string{"assignment"}, NestedNodeTypes: nestedTypes, Commitment: commitment}, nil
	}, func(ctx context.Context, reader driver.Reader, _ core.ScopeSelector, id string) (bool, error) {
		if id != edge.Source.ID {
			return false, nil
		}
		rows, err := reader.Get(ctx, []model.Ref{model.RefByID(edgeID, model.Natural64(0))})
		if err != nil || len(rows) == 0 {
			return false, err
		}
		var value scopemigration.Edge
		err = json.Unmarshal(rows[0].Body, &value)
		return !value.Archived, err
	}).Resolve

	writeEdge := func(revision uint64, op model.OpKind, role string, archived bool, events []model.EventDescriptor) {
		t.Helper()
		value := edge
		value.Revision, value.Archived = revision, archived
		value.Properties = model.LinkProperties{"role": json.RawMessage(`"` + role + `"`)}
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		_, err = conformance.Seed(f.ctx, f.store, f.lease, driver.ChangesetHeader{Events: events, Chain: []string{}}, []conformance.FixtureChange{{
			Ref: model.RefByID(edgeID, model.Natural64(0)), Kind: "edge", Op: op, Body: raw,
			ChangedPaths: []string{"/links/assignment/workspace~0node"},
		}})
		if err != nil {
			t.Fatal(err)
		}
	}
	writeEdge(3, model.OpPatch, "secondary", false, []model.EventDescriptor{{
		Type: model.EventEdgeUpdated, Resource: model.AuditResource{Kind: "bead", Ref: model.RefByID("item", model.Natural64(0))},
		Provenance: model.EventProvenance{Method: "tx.apply", SetBy: map[string]string{}, Chain: []string{}, Cause: model.EventCause{Root: "test", Chain: []string{}}},
	}})
	writeEdge(4, model.OpPatch, "secondary", true, nil)
	writeEdge(5, model.OpDelete, "secondary", true, nil)
	scopeRef := model.RefByID(scope.ID, model.Natural64(0))
	writeScopeNode := func(image string, path string) {
		t.Helper()
		_, err := conformance.Seed(f.ctx, f.store, f.lease, driver.ChangesetHeader{Chain: []string{}, Events: []model.EventDescriptor{{
			Type: model.EventBeadUpdated, Resource: model.AuditResource{Kind: "bead", Ref: scopeRef},
			Provenance: model.EventProvenance{Method: "tx.apply", SetBy: map[string]string{}, Chain: []string{}, Cause: model.EventCause{Root: "test", Chain: []string{}}},
		}}}, []conformance.FixtureChange{{
			Ref: scopeRef, Kind: "bead", Op: model.OpPatch,
			Body: []byte(image), ChangedPaths: []string{path},
		}})
		if err != nil {
			t.Fatal(err)
		}
	}
	writeScopeNode(`{"id":"workspace~node","type":"team","name":"Workspace","status":"closed","revision":6,"fields":{}}`, "/status")
	writeScopeNode(`{"id":"workspace~node","type":"team","name":"Renamed workspace","status":"closed","revision":7,"fields":{}}`, "/name")

	req := request()
	listContext := core.WithAdmittedScope(f.ctx, scope)
	req.Limit = 1
	var events []model.DurableEvent
	for i := 0; i < 14; i++ {
		page, err := f.service.List(listContext, req)
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range page.Events {
			events = append(events, *event.Durable)
		}
		if page.Cursor == req.After {
			break
		}
		req.After = page.Cursor
	}
	want := []model.DurableEventType{model.EventBeadCreated, model.EventBeadUpdated, model.EventBeadCreated, model.EventEdgeCreated, model.EventEdgeUpdated, model.EventEdgeArchived, model.EventEdgeDeleted, model.EventBeadUpdated, model.EventBeadUpdated}
	var got []model.DurableEventType
	for _, event := range events {
		got = append(got, event.Type)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("replayed types = %v, want %v", got, want)
	}
	if events[0].After["project"] != "Legacy" || events[1].Before["project"] != "Legacy" || events[1].After["project"] != nil {
		t.Fatalf("legacy and typed images crossed editions: %+v", events[:2])
	}
	updated := events[4]
	if updated.Resource != "bead/item" || updated.Before["properties"].(map[string]any)["role"] != "primary" ||
		updated.After["properties"].(map[string]any)["role"] != "secondary" ||
		!reflect.DeepEqual(updated.Changed, []string{"/links/assignment/workspace~0node", "/links/assignment/workspace~0node/properties/role", "/links/assignment/workspace~0node/relation"}) {
		t.Fatalf("edge update projection = %+v", updated)
	}

	req = request()
	req.Filter.Scope = &scope
	digest, err := replayCommitment().Digest()
	if err != nil {
		t.Fatal(err)
	}
	binding, err := BindingFor("event.subscribe", req.Filter, req.Principal, req.Ontology, req.PolicyVersion, digest)
	if err != nil {
		t.Fatal(err)
	}
	req.After, err = f.service.Cursors.Encode(core.Position{Incarnation: f.incarnation, Revision: "1", Index: "2"}, binding)
	if err != nil {
		t.Fatal(err)
	}
	// The cutover publishes a member patch, the scope node, the edge, a
	// private mapping, an ontology change and finally the private marker.
	for _, want := range []struct {
		index  model.Natural
		events int
		reason string
	}{{"1", 3, "view_changed"}, {"2", 2, "view_changed"}, {"4", 1, "ontology_changed"}} {
		page, err := f.service.Poll(f.ctx, req)
		if err != nil || !page.Reset || len(page.Events) != want.events {
			t.Fatalf("cutover at %s = %+v, %v", want.index, page, err)
		}
		reset := page.Events[len(page.Events)-1].Control
		if reset == nil || reset.Index != want.index || reset.Cursor != page.Cursor ||
			reset.Details.(model.WatchResetDetails).Reason != want.reason ||
			want.events > 1 && page.Events[len(page.Events)-2].Durable.Cursor != reset.Cursor {
			t.Fatalf("cutover reset at %s = %+v", want.index, page)
		}
		req.After = page.Cursor
	}
	for n := 3; n <= 7; n++ {
		page, err := f.service.Poll(f.ctx, req)
		if err != nil || !page.Reset || len(page.Events) != 2 || page.Events[1].Control == nil ||
			page.Events[1].Control.Type != model.EventWatchReset || page.Events[1].Control.Revision != model.Natural64(uint64(n)) {
			t.Fatalf("watch dependency at %d = %+v, %v", n, page, err)
		}
		req.After = page.Cursor
	}

	for _, policy := range []scopeEndpointPolicy{
		{deny: "item"},
		{deny: scope.ID},
		{redactProperties: true},
	} {
		f.reader.Authorization = policy
		req.After, err = f.service.Cursors.Encode(core.Position{Incarnation: f.incarnation, Revision: "2", Index: "5"}, binding)
		if err != nil {
			t.Fatal(err)
		}
		page, err := f.service.Poll(f.ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range page.Events {
			if event.Durable != nil && core.IsScopeEdgeEvent(*event.Durable) || event.Control != nil && event.Control.Revision != "6" {
				t.Fatalf("denied edge or dependency reset leaked for %+v: %+v", policy, event)
			}
		}
	}

	// Keep the selector and host-level policy unchanged while replacing one
	// certified scope observation. The old token must fail before replay.
	for _, change := range []func(*core.ScopeCommitment){
		func(c *core.ScopeCommitment) { c.RelationDigest = "new-relation" },
		func(c *core.ScopeCommitment) { c.ClosureDigest = "new-closure" },
		func(c *core.ScopeCommitment) { c.MembershipDigest = "new-membership" },
		func(c *core.ScopeCommitment) { c.AuthorizationDigest = "new-authority" },
	} {
		commitment = replayCommitment()
		change(&commitment)
		if _, err := f.service.Poll(f.ctx, req); !errors.Is(err, core.ErrCursorInvalid) {
			t.Fatalf("accepted stale scope commitment %+v: %v", commitment, err)
		}
	}
	commitment = replayCommitment()

	// Reaching an edge's target as an ordinary member does not establish
	// a nested dependency. The declaration must also admit its node type.
	head, err := f.reader.Log.Head(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	incident := model.DurableEvent{
		EventPosition: model.EventPosition{Incarnation: f.incarnation, Revision: "3"},
		Type:          model.EventEdgeCreated, Resource: "bead/neighbor",
		After: map[string]any{"relation": "assignment", "target": map[string]any{"id": "item", "type": "issue"}},
	}
	for _, tc := range []struct {
		nested  []string
		matched bool
	}{{nil, false}, {[]string{"team"}, false}, {[]string{"issue"}, true}} {
		nestedTypes = tc.nested
		prepared, err := f.reader.Scopes(f.ctx, req.Principal, scope, head)
		if err != nil {
			t.Fatal(err)
		}
		match, err := prepared.Match(f.ctx, incident)
		if err != nil || match.Member != tc.matched || match.Reset != tc.matched {
			t.Fatalf("nested types %v matched %+v: %v", tc.nested, match, err)
		}
	}

}

func TestCutoverReplayRequiresCommittedMarkerReceipt(t *testing.T) {
	f := newFixture(t)
	seedScopeHistory(t, f)
	sets, err := f.reader.Log.Scan(f.ctx, core.Position{Incarnation: f.incarnation, Revision: "2"}, 1)
	if err != nil || len(sets) != 1 {
		t.Fatalf("cutover changeset = %+v, %v", sets, err)
	}
	set := sets[0]
	event, err := f.reader.Materializer.Materialize(f.ctx, set, 2)
	if err != nil || event.Type != model.EventEdgeCreated || event.Resource != "bead/item" {
		t.Fatalf("committed edge = %+v, %v", event, err)
	}
	set.Chain = append([]string(nil), set.Chain...)
	set.Chain[1] = "different migration receipt"
	if _, err := f.reader.Materializer.Materialize(f.ctx, set, 2); err == nil {
		t.Fatal("materialized cutover event with a mismatched receipt")
	}
}

func TestReplayAuthenticatesPublicationInventoryAndPinnedHead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*scopemigration.Commitment)
	}{
		{"edge digest", func(c *scopemigration.Commitment) {
			c.EdgesDigest = model.CanonicalDigest([]byte("different edge inventory"))
		}},
		{"mapping digest", func(c *scopemigration.Commitment) {
			c.MappingDigest = model.CanonicalDigest([]byte("different mapping"))
		}},
		{"store identity", func(c *scopemigration.Commitment) { c.Pins.StoreID = "different-store" }},
		{"positive ontology pin", func(c *scopemigration.Commitment) { c.Pins.OntologyRevision = 0 }},
		{"pre-cutover ontology", func(c *scopemigration.Commitment) {
			c.Pins.SourceOntologyDigest = model.CanonicalDigest([]byte("different source ontology"))
		}},
		{"archived ontology", func(c *scopemigration.Commitment) {
			c.TargetOntologyDigest = model.CanonicalDigest([]byte("different ontology"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			seedScopeHistory(t, f, tc.mutate)
			if _, err := f.service.List(f.ctx, request()); err != nil {
				t.Fatalf("legacy read failed before reaching cutover: %v", err)
			}
			sets, err := f.reader.Log.Scan(f.ctx, core.Position{Incarnation: f.incarnation, Revision: "2"}, 1)
			if err != nil || len(sets) != 1 {
				t.Fatalf("scan = %+v, %v", sets, err)
			}
			if _, err := f.reader.Materializer.Materialize(f.ctx, sets[0], 2); err == nil {
				t.Fatal("replayed an unauthenticated cutover edge")
			}
		})
	}
	t.Run("tombstone after standalone edge", func(t *testing.T) {
		f := newFixture(t)
		_, edge := seedScopeHistory(t, f)
		edge.Revision = 3
		edge.Properties["role"] = json.RawMessage(`"secondary"`)
		body, err := json.Marshal(edge)
		if err != nil {
			t.Fatal(err)
		}
		edgeSet, err := conformance.Seed(f.ctx, f.store, f.lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{
			Ref: model.RefByID(scopemigration.EdgeID(edge), "0"), Kind: "edge", Op: model.OpPatch, Body: body,
		}})
		if err != nil {
			t.Fatal(err)
		}
		cutover, err := f.reader.Log.Scan(f.ctx, core.Position{Incarnation: f.incarnation, Revision: "2"}, 1)
		if err != nil || len(cutover) != 1 {
			t.Fatalf("scan cutover = %+v, %v", cutover, err)
		}
		if _, err := f.reader.Materializer.Materialize(f.ctx, edgeSet, 0); err != nil {
			t.Fatal(err)
		}
		_, err = conformance.Seed(f.ctx, f.store, f.lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{
			Ref: model.RefByID(scopemigration.MarkerID, "0"), Kind: "migration", Op: model.OpDelete,
		}})
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			set   model.Changeset
			index int
		}{{cutover[0], 2}, {edgeSet, 0}} {
			if _, err := f.reader.Materializer.Materialize(f.ctx, tc.set, tc.index); err == nil {
				t.Fatalf("replayed event at %s after the marker was removed", tc.set.Revision)
			}
		}
	})
}

type publicationScanStore struct {
	ReadStore
	edgeQueries int
}

func (s *publicationScanStore) Read(ctx context.Context, view driver.View) (driver.Reader, error) {
	reader, err := s.ReadStore.Read(ctx, view)
	if err != nil {
		return nil, err
	}
	return publicationScanReader{Reader: reader, store: s}, nil
}

type publicationScanReader struct {
	driver.Reader
	store *publicationScanStore
}

func (r publicationScanReader) Query(ctx context.Context, q driver.Query) (driver.Page[driver.Record], error) {
	if q.Filter["kind"] == "edge" {
		r.store.edgeQueries++
	}
	return r.Reader.Query(ctx, q)
}

func TestScopeHistoryCachesPublicationAndRejectsLaterMarkerTombstone(t *testing.T) {
	f := newFixture(t)
	scope, _ := seedScopeHistory(t, f)
	store := &publicationScanStore{ReadStore: f.store}
	var authorizations int
	h := NewScopeHistory(store,
		func(context.Context, model.PrincipalRef, driver.Reader, core.ScopeSelector) (ScopeDependencies, error) {
			authorizations++
			return ScopeDependencies{Commitment: replayCommitment()}, nil
		},
		func(context.Context, driver.Reader, core.ScopeSelector, string) (bool, error) { return false, nil },
	)
	resolve := func() error {
		head, err := f.reader.Log.Head(f.ctx)
		if err != nil {
			return err
		}
		_, err = h.Resolve(f.ctx, request().Principal, scope, head)
		return err
	}
	if err := resolve(); err != nil {
		t.Fatal(err)
	}
	coldQueries := store.edgeQueries
	if coldQueries == 0 {
		t.Fatal("cold publication did not scan edges")
	}
	if err := resolve(); err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(f.ctx, f.store, f.lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{
		Ref: model.RefByID("ordinary", "0"), Kind: "bead", Op: model.OpCreate,
		Body: []byte(`{"id":"ordinary","type":"issue","fields":{"title":"Ordinary"}}`),
	}}); err != nil {
		t.Fatal(err)
	}
	if err := resolve(); err != nil {
		t.Fatal(err)
	}
	if store.edgeQueries != coldQueries || authorizations != 3 {
		t.Fatalf("edge queries = %d (cold %d), authorizations = %d", store.edgeQueries, coldQueries, authorizations)
	}
	if _, err := conformance.Seed(f.ctx, f.store, f.lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{
		Ref: model.RefByID(scopemigration.MarkerID, "0"), Kind: "migration", Op: model.OpDelete,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := resolve(); err == nil {
		t.Fatal("cached publication admitted a tombstoned marker")
	}
	if store.edgeQueries != coldQueries || authorizations != 3 {
		t.Fatalf("marker removal did not stop at the pinned head check")
	}
}

func TestEventListRejectsConflictingAdmittedScope(t *testing.T) {
	f := newFixture(t)
	req := request()
	req.Filter.Scope = &core.ScopeSelector{Type: "workspace", ID: "explicit"}
	ctx := core.WithAdmittedScope(f.ctx, core.ScopeSelector{Type: "workspace", ID: "admitted"})
	page, err := f.service.List(ctx, req)
	var invalid *model.Error
	if page.Cursor != "" || !errors.As(err, &invalid) || invalid.Data.Code != "invalid_params" {
		t.Fatalf("conflicting event scope produced %+v, %v", page, err)
	}
}

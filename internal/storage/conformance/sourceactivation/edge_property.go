package sourceactivation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/checkpointmeta"
	"github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type propertyFixtureStore struct {
	driver.Store
	stage func(driver.EdgePropertyIndexWriter) error
}

func (s propertyFixtureStore) Write(ctx context.Context, l driver.ActiveLease) (driver.WriteTx, error) {
	tx, err := s.Store.Write(ctx, l)
	if err != nil {
		return nil, err
	}
	return propertyFixtureTx{tx, s.stage}, nil
}

type propertyFixtureTx struct {
	driver.WriteTx
	stage func(driver.EdgePropertyIndexWriter) error
}

func (tx propertyFixtureTx) PutGraphRecord(ctx context.Context, r driver.Record, parent *model.Ref, links []driver.SourceLink) error {
	var fields struct{ Status string }
	if err := json.Unmarshal(r.Body, &fields); err != nil {
		return err
	}
	if fields.Status == "" {
		fields.Status = "open"
	}
	return tx.WriteTx.(driver.ProjectGraphSourceWriter).PutProjectGraphRecord(ctx, r, parent, links, "demo", driver.EdgePropertyEndpoint{Type: "ticket", Status: fields.Status})
}
func (tx propertyFixtureTx) Commit(ctx context.Context, h driver.ChangesetHeader) (model.Changeset, error) {
	if tx.stage != nil {
		if err := tx.stage(tx.WriteTx.(driver.EdgePropertyIndexWriter)); err != nil {
			return model.Changeset{}, err
		}
	}
	return tx.WriteTx.Commit(ctx, h)
}

// EdgeProperties exercises the same native storage port used by the protected
// ontology writer. The returned check opens new readers on a reopened store.
func EdgeProperties(t *testing.T, store driver.Store, lease driver.ActiveLease) func(driver.Store) {
	t.Helper()
	return edgeProperties(t, store, lease, false)
}

func SQLEdgeProperties(t *testing.T, store driver.Store, lease driver.ActiveLease) func(driver.Store) {
	t.Helper()
	return edgeProperties(t, store, lease, true)
}

type propertyEpochReads struct{ atomic.Int64 }

func (p *propertyEpochReads) ObserveReadWork(kind driver.ReadWorkKind, n int64) {
	if kind == driver.ReadEdgePropertyEpochs {
		p.Add(n)
	}
}

func edgeProperties(t *testing.T, store driver.Store, lease driver.ActiveLease, measureEpochs bool) func(driver.Store) {
	t.Helper()
	ctx := context.Background()
	reads := &propertyEpochReads{}
	if measureEpochs {
		ctx = driver.WithReadWorkObserver(ctx, reads)
	}
	ref := func(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }
	source, target, other := ref("item"), ref("team"), ref("operations")
	edge := ref("migration/projects-as-nodes/v1/edge/abcdef")
	body := []byte(`{"member":"team"}`)
	member := driver.SourceLink{Kind: "associated", To: target, Properties: model.LinkProperties{"role": json.RawMessage(`"lead"`)}}
	scopeMember := member.Clone()
	scopeMember.Relation = "household"
	scopeMember.Active = true
	providerMember := scopeMember.Clone()
	providerMember.To = other
	ns := "plugin/fixture/default/durable"
	if _, err := store.(driver.CheckpointStore).SaveCheckpoint(ctx, lease, ns, 0, []byte(`{"version":1}`)); err != nil {
		t.Fatal(err)
	}
	seed := func(stage func(driver.EdgePropertyIndexWriter) error, changes ...conformance.FixtureChange) (model.Revision, error) {
		entry, err := conformance.Seed(ctx, propertyFixtureStore{store, stage}, lease, driver.ChangesetHeader{}, changes)
		return entry.Revision, err
	}
	before, err := seed(nil, conformance.FixtureChange{Kind: "bead", Ref: source, Op: model.OpCreate, Body: body, Graph: &conformance.FixtureGraphSource{Links: []driver.SourceLink{member}}}, conformance.FixtureChange{Kind: "edge", Ref: edge, Op: model.OpCreate, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	ontologyWrite := conformance.FixtureChange{Kind: "ontology", Ref: ref("ontology/global"), Op: model.OpCreate, Body: []byte(`{"version":1}`)}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bind := func(m driver.Meta) driver.CoreSnapshotExpectation {
		return driver.CoreSnapshotExpectation{StoreID: m.StoreID, Incarnation: m.Incarnation, Head: m.Head}
	}
	index := ontology.EdgePropertyIndex{Name: "by_role", Property: "role", Key: []string{"target_ref"}, Include: []string{"source_ref"}}
	scopeIndex := ontology.EdgePropertyIndex{Name: "members", Key: []string{"source_ref"}, Predicate: map[string]any{"active": true, "properties.role": "lead"}}
	build := driver.EdgePropertyBuild{PublicationDigest: strings.Repeat("c", 64), Base: bind(meta), OntologyDigest: strings.Repeat("a", 64), Catalog: driver.EdgePropertyCatalog{
		Base:      map[string][]ontology.EdgePropertyIndex{"associated": {index}},
		Relations: map[string]map[string][]ontology.EdgePropertyIndex{"household": {"associated": {scopeIndex}}},
		Overlays:  map[string]map[string][]ontology.EdgePropertyIndex{"disabled": {}},
	}, ProviderGenerations: map[string]uint64{ns: 1}, Sources: []driver.EdgePropertySource{
		{Anchor: source, Source: source, Endpoint: &driver.EdgePropertyEndpoint{Type: "ticket", Status: "open"}, BodyDigest: driver.EdgePropertyBodyDigest(body), Project: "demo", Links: []driver.SourceLink{member}},
		{Anchor: edge, Source: ref("native"), BodyDigest: driver.EdgePropertyBodyDigest(body), Project: "demo", Links: []driver.SourceLink{scopeMember}},
		{Anchor: ref("projection"), Source: ref("workflow:item/fixture"), Namespace: ns, Project: "demo", Links: []driver.SourceLink{providerMember}},
	}}
	stage := func(b driver.EdgePropertyBuild) func(driver.EdgePropertyIndexWriter) error {
		return func(w driver.EdgePropertyIndexWriter) error { return w.StageEdgePropertyIndex(ctx, b) }
	}
	owners := checkpointmeta.CoreOwners()
	build.Metadata = &owners
	partial := build
	partial.Sources = partial.Sources[1:]
	if _, err := seed(stage(partial), ontologyWrite); err == nil {
		t.Fatal("incomplete build published")
	}
	if got, err := store.Meta(ctx); err != nil || got.Head != before {
		t.Fatalf("partial build changed head: %v %v", got, err)
	}
	activated, err := seed(stage(build), ontologyWrite)
	if err != nil {
		t.Fatal(err)
	}
	read := func(s driver.Store, at model.Revision) driver.Reader {
		r, err := s.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &at})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	query := driver.EdgePropertyQuery{OntologyDigest: build.OntologyDigest, Kind: "associated", Index: "by_role", Properties: member.Properties, Limit: 10}
	relationQuery := driver.EdgePropertyQuery{OntologyDigest: build.OntologyDigest, Kind: "associated", Relation: "household", Index: "members", Limit: 10}
	check := func(r driver.Reader, q driver.EdgePropertyQuery, want string, wantMore bool) {
		t.Helper()
		got, more, err := r.(driver.EdgePropertyIndexReader).LookupEdgeProperty(ctx, q)
		var seen []string
		for _, row := range got {
			seen = append(seen, row.Source.ID+"/"+row.Target.ID)
		}
		if err != nil || strings.Join(seen, ",") != want || more != wantMore {
			t.Fatalf("lookup %+v: got %v more=%v err=%v; want %s more=%v", q, seen, more, err, want, wantMore)
		}
	}
	refuse := func(r driver.Reader, q driver.EdgePropertyQuery) {
		t.Helper()
		if rows, more, err := r.(driver.EdgePropertyIndexReader).LookupEdgeProperty(ctx, q); err == nil || more || len(rows) > 0 {
			t.Fatalf("uncertified lookup %v %t %v", rows, more, err)
		}
	}
	originalOntology, originalPublication := build.OntologyDigest, build.PublicationDigest
	checkInstall := func(r driver.Reader) {
		t.Helper()
		proof, err := r.(driver.EdgePropertyInstallReader).EdgePropertyInstallation(ctx, originalOntology, activated)
		if err != nil || proof.Generation != activated || proof.Revision != *r.Snapshot().At || proof.PublicationDigest != originalPublication {
			t.Fatalf("immutable epoch proof: %+v, %v", proof, err)
		}
	}
	pre := read(store, before)
	refuse(pre, query)
	pre.Close()
	pinned := read(store, activated)
	defer pinned.Close()
	reads.Store(0)
	check(pinned, query, "item/team,native/team,workflow:item/fixture/operations", false)
	check(pinned, relationQuery, "native/team,workflow:item/fixture/operations", false)
	if measureEpochs {
		index := pinned.(driver.EdgePropertyIndexReader)
		cert, err := index.EdgePropertyCoverage(ctx, query.OntologyDigest)
		if err != nil {
			t.Fatal(err)
		}
		cert.ProviderGenerations[ns] = 99
		cert.ObservedInventory[ns] = 99
		cert.Metadata.Observed[ns] = 99
		next, err := pinned.(driver.EdgePropertyDefinitionReader).EdgePropertyDefinitions(ctx, query.OntologyDigest)
		if err != nil || next.ProviderGenerations[ns] != 1 || next.ObservedInventory[ns] != 1 || next.Metadata.Observed[ns] != 0 || reads.Load() != 1 {
			t.Fatalf("pinned epoch was reloaded or changed: reads=%d cert=%+v err=%v", reads.Load(), next, err)
		}
	}
	one := query
	one.Limit = 1
	check(pinned, one, "item/team", true)
	continued := query
	continued.SourceAfter = &source
	check(pinned, continued, "native/team,workflow:item/fixture/operations", false)
	continued.Target = &target
	check(pinned, continued, "native/team", false)
	continued.Source = &source
	check(pinned, continued, "", false)
	disabled := query
	disabled.Project = "disabled"
	refuse(pinned, disabled)
	wrong := query
	wrong.OntologyDigest = strings.Repeat("f", 64)
	reads.Store(0)
	refuse(pinned, wrong)
	if measureEpochs {
		refuse(pinned, wrong)
		if reads.Load() != 2 {
			t.Fatalf("failed epoch lookups were cached: %d reads", reads.Load())
		}
	}
	if _, err := seed(stage(build), conformance.FixtureChange{Ref: ref("stale"), Kind: "ontology", Op: model.OpCreate, Body: body}); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("stale build: %v", err)
	}
	shifted := member.Clone()
	shifted.To = other
	moved, err := seed(nil, conformance.FixtureChange{Kind: "bead", Ref: source, Op: model.OpPatch, Body: []byte(`{"member":"operations"}`), Graph: &conformance.FixtureGraphSource{Links: []driver.SourceLink{shifted}}}, conformance.FixtureChange{Kind: "edge", Ref: edge, Op: model.OpDelete})
	if err != nil {
		t.Fatal(err)
	}
	check(pinned, query, "item/team,native/team,workflow:item/fixture/operations", false)
	latest := read(store, moved)
	bySource := query
	bySource.Source = &source
	check(latest, bySource, "item/operations", false)
	byTarget := query
	byTarget.Target = &other
	check(latest, byTarget, "item/operations,workflow:item/fixture/operations", false)
	check(latest, relationQuery, "workflow:item/fixture/operations", false)
	latest.Close()
	changedBody := []byte(`{"member":"operations","status":"archived"}`)
	staleAt, err := seed(nil, conformance.FixtureChange{Kind: "bead", Ref: source, Op: model.OpPatch, Body: changedBody, Graph: &conformance.FixtureGraphSource{Links: []driver.SourceLink{shifted}}})
	if err != nil {
		t.Fatal(err)
	}
	stale := read(store, staleAt)
	checkInstall(stale)
	refuse(stale, relationQuery)
	if _, err := stale.(driver.EdgePropertyIndexReader).EdgePropertyCoverage(ctx, build.OntologyDigest); err == nil {
		t.Fatal("changed endpoint kept relation certificate")
	}
	definition, err := stale.(driver.EdgePropertyDefinitionReader).EdgePropertyDefinitions(ctx, build.OntologyDigest)
	if err != nil || definition.Generation != activated || definition.Revision != staleAt || definition.PublicationDigest != originalPublication || definition.ObservedInventory[ns] != 1 {
		t.Fatalf("installed declaration and provider fence after endpoint change: %+v, %v", definition, err)
	}
	check(stale, bySource, "item/operations", false)
	stale.Close()
	historical := read(store, moved)
	check(historical, relationQuery, "workflow:item/fixture/operations", false)
	historical.Close()
	// Registered owners may introduce a new relation-free namespace at the
	// same graph revision. Its actual codec must validate every changed value.
	cursorKey := "events:property-audit"
	cursor, err := json.Marshal(events.State{
		Position: events.Position{Incarnation: meta.Incarnation, Revision: moved, Index: model.Natural64(0)},
		Class:    events.Projection,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.(driver.CheckpointStore).SaveCheckpoint(ctx, lease, cursorKey, 0, cursor); err != nil {
		t.Fatal(err)
	}
	validCursor := read(store, moved)
	check(validCursor, query, "item/operations,workflow:item/fixture/operations", false)
	validCursor.Close()
	if _, err := store.(driver.CheckpointStore).SaveCheckpoint(ctx, lease, cursorKey, 1, []byte(`{"unowned":true}`)); err != nil {
		t.Fatal(err)
	}
	invalidCursor := read(store, moved)
	refuse(invalidCursor, query)
	invalidCursor.Close()
	if _, err := store.(driver.CheckpointStore).SaveCheckpoint(ctx, lease, cursorKey, 2, cursor); err != nil {
		t.Fatal(err)
	}
	owners.Observed[cursorKey] = 3
	// A new provider namespace invalidates every newly opened query, even at
	// a historical revision. The old reader retains its pinned source planes.
	phantom := "plugin/other/default/durable"
	if _, err := store.(driver.CheckpointStore).SaveCheckpoint(ctx, lease, phantom, 0, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	drift := read(store, moved)
	checkInstall(drift)
	refuse(drift, query)
	drift.Close()
	check(pinned, query, "item/team,native/team,workflow:item/fixture/operations", false)
	current, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	build.Base = bind(current)
	build.ProviderGenerations[phantom] = 1
	build.Sources = []driver.EdgePropertySource{{Anchor: source, Source: source, BodyDigest: driver.EdgePropertyBodyDigest(changedBody), Project: "demo", Links: []driver.SourceLink{shifted}}, build.Sources[2]}
	build.Catalog = driver.EdgePropertyCatalog{}
	build.OntologyDigest = strings.Repeat("b", 64)
	build.PublicationDigest = strings.Repeat("d", 64)
	retired, err := seed(stage(build), conformance.FixtureChange{Ref: ontologyWrite.Ref, Kind: "ontology", Op: model.OpPatch, Body: []byte(`{"version":2}`)})
	if err != nil {
		t.Fatal(err)
	}
	retiredDigest := build.OntologyDigest
	retiredDefinitions, err := build.Catalog.Digest()
	if err != nil {
		t.Fatal(err)
	}
	current, err = store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	build.Base = bind(current)
	build.Catalog = driver.EdgePropertyCatalog{Base: map[string][]ontology.EdgePropertyIndex{"associated": {index}}}
	build.OntologyDigest = strings.Repeat("c", 64)
	build.PublicationDigest = strings.Repeat("e", 64)
	reactivated, err := seed(stage(build), conformance.FixtureChange{Ref: ontologyWrite.Ref, Kind: "ontology", Op: model.OpPatch, Body: []byte(`{"version":3}`)})
	if err != nil {
		t.Fatal(err)
	}
	// Independent writers race to publish typed facts under Head. The final
	// index includes both publications and keeps the previous revision pinned.
	results := make(chan error, 2)
	for _, id := range []string{"worker-a", "worker-b"} {
		go func(id string) {
			_, err := seed(nil, conformance.FixtureChange{Kind: "bead", Ref: ref(id), Op: model.OpCreate, Body: body, Graph: &conformance.FixtureGraphSource{Links: []driver.SourceLink{member}}})
			results <- err
		}(id)
	}
	if err := errors.Join(<-results, <-results); err != nil {
		t.Fatal(err)
	}
	concurrent, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(s driver.Store) {
		r := read(s, retired)
		defer r.Close()
		checkInstall(r)
		c, err := r.(driver.EdgePropertyIndexReader).EdgePropertyCoverage(ctx, retiredDigest)
		if err != nil || c.Generation != retired || c.Revision != retired || c.DefinitionsDigest != retiredDefinitions || c.ProviderGenerations[phantom] != 1 {
			t.Fatalf("retired generation coverage: %+v %v", c, err)
		}
		q := query
		q.OntologyDigest = retiredDigest
		refuse(r, q)
		active := read(s, reactivated)
		defer active.Close()
		q.OntologyDigest = build.OntologyDigest
		reads.Store(0)
		check(active, q, "item/operations,workflow:item/fixture/operations", false)
		if measureEpochs {
			index := active.(driver.EdgePropertyIndexReader)
			cert, err := index.EdgePropertyCoverage(ctx, q.OntologyDigest)
			if err != nil || cert.Generation != reactivated || reads.Load() != 1 {
				t.Fatalf("fresh reader did not validate the new epoch: reads=%d cert=%+v err=%v", reads.Load(), cert, err)
			}
			if err := active.Close(); err != nil {
				t.Fatal(err)
			}
			if _, _, err := index.LookupEdgeProperty(ctx, q); !errors.Is(err, driver.ErrTxClosed) {
				t.Fatalf("closed reader returned cached epoch: %v", err)
			}
		}
		both := read(s, concurrent.Head)
		defer both.Close()
		check(both, q, "item/operations,worker-a/team,worker-b/team,workflow:item/fixture/operations", false)
	}
	verify(store)
	t.Run("unmarked_mirror_with_epoch", func(t *testing.T) {
		mirror := ref(driver.SourcePlaneMirrorIDV1("edge", "demo", "dependencies", "before-cutover"))
		for _, op := range []model.OpKind{model.OpCreate, model.OpPatch, model.OpDelete} {
			if _, err := seed(nil, conformance.FixtureChange{Ref: mirror, Kind: "edge", Op: op, Body: body}); err != nil {
				t.Fatalf("unmarked mirror %s: %v", op, err)
			}
		}
	})
	return verify
}

// ImportedSourceEdges exercises ordinary driver commits independently of the
// migration planner and its coverage checks.
func ImportedSourceEdges(t *testing.T, store driver.Store, lease driver.ActiveLease) {
	t.Helper()
	ctx := t.Context()
	ref := func(id string) model.Ref { return model.RefByID(id, "0") }
	mirror := ref(driver.SourcePlaneMirrorIDV1("edge", "fixture", "dependencies", "existing"))
	newMirror := ref(driver.SourcePlaneMirrorIDV1("edge", "fixture", "dependencies", "new"))
	standalone := ref("ordinary-scope-edge")
	marker := conformance.FixtureChange{Ref: ref(model.ScopeMigrationMarkerID), Kind: "migration", Op: model.OpCreate, Body: []byte("{}")}
	body := []byte(`{"from":"one","to":"two","type":"blocks"}`)
	revised := []byte(`{"from":"one","to":"three","type":"blocks"}`)
	seed := func(stage func(driver.EdgePropertyIndexWriter) error, changes ...conformance.FixtureChange) (model.Revision, error) {
		entry, err := conformance.Seed(ctx, propertyFixtureStore{store, stage}, lease, driver.ChangesetHeader{}, changes)
		return entry.Revision, err
	}
	_, err := seed(nil,
		conformance.FixtureChange{Ref: mirror, Kind: "edge", Op: model.OpCreate, Body: revised},
		conformance.FixtureChange{Ref: standalone, Kind: "edge", Op: model.OpCreate, Body: []byte("{}")},
	)
	if err != nil {
		t.Fatal(err)
	}
	original, err := seed(nil, conformance.FixtureChange{Ref: mirror, Kind: "edge", Op: model.OpPatch, Body: body})
	if err != nil {
		t.Fatalf("unmarked mirror revision: %v", err)
	}
	meta := func(t *testing.T) driver.Meta {
		t.Helper()
		m, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	checkRecords := func(t *testing.T, wantHead model.Revision, marked bool) {
		t.Helper()
		m := meta(t)
		if m.Head != wantHead {
			t.Fatalf("head = %s, want %s", m.Head, wantHead)
		}
		r, err := store.Read(ctx, driver.View{Incarnation: m.Incarnation, At: &wantHead})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		rows, err := r.Get(ctx, []model.Ref{mirror, newMirror, marker.Ref})
		if err != nil {
			t.Fatal(err)
		}
		present := map[string]driver.Record{}
		for _, row := range rows {
			present[row.Ref.ID] = row
		}
		got := present[mirror.ID]
		if got.Kind != "edge" || got.Revision != original || !bytes.Equal(got.Body, body) ||
			present[newMirror.ID].Kind != "" || (present[marker.Ref.ID].Kind == "migration") != marked {
			t.Fatalf("mirror or marker state changed: %+v", present)
		}
	}
	stageBuild := func(t *testing.T) func(driver.EdgePropertyIndexWriter) error {
		t.Helper()
		m := meta(t)
		return func(w driver.EdgePropertyIndexWriter) error {
			return w.StageEdgePropertyIndex(ctx, driver.EdgePropertyBuild{
				Base:           driver.CoreSnapshotExpectation{StoreID: m.StoreID, Incarnation: m.Incarnation, Head: m.Head},
				OntologyDigest: strings.Repeat("a", 64),
				Sources: []driver.EdgePropertySource{
					{Anchor: standalone, Source: standalone, BodyDigest: driver.EdgePropertyBodyDigest([]byte("{}"))},
				},
			})
		}
	}
	checkRefusals := func(t *testing.T, marked bool, stage func(driver.EdgePropertyIndexWriter) error, extra ...conformance.FixtureChange) {
		t.Helper()
		head := meta(t).Head
		for _, tc := range []struct {
			name   string
			change conformance.FixtureChange
		}{
			{"create", conformance.FixtureChange{Ref: newMirror, Kind: "edge", Op: model.OpCreate, Body: body}},
			{"revise", conformance.FixtureChange{Ref: mirror, Kind: "edge", Op: model.OpPatch, Body: revised}},
			{"delete", conformance.FixtureChange{Ref: mirror, Kind: "edge", Op: model.OpDelete}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := seed(stage, append([]conformance.FixtureChange{tc.change}, extra...)...); !errors.Is(err, driver.ErrUnsupported) ||
					!strings.Contains(err.Error(), "cannot change imported source edge") {
					t.Fatalf("commit bypassed the mirror fence: %v", err)
				}
				checkRecords(t, head, marked)
			})
		}
	}
	t.Run("install_marker", func(t *testing.T) {
		checkRefusals(t, false, nil, marker)
		t.Run("with_build", func(t *testing.T) { checkRefusals(t, false, stageBuild(t), marker) })
	})
	if _, err := seed(nil, marker); err != nil {
		t.Fatalf("install marker with retained mirror: %v", err)
	}
	t.Run("without_epoch", func(t *testing.T) { checkRefusals(t, true, nil) })
	t.Run("stage_then_delete", func(t *testing.T) {
		m := meta(t)
		tx, err := store.Write(ctx, lease)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Close()
		record := driver.LockKey{Kind: driver.LockRecord, Ref: &newMirror}
		if _, err := tx.Lock(ctx, []driver.LockRequest{{Key: record, Mode: driver.LockUpdate}}); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Head(ctx); err != nil {
			t.Fatal(err)
		}
		if err := tx.Put(ctx, driver.Record{Ref: newMirror, Kind: "edge", Body: body}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Delete(ctx, newMirror); err != nil {
			t.Fatal(err)
		}
		_, err = tx.Commit(ctx, driver.ChangesetHeader{
			Incarnation: m.Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "system", ID: "storage-fixture"},
			LockKeys: []driver.LockKey{record}, Changes: []model.ChangeRecord{{Ref: newMirror, Op: model.OpDelete}},
		})
		if !errors.Is(err, driver.ErrUnsupported) || !strings.Contains(err.Error(), "cannot change imported source edge") {
			t.Fatalf("staged mirror tombstone bypassed the commit fence: %v", err)
		}
		if err := tx.Close(); err != nil {
			t.Fatal(err)
		}
		checkRecords(t, m.Head, true)
	})
	publication := conformance.FixtureChange{Ref: ref("property-publication"), Kind: "ontology", Op: model.OpCreate, Body: []byte("{}")}
	built, err := seed(stageBuild(t), publication)
	if err != nil {
		t.Fatalf("build property index with retained mirror: %v", err)
	}
	checkRecords(t, built, true)
	t.Run("with_epoch", func(t *testing.T) { checkRefusals(t, true, nil) })
	publication.Op = model.OpPatch
	t.Run("rebuild", func(t *testing.T) { checkRefusals(t, true, stageBuild(t), publication) })
	rebuilt, err := seed(stageBuild(t), publication)
	if err != nil {
		t.Fatalf("rebuild property index with retained mirror: %v", err)
	}
	checkRecords(t, rebuilt, true)
	t.Run("deleted_marker", func(t *testing.T) {
		remove := marker
		remove.Op, remove.Body = model.OpDelete, nil
		t.Run("same_commit", func(t *testing.T) { checkRefusals(t, true, nil, remove) })
		checkBuildRefusal := func(visible bool, change conformance.FixtureChange) {
			t.Helper()
			head := meta(t).Head
			if _, err := seed(stageBuild(t), change); !errors.Is(err, driver.ErrUnsupported) ||
				!strings.Contains(err.Error(), "cutover marker was deleted") {
				t.Fatalf("property build with a deleted marker: %v", err)
			}
			checkRecords(t, head, visible)
		}
		checkBuildRefusal(true, remove)

		deletedAt, err := seed(nil, remove)
		if err != nil {
			t.Fatalf("delete marker alone: %v", err)
		}
		checkRecords(t, deletedAt, false)
		t.Run("later_commit", func(t *testing.T) { checkRefusals(t, false, nil) })
		checkBuildRefusal(false, publication)
	})
}

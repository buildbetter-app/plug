package owner

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// These tests run the start guard and the covered-source classifier on real
// SQLite stores. Ontology source records are seeded as fixtures with a system
// fixture principal; no edge-property epoch is installed, so every covered
// source here has coverage installed or required without an epoch. The
// installed-epoch path through production ontology Plan and Apply is covered
// by internal/integration/v1fence (TestCoveredStoreStartRefusal) on both
// engines.

const coverageInstallation = "inst-owner-coverage"

var (
	coverageStock  = model.RefByID("ontology/owner-coverage", model.Natural64(0))
	coverageSeeder = model.PrincipalRef{Kind: "system", ID: "owner-coverage-ontology-fixture"}
)

// coverageSource is one ontology source record to seed.
type coverageSource struct {
	id   string
	body []byte
}

func sourceBody(t *testing.T, source service.OntologySource) []byte {
	t.Helper()
	body, err := service.MarshalOntologySource(source)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// scopeTypeDocument is the stock document plus one scope type: its compiled
// snapshot requires storage coverage.
func scopeTypeDocument() ontology.Document {
	doc := ontology.DefaultDocument()
	doc.ScopeTypes = map[string]ontology.ScopeType{"team": {NodeType: "issue", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	return doc
}

func revisionPtr(value uint64) *model.Revision {
	revision := model.Natural64(value)
	return &revision
}

// countingRegistry counts every external registry call.
type countingRegistry struct {
	*memoryRegistry
	calls atomic.Int64
}

func (r *countingRegistry) ReadCurrent(ctx context.Context, installation string) (authorityfloor.State, error) {
	r.calls.Add(1)
	return r.memoryRegistry.ReadCurrent(ctx, installation)
}

func (r *countingRegistry) OpenTerm(ctx context.Context, request authorityfloor.OpenRequest) (authorityfloor.TermReceipt, error) {
	r.calls.Add(1)
	return r.memoryRegistry.OpenTerm(ctx, request)
}

func (r *countingRegistry) AppendStop(ctx context.Context, request authorityfloor.AppendRequest) (authorityfloor.AppendReceipt, error) {
	r.calls.Add(1)
	return r.memoryRegistry.AppendStop(ctx, request)
}

func (r *countingRegistry) CloseTerm(ctx context.Context, request authorityfloor.CloseRequest) (authorityfloor.TermReceipt, error) {
	r.calls.Add(1)
	return r.memoryRegistry.CloseTerm(ctx, request)
}

// plainReaderStore keeps every store capability of the SQLite store but
// returns readers without the optional edge-property interfaces.
type plainReaderStore struct{ *sqlite.Store }

type plainReader struct{ driver.Reader }

func (s *plainReaderStore) Read(ctx context.Context, view driver.View) (driver.Reader, error) {
	reader, err := s.Store.Read(ctx, view)
	if err != nil {
		return nil, err
	}
	return plainReader{reader}, nil
}

type coverageFixture struct {
	t        *testing.T
	ctx      context.Context
	raw      *sqlite.Store
	lease    driver.ActiveLease
	registry *countingRegistry
	recorder *publication.Recorder
	owner    *Owner
}

// newCoverageStore opens a SQLite store and seeds the stock ontology source
// followed by sources, each in its own changeset.
func newCoverageStore(t *testing.T, sources ...coverageSource) (*sqlite.Store, driver.ActiveLease) {
	t.Helper()
	ctx := context.Background()
	store, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "owner-coverage.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "owner-coverage", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(context.Background()) })
	all := append([]coverageSource{{id: coverageStock.ID, body: sourceBody(t, service.OntologySource{Base: ontology.DefaultDocument()})}}, sources...)
	for _, source := range all {
		if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{Principal: coverageSeeder},
			[]conformance.FixtureChange{{Ref: model.RefByID(source.id, model.Natural64(0)), Kind: "ontology", Op: model.OpCreate, Body: source.body}}); err != nil {
			t.Fatalf("seed %s: %v", source.id, err)
		}
	}
	return store.(*sqlite.Store), lease
}

// newCoverageFixture composes a bare owner with owner.New on the stock fixed
// composition over the seeded store (optionally wrapped) and an in-memory
// signing registry. It does not start the owner.
func newCoverageFixture(t *testing.T, wrap func(*sqlite.Store) driver.Store, sources ...coverageSource) *coverageFixture {
	t.Helper()
	f := &coverageFixture{t: t, ctx: context.Background(), recorder: &publication.Recorder{}}
	f.raw, f.lease = newCoverageStore(t, sources...)
	var store driver.Store = f.raw
	if wrap != nil {
		store = wrap(f.raw)
	}
	meta := f.meta()
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: model.RefByID("authority", model.Natural64(0))}
	facts, err := authzrpc.NewMutableFacts(authzfixed.Facts{Namespace: ns})
	if err != nil {
		t.Fatal(err)
	}
	registry, verifier := newMemoryRegistry(t)
	f.registry = &countingRegistry{memoryRegistry: registry}
	f.owner, err = New(f.ctx, Config{
		Host: authzrpc.Config{
			Store: store, Lease: f.lease, Facts: facts, Namespace: ns,
			Provider: authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }}),
			Audit:    service.NewTrackedOntologyAudit(service.StaticOntologySource(coverageStock)),
		},
		Registry: f.registry, Verifier: verifier,
		Binding: Binding{Installation: coverageInstallation, Owner: "owner-coverage-a"},
		Tracer:  f.recorder,
	})
	if err != nil {
		t.Fatalf("owner.New: %v", err)
	}
	t.Cleanup(func() {
		if _, open := f.owner.Term(); open {
			_, _ = f.owner.Close(context.Background())
		}
		if w := f.owner.watchTransport(); w != nil {
			_ = w.Close()
		}
	})
	return f
}

func (f *coverageFixture) meta() driver.Meta {
	f.t.Helper()
	meta, err := f.raw.Meta(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return meta
}

// classify runs the exported classifier on a pinned reader of the raw store.
func (f *coverageFixture) classify() ([]CoveredSource, error) {
	f.t.Helper()
	return classifyStore(f.t, f.raw, coveredPageLimit)
}

func classifyStore(t *testing.T, store driver.Store, limit int) ([]CoveredSource, error) {
	t.Helper()
	ctx := context.Background()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if limit == coveredPageLimit {
		return CoveredOntologySources(ctx, reader)
	}
	return coveredOntologySources(ctx, reader, limit)
}

// journalGeneration reads the owner journal checkpoint generation (0: absent).
func (f *coverageFixture) journalGeneration() uint64 {
	f.t.Helper()
	checkpoint, err := f.raw.LoadCheckpoint(f.ctx, recordKind+"/"+coverageInstallation)
	if err != nil {
		f.t.Fatal(err)
	}
	return checkpoint.Generation
}

// ownership returns the checkpoint ownership events traced since mark.
func (f *coverageFixture) ownership(mark int) []publication.Event {
	var out []publication.Event
	for _, event := range f.recorder.Events()[mark:] {
		if event.Source == SourceOwner && event.Kind == EventCheckpointOwnership {
			out = append(out, event)
		}
	}
	return out
}

// requireNothingPublished asserts the refused or failed start left no durable
// or external trace: no journal key, no registry call, the same head, no term
// open event and a fence that does not serve.
func (f *coverageFixture) requireNothingPublished(head model.Revision, mark int) {
	f.t.Helper()
	if generation := f.journalGeneration(); generation != 0 {
		f.t.Fatalf("the journal key was published at generation %d", generation)
	}
	if calls := f.registry.calls.Load(); calls != 0 {
		f.t.Fatalf("the registry was called %d times", calls)
	}
	if got := f.meta().Head; got != head {
		f.t.Fatalf("head moved %s -> %s", head, got)
	}
	for _, event := range f.recorder.Events()[mark:] {
		if event.Kind == EventTermOpen || event.Kind == publication.EventTermOpened {
			f.t.Fatalf("a term was opened: %+v", event)
		}
	}
	if _, open := f.owner.Term(); open || f.owner.Fence().Serving() {
		f.t.Fatal("the owner serves after a refused start")
	}
}

func TestCoveredOntologySourcesClassification(t *testing.T) {
	stock, _ := newCoverageStore(t)
	if covered, err := classifyStore(t, stock, coveredPageLimit); err != nil || len(covered) != 0 {
		t.Fatalf("stock source: covered %+v, err %v", covered, err)
	}

	required := service.OntologySource{Base: scopeTypeDocument()}
	installed := service.OntologySource{Base: ontology.DefaultDocument(), CoverageRevision: revisionPtr(1)}
	store, _ := newCoverageStore(t,
		coverageSource{id: "ontology/owner-coverage-required", body: sourceBody(t, required)},
		coverageSource{id: "ontology/owner-coverage-installed", body: sourceBody(t, installed)})
	covered, err := classifyStore(t, store, coveredPageLimit)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]CoveredSource{}
	for _, source := range covered {
		byID[source.ID] = source
	}
	if len(covered) != 2 || len(byID) != 2 {
		t.Fatalf("covered = %+v, want the required and the installed source", covered)
	}
	ctx := context.Background()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	for id, want := range map[string]struct {
		source   service.OntologySource
		coverage string
	}{"ontology/owner-coverage-required": {required, CoverageRequired}, "ontology/owner-coverage-installed": {installed, CoverageInstalled}} {
		rows, err := reader.Get(ctx, []model.Ref{{ID: id}})
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: %d rows, %v", id, len(rows), err)
		}
		snapshot, problems := want.source.Candidate(rows[0].Revision)
		if len(problems) != 0 {
			t.Fatalf("%s: %+v", id, problems)
		}
		got := byID[id]
		if got.Revision != rows[0].Revision || got.Digest != snapshot.Digest() || got.Coverage != want.coverage {
			t.Fatalf("%s classified as %+v, want revision %s, digest %s, coverage %s", id, got, rows[0].Revision, snapshot.Digest(), want.coverage)
		}
		if (want.coverage == CoverageInstalled) != (got.CoverageRevision != nil) || got.CoverageRevision != nil && *got.CoverageRevision != model.Natural64(1) {
			t.Fatalf("%s coverage revision = %v", id, got.CoverageRevision)
		}
		if !strings.Contains(got.String(), id) || !strings.Contains(got.String(), "coverage "+want.coverage) {
			t.Fatalf("%s description %q", id, got.String())
		}
	}
	// One source per page: the scan follows every cursor to the same result.
	paged, err := classifyStore(t, store, 1)
	if err != nil || !reflect.DeepEqual(paged, covered) {
		t.Fatalf("paged classification = %+v, %v; want %+v", paged, err, covered)
	}
}

func TestCoveredOntologySourcesFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name, id, want string
		body           func(*testing.T) []byte
	}{
		{"records coverage but does not compile", "ontology/owner-coverage-ahead", "does not compile", func(t *testing.T) []byte {
			return sourceBody(t, service.OntologySource{Base: ontology.DefaultDocument(), CoverageRevision: revisionPtr(99)})
		}},
		{"does not decode", "ontology/owner-coverage-undecodable", "does not decode", func(*testing.T) []byte {
			return []byte(`{"base":{},"unknownMember":true}`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, _ := newCoverageStore(t, coverageSource{id: tc.id, body: tc.body(t)})
			covered, err := classifyStore(t, store, coveredPageLimit)
			if !errors.Is(err, ErrUnclassifiedCoverage) || covered != nil {
				t.Fatalf("classification = %+v, %v; want ErrUnclassifiedCoverage", covered, err)
			}
			if !strings.Contains(err.Error(), tc.id) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %s (%s)", err, tc.id, tc.want)
			}
		})
	}
	if _, err := CoveredOntologySources(context.Background(), nil); !errors.Is(err, ErrUnclassifiedCoverage) {
		t.Fatalf("nil reader: %v", err)
	}
}

// TestStartRefusesCoveredStoreBeforePublishing: a store whose ontology source
// records or requires coverage, with no scope identity seal and no installed
// epoch, is refused before the journal key, the registry or the fence move.
func TestStartRefusesCoveredStoreBeforePublishing(t *testing.T) {
	for _, tc := range []struct {
		coverage string
		source   service.OntologySource
	}{
		{CoverageRequired, service.OntologySource{Base: scopeTypeDocument()}},
		{CoverageInstalled, service.OntologySource{Base: ontology.DefaultDocument(), CoverageRevision: revisionPtr(1)}},
	} {
		t.Run(tc.coverage, func(t *testing.T) {
			id := "ontology/owner-coverage-" + tc.coverage
			f := newCoverageFixture(t, nil, coverageSource{id: id, body: sourceBody(t, tc.source)})
			covered, err := f.classify()
			if err != nil || len(covered) != 1 || covered[0].ID != id || covered[0].Coverage != tc.coverage {
				t.Fatalf("classification = %+v, %v", covered, err)
			}
			head := f.meta().Head
			for attempt := 1; attempt <= 2; attempt++ {
				mark := len(f.recorder.Events())
				_, err := f.owner.Start(f.ctx)
				if !errors.Is(err, ErrUnownedCheckpoint) {
					t.Fatalf("start %d: %v; want ErrUnownedCheckpoint", attempt, err)
				}
				events := f.ownership(mark)
				if len(events) != 1 || events[0].Method != OwnershipRefused || events[0].Digest != covered[0].Digest || events[0].Error != err.Error() {
					t.Fatalf("start %d ownership trace = %+v", attempt, events)
				}
				for _, detail := range []string{id, "coverage " + tc.coverage, "no installed edge-property epoch"} {
					if !strings.Contains(events[0].Error, detail) {
						t.Fatalf("refusal %q does not name %q", events[0].Error, detail)
					}
				}
				f.requireNothingPublished(head, mark)
			}
		})
	}
}

// TestStartFailsClosedOnUnclassifiedSource: a source that does not decode, or
// that records coverage but does not compile, fails start closed.
func TestStartFailsClosedOnUnclassifiedSource(t *testing.T) {
	for _, tc := range []struct {
		name, id string
		body     func(*testing.T) []byte
	}{
		{"records coverage but does not compile", "ontology/owner-coverage-ahead", func(t *testing.T) []byte {
			return sourceBody(t, service.OntologySource{Base: ontology.DefaultDocument(), CoverageRevision: revisionPtr(99)})
		}},
		{"does not decode", "ontology/owner-coverage-undecodable", func(*testing.T) []byte {
			return []byte(`{"base":{},"unknownMember":true}`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCoverageFixture(t, nil, coverageSource{id: tc.id, body: tc.body(t)})
			head := f.meta().Head
			mark := len(f.recorder.Events())
			_, err := f.owner.Start(f.ctx)
			if !errors.Is(err, ErrUnclassifiedCoverage) || errors.Is(err, ErrUnownedCheckpoint) {
				t.Fatalf("start: %v; want ErrUnclassifiedCoverage", err)
			}
			events := f.ownership(mark)
			if len(events) != 1 || events[0].Method != OwnershipUnclassified || events[0].Error != err.Error() || !strings.Contains(events[0].Error, tc.id) {
				t.Fatalf("ownership trace = %+v", events)
			}
			f.requireNothingPublished(head, mark)
		})
	}
}

// TestStartRefusesCoveredStoreWithoutDefinitionReader: a covered store whose
// reader cannot read epoch definitions is refused; an uncovered store through
// the same reader starts as before.
func TestStartRefusesCoveredStoreWithoutDefinitionReader(t *testing.T) {
	wrap := func(store *sqlite.Store) driver.Store { return &plainReaderStore{Store: store} }
	id := "ontology/owner-coverage-required"
	f := newCoverageFixture(t, wrap, coverageSource{id: id, body: sourceBody(t, service.OntologySource{Base: scopeTypeDocument()})})
	head := f.meta().Head
	mark := len(f.recorder.Events())
	_, err := f.owner.Start(f.ctx)
	if !errors.Is(err, ErrUnownedCheckpoint) {
		t.Fatalf("start: %v; want ErrUnownedCheckpoint", err)
	}
	events := f.ownership(mark)
	if len(events) != 1 || events[0].Method != OwnershipRefused || !strings.Contains(events[0].Error, id) || !strings.Contains(events[0].Error, "no edge-property definition reader") {
		t.Fatalf("ownership trace = %+v", events)
	}
	f.requireNothingPublished(head, mark)

	control := newCoverageFixture(t, wrap)
	if _, err := control.owner.Start(control.ctx); err != nil {
		t.Fatalf("uncovered store through a plain reader: %v", err)
	}
	if events := control.ownership(0); len(events) != 1 || events[0].Method != OwnershipNoScopePolicy {
		t.Fatalf("control ownership trace = %+v", events)
	}
}

// TestStartOnUncoveredStoreKeepsNoScopePolicy: the stock store starts as
// before: one no_scope_policy decision, then the term opens and the journal
// key is published.
func TestStartOnUncoveredStoreKeepsNoScopePolicy(t *testing.T) {
	f := newCoverageFixture(t, nil)
	if covered, err := f.classify(); err != nil || len(covered) != 0 {
		t.Fatalf("classification = %+v, %v", covered, err)
	}
	term, err := f.owner.Start(f.ctx)
	if err != nil || term.Term != 1 {
		t.Fatalf("start: %+v, %v", term, err)
	}
	events := f.ownership(0)
	if len(events) != 1 || events[0].Method != OwnershipNoScopePolicy || events[0].Error != "" {
		t.Fatalf("ownership trace = %+v", events)
	}
	if generation := f.journalGeneration(); generation == 0 {
		t.Fatal("the journal key was not published")
	}
	if !f.owner.Fence().Serving() {
		t.Fatal("the owner does not serve after start")
	}
	if _, err := f.owner.Close(f.ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
}

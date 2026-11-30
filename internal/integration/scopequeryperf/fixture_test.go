package scopequeryperf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologyops"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
	"github.com/buildbetter-app/plugs/internal/testclock"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

const (
	cohortSize          = 50000
	benchmarkCorpusSize = 2 * cohortSize
	project             = "scope-query-benchmark"
	relation            = "affiliation"
	kind                = "assignment"
	index               = "members-by-target"
)

var actor = model.PrincipalRef{Kind: "user", ID: "scope-query-benchmark"}

func ref(s string) model.Ref { return model.RefByID(s, model.Natural64(0)) }
func asJSON(t *testing.T, value any) []byte {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type visibilityGrant struct {
	Principal model.PrincipalRef `json:"principal"`
	IDs       []string           `json:"ids"`
}

type fixture struct {
	store      driver.Store
	lease      driver.ActiveLease
	service    *service.Service
	guarded    *authzrpc.GuardedService
	public     *authzrpc.Composition
	keys       *authnapikey.Provider
	rpcCursors map[string]string
	build      pipeline.ProtectedCoverageBuilder
	source     driver.Record
	snap       ontology.Snapshot
	grantIDs   map[string][]string
	groups     map[string]string
}

func storeMeta(t *testing.T, s driver.Store) driver.Meta {
	t.Helper()
	m, err := s.Meta(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func openFixture(t *testing.T, engine string) *fixture {
	t.Helper()
	ctx := t.Context()
	var store driver.Store
	var err error
	switch engine {
	case "sqlite":
		store, err = (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "scope.db")})
	case "postgres":
		store, err = (postgres.Driver{}).Open(ctx, driver.Config{DSN: testclock.PostgresDSN(t)})
	default:
		t.Fatalf("unknown engine %q", engine)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	lease, err := store.Lease(ctx, "scope-query-perf", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	renewCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(driver.LeaseRenewEvery)
		defer ticker.Stop()
		for {
			select {
			case <-renewCtx.Done():
				done <- nil
				return
			case <-ticker.C:
				if err := lease.Renew(renewCtx); err != nil {
					if renewCtx.Err() != nil {
						err = nil
					}
					done <- err
					return
				}
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		if err := lease.Release(context.Background()); err != nil {
			t.Error(err)
		}
	})
	f := &fixture{store: store, lease: lease, grantIDs: map[string][]string{}, groups: map[string]string{}}
	doc := ontology.DeclaredDefaultDocument()
	doc.Types["defect"] = doc.Types["issue"]
	collection := doc.Types["issue"]
	no := false
	collection.ReadyEligible = &no
	doc.Types["collection"] = collection
	doc.ScopeTypes = map[string]ontology.ScopeType{"collection": {NodeType: "collection", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	doc.EdgeKinds = map[string]ontology.EdgeKind{kind: {Properties: map[string]ontology.Field{"enrolled": {Type: "boolean", Required: true}}}}
	doc.ScopeRelations = map[string]ontology.ScopeRelation{relation: {
		Directed: true, EdgeKind: kind, SourceTypes: []string{"issue", "defect", "collection"}, TargetScopeTypes: []string{"collection"},
		Indexes:    []ontology.EdgePropertyIndex{{Name: index, Key: []string{"target_ref"}, Include: []string{"source_ref"}, Predicate: map[string]any{"active": true, "properties.enrolled": true}}},
		Membership: ontology.ScopeMembership{AllowNestedScopes: true, Predicates: []ontology.ScopePredicate{{Property: "enrolled", Equals: true, Min: 1}}, Overlay: ontology.ScopeOverlay{Mode: ontology.ScopeOverlaySelected}},
	}}
	marker := model.Natural64(1)
	source := ontology.Source{Base: doc, MigrationRevision: &marker}
	f.source = driver.Record{Ref: ref("ontology/scope-query"), Kind: "ontology", Body: asJSON(t, source)}
	var issues []ontology.Problem
	f.snap, issues = source.Candidate(marker)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	f.service = f.newService()
	f.build = ontologyops.NewCoverageBuilder(store, func(context.Context) (*workflow.ScopeSourceAdmission, error) { return nil, nil })
	f.seed(t)
	f.source = f.current(t, f.source.Ref)
	f.publish(t, nil, lockedCheck{})
	f.public = f.newGuarded(t)
	f.guarded = f.public.Service
	f.rpcCursors = map[string]string{}
	return f
}

func (f *fixture) newGuarded(t *testing.T) *authzrpc.Composition {
	t.Helper()
	meta := storeMeta(t, f.store)
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "scope-query-benchmark", Authority: ref("scope-query-authority")}
	projectRef := ref("scope-query-project")
	facts := authzfixed.Facts{Namespace: ns, Projects: []authzfixed.Project{{Ref: projectRef, Name: project, InstallationID: ns.InstallationID, Active: true}}, Grants: []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: actor.ID}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: projectRef}, Role: "involved"}}}
	provider := authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	f.keys = provider
	composition, err := authzrpc.New(t.Context(), authzrpc.Config{Store: f.store, Lease: f.lease, Provider: provider, Facts: authzrpc.StaticFacts{Facts: facts}, Namespace: ns, DefaultProject: project, Ontology: service.NewOntology(f.snap.Effective), HistoricalOntology: service.StaticOntologySource(f.source.Ref), HTTP: httpjson.Config{MaxBodyBytes: 16 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	return composition
}

func (f *fixture) ready(ctx context.Context, by model.PrincipalRef, req service.ReadyRequest) (service.BeadPage, error) {
	if f.guarded != nil {
		return f.guarded.Ready(ctx, by, req)
	}
	return f.service.Ready(ctx, by, req)
}

type publicReadyResult struct {
	Items []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	} `json:"items"`
	AsOf struct {
		Revision    model.Revision `json:"revision"`
		Incarnation string         `json:"incarnation"`
	} `json:"asOf"`
	NextCursor string `json:"nextCursor"`
}

func (f *fixture) publicReadyPage(t *testing.T, cohort string, nested bool, visibility string, limit int, position *service.PagePosition) (service.BeadPage, int, int) {
	t.Helper()
	target := cohort + "-leaf"
	if nested {
		target = cohort + "-root"
	}
	key := fmt.Sprintf("%s/%t/%s/%d/%d", cohort, nested, visibility, limit, 0)
	offset := 0
	if position != nil {
		offset = position.Offset
		key = fmt.Sprintf("%s/%t/%s/%d/%d", cohort, nested, visibility, limit, offset)
	}
	params := map[string]any{"limit": limit, "_meta": map[string]any{"project": project, "scope": map[string]any{"type": "collection", "id": target, "relation": relation, "nested": nested}}}
	if position != nil {
		cursor := f.rpcCursors[key]
		if cursor == "" {
			t.Fatalf("missing public cursor for offset %d", offset)
		}
		params["cursor"] = cursor
	}
	params["filter"] = map[string]any{"resources": append([]string(nil), f.grantIDs[visibility]...)}
	issued, err := f.keys.Issue(actor, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "bead.ready", "params": params})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://scope-query"+httpjson.Path, bytes.NewReader(body))
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+issued.Token)
	response := httptest.NewRecorder()
	f.public.Handler.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("public ready HTTP status %d", response.Code)
	}
	var envelope struct {
		Result publicReadyResult `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Error != nil {
		t.Fatalf("public ready error %s", envelope.Error.Message)
	}
	page := service.BeadPage{AsOf: service.AsOf{Revision: envelope.Result.AsOf.Revision, Incarnation: envelope.Result.AsOf.Incarnation}}
	for _, item := range envelope.Result.Items {
		page.Items = append(page.Items, service.Bead{ID: item.ID, Type: item.Type})
	}
	if envelope.Result.NextCursor != "" {
		nextOffset := offset + len(page.Items)
		nextKey := fmt.Sprintf("%s/%t/%s/%d/%d", cohort, nested, visibility, limit, nextOffset)
		f.rpcCursors[nextKey] = envelope.Result.NextCursor
		page.Next = &service.PagePosition{Offset: nextOffset, AsOf: page.AsOf}
	}
	return page, len(f.grantIDs[visibility]), len(page.Items)
}

func (f *fixture) newService() *service.Service {
	runtime := service.NewOntology(f.snap.Effective)
	return service.New(f.store, f.lease, pipeline.New(f.store, f.lease, pipeline.WithOntology(runtime)), service.WithOntology(runtime), service.WithHistoricalOntology(service.StaticOntologySource(f.source.Ref)))
}

func idFor(cohort string, i int) string { return fmt.Sprintf("%s-item-%04d", cohort, i) }
func edgeRef(src, dst string) model.Ref { return ref("edge/" + src + "/" + dst) }
func (f *fixture) seed(t *testing.T) {
	t.Helper()
	var batch []conformance.FixtureChange
	var head uint64
	flush := func() {
		if len(batch) > 0 {
			c, err := conformance.Seed(t.Context(), f.store, f.lease, driver.ChangesetHeader{}, batch)
			if err != nil {
				t.Fatal(err)
			}
			head, err = c.Revision.Uint64()
			if err != nil {
				t.Fatal(err)
			}
			batch = nil
		}
	}
	add := func(r driver.Record) {
		change := conformance.FixtureChange{Ref: r.Ref, Kind: r.Kind, Op: model.OpCreate, Body: r.Body}
		if r.Kind == "bead" {
			change.Graph = &conformance.FixtureGraphSource{}
		}
		batch = append(batch, change)
		if len(batch) == 48 {
			flush()
		}
	}
	add(f.source)
	stamp := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	node := func(id, typ, status string, rank int) {
		d := recordimage.Document{ID: id, Project: project, Type: typ, CreatedAt: &stamp, Fields: map[string]any{"title": id, "status": status, "priority": rank, "template": false}}
		add(driver.Record{Ref: ref(id), Kind: "bead", Body: asJSON(t, d)})
	}
	edge := func(id, typ, target string) {
		e := recordimage.Edge{Kind: kind, Relation: relation, Source: recordimage.NodeRef{ID: id, Type: typ}, Target: recordimage.NodeRef{ID: target, Type: "collection"}, Properties: model.LinkProperties{"enrolled": json.RawMessage("true")}, Revision: head + 1}
		add(driver.Record{Ref: edgeRef(id, target), Kind: "edge", Body: asJSON(t, e)})
	}
	for _, cohort := range []string{"one", "many"} {
		root, leaf := cohort+"-root", cohort+"-leaf"
		node(root, "collection", "todo", 0)
		node(leaf, "collection", "todo", 0)
		edge(leaf, "collection", root)
		if cohort == "many" {
			node("second-leaf", "collection", "todo", 0)
			edge("second-leaf", "collection", root)
		}
		for i := 0; i < cohortSize; i++ {
			id := idFor(cohort, i)
			typ := "issue"
			if i%2 != 0 {
				typ = "defect"
			}
			status := "todo"
			if i%11 == 0 {
				status = "done"
			}
			node(id, typ, status, i%5)
			edge(id, typ, leaf)
			if cohort == "many" {
				edge(id, typ, "second-leaf")
			}
			f.grantIDs["dense"] = append(f.grantIDs["dense"], id)
			if i%17 == 0 {
				f.grantIDs["sparse"] = append(f.grantIDs["sparse"], id)
			}
			if status == "todo" {
				f.groups[id] = typ
			}
		}
	}
	for _, visibility := range []string{"dense", "sparse"} {
		add(driver.Record{Ref: ref("visibility/" + visibility), Kind: "benchmark_grants", Body: asJSON(t, visibilityGrant{Principal: actor, IDs: f.grantIDs[visibility]})})
	}
	flush()
}

type lockedCheck struct {
	refs []model.Ref
	run  func(driver.WriteTx) bool
}
type writeTiming struct {
	rebuilt, lockedRecheck, publication time.Duration
	committed                           bool
}

// The production builder scans the pinned ordinary and workflow inventories.
// A failed writer-side check rolls back before staging the mutation or certificate.
func (f *fixture) publish(t *testing.T, edited *driver.Record, check lockedCheck) writeTiming {
	t.Helper()
	start := time.Now()
	var timing writeTiming
	ctx := t.Context()
	m := storeMeta(t, f.store)
	head, err := m.Head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	source := f.source
	source.Revision = model.Natural64(head + 1)
	req := pipeline.ProtectedApplyRequest{BaseRevision: m.Head, Source: pipeline.ProtectedRecordChange{Ref: source.Ref, Kind: source.Kind, FromRevision: f.source.Revision, Before: source.Body, After: source.Body}}
	if edited != nil {
		before := f.current(t, edited.Ref)
		if before.Revision != edited.Revision {
			t.Fatal("stale proposal before build")
		}
		req.Rows = []pipeline.ProtectedRecordChange{{Ref: edited.Ref, Kind: edited.Kind, FromRevision: before.Revision, Before: before.Body, After: edited.Body}}
	}
	pub, err := f.build(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	timing.rebuilt = time.Since(start)
	keymap := map[string]driver.LockKey{}
	add := func(key driver.LockKey) {
		s, err := driver.EncodeLockKey(key)
		if err != nil {
			t.Fatal(err)
		}
		keymap[s] = key
	}
	for _, k := range pub.Locks() {
		add(k)
	}
	add(driver.LockKey{Kind: driver.LockRecord, Ref: &source.Ref})
	for _, guard := range check.refs {
		add(driver.LockKey{Kind: driver.LockRecord, Ref: &guard})
	}
	bumps := []driver.Sentinel{driver.SentinelGraphBlocking, driver.SentinelOntology}
	if edited != nil {
		add(driver.LockKey{Kind: driver.LockRecord, Ref: &edited.Ref})
		if edited.Kind == "bead" {
			s, err := driver.NewBeadSentinel(edited.Ref.ID)
			if err != nil {
				t.Fatal(err)
			}
			add(driver.LockKey{Kind: driver.LockSentinel, Sentinel: s})
			bumps = append(bumps, s)
		}
	}
	var locks driver.LockSet
	var keys []driver.LockKey
	for _, k := range slices.Sorted(maps.Keys(keymap)) {
		keys = append(keys, keymap[k])
		locks = append(locks, driver.LockRequest{Key: keymap[k], Mode: driver.LockUpdate})
	}
	lockStart := time.Now()
	tx, err := f.store.Write(ctx, f.lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	states, err := tx.Lock(ctx, locks)
	if err != nil {
		t.Fatal(err)
	}
	previous := map[string]model.Revision{}
	for _, state := range states {
		if state.Key.Ref != nil {
			previous[state.Key.Ref.ID] = state.Revision
		}
	}
	locked, err := tx.Head(ctx)
	if err != nil || locked != m.Head {
		t.Fatalf("locked head %v want %v error %v", locked, m.Head, err)
	}
	ok := check.run == nil || check.run(tx)
	timing.lockedRecheck = time.Since(lockStart)
	if !ok {
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		return timing
	}
	publicationStart := time.Now()
	changes := []model.ChangeRecord{{Ref: source.Ref, Op: model.OpPatch, FromRevision: previous[source.Ref.ID]}}
	if err := tx.Put(ctx, source); err != nil {
		t.Fatal(err)
	}
	if edited != nil {
		if edited.Kind == "bead" {
			writer, ok := tx.(driver.ProjectGraphSourceWriter)
			if !ok {
				t.Fatal("missing project graph writer")
			}
			var d recordimage.Document
			if err := json.Unmarshal(edited.Body, &d); err != nil {
				t.Fatal(err)
			}
			status, _ := d.Fields["status"].(string)
			err = writer.PutProjectGraphRecord(ctx, *edited, nil, nil, project, driver.EdgePropertyEndpoint{Type: d.Type, Status: status})
		} else {
			err = tx.Put(ctx, *edited)
		}
		if err != nil {
			t.Fatal(err)
		}
		changes = append(changes, model.ChangeRecord{Ref: edited.Ref, Op: model.OpPatch, FromRevision: previous[edited.Ref.ID]})
	}
	if err := pub.Stage(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.BumpSentinels(ctx, bumps); err != nil {
		t.Fatal(err)
	}
	c, err := tx.Commit(ctx, driver.ChangesetHeader{Kind: model.ChangesetMigration, Principal: actor, Incarnation: m.Incarnation, Time: time.Now().UTC(), LockKeys: keys, Changes: changes})
	if err != nil || c.Revision != source.Revision {
		t.Fatalf("coverage commit %v want %v: %v", c.Revision, source.Revision, err)
	}
	timing.publication = time.Since(publicationStart)
	timing.committed = true
	f.source = source
	return timing
}

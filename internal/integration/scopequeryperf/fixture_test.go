package scopequeryperf_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologyops"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/integration/scoperehearsal"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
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

var actor = model.PrincipalRef{Kind: "user", ID: "user:scope-query-benchmark"}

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
	credentials      *authnapikey.Provider
	cursorKey        [32]byte
	migrated, nested bool
	allAgree         bool
	head             model.Revision
	observePlan      func(driver.ScopeReadyPlan)
	store            driver.Store
	lease            driver.ActiveLease
	service          *service.Service
	public           *authzrpc.Composition
	tokens           map[string]string
	build            pipeline.ProtectedCoverageBuilder
	source           driver.Record
	snap             ontology.Snapshot
	grantIDs         map[string][]string
	groups           map[string]string
	cohortSize       int
}

func storeMeta(t *testing.T, s driver.Store) driver.Meta {
	t.Helper()
	m, err := s.Meta(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func (f *fixture) record(t *testing.T, r driver.Reader, id model.Ref) driver.Record {
	t.Helper()
	rows, err := r.Get(t.Context(), []model.Ref{id})
	if err != nil || len(rows) != 1 {
		t.Fatalf("lookup %s: rows=%d error=%v", id.ID, len(rows), err)
	}
	return rows[0]
}

func (f *fixture) current(t *testing.T, id model.Ref) driver.Record {
	t.Helper()
	m := storeMeta(t, f.store)
	r, err := f.store.Read(t.Context(), driver.View{Incarnation: m.Incarnation, At: &m.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	return f.record(t, r, id)
}

func openFixture(t *testing.T, engine string, size int, nested bool) *fixture {
	return openScopeStore(t, engine, size, nested, true)
}

// Issue the item on the unmarked ledger so the cutover creates its primary
// membership and preserves the checkpoint's physical partition.
func openFixtureWithWorkflowMember(t *testing.T, engine string, size int, nested bool) (*fixture, string) {
	t.Helper()
	var member string
	f := openScopeStoreWithOptions(t, engine, size, nested, true, scopeFixtureOptions{beforeCutover: func(f *fixture) {
		result, err := f.stockWorkflow(t).Invoke(t.Context(), actor, workflow.InvokeRequest{
			Project: project, Mode: "ephemeral", Template: "legacy-checklist",
			Checklist: []workflow.ChecklistItem{{Label: "task", Title: "Existing task", Type: "issue"}},
		}, model.WriteMeta{Method: "x.workflow.invoke", Project: project, IdempotencyKey: "bef00000000000000000000000000001"})
		if err != nil || len(result.Items) != 1 || result.Items[0].Project != project {
			t.Fatalf("create workflow item before cutover: %+v, %v", result, err)
		}
		member = result.Items[0].ID
	}})
	return f, member
}

func logEngineVersion(t *testing.T, engine, sqlDriver, dsn, query string) {
	t.Helper()
	db, err := sql.Open(sqlDriver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version string
	if err := db.QueryRowContext(t.Context(), query).Scan(&version); err != nil {
		t.Fatalf("%s engine version: %v", engine, err)
	}
	t.Logf("SCOPE_ENGINE engine=%s version=%q", engine, version)
}

func openScopeStore(t *testing.T, engine string, size int, nested, migrated bool) *fixture {
	t.Helper()
	return openScopeStoreWithOptions(t, engine, size, nested, migrated, scopeFixtureOptions{})
}

type scopeFixtureOptions struct {
	allAgree          bool
	equivalentOverlay bool
	beforeCutover     func(*fixture)
	afterSeed         func(*fixture)
}

func openScopeStoreWithOptions(t *testing.T, engine string, size int, nested, migrated bool, options scopeFixtureOptions) *fixture {
	t.Helper()
	ctx := t.Context()
	var backend driver.Driver
	var dsn, sqlDriver, versionQuery string
	switch engine {
	case "memory":
		backend = memory.Driver{}
	case "sqlite":
		backend = sqlite.Driver{}
		dsn, sqlDriver, versionQuery = filepath.Join(t.TempDir(), "scope.db"), "sqlite", "SELECT sqlite_version()"
	case "postgres":
		backend = postgres.Driver{}
		dsn, sqlDriver, versionQuery = testclock.PostgresDSN(t), "pgx", "SELECT version()"
	default:
		t.Fatalf("unknown engine %q", engine)
	}
	store, err := backend.Open(ctx, driver.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	if sqlDriver != "" {
		logEngineVersion(t, engine, sqlDriver, dsn, versionQuery)
	}
	lease, err := store.Lease(ctx, "scope-query-perf", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	wal := fixtureWAL{lease: lease}
	if engine == "sqlite" && size == cohortSize {
		wal.path = dsn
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
				if err := wal.renew(renewCtx); err != nil {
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
	f := &fixture{store: store, lease: lease, nested: nested, migrated: migrated, allAgree: options.allAgree, grantIDs: map[string][]string{}, groups: map[string]string{}, cohortSize: size}
	doc := ontology.DeclaredDefaultDocument()
	if migrated {
		doc.Types["issue"].Fields["closed_at"] = ontology.Field{Type: "string"}
	}
	doc.Types["defect"] = doc.Types["issue"]
	collection := doc.Types["issue"]
	no := false
	collection.ReadyEligible = &no
	doc.Types["collection"] = collection
	doc.ScopeTypes = map[string]ontology.ScopeType{"collection": {NodeType: "collection", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	doc.EdgeKinds = map[string]ontology.EdgeKind{kind: {Properties: map[string]ontology.Field{"enrolled": {Type: "boolean", Required: true}}}}
	doc.ScopeRelations = map[string]ontology.ScopeRelation{relation: {
		Directed: true, EdgeKind: kind, SourceTypes: []string{"issue", "defect", "collection"}, TargetScopeTypes: []string{"collection"},
		Indexes:    []ontology.EdgePropertyIndex{{Name: index, Key: []string{"target_ref"}, Include: []string{"source_ref"}, Predicate: map[string]any{"active": true}}},
		Membership: ontology.ScopeMembership{AllowNestedScopes: true, Overlay: ontology.ScopeOverlay{Mode: ontology.ScopeOverlaySelected}},
	}}
	f.source = driver.Record{Ref: ref("ontology/scope-query"), Kind: "ontology"}
	if migrated {
		// The public contract derives traversal from the selected type's
		// declaration. Use independent ledgers so the same selector shape
		// exercises a direct property scan and an actual two-level closure.
		membership := doc.ScopeRelations[relation]
		membership.SourceTypes = []string{"issue", "defect"}
		if nested {
			doc.Types["folder"] = collection
			folder := doc.ScopeTypes["collection"]
			folder.NodeType = "folder"
			doc.ScopeTypes["folder"] = folder
			membership.SourceTypes = append(membership.SourceTypes, "folder")
			membership.TargetScopeTypes = append(membership.TargetScopeTypes, "folder")
		}
		one := 1
		membership.Membership = ontology.ScopeMembership{
			AllowNestedScopes: nested,
			Predicates:        []ontology.ScopePredicate{{Property: "enrolled", Equals: true, Min: 1, Max: &one}},
			Overlay:           ontology.ScopeOverlay{Mode: ontology.ScopeOverlayFromPredicate, Property: "enrolled", Equals: true},
		}
		membership.Indexes[0].Predicate = map[string]any{"active": true, "properties.enrolled": true}
		if options.allAgree {
			membership.Membership.Predicates = nil
			membership.Membership.Overlay = ontology.ScopeOverlay{Mode: ontology.ScopeOverlayAllAgree}
			membership.Indexes[0].Predicate = map[string]any{"active": true}
			if nested {
				membership.SourceTypes = append(membership.SourceTypes, "collection")
			}
		}
		doc.ScopeRelations[relation] = membership
		base := ontology.Source{Base: ontology.DefaultDocument()}
		if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{
			{Ref: f.source.Ref, Kind: "ontology", Op: model.OpCreate, Body: asJSON(t, base)},
			{Ref: ref("legacy-example"), Kind: "bead", Op: model.OpCreate, Body: asJSON(t, recordimage.Document{ID: "legacy-example", Type: "issue", Project: project, Fields: map[string]any{"title": "Migrated example", "status": "todo"}}), Graph: &conformance.FixtureGraphSource{}},
		}); err != nil {
			t.Fatal(err)
		}
		if options.beforeCutover != nil {
			options.beforeCutover(f)
		}
		target := ontology.Source{Base: doc}
		if options.equivalentOverlay {
			target.Overlays = map[string]ontology.Document{"ops": {}}
		}
		seal, err := scoperehearsal.MigrateFixture(ctx, store, lease, f.source.Ref.ID, asJSON(t, target), scopemigration.Config{
			Time: time.Now().UTC(), Principal: actor, Relation: relation, EdgeKind: kind, TargetType: "collection", SourceTypes: membership.SourceTypes,
			Properties: model.LinkProperties{"enrolled": json.RawMessage("true")}, Targets: map[string]scopemigration.Target{project: {ID: "original-collection"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		r, err := store.Read(ctx, driver.View{Incarnation: seal.Pins.Incarnation})
		if err != nil {
			t.Fatal(err)
		}
		epoch, err := scopemigration.IdentityEpoch(ctx, store, r)
		r.Close()
		if err != nil || epoch == nil || epoch.PlanDigest != seal.PlanDigest {
			t.Fatalf("retained migration receipt: %v, %v", epoch, err)
		}
		f.source = f.current(t, f.source.Ref)
		f.refreshCatalog(t)
	} else {
		// Retain the pre-identity synthetic graph used by the separate
		// historical membership-churn measurement.
		revision := model.Natural64(1)
		source := ontology.Source{Base: doc, MigrationRevision: &revision}
		f.source.Body = asJSON(t, source)
		f.source.Revision = revision
		f.refreshCatalog(t)
	}
	f.service = f.newService(t)
	f.build = ontologyops.NewCoverageBuilder(store, f.service.ScopeSourceAdmission)
	// Checkpoint only the disposable 100k SQLite setup, between committed
	// transactions. All services and timed public requests use the stock driver.
	seedStart := time.Now()
	seedCommits, maxCommit := f.seed(t, &wal)
	if options.afterSeed != nil {
		options.afterSeed(f)
	}
	if size == cohortSize {
		t.Logf("SCOPE_SEED engine=%s items=%d seed_commits=%d seed_elapsed=%s max_seed_transaction_elapsed=%s", engine, 2*size, seedCommits, time.Since(seedStart), maxCommit)
	}
	f.source = f.current(t, f.source.Ref)
	published := f.publish(t, nil, lockedCheck{})
	if size == cohortSize {
		t.Logf("SCOPE_INDEX_SETUP engine=%s build_elapsed=%s lock_recheck_elapsed=%s publication_elapsed=%s", engine, published.rebuilt, published.lockedRecheck, published.publication)
	}
	wal.checkpoint(t)
	if migrated {
		// Measure a live ordinary Head after publication, including across
		// independently rebound cold services. No explicit recertification.
		_, err := f.service.Update(ctx, actor, service.UpdateRequest{ID: ref(idFor("one", 1)), Fields: map[string]any{"description": "ordinary update after index publication"}}, model.WriteMeta{Project: "one-leaf", IdempotencyKey: "11223344556677881122334455667788"})
		if err != nil {
			t.Fatal(err)
		}
		wal.checkpoint(t)
		f.head = storeMeta(t, store).Head
		if f.head == f.source.Revision {
			t.Fatal("ordinary commit did not advance Head")
		}
		if _, err := rand.Read(f.cursorKey[:]); err != nil {
			t.Fatal(err)
		}
		f.issueCredentials(t)
		f.public = f.newGuarded(t)
	}
	if wal.path != "" {
		t.Logf("SCOPE_SEED_WAL checkpoints=%d max_pre_checkpoint_bytes=%d max_post_checkpoint_bytes=%d final_post_checkpoint_bytes=%d", wal.checkpoints, wal.maxBefore, wal.maxAfter, wal.lastAfter)
	}
	return f
}

func (f *fixture) refreshCatalog(t *testing.T) {
	t.Helper()
	source, err := ontology.DecodeSource(f.source.Body)
	if err != nil {
		t.Fatal(err)
	}
	var issues []ontology.Problem
	f.snap, issues = source.Candidate(f.source.Revision)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
}

func (f *fixture) newGuarded(t *testing.T) *authzrpc.Composition {
	t.Helper()
	meta := storeMeta(t, f.store)
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "scope-query-benchmark", Authority: ref("scope-query-authority")}
	projectRef := ref("scope-query-project")
	facts := authzfixed.Facts{Namespace: ns, Projects: []authzfixed.Project{{Ref: projectRef, Name: project, InstallationID: ns.InstallationID, Active: true}}, Grants: []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: actor.ID}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: projectRef}, Role: "involved"}}}
	composition, err := authzrpc.New(t.Context(), authzrpc.Config{Store: f.store, Lease: f.lease, CursorKey: f.cursorKey[:], Provider: f.credentials, Workflow: f.stockWorkflow(t), Facts: authzrpc.StaticFacts{Facts: facts}, Namespace: ns, DefaultProject: project, Ontology: service.NewOntology(f.snap.Effective), HistoricalOntology: service.StaticOntologySource(f.source.Ref)})
	if err != nil {
		t.Fatal(err)
	}
	return composition
}

func (f *fixture) issueCredentials(t *testing.T) {
	t.Helper()
	f.credentials = authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	f.tokens = make(map[string]string, 2)
	for _, visibility := range []string{"dense", "sparse"} {
		by := actor
		if visibility == "sparse" {
			refs := make([]model.Ref, 0, len(f.grantIDs[visibility]))
			for _, id := range f.grantIDs[visibility] {
				refs = append(refs, ref(id))
			}
			by.Caveats = map[string]any{"refs": refs}
		}
		issued, err := f.credentials.Issue(by, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		f.tokens[visibility] = issued.Token
	}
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
	NextCursor string         `json:"nextCursor"`
	Groups     map[string]int `json:"groups"`
	Count      int            `json:"count"`
}

type readWork struct{ payloads atomic.Int64 }

func (w *readWork) ObserveReadWork(kind driver.ReadWorkKind, amount int64) {
	if kind == driver.ReadPayloadRecords {
		w.payloads.Add(amount)
	}
}

func (f *fixture) publicReady(t *testing.T, cohort string, nested bool, visibility string, limit int, cursor string, grouped bool) (publicReadyResult, int, model.ErrorCode) {
	t.Helper()
	target := cohort + "-leaf"
	if nested {
		target = cohort + "-root"
	}
	params := map[string]any{"limit": limit, "_meta": map[string]any{"scope": map[string]string{"type": "collection", "id": target}}}
	if cursor != "" {
		params["cursor"] = cursor
	}
	if grouped {
		params["countOnly"], params["groupByType"] = true, true
	}
	body := asJSON(t, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "bead.ready", "params": params})
	var work readWork
	ctx := driver.WithReadWorkObserver(t.Context(), &work)
	if f.observePlan != nil {
		ctx = driver.WithScopeReadyPlanObserver(ctx, f.observePlan)
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1"+httpjson.Path, bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+f.tokens[visibility])
	response := httptest.NewRecorder()
	f.public.Handler.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("public ready HTTP status %d", response.Code)
	}
	var envelope struct {
		Result publicReadyResult `json:"result"`
		Error  *struct {
			Data model.ErrorData `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Error != nil {
		return publicReadyResult{}, int(work.payloads.Load()), envelope.Error.Data.Code
	}
	return envelope.Result, int(work.payloads.Load()), ""
}

func (f *fixture) stockWorkflow(t *testing.T) *workflow.Provider {
	t.Helper()
	provider, err := pluginhost.NewStockWorkflow(f.store, f.lease, storeMeta(t, f.store).Incarnation)
	if err != nil {
		t.Fatal(err)
	}
	if provider == nil {
		t.Fatal("SQL benchmark requires the stock workflow checkpoint provider")
	}
	return provider
}

func (f *fixture) newService(t *testing.T, nodeAccess ...service.Option) *service.Service {
	t.Helper()
	runtime := service.NewOntology(f.snap.Effective)
	locator := service.StaticOntologySource(f.source.Ref)
	options := []service.Option{service.WithOntology(runtime), service.WithHistoricalOntology(locator)}
	writerOptions := []pipeline.Option{pipeline.WithOntology(runtime)}
	if f.migrated {
		binding, err := service.BindNodeIdentity(t.Context(), f.store, storeMeta(t, f.store).Incarnation)
		if err != nil {
			t.Fatal(err)
		}
		identity, bind := binding.Options(nil)
		options = append(options, bind, service.WithWorkflow(f.stockWorkflow(t)), service.WithWorkflowOntologySource(locator, false),
			service.WithReadPolicyGeneration(func(context.Context) (uint64, error) { return 0, nil }))
		writerOptions = append(writerOptions, identity...)
	}
	options = append(options, nodeAccess...)
	return service.New(f.store, f.lease, pipeline.New(f.store, f.lease, writerOptions...), options...)
}

func idFor(cohort string, i int) string { return fmt.Sprintf("%s-item-%05d", cohort, i) }
func edgeRef(src, dst string) model.Ref { return ref("edge/" + src + "/" + dst) }

// WAL sizes are sampled at committed setup boundaries, before and after
// the checked truncate. Only the benchmark's SQLite fixture opens a side connection.
type fixtureWAL struct {
	lease                          driver.ActiveLease
	renewMu                        sync.Mutex
	path                           string
	checkpoints                    int
	maxBefore, maxAfter, lastAfter int64
}

// A standalone lease renewal needs BEGIN IMMEDIATE. During a driver
// publication the same method can renew through the writer's heartbeat journal.
// Serialize renewals with the raw connection only while it owns the writer lock.
func (w *fixtureWAL) renew(ctx context.Context) error {
	w.renewMu.Lock()
	defer w.renewMu.Unlock()
	return w.lease.Renew(ctx)
}

func (w *fixtureWAL) checkpoint(t *testing.T) {
	t.Helper()
	if w.path == "" {
		return
	}
	size := func() int64 {
		st, err := os.Stat(w.path + "-wal")
		if os.IsNotExist(err) {
			return 0
		}
		if err != nil {
			t.Fatal(err)
		}
		return st.Size()
	}
	before := size()
	w.maxBefore = max(w.maxBefore, before)
	dsn := url.URL{Scheme: "file", Path: w.path, RawQuery: "_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var busy, logFrames, checkpointed int
	// PASSIVE copies the bulk of the WAL without taking the SQLite writer
	// lock. The ticker can keep renewing throughout even after the much
	// larger protected index publication. A concurrent autocheckpoint may
	// already own the checkpointer lock; TRUNCATE below verifies completion.
	if err := db.QueryRowContext(t.Context(), "PRAGMA main.wal_checkpoint(PASSIVE)").Scan(&busy, &logFrames, &checkpointed); err != nil {
		t.Fatalf("SQLite fixture passive checkpoint: %v", err)
	}
	w.renewMu.Lock()
	defer w.renewMu.Unlock()
	// The setup writer has returned. Refresh the lease before taking the
	// native writer lock and leave a renewal interval for the waiting ticker.
	started := time.Now()
	if err := w.lease.Renew(t.Context()); err != nil {
		t.Fatalf("renew SQLite fixture lease before truncating WAL: %v", err)
	}
	checkCtx, cancel := context.WithDeadline(t.Context(), started.Add(driver.LeaseTTL-driver.LeaseRenewEvery))
	defer cancel()
	if err := db.QueryRowContext(checkCtx, "PRAGMA main.wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &checkpointed); err != nil || busy != 0 || logFrames != 0 || checkpointed != 0 {
		t.Fatalf("SQLite fixture checkpoint: busy=%d log=%d checkpointed=%d wal_bytes=%d error=%v", busy, logFrames, checkpointed, before, err)
	}
	w.checkpoints++
	w.lastAfter = size()
	w.maxAfter = max(w.maxAfter, w.lastAfter)
	const maxRetainedBytes = 100_000_000
	if w.lastAfter >= maxRetainedBytes {
		t.Fatalf("SQLite fixture retained %d WAL bytes after checkpoint, want <%d", w.lastAfter, maxRetainedBytes)
	}
}

func (f *fixture) seed(t *testing.T, wal *fixtureWAL) (int, time.Duration) {
	t.Helper()
	// PostgreSQL's batched publication covers the 100k corpus in 64 commits.
	// SQLite writes and ranks the corpus under a single native writer, so
	// keep its per-commit payload to 512 or 768 issue/edge records plus the
	// initial scope rows. All membership edges stay in their issue's commit.
	const partitions = 32
	issuesPerBatch := max(16, (f.cohortSize+partitions-1)/partitions)
	if wal.path != "" {
		issuesPerBatch = min(issuesPerBatch, 256)
	}
	var batch []conformance.FixtureChange
	var commits int
	var maxCommit time.Duration
	head, err := storeMeta(t, f.store).Head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	flush := func() {
		if len(batch) > 0 {
			var c model.Changeset
			var err error
			start := time.Now()
			if f.migrated {
				c, err = f.seedMigratedBatch(t, batch, model.Natural64(head+1))
			} else {
				c, err = conformance.Seed(t.Context(), f.store, f.lease, driver.ChangesetHeader{}, batch)
			}
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("seed commit %d (%d records, %s): %v", commits+1, len(batch), elapsed, err)
			}
			maxCommit = max(maxCommit, elapsed)
			head, err = c.Revision.Uint64()
			if err != nil {
				t.Fatal(err)
			}
			commits++
			clear(batch)
			batch = batch[:0]
			wal.checkpoint(t)
		}
	}
	add := func(r driver.Record) {
		change := conformance.FixtureChange{Ref: r.Ref, Kind: r.Kind, Op: model.OpCreate, Body: r.Body}
		if r.Kind == "bead" {
			change.Graph = &conformance.FixtureGraphSource{}
		}
		batch = append(batch, change)
	}
	if !f.migrated {
		add(f.source)
	}
	stamp := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	node := func(id, typ, status string, rank int) {
		d := recordimage.Document{ID: id, Project: project, Type: typ, CreatedAt: &stamp, Fields: map[string]any{"title": id, "status": status, "priority": rank, "template": false}}
		if f.migrated {
			d.Name, d.Status, d.Revision, d.UpdatedAt, d.CreatedBy = id, status, model.Natural64(head+1), &stamp, &actor
		}
		body, err := d.Body()
		if err != nil {
			t.Fatal(err)
		}
		add(driver.Record{Ref: ref(id), Kind: "bead", Body: body})
	}
	edge := func(id, typ, target, targetType string, primary bool) {
		e := recordimage.Edge{Kind: kind, Relation: relation, Source: recordimage.NodeRef{ID: id, Type: typ}, Target: recordimage.NodeRef{ID: target, Type: targetType}, Properties: model.LinkProperties{"enrolled": asJSON(t, primary)}, Revision: head + 1}
		add(driver.Record{Ref: edgeRef(id, target), Kind: "edge", Body: asJSON(t, e)})
	}
	for _, cohort := range []string{"one", "many"} {
		root, leaf := cohort+"-root", cohort+"-leaf"
		leafType := "collection"
		if f.nested {
			node(root, "collection", "todo", 0)
			if f.migrated {
				leafType = "folder"
			}
		}
		node(leaf, leafType, "todo", 0)
		if f.nested {
			edge(leaf, leafType, root, "collection", true)
		}
		if cohort == "many" {
			node("second-leaf", leafType, "todo", 0)
			if f.nested {
				edge("second-leaf", leafType, root, "collection", true)
			}
		}
		for i := 0; i < f.cohortSize; i++ {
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
			edge(id, typ, leaf, leafType, true)
			if cohort == "many" && !f.allAgree {
				edge(id, typ, "second-leaf", leafType, false)
			}
			f.grantIDs["dense"] = append(f.grantIDs["dense"], id)
			if i%17 == 0 && i/17 < 160 {
				f.grantIDs["sparse"] = append(f.grantIDs["sparse"], id)
			}
			if status == "todo" {
				f.groups[id] = typ
			}
			if (i+1)%issuesPerBatch == 0 {
				flush()
			}
		}
		flush()
	}
	if !f.migrated {
		for _, visibility := range []string{"dense", "sparse"} {
			add(driver.Record{Ref: ref("visibility/" + visibility), Kind: "benchmark_grants", Body: asJSON(t, visibilityGrant{Principal: actor, IDs: f.grantIDs[visibility]})})
		}
	}
	flush()
	return commits, maxCommit
}

// Populate post-cutover fixtures in bounded changesets. Each new ordinary
// node has its canonical name, immutable ID reservation, self-ancestor and
// source index metadata at the same revision.
func (f *fixture) seedMigratedBatch(t *testing.T, batch []conformance.FixtureChange, revision model.Revision) (model.Changeset, error) {
	t.Helper()
	ctx := t.Context()
	var names []driver.NameFact
	var roots []driver.DerivedRow
	sentinels := []driver.Sentinel{driver.SentinelGraphBlocking}
	keys := map[string]driver.LockKey{}
	add := func(key driver.LockKey) {
		id, err := driver.EncodeLockKey(key)
		if err != nil {
			t.Fatal(err)
		}
		keys[id] = key
	}
	for _, v := range batch {
		add(driver.LockKey{Kind: driver.LockRecord, Ref: &v.Ref})
		add(driver.NameRegistryLock(v.Ref.ID))
		names = append(names, driver.NameFact{Spelling: v.Ref.ID, Claim: driver.NameReservation{Kind: driver.NameID, ID: v.Ref.ID, From: revision}})
		if v.Kind != "bead" {
			continue
		}
		self, err := pipeline.AncestorRow(v.Ref.ID, v.Ref.ID, 0)
		if err != nil {
			t.Fatal(err)
		}
		roots = append(roots, self)
		add(driver.LockKey{Kind: driver.LockDerived, Derived: &driver.DerivedRowKey{Table: driver.DerivedAncestorClosure, Key: self.Key}})
		bead, err := driver.NewBeadSentinel(v.Ref.ID)
		if err != nil {
			t.Fatal(err)
		}
		closure, err := driver.NewClosureSentinel(v.Ref.ID)
		if err != nil {
			t.Fatal(err)
		}
		sentinels = append(sentinels, bead, closure)
	}
	for _, s := range sentinels {
		add(driver.LockKey{Kind: driver.LockSentinel, Sentinel: s})
	}
	header := driver.ChangesetHeader{Kind: model.ChangesetWrite, Incarnation: storeMeta(t, f.store).Incarnation, Time: time.Now().UTC(), Principal: actor}
	var locks driver.LockSet
	for _, id := range slices.Sorted(maps.Keys(keys)) {
		locks = append(locks, driver.LockRequest{Key: keys[id], Mode: driver.LockUpdate})
		header.LockKeys = append(header.LockKeys, keys[id])
	}
	tx, err := f.store.Write(ctx, f.lease)
	if err != nil {
		return model.Changeset{}, err
	}
	defer tx.Close()
	if _, err = tx.Lock(ctx, locks); err != nil {
		return model.Changeset{}, err
	}
	head, err := tx.Head(ctx)
	if err != nil {
		return model.Changeset{}, err
	}
	previous, _ := head.Uint64()
	if model.Natural64(previous+1) != revision {
		return model.Changeset{}, fmt.Errorf("unexpected post-cutover fixture head %s", head)
	}
	for _, v := range batch {
		if err := pipeline.PutSourceRecord(ctx, tx, driver.Record{Ref: v.Ref, Kind: v.Kind, Body: v.Body}); err != nil {
			return model.Changeset{}, err
		}
		if v.Kind == "edge" {
			edge, err := recordimage.DecodeEdge(v.Body)
			if err != nil {
				return model.Changeset{}, err
			}
			indexes, err := f.snap.Effective("").CheckEdge(edge.Kind, edge.Properties)
			if err != nil {
				return model.Changeset{}, err
			}
			projection := driver.EdgePropertySource{Anchor: v.Ref, Source: ref(edge.Source.ID), Relation: edge.Relation, BodyDigest: driver.EdgePropertyBodyDigest(v.Body), Links: []driver.SourceLink{{Kind: edge.Kind, Relation: edge.Relation, Active: true, To: ref(edge.Target.ID), Indexes: indexes, Properties: edge.Properties}}}
			if err := tx.(driver.EdgePropertyIndexWriter).StageEdgePropertySource(ctx, projection); err != nil {
				return model.Changeset{}, err
			}
		}
		header.Changes = append(header.Changes, model.ChangeRecord{Ref: v.Ref, Op: model.OpCreate, FromRevision: model.Natural64(0), ChangedPaths: []string{"*"}})
	}
	slices.SortFunc(names, func(a, b driver.NameFact) int { return cmp.Compare(a.Spelling, b.Spelling) })
	if err := driver.StageNameFacts(ctx, tx, names); err != nil {
		return model.Changeset{}, err
	}
	if err := tx.PutDerived(ctx, driver.DerivedAncestorClosure, nil, roots); err != nil {
		return model.Changeset{}, err
	}
	if err := tx.BumpSentinels(ctx, sentinels); err != nil {
		return model.Changeset{}, err
	}
	return tx.Commit(ctx, header)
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
	if f.migrated {
		catalog, err := ontology.DecodeSource(source.Body)
		if err != nil {
			t.Fatal(err)
		}
		catalog.CoverageRevision = &source.Revision
		source.Body = asJSON(t, catalog)
	}
	req := pipeline.ProtectedApplyRequest{BaseRevision: m.Head, Source: pipeline.ProtectedRecordChange{Ref: source.Ref, Kind: source.Kind, FromRevision: f.source.Revision, Before: f.source.Body, After: source.Body}}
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
			if err := d.ReadNodeCore(edited.Body); err != nil {
				t.Fatal(err)
			}
			// Retained images can have a legacy parent-child link and no
			// canonical parent index entry. Preserve each source independently.
			var links []driver.SourceLink
			for _, link := range d.Links {
				if link.TargetKind == model.LinkTargetExternal {
					continue
				}
				indexes, err := f.snap.Effective(d.Project).CheckEdge(link.Kind, link.Properties)
				if err != nil {
					t.Fatal(err)
				}
				links = append(links, driver.SourceLink{Kind: link.Kind, To: link.To, Properties: link.Properties, Indexes: indexes})
			}
			status, _ := d.Fields["status"].(string)
			err = writer.PutProjectGraphRecord(ctx, *edited, d.Parent, links, d.Project, driver.EdgePropertyEndpoint{Type: d.Type, Status: status, Archived: d.Archived})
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
	f.refreshCatalog(t)
	return timing
}

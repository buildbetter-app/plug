package scoperehearsal

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/core/sourceprovenance"
	"github.com/buildbetter-app/plugs/internal/integration/converterroundtrip"
	"github.com/buildbetter-app/plugs/internal/integration/graphcertfixture"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

func TestShadowRehearsesAdmittedNativeSourceAndReopensProviderRoutes(t *testing.T) {
	ctx := context.Background()
	runfile := func(key string) string {
		return filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"), os.Getenv(key))
	}
	dir := t.TempDir()
	backup := filepath.Join(dir, "received.db")
	capture, _ := graphcertfixture.Capture(t, runfile("SCOPE_NATIVE_CAPTURE"), 3)
	archive, err := dumpformat.ReadNativeCaptureSetDirectory(ctx, capture, dumpformat.NativeCaptureSetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer archive.ReleaseNativeDecoded()
	project := archive.Manifest().Projects[0].Prefix
	profile := graphcertfixture.Plan(t, archive, driver.CheckpointLifetimeRestart)
	const importMethod, importKey = "offline.restore.import", "0011223344556677889900aabbccddee"
	owner := model.PrincipalRef{Kind: "user", ID: "restore-admin"}
	request := map[string]any{
		"format": "plug-native-receiving-request/1", "archive_sha256": archive.SHA256(),
		"source_store_id": archive.Manifest().StoreID, "projects": []string{project},
		"admission":       driver.RestoreImportAdmission{Mode: "authenticated", Actor: owner, Authority: "restore-admin", AdmissionDigest: graphcertfixture.Hash([]byte("scope-import-test"))},
		"idempotency_key": importKey, "source_plan": profile, "restore_mode": "full",
	}
	req := filepath.Join(dir, "request.json")
	if err := os.WriteFile(req, testJSON(t, request), 0600); err != nil {
		t.Fatal(err)
	}
	binary := runfile("SCOPE_NATIVE_RECEIVER")
	raw, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, binary, "--driver", "sqlite", "--target", backup, "--capture-set", capture, "--request", req, "--expected-binary-sha256", graphcertfixture.Hash(raw))
	cmd.Dir = dir
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("receive disposable source: %v: %s", err, output)
	}

	issuer, err := driver.PrincipalKey(owner)
	if err != nil {
		t.Fatal(err)
	}
	ageImportedReceipt(t, backup, issuer, importMethod, importKey)
	store := openSQLite(t, backup)
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{At: &meta.Head, Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	requireAgedImportReceipt(t, reader, issuer, importMethod, importKey, meta.Head)
	checkpoint, err := store.(driver.CheckpointStore).LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
	if err != nil {
		t.Fatal(err)
	}
	_, _, logical, err := driver.ReadSourcePlaneCheckpointEnvelope(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := sourceprovenance.SourceOriginDigest(ctx, logical)
	if err != nil || origin == "" {
		t.Fatalf("invalid fixture checkpoint origin: %v", err)
	}
	rows, err := reader.Get(ctx, []model.Ref{model.RefByID("ontology/beads-import", "0")})
	if err != nil || len(rows) != 1 {
		t.Fatalf("imported ontology: %v, rows=%d", err, len(rows))
	}
	if len(profile.Entities) == 0 {
		t.Fatal("native capture has no durable inputs")
	}
	beads, err := reader.Get(ctx, []model.Ref{model.RefByID(profile.Entities[0].TargetID, "0")})
	if err != nil || len(beads) != 1 {
		t.Fatalf("read admitted bead: %v", err)
	}
	var node struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(beads[0].Body, &node); err != nil || node.Type == "" {
		t.Fatalf("admitted node type: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	source, err := ontology.DecodeSource(rows[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	snap, issues := source.Candidate(rows[0].Revision)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	doc := snap.Effective(project).LegacyBeadsRestore().Document()
	// The fixture explicitly adopts the Beads template policy at the boundary.
	for key, wf := range doc.Workflows {
		for _, rule := range wf.Transitions {
			for i, guard := range rule.Guards {
				if guard.Kind == ontology.NotTemplate {
					rule.Guards[i] = ontology.Guard{Kind: ontology.FieldEquals, Field: "fields.template", Value: false}
				}
			}
		}
		doc.Workflows[key] = wf
	}
	work := doc.Workflows[doc.Types[node.Type].Workflow]
	work.Transitions = nil
	work.ReadyOrder = nil
	doc.Workflows["collection"] = work
	listReady := false
	doc.Types["collection"] = ontology.Type{Name: "Collection", Workflow: "collection", ReadyEligible: &listReady}
	const closeType, openStatus, closedStatus = "close-canary", "canary-open", "canary-closed"
	doc.Statuses[openStatus] = ontology.Status{Name: "Canary open", Category: ontology.Unstarted}
	doc.Statuses[closedStatus] = ontology.Status{Name: "Canary closed", Category: ontology.Completed, Outcome: ontology.Success}
	doc.Workflows[closeType] = ontology.Workflow{
		Statuses: []string{openStatus, closedStatus}, Initial: openStatus,
		Slots:       map[ontology.Slot]string{ontology.Close: closedStatus, ontology.Reopen: openStatus},
		Transitions: []ontology.Rule{{From: []string{openStatus}, To: closedStatus, Guards: []ontology.Guard{{Kind: ontology.NoOpenChildren}, {Kind: ontology.NoOpenBlockers}}}},
	}
	doc.Types[closeType] = ontology.Type{Name: "Close canary", Workflow: closeType, ReadyEligible: &listReady}
	doc.ScopeTypes = map[string]ontology.ScopeType{
		"collection": {
			NodeType: "collection",
			Active:   ontology.ScopeActivity{StatusCategories: []ontology.Category{doc.Statuses[work.Initial].Category}},
		},
	}
	doc.EdgeKinds = map[string]ontology.EdgeKind{"assignment": {}}
	one := 1
	doc.ScopeRelations = map[string]ontology.ScopeRelation{
		"ownership": {
			SourceTypes: []string{node.Type}, EdgeKind: "assignment",
			TargetScopeTypes: []string{"collection"}, Directed: true,
			Membership: ontology.ScopeMembership{
				Active:  ontology.ScopeCardinality{Min: 1, Max: &one},
				Overlay: ontology.ScopeOverlay{Mode: ontology.ScopeOverlayAllAgree},
			},
		},
	}
	spec := specification{
		OntologyID: rows[0].Ref.ID,
		Candidate:  testJSON(t, ontology.Source{Base: doc, Plugins: source.Plugins}),
		Membership: scopemigration.Config{
			Time:      time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC),
			Principal: model.PrincipalRef{Kind: "system", ID: "rehearsal"},
			Relation:  "ownership", EdgeKind: "assignment",
			SourceTypes: []string{node.Type}, TargetType: "collection",
			Targets: map[string]scopemigration.Target{project: {ID: "scope-a"}},
		},
	}
	specPath := filepath.Join(dir, "spec.json")
	if err := os.WriteFile(specPath, testJSON(t, spec), 0600); err != nil {
		t.Fatal(err)
	}
	var result bytes.Buffer
	budget := dumpformat.NewNativeDeltaBudget(0)
	if err := Run(dumpformat.WithNativeDeltaBudget(ctx, budget), []string{"-sqlite-backup", backup, "-spec", specPath, "-out", filepath.Join(dir, "trial")}, &result); err != nil {
		t.Fatal(err)
	}
	if usage := budget.Usage(); usage.PeakAccountedDecodedBytes == 0 || usage.CurrentAccountedDecodedBytes != 0 {
		t.Fatalf("rehearsal archive accounting: peak=%d retained=%d", usage.PeakAccountedDecodedBytes, usage.CurrentAccountedDecodedBytes)
	}
	var receipt report
	if err := json.Unmarshal(result.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	pins := receipt.Commitment.Pins.Providers
	head, err := meta.Head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	if len(pins) != 1 || pins[0].Generation != checkpoint.Generation || pins[0].OriginDigest != origin ||
		pins[0].InventoryDigest == "" || receipt.Memberships != len(profile.Entities) ||
		receipt.Commitment.Revision != head+1 || receipt.Commitment.PlanDigest == "" {
		t.Fatalf("reopened migration lost provider or memberships: %+v", receipt)
	}
	t.Run("warm ordinary close", func(t *testing.T) {
		ctx := t.Context()
		sourceRef := rows[0].Ref
		runtime, err := composition.Open(ctx, composition.Config{
			Driver: "sqlite", DSN: filepath.Join(dir, "trial", "shadow.sqlite"), Project: project, AuthMode: "anonymous",
			Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(sourceRef)},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer runtime.Close(context.Background())
		if !runtime.Service.SourceRuntimeInstalled() {
			t.Fatal("restored workflow runtime was not installed")
		}
		principal := model.PrincipalRef{Kind: "user", ID: "close-fixture"}
		canary := func(name, key string) model.Ref {
			t.Helper()
			commit, err := runtime.Service.Create(ctx, principal, service.CreateRequest{Type: closeType, Name: name}, model.WriteMeta{Project: project, IdempotencyKey: strings.Repeat(key, 32)})
			if err != nil || len(commit.Results) != 1 {
				t.Fatalf("create restored close canary: %+v, %v", commit, err)
			}
			return commit.Results[0].Ref
		}
		startup := canary("Startup-warmed ordinary close", "1")
		reused := canary("Reused ordinary close", "2")
		cold := canary("Cold ordinary close after clearing", "5")
		warm := canary("Warm ordinary close after refill", "6")
		probe := &checkpointPayloadReads{}
		measured := driver.WithReadWorkObserver(ctx, probe)
		closeCanary := func(ref model.Ref, key string) model.Revision {
			t.Helper()
			commit, err := runtime.Service.Close(measured, principal, service.CloseRequest{ID: ref}, model.WriteMeta{Project: project, IdempotencyKey: strings.Repeat(key, 32)})
			if err != nil || len(commit.Results) != 1 {
				t.Fatalf("close restored canary: %+v, %v", commit, err)
			}
			return commit.Revision
		}
		startupRevision := closeCanary(startup, "3")
		if got := probe.Load(); got != 0 {
			t.Fatalf("startup-warmed source close payload reads=%d, want zero", got)
		}
		reusedRevision := closeCanary(reused, "4")
		if probe.Load() != 0 || reusedRevision == startupRevision {
			t.Fatalf("reused source close: head=%s startup=%s payload reads=%d", reusedRevision, startupRevision, probe.Load())
		}
		runtime.Service.ShutdownWorkflowCaches()
		probe.Store(0)
		coldRevision := closeCanary(cold, "7")
		if got := probe.Load(); got != 1 || coldRevision == reusedRevision {
			t.Fatalf("source close after clearing: head=%s previous=%s payload reads=%d, want one validated cache fill", coldRevision, reusedRevision, got)
		}
		probe.Store(0)
		warmRevision := closeCanary(warm, "8")
		if probe.Load() != 0 || warmRevision == coldRevision {
			t.Fatalf("warm source close: head=%s cold=%s payload reads=%d", warmRevision, coldRevision, probe.Load())
		}
		reader, err := runtime.Store.Read(ctx, driver.View{Incarnation: receipt.Commitment.Pins.Incarnation})
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		if *reader.Snapshot().At != warmRevision {
			t.Fatalf("warm source close head=%s want %s", *reader.Snapshot().At, warmRevision)
		}
		for _, ref := range []model.Ref{startup, reused, cold, warm} {
			checkClosedStatus(t, ctx, reader, ref, closedStatus)
		}
		stored, err := reader.Get(ctx, []model.Ref{sourceRef})
		if err != nil || len(stored) != 1 {
			t.Fatalf("reopened source ontology: %v, %v", stored, err)
		}
		authored, err := ontology.DecodeSource(stored[0].Body)
		if err != nil {
			t.Fatal(err)
		}
		compiled, problems := service.CompileStoredOntology(ctx, reader, stored[0], authored)
		if len(problems) != 0 {
			t.Fatalf("CompileStoredOntology after warm source close: %+v", problems)
		}
		image, err := scopecoverage.ReadClosure(ctx, reader, stored[0], compiled, project)
		if err != nil || image.Binding.WorkflowGeneration != pins[0].Generation || !slices.ContainsFunc(image.Rows, func(row scopeclosure.Row) bool {
			return row.Relation == "ownership" && row.Ancestor == "scope-a" && row.Member == profile.Entities[0].TargetID
		}) {
			t.Fatalf("warm source close closure: %+v, %v", image, err)
		}
	})
}

func TestShadowRehearsesAgedLegacySingleTarSourceAndReleasesDecodedBudget(t *testing.T) {
	ctx := t.Context()
	data, err := os.ReadFile(filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"), os.Getenv("SCOPE_LEGACY_TAR")))
	if err != nil {
		t.Fatal(err)
	}
	archive, err := dumpformat.Read(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer archive.ReleaseNativeDecoded()
	if archive.HasNativeDelta() {
		t.Fatal("expected a legacy single-tar source")
	}

	path := filepath.Join(t.TempDir(), "legacy.sqlite")
	open := func(ctx context.Context) (driver.Store, error) {
		return (sqlite.Driver{}).Open(ctx, driver.Config{DSN: path})
	}
	store := openSQLite(t, path)
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "legacy-import-fixture", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	plan := graphcertfixture.Plan(t, archive, driver.CheckpointLifetimeRestart)
	plan.Target.StoreID, plan.Target.Incarnation = string(meta.StoreID), meta.Incarnation
	plan.Dispositions[0].Statuses = []driver.SourcePlaneStringPairV1{{From: "deferred", To: "backlog"}}
	const method, key = "offline.restore.import", "11223344556677889900aabbccddeeff"
	owner := model.PrincipalRef{Kind: "user", ID: "restore-admin"}
	profile, err := converterroundtrip.BindValidatedSourceImport(ctx, archive, driver.RestoreImportProfile{
		Admission:     driver.RestoreImportAdmission{Mode: "authenticated", Actor: owner, Authority: owner.ID, AdmissionDigest: hashBytes([]byte("legacy rehearsal fixture"))},
		SourceStoreID: driver.StoreID(plan.SourceStoreID), ArchiveDigest: plan.ArchiveSHA256,
		Method: method, IdempotencyKey: key, HistoryMode: driver.RestoreHistoryModeSnapshot,
	}, plan)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := converterroundtrip.RestoreValidatedImportWithLease(ctx, archive, store, lease, profile)
	if err != nil {
		t.Fatal(err)
	}
	defer imported.Close()
	origin := imported.SourceOriginSHA256()
	if origin == "" || imported.SourcePlanes == nil || len(imported.SourcePlanes.Providers) != 1 {
		t.Fatal("fixture import did not verify its source checkpoint")
	}
	generation := imported.SourcePlanes.Providers[0].Origin.InitialGeneration

	source := model.RefByID("ontology/legacy-rehearsal", "0")
	project := archive.Manifest().Projects[0].Prefix
	mirror := model.RefByID(driver.SourcePlaneMirrorIDV1("edge", project, "dependencies", "legacy-blocks"), "0")
	mirrorBody := testJSON(t, map[string]any{
		"from": "b24-timer", "to": "b24-upstream", "type": "blocks",
		"source_key": map[string]string{"project": project, "table": "dependencies", "id": "legacy-blocks"},
	})
	seeded, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{
		{Ref: source, Kind: "ontology", Op: model.OpCreate, Body: testJSON(t, ontology.Source{Base: ontology.DefaultDocument()})},
		{Ref: mirror, Kind: "edge", Op: model.OpCreate, Body: mirrorBody},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	issuer, err := driver.PrincipalKey(owner)
	if err != nil {
		t.Fatal(err)
	}
	ageImportedReceipt(t, path, issuer, method, key)
	aged := openSQLite(t, path)
	t.Cleanup(func() { _ = aged.Close() })
	reader, err := aged.Read(ctx, driver.View{Incarnation: imported.Restored.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	requireAgedImportReceipt(t, reader, issuer, method, key, imported.Restored.Head)
	if err := errors.Join(reader.Close(), aged.Close()); err != nil {
		t.Fatal(err)
	}
	head, err := seeded.Revision.Uint64()
	if err != nil {
		t.Fatal(err)
	}

	doc := ontology.DeclaredDefaultDocument()
	collection := doc.Types["issue"]
	collection.Name = "Collection"
	doc.Types["collection"] = collection
	doc.ScopeTypes = map[string]ontology.ScopeType{
		"collection": {NodeType: "collection", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}},
	}
	doc.EdgeKinds = map[string]ontology.EdgeKind{"assignment": {}}
	one := 1
	doc.ScopeRelations = map[string]ontology.ScopeRelation{
		"ownership": {SourceTypes: []string{"issue"}, TargetScopeTypes: []string{"collection"}, EdgeKind: "assignment", Directed: true,
			Membership: ontology.ScopeMembership{Active: ontology.ScopeCardinality{Min: 1, Max: &one}, Overlay: ontology.ScopeOverlay{Mode: ontology.ScopeOverlayAllAgree}}},
	}
	spec := specification{
		OntologyID: source.ID, Candidate: testJSON(t, ontology.Source{Base: doc}),
		Membership: scopemigration.Config{
			Time: time.Now().UTC(), Principal: owner, Relation: "ownership", EdgeKind: "assignment",
			SourceTypes: []string{"issue"}, TargetType: "collection",
			Targets: map[string]scopemigration.Target{project: {ID: "scope-legacy"}},
		},
	}
	budget := dumpformat.NewNativeDeltaBudget(0)
	result, _, err := rehearse(dumpformat.WithNativeDeltaBudget(ctx, budget), open, spec)
	if err != nil {
		t.Fatal(err)
	}
	pins := result.Commitment.Pins.Providers
	if len(pins) != 1 || pins[0].Generation != generation || pins[0].OriginDigest != origin || result.Commitment.Revision != head+1 {
		t.Fatalf("single-tar cutover revision=%d, pins=%+v, want revision=%d, generation=%d, origin=%s", result.Commitment.Revision, pins, head+1, generation, origin)
	}
	if usage := budget.Usage(); usage.PeakAccountedDecodedBytes == 0 || usage.CurrentAccountedDecodedBytes != 0 {
		t.Fatalf("single-tar archive accounting: peak=%d retained=%d", usage.PeakAccountedDecodedBytes, usage.CurrentAccountedDecodedBytes)
	}

	runtime, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: project, AuthMode: "anonymous",
		Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(source)},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close(context.Background())
	seal := result.Commitment
	base := driver.CoreSnapshotExpectation{StoreID: driver.StoreID(seal.Pins.StoreID), Incarnation: seal.Pins.Incarnation, Head: model.Natural64(seal.Revision)}
	// A pending mutation to the mirror must be refused before a rebuild can
	// interpret its old revision as permission to omit it.
	for _, body := range [][]byte{mirrorBody, nil} {
		change := driver.Record{Ref: mirror, Kind: "edge", Revision: seeded.Revision, Body: body}
		if _, err := scopemigration.PrepareCoverageRefresh(ctx, runtime.Store, base, []driver.Record{change}, nil, runtime.Service.ScopeSourceAdmission); !errors.Is(err, driver.ErrUnsupported) {
			t.Fatalf("pending imported edge mutation: %v", err)
		}
	}
	// Creating a new endpoint forces the ordinary writer to rebuild coverage.
	commit, err := runtime.Service.Create(ctx, owner, service.CreateRequest{Type: "collection", Name: "After cutover"}, model.WriteMeta{Project: project, IdempotencyKey: strings.Repeat("1", 32)})
	if err != nil || commit.Revision != model.Natural64(seal.Revision+1) {
		t.Fatalf("ordinary write with retained dependency mirror: revision=%s, %v", commit.Revision, err)
	}
	current, err := runtime.Store.Read(ctx, driver.View{Incarnation: base.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	rows, readErr := current.Get(ctx, []model.Ref{mirror})
	if err := errors.Join(readErr, current.Close()); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Revision != seeded.Revision || !bytes.Equal(rows[0].Body, mirrorBody) {
		t.Fatalf("cutover or refresh changed the imported edge: %+v", rows)
	}
}

func requireAgedImportReceipt(t *testing.T, reader driver.Reader, issuer, method, key string, revision model.Revision) {
	t.Helper()
	ctx := t.Context()
	if replay, err := reader.IdempotencyByKey(ctx, issuer, "", method, key); err != nil || replay != nil {
		t.Fatalf("ordinary replay returned the aged fixture receipt: found=%t, err=%v", replay != nil, err)
	}
	retained, err := driver.ReadNativeReverseReceipt(driver.WithRetainedSourceRead(ctx), reader, issuer, "", method, key, nil)
	if err != nil || retained == nil || retained.RequestHash == "" || retained.Commit.Revision != revision {
		t.Fatalf("original import receipt unavailable after expiry: %v", err)
	}
}

func ageImportedReceipt(t *testing.T, path, issuer, method, key string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	scope := string(driver.ReceiptScopeKey(issuer, "", method, key))
	result, err := db.ExecContext(t.Context(), "UPDATE replays SET created=? WHERE scope=?", time.Now().Add(-2*driver.IdempotencyWindow-time.Second).UnixNano(), scope)
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		t.Fatalf("aged %d import receipts, want one: %v", count, err)
	}
}

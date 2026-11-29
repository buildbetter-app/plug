package scoperehearsal

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/integration/graphcertfixture"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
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
	request := map[string]any{
		"format": "plug-native-receiving-request/1", "archive_sha256": archive.SHA256(),
		"source_store_id": archive.Manifest().StoreID, "projects": []string{project},
		"admission":       driver.RestoreImportAdmission{Mode: "authenticated", Actor: model.PrincipalRef{Kind: "user", ID: "restore-admin"}, Authority: "restore-admin", AdmissionDigest: graphcertfixture.Hash([]byte("scope-import-test"))},
		"idempotency_key": "0011223344556677889900aabbccddee", "source_plan": profile,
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

	store := openSQLite(t, backup)
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{At: &meta.Head, Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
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
	if err := Run(ctx, []string{"-sqlite-backup", backup, "-spec", specPath, "-out", filepath.Join(dir, "trial")}, &result); err != nil {
		t.Fatal(err)
	}
	var receipt report
	if err := json.Unmarshal(result.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	pins := receipt.Commitment.Pins.Providers
	if len(pins) != 1 || pins[0].Generation == 0 || pins[0].OriginDigest == "" || pins[0].InventoryDigest == "" || receipt.Memberships != len(profile.Entities) {
		t.Fatalf("reopened migration lost provider or memberships: %+v", receipt)
	}
	t.Logf("admitted source scopes=%d memberships=%d provider generation=%d retained history=%s", receipt.Scopes, receipt.Memberships, pins[0].Generation, receipt.RetainedHistorySHA256)
}

package composition

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/restore"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/integration/converterroundtrip"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

func sourcePlaneArchiveForTest(t *testing.T) ([]byte, *dumpformat.Archive) {
	t.Helper()
	base, _, _ := compositionSyntheticArchive(t)
	members := map[string][]byte{}
	reader := tar.NewReader(bytes.NewReader(base))
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		members[header.Name], err = io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	var manifest map[string]any
	if err := json.Unmarshal(members["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	manifest["source_plane_address_contract"] = dumpformat.SourcePlaneAddressContract
	archiveFamilies := map[string]bool{
		dumpformat.EphemeralEntityTable:       true,
		dumpformat.EphemeralDependencyTable:   true,
		dumpformat.EphemeralLabelTable:        true,
		dumpformat.EphemeralCommentTable:      true,
		dumpformat.EphemeralEventTable:        true,
		dumpformat.EphemeralChildCounterTable: true,
		"custom_statuses":                     true,
		"custom_types":                        true,
	}
	for _, entry := range manifest["sources"].([]any) {
		source := entry.(map[string]any)
		if archiveFamilies[source["family"].(string)] {
			source["action"] = "archive"
		}
	}
	for _, entry := range manifest["kind_registry"].([]any) {
		kind := entry.(map[string]any)
		if kind["name"] == "edge" {
			kind["version"] = json.Number("3")
		}
	}
	var edge map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(members["records/edge.ndjson"]), &edge); err != nil {
		t.Fatal(err)
	}
	edge["source"].(map[string]any)["fields"].(map[string]any)[dumpformat.EphemeralDependencyTargetField] = nil
	edgeBytes, err := json.Marshal(edge)
	if err != nil {
		t.Fatal(err)
	}
	members["records/edge.ndjson"] = append(edgeBytes, '\n')
	files := manifest["files"].(map[string]any)
	file := files["records/edge.ndjson"].(map[string]any)
	file["size"] = json.Number(strconv.Itoa(len(members["records/edge.ndjson"])))
	file["sha256"] = digestBytesForGateTest(members["records/edge.ndjson"])
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	members["manifest.json"] = append(manifestBytes, '\n')
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	names := make([]string, 0, len(members)-1)
	for name := range members {
		if name != "manifest.json" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	names = append([]string{"manifest.json"}, names...)
	for _, name := range names {
		member := members[name]
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(member)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(member); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	data := output.Bytes()
	archive, err := dumpformat.Read(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return data, archive
}

func digestBytesForGateTest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func nativeImportAdapterForTest(t *testing.T, marked bool) (*restoreImportAdapter, driver.Store, driver.ActiveLease, []byte) {
	t.Helper()
	data, _, _ := compositionSyntheticArchive(t)
	store, err := (memory.Driver{}).Open(context.Background(), driver.Config{})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := store.Lease(context.Background(), "source-import-gate-test", driver.LeaseTTL)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	a := &restoreImportAdapter{
		store:             store,
		lease:             lease,
		authMode:          "anonymous",
		beadsImportMarked: marked,
		presence: restore.PresenceVerifierFunc(func(context.Context, string, string, restore.Presence) error {
			return nil
		}),
		planner: func(ctx context.Context, input io.Reader) (converterroundtrip.ImportInspection, error) {
			return converterroundtrip.InspectImport(ctx, input)
		},
	}
	return a, store, lease, data
}

func TestNativeRestoreBypassesBeadsDestinationGate(t *testing.T) {
	a, store, lease, data := nativeImportAdapterForTest(t, false)
	defer func() {
		_ = lease.Release(context.Background())
		_ = store.Close()
	}()
	archive, err := dumpformat.Read(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	report, err := a.importValidatedArchive(context.Background(), model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}, data, RestoreImportRequest{
		IdempotencyKey: strings.Repeat("n", 32),
		HistoryMode:    driver.RestoreHistoryModeSnapshot,
		Presence:       restore.Presence{"proof": "native"},
	}, archive)
	if err != nil {
		t.Fatalf("native restore was routed through the Beads gate: %v", err)
	}
	defer report.Close()
	if report.Restored.Head.IsZero() {
		t.Fatal("native restore did not publish a commit")
	}
}

func TestUnmarkedSourceImportRefusesBeforeMutation(t *testing.T) {
	data, archive := sourcePlaneArchiveForTest(t)
	store, err := (memory.Driver{}).Open(context.Background(), driver.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	lease, err := store.Lease(context.Background(), "source-import-refusal-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(context.Background())
	before, err := store.Meta(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a := &restoreImportAdapter{store: store, lease: lease}
	_, err = a.importValidatedArchive(context.Background(), model.PrincipalRef{}, data, RestoreImportRequest{}, archive)
	var mismatch driver.ErrRestoreBindingMismatch
	if !errors.As(err, &mismatch) || mismatch.Field != "destination.beadsImport" {
		t.Fatalf("err=%v mismatch=%+v", err, mismatch)
	}
	after, err := store.Meta(context.Background())
	if err != nil || before != after {
		t.Fatalf("unmarked refusal mutated target: before=%+v after=%+v err=%v", before, after, err)
	}
}

func TestMarkedSourceImportDoesNotUseDestinationGate(t *testing.T) {
	data, archive := sourcePlaneArchiveForTest(t)
	// A marked destination reaches source-plane adapter validation instead of
	// the destination refusal. The missing installer is the next typed seam.
	a := &restoreImportAdapter{beadsImportMarked: true, nativeOntology: false}
	_, err := a.importValidatedArchive(context.Background(), model.PrincipalRef{}, data, RestoreImportRequest{}, archive)
	if !errors.Is(err, converterroundtrip.ErrRestoreUnavailable) {
		t.Fatalf("marked destination did not reach source-plane validation: %v", err)
	}
}

func TestBindUsesLoadedOntologyForBeadsImportGate(t *testing.T) {
	ctx := context.Background()
	migrationRevision := model.Natural64(1)
	body, err := service.MarshalOntologySource(service.OntologySource{
		Base: ontology.DeclaredDefaultDocument(), MigrationRevision: &migrationRevision,
	})
	if err != nil {
		t.Fatal(err)
	}
	store := seedConfiguredStore(t, "ontology", body)
	calls := 0
	runtime, err := Open(ctx, Config{
		StoreFactory: func(context.Context, string, driver.Config) (driver.Store, error) { return store, nil },
		Ontology: &OntologyConfig{Source: func(string) (model.Ref, error) {
			calls++
			if calls == 1 {
				return configuredOntologyRef, nil
			}
			// The canonical import source is absent. It cannot borrow the
			// migration revision from the record selected on the first call.
			return model.RefByID(converterroundtrip.ImportedOntologySourceID, model.Natural64(0)), nil
		}},
	})
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(ctx) })
	if calls != 1 {
		t.Errorf("ontology source called %d times during bind, want 1", calls)
	}
	if runtime.ontologyRuntime.EdgeOntology(DefaultProject).LegacyContract() {
		t.Error("bind did not install the migrated ontology selected by the first locator call")
	}
	if runtime.restoreImport.beadsImportMarked {
		t.Error("restore destination was marked without loading the canonical import source")
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/integration/graphcertfixture"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// Independently recorded SHA-256 values of the deployed control pair. Update
// these together only when qualifying against a different verified deployment.
const (
	deployedPlugSHA256     = "7f2ab079bd65d41e942787ba20bf3a7a180e9397ff075d41c5f49677816d3641"
	deployedReceiverSHA256 = "79b3ac62050397ae92666d28952e398b5cc65f6d569e84db8edc612b5e6d4638"
)

// This qualification needs independently supplied copies of the deployed
// executables. Normal builds have neither and still run the hermetic tests.
func TestExecutablePrecutoverBeadsBinaryEquivalence(t *testing.T) {
	serverInput, receiverInput := os.Getenv("PLUG_CONTROL_BINARY"), os.Getenv("PLUG_CONTROL_RECEIVER")
	if serverInput == "" && receiverInput == "" {
		t.Skip("set PLUG_CONTROL_BINARY and PLUG_CONTROL_RECEIVER to test a deployed build")
	}
	controlDir := t.TempDir()
	controlServer, controlReceiver := filepath.Join(controlDir, "plug"), filepath.Join(controlDir, "native-receive")
	if err := stageParityControl(serverInput, controlServer, deployedPlugSHA256); err != nil {
		t.Fatal(err)
	}
	if err := stageParityControl(receiverInput, controlReceiver, deployedReceiverSHA256); err != nil {
		t.Fatal(err)
	}
	runfile := func(key string) string {
		file := os.Getenv(key)
		if file == "" {
			t.Fatalf("missing Bazel runfile %s", key)
		}
		return filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"), file)
	}
	capture, imported := graphcertfixture.Capture(t, runfile("PRE_CUTOVER_FIXTURE"), 3)
	archive, err := dumpformat.ReadNativeCaptureSetDirectory(context.Background(), capture, dumpformat.NativeCaptureSetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer archive.ReleaseNativeDecoded()
	project := archive.Manifest().Projects[0].Prefix
	request := graphcertfixture.JSON(t, map[string]any{
		"format":         "plug-native-receiving-request/1",
		"archive_sha256": archive.SHA256(), "source_store_id": archive.Manifest().StoreID, "projects": []string{project},
		"admission":       driver.RestoreImportAdmission{Mode: "authenticated", Actor: model.PrincipalRef{Kind: "user", ID: "restore-admin"}, Authority: "restore-admin", AdmissionDigest: strings.Repeat("a", 64)},
		"idempotency_key": strings.Repeat("b", 32),
		"source_plan":     graphcertfixture.Plan(t, archive, driver.CheckpointLifetimeRestart),
	})
	requestPath := filepath.Join(t.TempDir(), "request.json")
	if err := os.WriteFile(requestPath, request, 0600); err != nil {
		t.Fatal(err)
	}
	restore := func(receiver, binaryHash string) (string, restoreDigests) {
		t.Helper()
		db := filepath.Join(t.TempDir(), "received.db")
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, receiver, "--driver", "sqlite", "--target", db, "--capture-set", capture, "--request", requestPath, "--expected-binary-sha256", binaryHash)
		cmd.Dir = t.TempDir()
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		raw, err := cmd.Output()
		if err != nil {
			t.Fatalf("receiver %s: %v: %s", binaryHash, err, &stderr)
		}
		var receipt struct {
			Binary       string `json:"binary_sha256"`
			Request      string `json:"request_sha256"`
			Archive      string `json:"archive_sha256"`
			Verification struct {
				Reopened bool `json:"reopened_byte_readback"`
			} `json:"capture_set_verification"`
		}
		if err := json.Unmarshal(raw, &receipt); err != nil || receipt.Binary != binaryHash || receipt.Archive != archive.SHA256() || receipt.Request != graphcertfixture.Hash(request) || !receipt.Verification.Reopened {
			t.Fatalf("receiver returned invalid readback receipt: %+v, %v", receipt, err)
		}
		digests := readParityRestore(t, db)
		if digests.Archive != receipt.Archive {
			t.Fatal("stored archive digest differs from receiver receipt")
		}
		t.Logf("receiver SHA256=%s archive=%s derived=%s ontology=%s", binaryHash, digests.Archive, digests.Derived, digests.Ontology)
		return db, digests
	}
	seedPath, controlDigests := restore(controlReceiver, deployedReceiverSHA256)
	candidateReceiver := runfile("PRE_CUTOVER_RECEIVER")
	_, candidateDigests := restore(candidateReceiver, graphcertfixture.Hash(readParityFile(t, candidateReceiver)))
	if candidateDigests != controlDigests {
		t.Fatalf("restore commitments differ: deployed=%+v candidate=%+v", controlDigests, candidateDigests)
	}

	// The disposable receiver has closed its database and checkpointed its WAL.
	// Copy that one physical seed into each directory, so incarnation, imported
	// rows, checkpoint, receipts and allocator state are exactly the same.
	if info, err := os.Stat(seedPath + "-wal"); err == nil && info.Size() != 0 || err != nil && !os.IsNotExist(err) {
		t.Fatalf("seed still has an uncheckpointed WAL: %v", err)
	}
	seed := readParityFile(t, seedPath)
	var control parityRun
	for i, serverBinary := range []string{controlServer, plugBinary(t)} {
		dir := t.TempDir()
		db := filepath.Join(dir, "test.db")
		if err := os.WriteFile(db, seed, 0600); err != nil {
			t.Fatal(err)
		}
		if actual := readParityFile(t, db); !bytes.Equal(seed, actual) {
			t.Fatal("database clone differs from closed control seed")
		}
		if err := os.Mkdir(filepath.Join(dir, ".plug"), 0700); err != nil {
			t.Fatal(err)
		}
		config := "driver: sqlite\ndsn: test.db\nlisten: 127.0.0.1:0\nproject: " + project + "\nontology.source: ontology/beads-import\nui: false\n"
		if err := os.WriteFile(filepath.Join(dir, ".plug/config.yaml"), []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		t.Logf("server SHA256=%s initial SQLite SHA256=%s", graphcertfixture.Hash(readParityFile(t, serverBinary)), graphcertfixture.Hash(seed))
		server := startPlugServerBinary(t, dir, false, serverBinary)
		t.Cleanup(func() { server.stop(t) })
		run := observeParity(t, server.endpoint, project, imported)
		server.stop(t)
		if i == 0 {
			control = run
		} else if !reflect.DeepEqual(control, run) {
			t.Fatalf("behavior differs:\ndeployed=%s\ncandidate=%s", graphcertfixture.JSON(t, control), graphcertfixture.JSON(t, run))
		}
	}
}

// Stage exactly the bytes that matched the deployment pin. The source path can
// then be replaced without changing the executable used by this qualification.
func stageParityControl(source, dest, expectedSHA256 string) error {
	if !filepath.IsAbs(source) {
		return fmt.Errorf("%s control requires an absolute executable path", filepath.Base(dest))
	}
	raw, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	if actual := graphcertfixture.Hash(raw); actual != expectedSHA256 {
		return fmt.Errorf("%s control SHA-256 mismatch: got %s, want %s", filepath.Base(dest), actual, expectedSHA256)
	}
	return os.WriteFile(dest, raw, 0500)
}

func TestPrecutoverParityControlIdentity(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "supplied")
	if err := os.WriteFile(source, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ role, pin string }{
		{"plug", deployedPlugSHA256},
		{"native-receive", deployedReceiverSHA256},
	} {
		t.Run(tc.role+"-rejects-different-bytes", func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), tc.role)
			err := stageParityControl(source, dest, tc.pin)
			if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
				t.Fatalf("unverified control accepted: %v", err)
			}
			if _, err := os.Stat(dest); !os.IsNotExist(err) {
				t.Fatalf("unexpected staged control: %v", err)
			}
		})
	}
	// SHA-256("abc") permits a hermetic positive test without a deployed binary.
	const abcSHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	dest := filepath.Join(dir, "verified")
	if err := stageParityControl(source, dest, abcSHA256); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("changed after verification"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := string(readParityFile(t, dest)); got != "abc" {
		t.Fatalf("staged bytes changed with the supplied file: %q", got)
	}
}

func readParityFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type restoreDigests struct{ Archive, Derived, Ontology string }

func readParityRestore(t *testing.T, path string) restoreDigests {
	t.Helper()
	ctx := context.Background()
	store, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ref := func(s string) model.Ref { return model.RefByID(s, model.Natural64(0)) }
	rows, err := driver.GetNativeHeadRecords(ctx, r, []model.Ref{ref("restore/archive"), ref("ontology/beads-import")})
	if err != nil || len(rows) != 2 {
		t.Fatalf("missing durable restore/ontology evidence: %d rows, %v", len(rows), err)
	}
	var result restoreDigests
	for _, row := range rows {
		switch row.Ref.ID {
		case "restore/archive":
			var evidence struct {
				Archive string `json:"archive_sha256"`
				Derived string `json:"derived_sha256"`
			}
			if err := json.Unmarshal(row.Body, &evidence); err != nil {
				t.Fatal(err)
			}
			result.Archive, result.Derived = evidence.Archive, evidence.Derived
		case "ontology/beads-import":
			var body map[string]json.RawMessage
			if err := json.Unmarshal(row.Body, &body); err != nil {
				t.Fatal(err)
			}
			if _, exists := body["migrationRevision"]; exists || len(body["base"]) == 0 || len(body["overlays"]) == 0 {
				t.Fatal("seed lacks an unmarked installed Beads ontology with overlays")
			}
			result.Ontology = graphcertfixture.Hash(row.Body)
		}
	}
	if len(result.Archive) != 64 || len(result.Derived) != 64 || len(result.Ontology) != 64 {
		t.Fatalf("incomplete restore digest evidence: %+v", result)
	}
	return result
}

type parityRun struct {
	States         map[string]parityBead
	Refusals       map[string]json.RawMessage
	Ready, Claimed []string
}

type parityBead struct {
	Type, Project, Status string
	Revision              model.Revision
	Fields                map[string]any
}

func observeParity(t *testing.T, endpoint, project, imported string) parityRun {
	t.Helper()
	run := parityRun{States: map[string]parityBead{}, Refusals: map[string]json.RawMessage{}}
	sequence := 0
	call := func(method string, params map[string]any) sqliteRestartResponse {
		t.Helper()
		sequence++
		meta := map[string]any{"project": project, "agent": "binary-parity"}
		switch method {
		case "bead.create", "bead.update", "bead.close", "bead.claimNext":
			meta["idempotencyKey"] = fmt.Sprintf("%032x", sequence)
		}
		params["_meta"] = meta
		return sqliteRestartRPC(t, endpoint, "", method, params)
	}
	ref := func(id string) map[string]any { return map[string]any{"id": id} }
	get := func(id string) parityBead {
		t.Helper()
		raw := call("bead.get", map[string]any{"id": ref(id)}).result(t)
		var data struct{ Bead parityBead }
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if err := d.Decode(&data); err != nil {
			t.Fatal(err)
		}
		if data.Bead.Fields == nil || data.Bead.Project != project {
			t.Fatalf("incomplete bead.get: %s", raw)
		}
		return data.Bead
	}
	commitID := func(response sqliteRestartResponse) string {
		t.Helper()
		raw := response.result(t)
		var commit model.Commit
		if err := json.Unmarshal(raw, &commit); err != nil || len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
			t.Fatalf("missing write result: %s, %v", raw, err)
		}
		return commit.Results[0].Ref.ID
	}
	create := func(fields map[string]any) string {
		t.Helper()
		return commitID(call("bead.create", map[string]any{"type": "issue", "fields": fields}))
	}
	refuse := func(name, method string, params map[string]any, want string) {
		t.Helper()
		response := call(method, params)
		if response.Error == nil || response.Error.Data.Code != want {
			t.Fatalf("%s returned error=%v result=%s; want %s", name, response.Error, response.Result, want)
		}
		// Preserve the entire typed error. Only the tracing token and the exact
		// generated request target are allowed to differ between processes.
		failure := response.Error
		failure.Data.TraceID = ""
		if _, ok := failure.Data.Details["violations"].([]any); !ok {
			t.Fatalf("%s omitted its validation details: %+v", name, failure.Data)
		}
		if observed, present := failure.Data.Details["ref"]; present {
			target, ok := observed.(map[string]any)
			requestTarget := params["id"].(map[string]any)
			if !ok || target["id"] != requestTarget["id"] {
				t.Fatalf("%s refusal references %v, want the request target %v", name, observed, requestTarget)
			}
			target["id"] = "$request.id"
		}
		raw, err := json.Marshal(failure)
		if err != nil {
			t.Fatal(err)
		}
		run.Refusals[name] = raw
		t.Logf("%s stable RPC error=%s", name, raw)
	}
	check := func(name, id, status string, p int, template bool) {
		t.Helper()
		state := get(id)
		if state.Status != status || state.Fields["priority"] != json.Number(fmt.Sprint(p)) || state.Fields["template"] != template {
			t.Fatalf("%s: status or defaults changed: %+v", name, state)
		}
		run.States[name] = state
	}
	// The imported sparse row predates both servers and carries an explicit priority.
	before := get(imported)
	if before.Fields["priority"] == nil {
		t.Fatal("fixture has no historical priority")
	}
	run.States["imported before edit"] = before
	call("bead.update", map[string]any{"id": ref(imported), "fields": map[string]any{"title": "imported edit"}}).result(t)
	after := get(imported)
	if after.Fields["priority"] != before.Fields["priority"] || after.Fields["title"] != "imported edit" {
		t.Fatal("title-only edit changed historical priority")
	}
	run.States["imported after edit"] = after
	id := create(map[string]any{"title": "defaulted"})
	check("create", id, "open", 2, false)
	call("bead.update", map[string]any{"id": ref(id), "fields": map[string]any{"title": "edited default"}}).result(t)
	check("update", id, "open", 2, false)
	refuse("out of range", "bead.update", map[string]any{"id": ref(id), "fields": map[string]any{"priority": 5}}, "invalid_params")
	check("refused edit", id, "open", 2, false)
	if !reflect.DeepEqual(run.States["refused edit"], run.States["update"]) {
		t.Fatal("refused edit changed the stored bead")
	}
	call("bead.close", map[string]any{"id": ref(id)}).result(t)
	check("close", id, "closed", 2, false)
	templateID := create(map[string]any{"title": "template", "template": true, "priority": 0})
	check("template create", templateID, "open", 0, true)
	refuse("template close", "bead.close", map[string]any{"id": ref(templateID)}, "ontology_guard_failed")
	check("template after refused close", templateID, "open", 0, true)
	if !reflect.DeepEqual(run.States["template create"], run.States["template after refused close"]) {
		t.Fatal("guard refusal changed the template")
	}
	// Select the newly created queue explicitly. IDs minted from the same seed
	// can still vary by clock, so compare the observable titles in order.
	titles := map[string]string{}
	ids := []string{templateID}
	for _, item := range []struct {
		title    string
		priority int
	}{{"low", 4}, {"high", 0}, {"medium", 2}} {
		key := create(map[string]any{"title": item.title, "priority": item.priority})
		ids = append(ids, key)
		titles[key] = item.title
	}
	params := func() map[string]any { return map[string]any{"filter": map[string]any{"resources": ids}} }
	var page struct{ Items []struct{ ID string } }
	if err := json.Unmarshal(call("bead.ready", params()).result(t), &page); err != nil {
		t.Fatal(err)
	}
	for _, item := range page.Items {
		run.Ready = append(run.Ready, titles[item.ID])
	}
	for range 3 {
		run.Claimed = append(run.Claimed, titles[commitID(call("bead.claimNext", params()))])
	}
	want := []string{"high", "medium", "low"}
	if !slices.Equal(run.Ready, want) || !slices.Equal(run.Claimed, want) {
		t.Fatalf("priority order: ready=%v claims=%v want=%v", run.Ready, run.Claimed, want)
	}
	t.Logf("compared %d Bead images and %d complete RPC refusals; ready=%v claims=%v", len(run.States), len(run.Refusals), run.Ready, run.Claimed)
	return run
}

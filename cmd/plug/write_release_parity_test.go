package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

const (
	writeParityProject  = "release-parity"
	writeParityOntology = "ontology/release-parity"
)

type writeParityCall struct {
	name, method, key string
	params, meta      map[string]any
}

func (c writeParityCall) request(t *testing.T) []byte {
	t.Helper()
	key := sha256.Sum256([]byte("write-release-parity/" + c.key))
	meta := map[string]any{"project": writeParityProject, "idempotencyKey": hex.EncodeToString(key[:]), "return": "full"}
	maps.Copy(meta, c.meta)
	params := map[string]any{"_meta": meta}
	maps.Copy(params, c.params)
	raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": c.method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func writeParityRoundTrip(t *testing.T, tr *client.HTTPTransport, request []byte) ([]byte, sqliteRestartResponse) {
	t.Helper()
	raw, err := tr.RoundTrip(t.Context(), request)
	if err != nil {
		t.Fatalf("RPC %s: %v", request, err)
	}
	var reply sqliteRestartResponse
	if err := json.Unmarshal(raw, &reply); err != nil || reply.JSONRPC != "2.0" || reply.ID != 1 || (reply.Error == nil) == (len(reply.Result) == 0) {
		t.Fatalf("invalid RPC reply %s: %v", raw, err)
	}
	return raw, reply
}

func writeParityOpen(t *testing.T, binary, dir string) (*client.HTTPTransport, func()) {
	t.Helper()
	if err := os.Mkdir(filepath.Join(dir, ".plug"), 0700); err != nil {
		t.Fatal(err)
	}
	config := "driver: sqlite\ndsn: ledger.db\nlisten: 127.0.0.1:0\nproject: default-project\nui: false\nauth.mode: anonymous\nontology.source: " + writeParityOntology + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".plug", "config.yaml"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	s := startPlugServerBinary(t, dir, false, binary)
	t.Cleanup(func() { s.stop(t) })
	tr, err := client.NewHTTP(client.HTTPConfig{Server: s.endpoint})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	return tr, func() { tr.Close(); s.stop(t) }
}

func writeParityInstallOntology(t *testing.T, db string) {
	t.Helper()
	ctx := t.Context()
	store, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: db})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	lease, err := store.Lease(ctx, "write-parity-fixture", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	doc := ontology.LegacyDefaultDocument()
	doc.GateKinds = map[string]ontology.GateKind{"external": {Resolver: "plugin.external"}}
	body, err := service.MarshalOntologySource(service.OntologySource{Base: doc})
	if err != nil {
		t.Fatal(err)
	}
	_, err = conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{
		Ref: model.RefByID(writeParityOntology, model.Natural64(0)), Kind: "ontology", Op: model.OpCreate, Body: body,
	}})
	if err != nil {
		t.Fatal(err)
	}
}

func writeParityCommit(t *testing.T, result []byte, count int) model.Commit {
	t.Helper()
	var commit model.Commit
	if err := json.Unmarshal(result, &commit); err != nil || len(commit.Results) != count || commit.Revision.IsZero() || commit.Warnings == nil {
		t.Fatalf("expected a commit with %d results, got %s: %v", count, result, err)
	}
	return commit
}

func writeParityRecord(t *testing.T, op model.OpResult, title string) {
	t.Helper()
	var record struct {
		ID, Type, Project, CreatedAt string
		Fields                       map[string]any
	}
	if err := json.Unmarshal(op.Record, &record); err != nil || record.ID == "" || record.ID != op.Ref.ID || record.Type != "issue" || record.Project != writeParityProject || record.CreatedAt == "" || record.Fields["status"] == nil || record.Fields["title"] != title {
		t.Fatalf("expected the full legacy record for %q, got %s: %v", title, op.Record, err)
	}
}

// TestExecutableUnmarkedWriteReleaseParity uses the staged e8bb81232 control
// via PLUG_CONTROL_BINARY and the source-built candidate via PLUG_BINARY.
func TestExecutableUnmarkedWriteReleaseParity(t *testing.T) {
	checkWriteReleaseParity(t, "PLUG_CONTROL_BINARY", deployedPlugSHA256)
}

func TestExecutableUnmarkedWriteSlice4Parity(t *testing.T) {
	const slice4SHA256 = "1470beda1d237257180f905d7074ac1b4b11940f54e9404d3a8f4684ba1ade3c"
	checkWriteReleaseParity(t, "PLUG_SLICE4_CONTROL_BINARY", slice4SHA256)
}

func checkWriteReleaseParity(t *testing.T, variable, digest string) {
	t.Helper()
	source := os.Getenv(variable)
	if source == "" {
		t.Skipf("set %s to the staged stock executable", variable)
	}
	control := filepath.Join(t.TempDir(), "plug")
	if err := stageParityControl(source, control, digest); err != nil {
		t.Fatal(err)
	}
	candidate := plugBinary(t)
	t.Logf("deployed stock SHA-256=%s candidate stock SHA-256=%x", digest, sha256.Sum256(readParityFile(t, candidate)))

	seedDir := t.TempDir()
	seedDB := filepath.Join(seedDir, "ledger.db")
	writeParityInstallOntology(t, seedDB)
	seed, stopSeed := writeParityOpen(t, control, seedDir)
	type receipt struct {
		name    string
		request []byte
		result  json.RawMessage
	}
	var receipts []receipt
	retain := func(call writeParityCall) json.RawMessage {
		t.Helper()
		request := call.request(t)
		_, reply := writeParityRoundTrip(t, seed, request)
		if reply.Meta.Replayed {
			t.Fatalf("seed %s was already replayed", call.name)
		}
		result := reply.result(t)
		receipts = append(receipts, receipt{call.name, request, result})
		return result
	}
	provider := writeParityCall{name: "provider-empty", method: "bead.claimNext", key: "provider"}
	if got := retain(provider); !bytes.Equal(got, []byte("null")) {
		t.Fatalf("seed provider should return terminal null, got %s", got)
	}
	create := func(key, title string, fields map[string]any) model.Ref {
		t.Helper()
		body := map[string]any{"title": title}
		maps.Copy(body, fields)
		result := retain(writeParityCall{key, "bead.create", key, map[string]any{"type": "issue", "fields": body}, nil})
		op := writeParityCommit(t, result, 1).Results[0]
		writeParityRecord(t, op, title)
		return op.Ref
	}
	issue := create("named-create", "ordinary issue", nil)
	update := writeParityCall{"named-update", "bead.update", "update", map[string]any{"id": issue, "fields": map[string]any{"title": "updated issue"}}, nil}
	writeParityRecord(t, writeParityCommit(t, retain(update), 1).Results[0], "updated issue")
	tx := writeParityCall{"tx-apply", "tx.apply", "tx", map[string]any{"changeSet": map[string]any{"ops": []any{
		map[string]any{"kind": "create", "type": "issue", "key": "first", "fields": map[string]any{"title": "first in transaction"}},
		map[string]any{"kind": "create", "type": "issue", "key": "second", "fields": map[string]any{"title": "second in transaction"}},
	}}}, nil}
	committed := writeParityCommit(t, retain(tx), 2)
	writeParityRecord(t, committed.Results[0], "first in transaction")
	writeParityRecord(t, committed.Results[1], "second in transaction")
	gateID := create("gate-create", "external gate", map[string]any{"gate_kind": "external"})
	gate := writeParityCall{"gate-report", "gate.report", "report", map[string]any{"id": gateID, "state": "failure", "details": map[string]any{"attempt": 1}}, nil}
	var report struct {
		Commit    json.RawMessage
		State     string
		Approvals int
	}
	if err := json.Unmarshal(retain(gate), &report); err != nil || report.State != "failed" || report.Approvals != 0 {
		t.Fatalf("expected the terminal external gate report, got %+v: %v", report, err)
	}
	writeParityRecord(t, writeParityCommit(t, report.Commit, 1).Results[0], "external gate")
	stopSeed()

	// Copy a stopped, checkpointed database, including every original receipt,
	// generated ID, timestamp, and store incarnation. Refuse incomplete images.
	for _, suffix := range []string{"-wal", "-journal"} {
		if info, err := os.Stat(seedDB + suffix); (!os.IsNotExist(err) && err != nil) || (err == nil && info.Size() != 0) {
			t.Fatalf("seed has an unreadable or nonempty %s: %v", suffix, err)
		}
	}
	image := readParityFile(t, seedDB)
	t.Logf("common SQLite seed SHA-256=%x", sha256.Sum256(image))
	type instance struct {
		tr *client.HTTPTransport
		db string
	}
	openCopy := func(binary string) instance {
		t.Helper()
		dir := t.TempDir()
		db := filepath.Join(dir, "ledger.db")
		if err := os.WriteFile(db, image, 0600); err != nil {
			t.Fatal(err)
		}
		tr, _ := writeParityOpen(t, binary, dir)
		return instance{tr, db}
	}
	deployed, current := openCopy(control), openCopy(candidate)
	compare := func(t *testing.T, request []byte) sqliteRestartResponse {
		t.Helper()
		controlBytes, _ := writeParityRoundTrip(t, deployed.tr, request)
		candidateBytes, candidateReply := writeParityRoundTrip(t, current.tr, request)
		if !bytes.Equal(controlBytes, candidateBytes) {
			t.Fatalf("wire response differs\ndeployed:  %s\ncandidate: %s", controlBytes, candidateBytes)
		}
		t.Logf("identical JSON-RPC body: %d bytes SHA-256=%x", len(controlBytes), sha256.Sum256(controlBytes))
		return candidateReply
	}
	states := func(t *testing.T) [2]sqliteRestartState {
		t.Helper()
		return [2]sqliteRestartState{sqliteRestartSnapshot(t, deployed.db), sqliteRestartSnapshot(t, current.db)}
	}
	before := states(t)
	for _, r := range receipts {
		t.Run("replay/"+r.name, func(t *testing.T) {
			reply := compare(t, r.request)
			if !reply.Meta.Replayed || !bytes.Equal(reply.result(t), r.result) {
				t.Fatalf("replay lost its retained result or replay marker: %+v", reply)
			}
		})
	}
	provider.name, provider.meta = "provider-dry-run", map[string]any{"dryRun": true}
	for _, refusal := range []struct {
		call       writeParityCall
		code, hint string
	}{
		{provider, "invalid_params", "workflow claimNext does not support dryRun"},
		{writeParityCall{"changed-key", update.method, update.key, map[string]any{"id": issue, "fields": map[string]any{"title": "changed payload"}}, nil}, "idempotency_key_reused", ""},
		{writeParityCall{"typed-scope", "bead.create", "scope", map[string]any{"type": "issue", "fields": map[string]any{"title": "scope"}}, map[string]any{"scope": map[string]any{"type": "project", "id": writeParityProject}}}, "invalid_params", ""},
		{writeParityCall{"membership", "bead.create", "membership", map[string]any{"type": "issue", "fields": map[string]any{"title": "membership"}, "membership": map[string]any{"relation": "member-of"}}, nil}, "invalid_params", ""},
		{writeParityCall{"slug", "bead.update", "slug", map[string]any{"id": issue, "slug": "new-slug", "fields": map[string]any{"title": "slug"}}, nil}, "invalid_params", ""},
	} {
		t.Run("refusal/"+refusal.call.name, func(t *testing.T) {
			request := refusal.call.request(t)
			_, a := writeParityRoundTrip(t, deployed.tr, request)
			_, b := writeParityRoundTrip(t, current.tr, request)
			for _, reply := range []*sqliteRestartResponse{&a, &b} {
				if reply.Error == nil || reply.Error.Data.Code != refusal.code || reply.Error.Data.Retryable || reply.Meta.Replayed || (refusal.hint != "" && reply.Error.Data.Hint != refusal.hint) {
					t.Fatalf("expected %s refusal, got %+v", refusal.code, reply)
				}
				trace, err := hex.DecodeString(reply.Error.Data.TraceID)
				if err != nil || len(trace) != 16 {
					t.Fatalf("expected a 16-byte trace ID: %+v", reply.Error)
				}
				// Stock failures mint a random trace ID. These cases compare typed
				// refusal fields and make no byte equality assertion.
				reply.Error.Data.TraceID = ""
			}
			if !reflect.DeepEqual(a, b) {
				t.Fatalf("typed refusals differ\ndeployed:  %+v\ncandidate: %+v", a.Error, b.Error)
			}
		})
	}
	if after := states(t); !reflect.DeepEqual(before, after) {
		t.Fatalf("replay or refusal changed the durable SQLite state\nbefore: %+v\nafter:  %+v", before, after)
	}

	t.Run("fresh/named-update-minimal", func(t *testing.T) {
		before := states(t)
		call := writeParityCall{"", "bead.update", "fresh-update", map[string]any{"id": issue, "fields": map[string]any{"title": "fresh update"}}, map[string]any{"return": "minimal"}}
		reply := compare(t, call.request(t))
		commit := writeParityCommit(t, reply.result(t), 1)
		if reply.Meta.Replayed || commit.Results[0].Ref != issue || len(commit.Results[0].Record) != 0 {
			t.Fatalf("expected a fresh minimal commit for %s, got %s", issue.ID, reply.Result)
		}
		for i, after := range states(t) {
			if after.Head != commit.Revision.String() || after.Counts["changesets"] != before[i].Counts["changesets"]+1 || after.Counts["replays"] != before[i].Counts["replays"]+1 {
				t.Fatalf("fresh update did not publish exactly one changeset and receipt at %s", commit.Revision)
			}
		}
	})
	t.Run("fresh/provider-empty", func(t *testing.T) {
		before := states(t)
		call := writeParityCall{"", "bead.claimNext", "fresh-provider", nil, map[string]any{"project": "empty-project"}}
		reply := compare(t, call.request(t))
		if reply.Meta.Replayed || !bytes.Equal(reply.result(t), []byte("null")) {
			t.Fatalf("expected a fresh terminal null, got %+v", reply)
		}
		for i, after := range states(t) {
			if after.Counts["changesets"] != before[i].Counts["changesets"]+1 || after.Digests["checkpoints"] == before[i].Digests["checkpoints"] {
				t.Fatal("fresh terminal receipt did not publish a workflow checkpoint")
			}
		}
	})
}

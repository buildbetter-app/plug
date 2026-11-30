package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestServerFlagWinsEnvironmentAndMemoryWithoutOpeningLocalStore(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.RequestURI != "/rpc/v1" || r.Header.Get("Authorization") != "Bearer test-credential" {
			t.Error("remote route/credential selection failed")
		}
		var request struct{ ID string }
		_ = json.NewDecoder(r.Body).Decode(&request)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": map[string]any{"items": []any{}, "asOf": map[string]any{"revision": 0, "incarnation": "remote-test"}}})
	}))
	defer server.Close()
	t.Setenv("PLUG_SERVER", "http://127.0.0.1:1")
	t.Setenv("PLUG_TOKEN", "test-credential")
	factory := func(context.Context, StorageConfig) (driver.Store, func() error, error) {
		t.Fatal("configured remote path opened local storage")
		return nil, nil, nil
	}
	var out, errOut bytes.Buffer
	code := execute(context.Background(), []string{"--server", server.URL, "--memory", "--json", "ready"}, strings.NewReader(""), &out, &errOut, factory)
	if code != 0 || requests != 1 || !strings.Contains(out.String(), `"items":[]`) || errOut.Len() != 0 {
		t.Fatalf("remote flag selection: exit=%d calls=%d out=%s err=%s", code, requests, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	code = execute(context.Background(), []string{"--server=", "--memory", "ready"}, strings.NewReader(""), &out, &errOut, factory)
	if code != 2 || requests != 1 || !strings.Contains(errOut.String(), "--server must not be empty") {
		t.Fatal("empty explicit server silently used environment or local state")
	}
}

func TestConfigFileSelectsServerAfterEnvironment(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("PLUG_SERVER", "")
	t.Setenv("PLUG_TOKEN", "config-credential")
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.RequestURI != "/rpc/v1" || r.Header.Get("Authorization") != "Bearer config-credential" {
			t.Error("config server selection did not use the configured endpoint or token")
		}
		var request struct{ ID string }
		_ = json.NewDecoder(r.Body).Decode(&request)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": map[string]any{"items": []any{}, "asOf": map[string]any{"revision": 0, "incarnation": "config-server"}}})
	}))
	defer server.Close()
	if err := os.Mkdir(".plug", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(".plug", "config.yaml"), []byte("server: "+server.URL+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"--json", "ready"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || requests != 1 || !strings.Contains(out.String(), `"items":[]`) || errOut.Len() != 0 {
		t.Fatalf("config server selection: exit=%d requests=%d out=%s err=%s", code, requests, out.String(), errOut.String())
	}
}

func TestMalformedConfigFailsClosedBeforeMemorySelection(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("PLUG_SERVER", "")
	if err := os.Mkdir(".plug", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(".plug", "config.yaml"), []byte("storage:\n  driver: sqlite\n  unsupported: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"--memory", "ready"}, strings.NewReader(""), &out, &errOut)
	if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "unsupported storage key") || strings.Contains(errOut.String(), "memory storage is disposable") {
		t.Fatalf("malformed config was not refused before local state: exit=%d out=%s err=%s", code, out.String(), errOut.String())
	}
}

func TestRemoteScopeSelectorCutover(t *testing.T) {
	var attempts, probes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID, Method string
			Params     map[string]any
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		meta, _ := request.Params["_meta"].(map[string]any)
		response := map[string]any{"jsonrpc": "2.0", "id": request.ID}
		switch request.Method {
		case "node.capabilities":
			probes.Add(1)
			response["result"] = map[string]bool{"scalarWriteReferences": true, "typedScopeSelectors": true}
		case "presence.list":
			if scope, ok := meta["scope"].(map[string]any); ok {
				response["result"] = map[string]any{"presence": []any{}, "scope": scope}
			} else {
				t.Errorf("missing typed request: %v", request.Params)
			}
		default:
			attempts.Add(1)
			t.Errorf("unexpected dispatch after removed selector: %s %v", request.Method, request.Params)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()
	var out, diagnostic bytes.Buffer
	run := func(args ...string) int {
		out.Reset()
		diagnostic.Reset()
		return Execute(t.Context(), append([]string{"--server", server.URL, "--json"}, args...), nil, &out, &diagnostic)
	}
	if code := run("--scope", "group/path/to/id", "presence", "list"); code != 0 || !strings.Contains(out.String(), `"id":"path/to/id"`) {
		t.Fatalf("typed CLI scope: status=%d stdout=%s stderr=%s", code, &out, &diagnostic)
	}
	missingArchive := filepath.Join(t.TempDir(), "missing.tar")
	for _, args := range [][]string{
		{"--project", "old", "get", "plug://127.0.0.1/not-a-node"},
		{"--project", "old", "restore", missingArchive},
		{"--project", "old", "--scope", "group/id", "create", "--title", "never committed"},
		{"--project", "old", "create", "--title", "never committed"},
		{"ontology", "schema", "--project", "old", "--type", "issue"},
		{"--scope", "group/id", "ontology", "get", "--project=old"},
	} {
		if code := run(args...); code != 1 || out.Len() != 0 || !strings.Contains(diagnostic.String(), "scope_selector_removed") || !strings.Contains(diagnostic.String(), "--scope <type>/<id>") {
			t.Fatalf("legacy selector: status=%d stdout=%s stderr=%s", code, &out, &diagnostic)
		}
	}
	before := probes.Load()
	for _, args := range [][]string{
		{"--project", "old", "create"},
		{"--project", "old", "--scope", "group/id", "create", "--unknown-option"},
		{"ontology", "schema", "--project", "old"},
		{"ontology", "plan", "--unknown-option", "--project=old"},
		{"ontology", "diff", "--project"},
	} {
		if code := run(args...); code != 2 || out.Len() != 0 || diagnostic.Len() == 0 || strings.Contains(diagnostic.String(), "scope_selector_removed") {
			t.Fatalf("local usage error: status=%d stdout=%s stderr=%s", code, &out, &diagnostic)
		}
	}
	if code := run("--project", "old", "--scope", "group/id"); code != 0 || out.Len() == 0 || diagnostic.Len() != 0 {
		t.Fatalf("local usage: status=%d stdout=%s stderr=%s", code, &out, &diagnostic)
	}
	for _, project := range []string{"", " 	 "} {
		if code := run("--project", project, "presence", "list"); code != 2 || !strings.Contains(diagnostic.String(), "--project must not be empty") {
			t.Fatalf("blank project: status=%d stderr=%s", code, &diagnostic)
		}
	}
	if probes.Load() != before {
		t.Fatal("invalid commands contacted the peer")
	}
	if attempts.Load() != 0 {
		t.Fatalf("legacy command dispatches=%d", attempts.Load())
	}
}

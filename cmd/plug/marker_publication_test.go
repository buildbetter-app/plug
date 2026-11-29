package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

func TestExecutableStockCannotPublishScopeMigration(t *testing.T) {
	dir := t.TempDir()
	configDir := filepath.Join(dir, ".plug")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	config := []byte("driver: sqlite\ndsn: server.db\nlisten: 127.0.0.1:0\nproject: acceptance\nui: false\n")
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"), config, 0600); err != nil {
		t.Fatal(err)
	}
	server := startPlugServer(t, dir, false)
	t.Cleanup(func() { server.stop(t) })
	if _, stderr, err := remoteCommand(t, "", server.endpoint, "create", "--title", "Ordinary node"); err != nil {
		t.Fatalf("ordinary create: %v: %s", err, stderr)
	}
	path := filepath.Join(dir, "server.db")
	before := sqliteRestartSnapshot(t, path)

	var discovery struct{ Methods []string }
	if err := json.Unmarshal(sqliteRestartRPC(t, server.endpoint, "", "rpc.methods", nil).result(t), &discovery); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(discovery.Methods, "bead.create") || !slices.Contains(discovery.Methods, "tx.apply") {
		t.Fatalf("ordinary writes absent from stock discovery: %v", discovery.Methods)
	}
	for _, method := range []string{"node.resolve", "scope-rehearsal"} {
		if slices.Contains(discovery.Methods, method) {
			t.Errorf("unexpected method on unmarked stock server: %s", method)
		}
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"create", "--title", "Ordinary node", "--id", model.ScopeMigrationMarkerID}, "unknown option --id"},
		{[]string{"create", "--title", "Ordinary node", "--kind", "migration"}, "unknown option --kind"},
		{[]string{"scope-rehearsal"}, `unsupported command "scope-rehearsal"`},
	} {
		stdout, stderr, err := remoteCommand(t, "", server.endpoint, tc.args...)
		if err == nil || stdout != "" || !strings.Contains(stderr, tc.want) {
			t.Errorf("plug %v: %v, stdout=%q stderr=%q", tc.args, err, stdout, stderr)
		}
	}

	for _, tc := range []struct {
		method string
		params map[string]any
		code   string
	}{
		{"bead.create", map[string]any{"type": "issue", "fields": map[string]string{"title": "Ordinary node"}, "id": model.ScopeMigrationMarkerID}, "invalid_params"},
		{"bead.create", map[string]any{"type": "issue", "fields": map[string]string{"title": "Ordinary node"}, "kind": "migration"}, "invalid_params"},
		{"tx.apply", map[string]any{"changeSet": map[string]any{"ops": []any{map[string]any{"kind": "create", "type": "issue", "fields": map[string]string{"title": "Ordinary node"}, "id": model.ScopeMigrationMarkerID}}}}, "invalid_params"},
		{"tx.apply", map[string]any{"changeSet": map[string]any{"ops": []any{map[string]any{"kind": "migration"}}}}, "invalid_params"},
		{"scope-rehearsal", map[string]any{}, "method_not_found"},
	} {
		tc.params["_meta"] = sqliteRestartMeta(strings.Repeat("a", 32))
		response := sqliteRestartRPC(t, server.endpoint, "", tc.method, tc.params)
		if response.Error == nil || response.Error.Data.Code != tc.code || len(response.Result) != 0 {
			t.Errorf("%s: expected %s, got error=%v result=%s", tc.method, tc.code, response.Error, response.Result)
		}
	}
	if after := sqliteRestartSnapshot(t, path); !reflect.DeepEqual(before, after) {
		t.Fatalf("public refusals changed durable state: before=%+v after=%+v", before, after)
	}

	server.stop(t)
	config = append(config, []byte("ontology.source: "+model.ScopeMigrationMarkerID+"\n")...)
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"), config, 0600); err != nil {
		t.Fatal(err)
	}
	_, stderr, err := runPlugInDir(t, dir, "", "server")
	if err == nil || !strings.Contains(stderr, "ontology source locator must select a protected branch-zero ontology ID") {
		t.Fatalf("stock ontology source admission: %v, %s", err, stderr)
	}
	if after := sqliteRestartSnapshot(t, path); !reflect.DeepEqual(before, after) {
		t.Fatal("invalid ontology source selection changed durable state")
	}
}

func TestScopeRehearsalRequiresNewShadowOutput(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "source.sqlite")
	db, err := sql.Open("sqlite", input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE fixture (id INTEGER PRIMARY KEY)"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	spec := filepath.Join(dir, "spec.json")
	if err := os.WriteFile(spec, []byte(`{"ontologyId":"ontology/test","candidate":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"), os.Getenv("SCOPE_REHEARSAL_BINARY"))
	for _, output := range []string{dir, input} {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		cmd := exec.CommandContext(ctx, binary, "-sqlite-backup", input, "-spec", spec, "-out", output)
		raw, err := cmd.CombinedOutput()
		cancel()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(raw), "mkdir "+output+": file exists") {
			t.Fatalf("existing output %s: %v, %s", output, err, raw)
		}
	}
	after, err := os.ReadFile(input)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("source backup changed: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("rehearsal wrote into existing directory: %v, %v", entries, err)
	}
}

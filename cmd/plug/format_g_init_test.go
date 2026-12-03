package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/gedition"
)

func callFormatGBootstrapRPC(t *testing.T, endpoint, method string) json.RawMessage {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/rpc/v1", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Plug-RPC", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s HTTP RPC: %v", method, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%s HTTP status=%d body=%s err=%v", method, resp.StatusCode, raw, err)
	}
	var value sqliteRestartResponse
	if err := wire.DecodeInto(raw, &value); err != nil || value.JSONRPC != "2.0" || value.ID != 1 {
		t.Fatalf("%s response=%s err=%v", method, raw, err)
	}
	return value.result(t)
}

func TestExecutableInitPresetBeadsServerAndLocalRefusal(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "format-g.db")

	// 1. Offline genesis via real `plug init --preset beads`.
	stdout, stderr, err := runPlugInDir(t, dir, "", "init", "--preset", "beads", "--db", dbPath, "--idempotency-key", "bin-genesis-1", "--json")
	if err != nil {
		t.Fatalf("plug init failed: %v stderr=%s", err, stderr)
	}
	first, err := gedition.DecodeGenesisReceipt([]byte(strings.TrimSpace(stdout)))
	if err != nil {
		t.Fatalf("decode genesis receipt: %v stdout=%q", err, stdout)
	}
	if first.PublishedProfile != gedition.EditionG || first.Preset != "beads" || first.PredecessorR != gedition.GenesisPredecessorEmpty {
		t.Fatalf("unexpected genesis receipt: %+v", first)
	}

	// 2. Idempotent repeat readback returns identical receipt.
	stdout2, stderr2, err := runPlugInDir(t, dir, "", "init", "--preset", "beads", "--db", dbPath, "--idempotency-key", "bin-genesis-1", "--json")
	if err != nil {
		t.Fatalf("plug init repeat failed: %v stderr=%s", err, stderr2)
	}
	second, err := gedition.DecodeGenesisReceipt([]byte(strings.TrimSpace(stdout2)))
	if err != nil || second.GenesisDigest != first.GenesisDigest || second.StoreID != first.StoreID {
		t.Fatalf("repeat receipt mismatch: got=%+v want=%+v err=%v", second, first, err)
	}

	// 3. Direct local CLI command against the Format-G SQLite DB is refused before lease.
	configDir := filepath.Join(dir, ".plug")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"), []byte("storage:\n  driver: sqlite\n  path: format-g.db\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, localErr, err := runPlugInDir(t, dir, "", "ready")
	if err == nil || !strings.Contains(localErr, "--server") {
		t.Fatalf("direct local access to Format-G store was not refused: err=%v stderr=%q", err, localErr)
	}

	// 4. Start real `plug server` with ontology.preset: beads over the Format-G store.
	serverCfg := "driver: sqlite\ndsn: format-g.db\nlisten: 127.0.0.1:0\nui: false\nontology:\n  preset: beads\n"
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"), []byte(serverCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	server := startPlugServer(t, dir, false)
	t.Cleanup(func() { server.stop(t) })

	var hello struct {
		ServerVersion string `json:"serverVersion"`
		AuthMode      string `json:"authMode"`
	}
	if err := json.Unmarshal(callFormatGBootstrapRPC(t, server.endpoint, "server.hello"), &hello); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hello.ServerVersion, "edition-G.profile-G") {
		t.Fatalf("Format-G server.hello missing edition-G metadata: %+v", hello)
	}

	var discovery struct {
		Methods []string `json:"methods"`
	}
	if err := json.Unmarshal(callFormatGBootstrapRPC(t, server.endpoint, "rpc.methods"), &discovery); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(discovery.Methods, "node.transition") {
		t.Fatalf("Format-G server discovery missing node.transition: %v", discovery.Methods)
	}
	for _, forbidden := range []string{"gate.attest", "identity.stop", "presence.challenge", "presence.verify", "auth.stepUp.begin"} {
		if slices.Contains(discovery.Methods, forbidden) {
			t.Fatalf("Profile I route %q advertised on G-without-I binary server", forbidden)
		}
	}

	// 5. Invalid Profile I ontology file is refused before creating any SQLite DB.
	badDoc := filepath.Join(dir, "bad-profile-i.json")
	if err := os.WriteFile(badDoc, []byte(`{"format":"plug.ontology/2","statuses":{"a":{"name":"A"}},"workflows":{"w":{"statuses":["a"],"initial":"a"}},"types":{"t":{"name":"T","workflow":"w"}},"principal_types":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	uncreated := filepath.Join(dir, "should-not-exist.db")
	_, badErr, err := runPlugInDir(t, dir, "", "init", "--ontology-file", badDoc, "--db", uncreated)
	if err == nil || badErr == "" {
		t.Fatalf("expected Profile I rejection, got err=%v stderr=%q", err, badErr)
	}
	if _, statErr := os.Stat(uncreated); !os.IsNotExist(statErr) {
		t.Fatalf("failed init created DB file %s: %v", uncreated, statErr)
	}
}

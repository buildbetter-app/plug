package scoperehearsal

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

func TestStockServerRefusesTransportConfigurationBeforeOpeningLedger(t *testing.T) {
	binary := filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"), os.Getenv("PLUG_BINARY"))
	for _, tc := range []struct{ name, config, reason string }{
		{"certificate", "tls.cert_file: server.pem", "unsupported config key \"tls.cert_file\""},
		{"private_key", "tls.key_file: server.key", "unsupported config key \"tls.key_file\""},
		{"tls_section", "tls:\n  cert_file: server.pem\n  key_file: server.key", "unsupported config section \"tls\""},
		{"oidc_settings", "auth:\n  mode: authenticated\n  oidc_file: provider.json", "unsupported config key \"auth.oidc_file\""},
		{"authenticated_mode", "auth.mode: authenticated", "requires an authentication provider"},
		{"non_loopback", "auth.mode: anonymous", "anonymous server must bind a loopback address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			configDir := filepath.Join(dir, ".plug")
			if err := os.Mkdir(configDir, 0700); err != nil {
				t.Fatal(err)
			}
			db := filepath.Join(dir, "ledger.db")
			config := "driver: sqlite\ndsn: " + db + "\nlisten: 192.0.2.1:0\nauthority: plug.example.test\n" + tc.config + "\n"
			if err := os.WriteFile(filepath.Join(configDir, "config.yaml"), []byte(config), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "server")
			cmd.Dir = dir
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(output), tc.reason) {
				t.Fatalf("stock config admission: %s (exit %v), want %s", output, err, tc.reason)
			}
			if _, err := os.Stat(db); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("database touched during config refusal: %v", err)
			}
		})
	}
}

// Slice 6 replaces this refusal with a successful stock start when ordinary
// and workflow writes keep the current scope coverage available.
func TestStockColdStartAfterMarkedWritesRequiresCurrentScopeCoverage(t *testing.T) {
	ctx := t.Context()
	path, proof, _ := migratedShadow(t, 1)
	var committed model.Revision
	func() {
		store := openSQLite(t, path)
		defer store.Close()
		lease, err := store.Lease(ctx, "marked-restart", driver.LeaseTTL)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.Release(ctx)
		installed := identityOntology(t, store)
		opts := append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(installed))
		writer := pipeline.New(store, lease, opts...)
		cp, err := driver.RequireWorkflowCheckpointStore(store, lease)
		if err != nil {
			t.Fatal(err)
		}
		state, err := pluginhost.NewWorkflowRuntimeState(cp, lease)
		if err != nil {
			t.Fatal(err)
		}
		provider, err := workflow.New(state)
		if err != nil {
			t.Fatal(err)
		}
		provider.WithIdentity(workflow.Alias, "default", proof.Commitment.Pins.Incarnation)
		svc := service.New(store, lease, writer, service.WithOntology(installed), service.WithWorkflow(provider))
		principal := model.PrincipalRef{Kind: "user", ID: "fixture"}
		meta := model.WriteMeta{Project: "Current", IdempotencyKey: strings.Repeat("a", 32)}
		created, err := svc.Create(ctx, principal, service.CreateRequest{Type: "team", Name: "Restart fixture"}, meta)
		if err != nil || len(created.Results) != 1 {
			t.Fatalf("ordinary write: %+v, %v", created, err)
		}
		before, err := cp.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
		if err != nil {
			t.Fatal(err)
		}
		meta.Method, meta.IdempotencyKey = "x.workflow.invoke", strings.Repeat("b", 32)
		req := workflow.InvokeRequest{Mode: "ephemeral", Template: "restart", Project: meta.Project, Checklist: []workflow.ChecklistItem{{Label: "one", Title: "Workflow task", Type: "team"}}}
		issued, err := provider.Invoke(ctx, principal, req, meta)
		if err != nil || len(issued.Items) != 1 {
			t.Fatalf("workflow write: %+v, %v", issued, err)
		}
		after, err := cp.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
		if err != nil || after.Generation != before.Generation+1 {
			t.Fatalf("workflow generation %d -> %d: %v", before.Generation, after.Generation, err)
		}
		info, err := store.Meta(ctx)
		if err != nil || info.Head == created.Revision {
			t.Fatalf("missing graph publication after ordinary write: %v, %v", info.Head, err)
		}
		committed = info.Head
	}()

	cwd := t.TempDir()
	if err := os.Mkdir(filepath.Join(cwd, ".plug"), 0700); err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf("driver: sqlite\ndsn: %s\nlisten: 127.0.0.1:0\nproject: Current\nontology.source: ontology/test\n", path)
	if err := os.WriteFile(filepath.Join(cwd, ".plug", "config.yaml"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"), os.Getenv("PLUG_BINARY"))
	startup, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(startup, binary, "server")
	cmd.Dir = cwd
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(output), "compile installed ontology source: base: durable scope coverage is unavailable") {
		t.Fatalf("stock start at head %s: %s (%v)", committed, output, err)
	}
	reopened := openSQLite(t, path)
	defer reopened.Close()
	meta, err := reopened.Meta(ctx)
	if err != nil || meta.Head != committed || meta.Incarnation != proof.Commitment.Pins.Incarnation {
		t.Fatalf("refused start changed ledger: %+v, %v", meta, err)
	}
}

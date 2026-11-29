package scoperehearsal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/cli"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/composition"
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

func TestAuthenticatedNodeReadsHideRevokedRelationEndpoints(t *testing.T) {
	ctx := t.Context()
	path, proof, _ := migratedShadow(t, 1)
	const authority = "plug.example.test"
	keys := authnapikey.New(authnapikey.Config{})
	by := model.PrincipalRef{Kind: "user", ID: "user:viewer"}
	token, err := keys.Issue(by, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var revoked atomic.Bool
	runtime, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current", Authority: authority, AuthMode: "authenticated",
		Auth: authn.Config{Provider: keys}, Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
		NodeReadAccess: func(_ context.Context, caller model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
			if caller.Kind != by.Kind || caller.ID != by.ID || revoked.Load() && (ref.ID == "scope-now" || ref.ID == "scope-old" || ref.ID == "gone-1") {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close(context.Background())
	opts := append(service.NodeIdentityOptions(runtime.Store, nil), pipeline.WithOntology(identityOntology(t, runtime.Store)))
	writer := pipeline.New(runtime.Store, runtime.Lease, opts...)
	ref := func(id string) model.Ref { return model.RefByID(id, "0") }
	child := ref("task-1")
	edge := func(kind, target, note string) model.Op {
		return model.Op{Kind: model.OpLink, Link: &model.LinkOp{From: child, To: ref(target), LinkKind: kind, Properties: model.LinkProperties{"note": testJSON(t, note)}}}
	}
	write := func(key string, ops ...model.Op) model.Revision {
		t.Helper()
		commit, err := writer.Apply(ctx, by, model.ChangeSet{Ops: ops}, model.WriteMeta{Method: "tx.apply", IdempotencyKey: strings.Repeat(key, 32)})
		if err != nil {
			t.Fatal(err)
		}
		return commit.Revision
	}
	at := write("1", edge("parent-child", "scope-now", "private parent"), edge("related", "scope-old", "private ordinary"), edge("related", "scope-gone", "visible relation"))
	write("2", model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: child, Name: "Updated child", Fields: map[string]any{}}})

	// CLI and raw calls use the authenticated JSON-RPC transport on loopback.
	// The node request exercises the existing DNS-bound HTTPS handler in process.
	rpcServer := httptest.NewServer(runtime.HTTPHandler)
	defer rpcServer.Close()
	transport, err := client.NewHTTP(client.HTTPConfig{Server: rpcServer.URL, Token: token.Token})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	core, err := client.New(transport, "Current", "cli-test")
	if err != nil {
		t.Fatal(err)
	}
	verify := func(raw []byte, historical, limited bool) {
		t.Helper()
		var out struct {
			Bead struct {
				ID, Name string
				Parent   any
				Links    []struct {
					To         model.Ref
					Properties map[string]string
				}
			}
		}
		if err := json.Unmarshal(raw, &out); err != nil || out.Bead.ID != child.ID {
			t.Fatalf("node data: %s %v", raw, err)
		}
		wantName := "Updated child"
		if historical {
			wantName = child.ID
		}
		if out.Bead.Name != wantName {
			t.Fatalf("selected content: %s", raw)
		}
		want := map[string]string{"scope-gone": "visible relation"}
		if limited {
			if !reflect.DeepEqual(out.Bead.Parent, map[string]any{"exists": true}) {
				t.Fatalf("denied parent: %s", raw)
			}
			for _, secret := range []string{"scope-now", "scope-old", "private parent", "private ordinary"} {
				if bytes.Contains(raw, []byte(secret)) {
					t.Fatalf("hidden endpoint in %s", raw)
				}
			}
		} else {
			if out.Bead.Parent != "scope-now" {
				t.Fatalf("permitted parent: %s", raw)
			}
			want["scope-now"], want["scope-old"] = "private parent", "private ordinary"
		}
		got := map[string]string{}
		for _, link := range out.Bead.Links {
			got[link.To.ID] = link.Properties["note"]
		}
		if !reflect.DeepEqual(got, want) || len(out.Bead.Links) != len(want) {
			t.Fatalf("projected links: %s", raw)
		}
	}
	for _, limited := range []bool{false, true} {
		revoked.Store(limited)
		// The fixture deleted gone-1 before migration. Its version at revision
		// one remains readable by ID under a current grant.
		deleted := model.NodeRefByID("gone-1")
		for _, request := range []struct {
			method string
			params map[string]any
		}{
			{"bead.get", map[string]any{"id": deleted, "asOf": map[string]any{"revision": 1}}},
			{"history.get", map[string]any{"ref": deleted, "asOf": map[string]any{"revision": 1}}},
			{"history.diff", map[string]any{"ref": deleted, "fromRevision": 1, "toRevision": 2}},
		} {
			reply, err := core.Call(ctx, request.method, request.params, "")
			if limited {
				var denial *wire.Error
				if !errors.As(err, &denial) || denial.Data.Code != "not_found" || len(reply.JSON) != 0 {
					t.Fatalf("%s returned denied retained owner: %s, %v", request.method, reply.JSON, err)
				}
			} else {
				if err != nil {
					t.Fatalf("%s failed to read authorized retained owner: %v", request.method, err)
				}
				if request.method == "history.diff" {
					var got struct {
						Patch        []json.RawMessage
						ChangedPaths []string
					}
					if err := json.Unmarshal(reply.JSON, &got); err != nil || got.Patch == nil || len(got.Patch) != 0 || got.ChangedPaths == nil || len(got.ChangedPaths) != 0 {
						t.Fatalf("unchanged retained version: %s, %v", reply.JSON, err)
					}
				} else if !bytes.Contains(reply.JSON, []byte(deleted.Value())) {
					t.Fatalf("%s returned wrong retained owner: %s", request.method, reply.JSON)
				}
			}
		}
		if limited {
			for _, request := range []struct {
				method string
				params map[string]any
			}{
				{"bead.get", map[string]any{"id": model.NodeRefByID("scope-old")}},
				{"bead.get", map[string]any{"id": model.NodeRefByID("scope-old"), "asOf": map[string]any{"revision": at}}},
				{"history.get", map[string]any{"ref": model.NodeRefByID("scope-old"), "asOf": map[string]any{"revision": at}}},
				{"history.diff", map[string]any{"ref": model.NodeRefByID("scope-old"), "fromRevision": proof.Commitment.Revision, "toRevision": at}},
			} {
				reply, err := core.Call(ctx, request.method, request.params, "")
				var denied *wire.Error
				if !errors.As(err, &denied) || denied.Data.Code != "not_found" || len(reply.JSON) != 0 {
					t.Fatalf("%s denied owner by canonical ID: %+v, %v", request.method, reply, err)
				}
			}
		}
		for _, history := range []struct {
			method string
			params map[string]any
		}{
			{"history.get", map[string]any{"ref": model.NodeRefByID(child.ID), "asOf": map[string]any{"revision": at}}},
			{"history.diff", map[string]any{"ref": model.NodeRefByID(child.ID), "fromRevision": proof.Commitment.Revision, "toRevision": at}},
		} {
			reply, err := core.Call(ctx, history.method, history.params, "")
			if err != nil {
				var problem *wire.Error
				if errors.As(err, &problem) {
					t.Fatalf("%s: %+v", history.method, problem.Data)
				}
				t.Fatalf("%s: %v", history.method, err)
			}
			if !bytes.Contains(reply.JSON, []byte("visible relation")) {
				t.Fatalf("readable history relation missing: %s", reply.JSON)
			}
			for _, token := range []string{"private parent", "private ordinary", "scope-now", "scope-old"} {
				if bytes.Contains(reply.JSON, []byte(token)) == limited {
					t.Fatalf("unexpected %s disclosure: %s", history.method, reply.JSON)
				}
			}
			if limited && !bytes.Contains(reply.JSON, []byte(`"exists":true`)) && !(history.method == "history.diff" && bytes.Contains(reply.JSON, []byte(`"/parent/exists"`))) {
				t.Fatalf("missing existence-only parent: %s", reply.JSON)
			}
		}
		for _, historical := range []bool{false, true} {
			params := map[string]any{"id": model.NodeRefByID(child.ID)}
			args := []string{"get", child.ID}
			url := "https://" + authority + "/" + child.ID
			if historical {
				params["asOf"] = map[string]any{"revision": at}
				args = append(args, "--as-of", at.String())
				url += "?rev=" + at.String()
			}
			reply, err := core.Call(ctx, "bead.get", params, "")
			if err != nil {
				t.Fatal(err)
			}
			verify(reply.JSON, historical, limited)
			var output bytes.Buffer
			session := cli.Session{Client: core, Out: &output, Err: io.Discard, JSON: true}
			if err := session.Run(ctx, args); err != nil {
				t.Fatal(err)
			}
			verify(output.Bytes(), historical, limited)
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			req.Header.Set("Accept", "application/vnd.plug.node+json")
			req.Header.Set("Plug-RPC", "1")
			req.Header.Set("Authorization", "Bearer "+token.Token)
			replyHTTP := httptest.NewRecorder()
			if !runtime.ServeNodeHTTP(replyHTTP, req) || replyHTTP.Code != http.StatusOK {
				t.Fatalf("node response: %d %s", replyHTTP.Code, replyHTTP.Body.Bytes())
			}
			verify(replyHTTP.Body.Bytes(), historical, limited)
		}
	}
}

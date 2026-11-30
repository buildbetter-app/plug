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
	const authority = "plug.example.test"
	const parentID, ordinaryID, visibleID, deletedID = "private-parent", "private-neighbor", "visible-neighbor", "retained-owner"
	keys := authnapikey.New(authnapikey.Config{})
	by := model.PrincipalRef{Kind: "user", ID: "user:viewer"}
	child := model.RefByID("task-1", "0")
	var before, at model.Revision
	path, proof, _ := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		ids := []string{parentID, ordinaryID, visibleID, deletedID}
		creates := make([]model.Op, 0, len(ids))
		for _, id := range ids {
			creates = append(creates, model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Type: "issue", Project: "Current", Fields: map[string]any{"title": id}}})
		}
		writer := pipeline.New(store, lease, pipeline.WithOntology(service.NewOntology(nil)), pipeline.WithIDGenerator(func() (string, error) {
			if len(ids) == 0 {
				return "", fmt.Errorf("unexpected fixture ID allocation")
			}
			id := ids[0]
			ids = ids[1:]
			return id, nil
		}))
		write := func(key string, ops ...model.Op) model.Revision {
			t.Helper()
			commit, err := writer.Apply(ctx, by, model.ChangeSet{Ops: ops}, model.WriteMeta{Method: "tx.apply", Project: "Current", IdempotencyKey: strings.Repeat(key, 32)})
			if err != nil {
				t.Fatal(err)
			}
			return commit.Revision
		}
		edge := func(kind, target, note string) model.Op {
			return model.Op{Kind: model.OpLink, Link: &model.LinkOp{From: child, To: model.RefByID(target, "0"), LinkKind: kind, Properties: model.LinkProperties{"note": testJSON(t, note)}}}
		}
		before = write("1", creates...)
		at = write("2", edge("parent-child", parentID, "private parent"), edge("related", ordinaryID, "private ordinary"), edge("related", visibleID, "visible relation"))
		write("3", model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: child, Fields: map[string]any{"title": "Updated child"}}},
			model.Op{Kind: model.OpDelete, Delete: &model.DeleteOp{Target: model.RefByID(deletedID, "0")}})
		return 3, 3
	})
	token, err := keys.Issue(by, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var revoked atomic.Bool
	runtime, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current", Authority: authority, AuthMode: "authenticated",
		Auth: authn.Config{Provider: keys}, Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
		NodeReadAccess: func(_ context.Context, caller model.PrincipalRef, current driver.Reader, ref model.Ref) error {
			head := current.Snapshot().At
			if head == nil || *head != model.Natural64(proof.Commitment.Revision) {
				t.Errorf("authorized %s against revision %v, want current revision %d", ref.ID, head, proof.Commitment.Revision)
			}
			if caller.Kind != by.Kind || caller.ID != by.ID || revoked.Load() && (ref.ID == parentID || ref.ID == ordinaryID || ref.ID == deletedID) {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close(context.Background())
	// CLI and raw calls use the authenticated JSON-RPC transport on loopback.
	// The node request exercises the existing DNS-bound HTTPS handler in process.
	rpcServer := httptest.NewServer(runtime.HTTPHandler)
	defer rpcServer.Close()
	transport, err := client.NewHTTP(client.HTTPConfig{Server: rpcServer.URL, Token: token.Token})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	core, err := client.NewScoped(transport, model.ScopeSelector{Type: "group", ID: "scope-now"}, "cli-test")
	if err != nil {
		t.Fatal(err)
	}
	verify := func(raw []byte, historical, limited bool) {
		t.Helper()
		var out struct {
			Bead struct {
				ID, Name string
				Fields   struct{ Title string }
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
		if historical && (out.Bead.Fields.Title != child.ID || out.Bead.Name != "") ||
			!historical && out.Bead.Name != "Updated child" {
			t.Fatalf("selected content: %s", raw)
		}
		want := map[string]string{visibleID: "visible relation"}
		if limited {
			if !reflect.DeepEqual(out.Bead.Parent, map[string]any{"exists": true}) {
				t.Fatalf("denied parent: %s", raw)
			}
			for _, secret := range []string{parentID, ordinaryID, "private parent", "private ordinary"} {
				if bytes.Contains(raw, []byte(secret)) {
					t.Fatalf("hidden endpoint in %s", raw)
				}
			}
		} else {
			if out.Bead.Parent != parentID {
				t.Fatalf("permitted parent: %s", raw)
			}
			want[parentID], want[ordinaryID] = "private parent", "private ordinary"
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
		// The retained owner existed at both selected revisions, after the
		// protected ontology was installed, and was deleted before migration.
		deleted := model.NodeRefByID(deletedID)
		for _, request := range []struct {
			method string
			params map[string]any
		}{
			{"bead.get", map[string]any{"id": deleted, "asOf": map[string]any{"revision": before}}},
			{"history.get", map[string]any{"ref": deleted, "asOf": map[string]any{"revision": before}}},
			{"history.diff", map[string]any{"ref": deleted, "fromRevision": before, "toRevision": at}},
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
				{"bead.get", map[string]any{"id": model.NodeRefByID(ordinaryID)}},
				{"bead.get", map[string]any{"id": model.NodeRefByID(ordinaryID), "asOf": map[string]any{"revision": at}}},
				{"history.get", map[string]any{"ref": model.NodeRefByID(ordinaryID), "asOf": map[string]any{"revision": at}}},
				{"history.diff", map[string]any{"ref": model.NodeRefByID(ordinaryID), "fromRevision": before, "toRevision": at}},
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
			{"history.diff", map[string]any{"ref": model.NodeRefByID(child.ID), "fromRevision": before, "toRevision": at}},
			{"history.get", map[string]any{"ref": model.NodeRefByID(child.ID), "asOf": map[string]any{"revision": proof.Commitment.Revision}}},
			{"history.diff", map[string]any{"ref": model.NodeRefByID(child.ID), "fromRevision": before, "toRevision": proof.Commitment.Revision}},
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
			for _, token := range []string{"private parent", "private ordinary", parentID, ordinaryID} {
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

// presenceRevocationPolicy revokes point access after the configured resource
// has passed its first read. It leaves the store head and session unchanged.
type presenceRevocationPolicy struct {
	armed, hidden *atomic.Bool
}

func (p presenceRevocationPolicy) AdmitPresence(context.Context, model.PrincipalRef, string) (bool, error) {
	return true, nil
}

func (p presenceRevocationPolicy) CanRead(_ context.Context, _ model.PrincipalRef, bead service.Bead) (bool, error) {
	if bead.ID == "task-1" && p.armed.Swap(false) {
		p.hidden.Store(true)
	}
	return true, nil
}

func TestStockMarkedTypedPresence(t *testing.T) {
	ctx := t.Context()
	path, proof, _ := migratedShadow(t, 1)
	scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
	var hideTask, revokeDuringList atomic.Bool
	installed := func() bool { return true }
	keys := authnapikey.New(authnapikey.Config{AuthorizationInstalled: installed})
	sponsor := model.PrincipalRef{Kind: "user", ID: "user:presence-sponsor"}
	agent := model.PrincipalRef{Kind: "agent", ID: "agent:presence-agent", Sponsor: &sponsor}
	token, err := keys.Issue(agent, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, DefaultScope: &scope, Project: "Current",
		AuthMode: "authenticated", Auth: authn.Config{Provider: keys, AuthorizationInstalled: installed},
		Ontology: &composition.OntologyConfig{
			Source: service.StaticOntologySource(model.RefByID("ontology/test", "0")),
			AuthorizeRead: func(context.Context, model.PrincipalRef, model.ResourceRef, string) error {
				return nil
			},
		},
		PresencePolicy: presenceRevocationPolicy{armed: &revokeDuringList, hidden: &hideTask},
		NodeReadAccess: func(_ context.Context, by model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
			if by.Kind != agent.Kind || by.ID != agent.ID || by.Sponsor == nil || by.Sponsor.ID != sponsor.ID ||
				ref.ID == "task-1" && hideTask.Load() {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	host := httptest.NewServer(rt.HTTPHandler)
	defer host.Close()
	transport, err := client.NewHTTP(client.HTTPConfig{Server: host.URL, Token: token.Token})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	implicit, err := client.New(transport, "", "typed-presence")
	if err != nil {
		t.Fatal(err)
	}
	selected, err := client.NewScoped(transport, scope, "typed-presence")
	if err != nil {
		t.Fatal(err)
	}
	call := func(method string, params map[string]any, target *client.Client) []byte {
		t.Helper()
		reply, err := target.Call(ctx, method, params, "")
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		return reply.JSON
	}
	if _, err := selected.Call(ctx, "bead.create", map[string]any{"type": "team", "fields": map[string]any{"title": "post-cutover graph commit"}}, strings.Repeat("c", 32)); err != nil {
		t.Fatalf("post-cutover write: %v", err)
	}
	var hello struct{ DefaultScope model.ScopeSelector }
	if err := json.Unmarshal(call("server.hello", nil, implicit), &hello); err != nil || hello.DefaultScope != scope {
		t.Fatalf("typed default: %+v, %v", hello, err)
	}
	var session struct {
		SessionID string
		Principal model.PrincipalRef
	}
	if err := json.Unmarshal(call("session.open", nil, implicit), &session); err != nil ||
		session.SessionID == "" || session.Principal.ID != agent.ID || session.Principal.Sponsor == nil ||
		session.Principal.Sponsor.ID != sponsor.ID {
		t.Fatalf("open scoped session: %+v, %v", session, err)
	}
	call("presence.set", map[string]any{"sessionId": session.SessionID, "focus": "bead/task-1"}, selected)
	read := func(wantFocus string) {
		t.Helper()
		var result struct {
			Scope    model.ScopeSelector
			Presence []struct{ SessionID, Focus string }
		}
		raw := call("presence.list", nil, selected)
		if err := json.Unmarshal(raw, &result); err != nil || result.Scope != scope ||
			len(result.Presence) != 1 || result.Presence[0].SessionID != session.SessionID || result.Presence[0].Focus != wantFocus {
			t.Fatalf("scoped presence: %s (%v)", raw, err)
		}
	}
	read("bead/task-1")
	revokeDuringList.Store(true)
	_, err = selected.Call(ctx, "presence.list", nil, "")
	var refusal *wire.Error
	if !errors.As(err, &refusal) || refusal.Data.Code != "busy" || !hideTask.Load() || revokeDuringList.Load() {
		t.Fatalf("in-flight member revocation: %v", err)
	}
	hideTask.Store(false)

	openWatch := func(meta map[string]any, from, wantCode string) string {
		t.Helper()
		params := map[string]any{"sessionId": session.SessionID, "from": from, "_meta": meta}
		raw := testJSON(t, map[string]any{"jsonrpc": "2.0", "id": "watch", "method": "presence.watch", "params": params})
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, host.URL+"/rpc/v1", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+token.Token)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Plug-RPC", "1")
		request.Header.Set("Plug-Session", session.SessionID)
		response, err := host.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("presence.watch HTTP %d: %s", response.StatusCode, body)
		}
		var reply struct {
			Result struct{ SubscriptionID string }
			Error  *wire.Error
		}
		if err := json.Unmarshal(body, &reply); err != nil {
			t.Fatalf("presence.watch: %s (%v)", body, err)
		}
		if wantCode != "" {
			if reply.Error == nil || reply.Error.Data.Code != wantCode || reply.Result.SubscriptionID != "" {
				t.Fatalf("presence.watch wanted %s: %s", wantCode, body)
			}
			return ""
		}
		if reply.Error != nil || reply.Result.SubscriptionID == "" {
			t.Fatalf("presence.watch: %s", body)
		}
		return reply.Result.SubscriptionID
	}

	watchCtx, cancelWatch := context.WithTimeout(ctx, 5*time.Second)
	defer cancelWatch()
	defaultWatch, err := rt.Watches.AttachSession(watchCtx, openWatch(map[string]any{"agent": "typed-presence"}, "", ""), session.SessionID, session.Principal)
	if err != nil {
		t.Fatal(err)
	}
	defer defaultWatch.Close()
	initial, err := defaultWatch.Next(watchCtx)
	if err != nil || initial.Cursor == "" {
		t.Fatalf("default scope snapshot: %+v, %v", initial, err)
	}
	otherType := model.ScopeSelector{Type: "other", ID: scope.ID}
	openWatch(map[string]any{"agent": "typed-presence", "scope": otherType}, initial.Cursor, "cursor_invalid")
	explicitWatch, err := rt.Watches.AttachSession(watchCtx, openWatch(map[string]any{"agent": "typed-presence", "scope": scope}, initial.Cursor, ""), session.SessionID, session.Principal)
	if err != nil {
		t.Fatal(err)
	}
	defer explicitWatch.Close()
	snapshot, err := explicitWatch.Next(watchCtx)
	if err != nil || snapshot.Cursor != initial.Cursor {
		t.Fatalf("explicit scope resumed snapshot: %+v, %v", snapshot, err)
	}
	hideTask.Store(true)
	delta, err := explicitWatch.Next(watchCtx)
	if err != nil || delta.Kind != "delta" || delta.Cursor == initial.Cursor {
		t.Fatalf("explicit scope poll: %+v, %v", delta, err)
	}
	read("")
	if v, err := rt.Store.Meta(ctx); err != nil || v.Head <= model.Natural64(proof.Commitment.Revision) {
		t.Fatalf("post-cutover head not advanced: %+v, %v", v, err)
	}
}

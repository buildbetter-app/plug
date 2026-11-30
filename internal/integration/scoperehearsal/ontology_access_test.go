package scoperehearsal

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestComposedMarkedOntologyUsesCurrentPointPermission(t *testing.T) {
	ctx := t.Context()
	path, proof, base := migratedShadow(t, 1)
	head := model.Natural64(proof.Commitment.Revision)
	source, member, scope := model.RefByID("ontology/test", "0"), model.RefByID("task-1", "0"), model.RefByID("scope-now", "0")
	by := model.PrincipalRef{Kind: "user", ID: "ontology-reader"}
	caller := rpc.WithPrincipal(ctx, by)
	var pointDenied, ontologyDenied string
	checks := map[string]int{}
	point := func(_ context.Context, principal model.PrincipalRef, current driver.Reader, ref model.Ref) error {
		if at := current.Snapshot().At; at == nil || *at != head || principal.ID != by.ID {
			t.Fatalf("point check used the wrong current authority: %v, %#v", at, principal)
		}
		checks[ref.ID]++
		if ref.ID == pointDenied {
			return ontologyFixtureDenied(ref.ID)
		}
		return nil
	}
	revokeAfterInventory := false
	locate := func(string) (model.Ref, error) {
		if revokeAfterInventory && checks[member.ID] != 0 {
			pointDenied = member.ID
		}
		return source, nil
	}
	target := model.ScopeSelector{Type: "group", ID: scope.ID}
	config := composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current", DefaultScope: &target,
		Ontology: &composition.OntologyConfig{Source: locate}, NodeReadAccess: point,
	}
	open := func(config composition.Config) *composition.Runtime {
		t.Helper()
		host, err := composition.Open(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		return host
	}
	host := open(config)
	t.Cleanup(func() { _ = host.Close(context.Background()) })
	read := func(method string, params map[string]any, contains string) {
		t.Helper()
		result, err := dispatchOntologyRead(t, host, caller, method, params)
		if err != nil || len(result) == 0 || !bytes.Contains(result, []byte(contains)) {
			t.Fatalf("%s result=%s error=%+v, want %q", method, result, err, contains)
		}
	}
	refuse := func(method string, params map[string]any) {
		t.Helper()
		result, err := dispatchOntologyRead(t, host, caller, method, params)
		if len(result) != 0 || err == nil || err.Data.Code != "not_found" ||
			err.Data.Hint != "ontology report is unavailable" || len(err.Data.Details) != 0 {
			t.Fatalf("%s disclosed a denied result or diagnostic: %s %+v", method, result, err)
		}
	}
	history := map[string]any{"after": 0, "limit": 1}
	diff := map[string]any{"fromRevision": 2, "toRevision": head}
	plan := map[string]any{"_meta": map[string]any{"scope": target}, "document": base}

	read("ontology.history", history, source.ID)
	read("ontology.diff", diff, "replace")
	read("ontology.plan", plan, member.ID)
	if checks[source.ID] == 0 || checks[member.ID] < 2 || checks[scope.ID] == 0 {
		t.Fatalf("missing plan or history point checks: %v", checks)
	}
	pointDenied = source.ID
	refuse("ontology.history", history)
	refuse("ontology.plan", plan)
	read("ontology.diff", diff, "replace")
	read("ontology.schema", map[string]any{"type": "issue", "_meta": map[string]any{"scope": target}}, "properties")
	pointDenied = scope.ID
	refuse("ontology.plan", plan)
	refuse("ontology.describe", map[string]any{"type": "issue"})
	pointDenied = member.ID
	refuse("ontology.plan", plan)
	read("ontology.describe", map[string]any{"type": "issue"}, "document")

	// The existing record is an internal marker, which has no node point
	// permission even when the point callback would allow an arbitrary ID.
	pointDenied = ""
	marker := model.RefByID(model.ScopeMigrationMarkerID, "0")
	markerPlan := map[string]any{"_meta": map[string]any{"scope": target}, "document": base, "expect": []model.Precondition{model.PreconditionByRevision(marker, head)}}
	refuse("ontology.plan", markerPlan)
	if checks[marker.ID] != 0 {
		t.Fatalf("internal record reached the node policy: %v", checks)
	}
	clear(checks)
	revokeAfterInventory = true
	refuse("ontology.plan", plan)
	if checks[member.ID] != 2 {
		t.Fatalf("expected both inventory and release checks after revocation, got %v", checks)
	}
	revokeAfterInventory, pointDenied = false, ""

	if err := host.Close(ctx); err != nil {
		t.Fatal(err)
	}
	var revokeDuringBatch string
	config.Ontology.AuthorizeRead = func(_ context.Context, _ model.PrincipalRef, resource model.ResourceRef, _ string) error {
		if resource.Ref.ID == ontologyDenied {
			return ontologyFixtureDenied(resource.Ref.ID)
		}
		return nil
	}
	config.Ontology.AuthorizeReadBatch = func(_ context.Context, _ model.PrincipalRef, refs []model.ResourceRef) ([]bool, error) {
		if len(refs) != 1 || refs[0].Ref.ID != member.ID {
			t.Fatalf("unexpected ontology batch: %+v", refs)
		}
		if revokeDuringBatch != "" {
			pointDenied = revokeDuringBatch
		}
		return []bool{true}, nil
	}
	host = open(config)
	addOntologyFixtureDrift(t, path, member)
	scoped := map[string]any{"type": "issue"}
	read("ontology.describe", scoped, "beads."+member.ID)
	read("ontology.get", nil, "beads."+member.ID)
	read("ontology.check", nil, "beads."+member.ID)
	pointDenied = member.ID
	refuse("ontology.describe", scoped)
	refuse("ontology.get", nil)
	refuse("ontology.check", nil)
	pointDenied, ontologyDenied = "", member.ID
	refuse("ontology.describe", scoped)
	refuse("ontology.check", nil)
	ontologyDenied = source.ID
	refuse("ontology.history", history)
	refuse("ontology.diff", diff)
	ontologyDenied = ""
	for _, ref := range []model.Ref{member, scope} {
		pointDenied, revokeDuringBatch = "", ref.ID
		refuse("ontology.describe", scoped)
		if pointDenied != ref.ID {
			t.Fatal("ontology batch permission did not run before the point recheck")
		}
	}
}

// A dedicated ontology policy can authorize the source without supplying a
// point authorizer. All marked report bindings must use the host's fallback.
func TestMarkedViewsAndOntologyHistoryRequireAvailablePointAuthority(t *testing.T) {
	ctx := t.Context()
	path, _, base := migratedShadow(t, 1)
	source := model.RefByID("ontology/test", "0")
	caller := rpc.WithPrincipal(ctx, model.PrincipalRef{Kind: "user", ID: "reader"})
	meta := map[string]any{"scope": model.ScopeSelector{Type: "group", ID: "scope-now"}}
	queries := []struct {
		name, method, expected, refusalCode string
		params                              map[string]any
	}{
		{"inline page", "view.run", "task-1", "authz_unavailable", map[string]any{
			"asOf": map[string]any{"revision": 2}, "definition": map[string]any{"filter": map[string]any{"types": []string{"issue"}}},
		}},
		{"grouped count", "view.run", `"count":1`, "authz_unavailable", map[string]any{
			"asOf": map[string]any{"revision": 2}, "definition": map[string]any{
				"filter": map[string]any{"query": "project=Current", "types": []string{"issue"}}, "fields": []string{}, "groupBy": []string{"type"},
			},
		}},
		{"protected source", "ontology.history", source.ID, "authz_unavailable", map[string]any{"after": 0, "limit": 1, "_meta": meta}},
		{"ontology plan", "ontology.plan", "task-1", "unsupported", map[string]any{"_meta": meta, "document": base}},
	}
	for _, mode := range []string{"unrestricted", "ontology policy only"} {
		t.Run(mode, func(t *testing.T) {
			config := composition.Config{
				Driver: "sqlite", DSN: path, Project: "Current",
				Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(source)},
			}
			if mode == "ontology policy only" {
				config.Ontology.AuthorizeRead = func(context.Context, model.PrincipalRef, model.ResourceRef, string) error { return nil }
			}
			host, err := composition.Open(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer host.Close(context.Background())
			for _, query := range queries {
				t.Run(query.name, func(t *testing.T) {
					result, refusal := dispatchOntologyRead(t, host, caller, query.method, query.params)
					if mode == "unrestricted" {
						if refusal != nil || !bytes.Contains(result, []byte(query.expected)) {
							t.Fatalf("expected visible %s, got %s (%+v)", query.name, result, refusal)
						}
						scoped := rpc.WithPrincipal(ctx, model.PrincipalRef{Kind: "agent", ID: "scoped"})
						result, refusal = dispatchOntologyRead(t, host, scoped, query.method, query.params)
						if len(result) != 0 || refusal == nil || refusal.Data.Code != "authz_not_installed" {
							t.Fatalf("scoped principal without a policy returned %s (%+v)", result, refusal)
						}
						return
					}
					if len(result) != 0 || refusal == nil || refusal.Data.Code != query.refusalCode || len(refusal.Data.Details) != 0 {
						t.Fatalf("missing point authority returned %s (%+v)", result, refusal)
					}
				})
			}
		})
	}
}

func TestComposedUnmarkedOntologyPreservesLegacyReadPolicy(t *testing.T) {
	ctx := t.Context()
	path := t.TempDir() + "/legacy.sqlite"
	source := model.RefByID("ontology/unmarked", "0")
	base := ontology.LegacyDefaultDocument()
	store := openSQLite(t, path)
	lease, err := store.Lease(ctx, "ontology-legacy-seed", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	_, err = conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{
		Kind: "ontology", Ref: source, Op: model.OpCreate, Body: testJSON(t, ontology.Source{Base: base}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	host, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "legacy",
		Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(source)},
		NodeReadAccess: func(_ context.Context, _ model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
			t.Errorf("legacy ontology called the marked point policy for %s", ref.ID)
			return ontologyFixtureDenied(ref.ID)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close(context.Background())
	result, refusal := dispatchOntologyRead(t, host, ctx, "ontology.history", map[string]any{"after": 0, "limit": 1})
	if refusal != nil || !bytes.Contains(result, []byte(source.ID)) {
		t.Fatalf("legacy history result=%s error=%+v", result, refusal)
	}
}

func dispatchOntologyRead(t *testing.T, host *composition.Runtime, ctx context.Context, method string, params map[string]any) (json.RawMessage, *wire.Error) {
	t.Helper()
	if params == nil {
		params = map[string]any{}
	}
	raw := host.RPC.Dispatch(ctx, testJSON(t, map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
	var response struct {
		Result json.RawMessage
		Error  *wire.Error
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatalf("%s invalid JSON-RPC reply: %s %v", method, raw, err)
	}
	return response.Result, response.Error
}

func ontologyFixtureDenied(id string) error {
	return &model.Error{Data: model.ErrorData{Code: "forbidden", Hint: id, Details: map[string]any{"id": id}}}
}

func addOntologyFixtureDrift(t *testing.T, path string, ref model.Ref) {
	t.Helper()
	ctx := t.Context()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err := db.QueryRowContext(ctx, "SELECT data FROM records WHERE key=?", key).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var row driver.Record
	var image map[string]json.RawMessage
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &row); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(row.Body, &image); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(image["fields"], &fields); err != nil {
		t.Fatal(err)
	}
	fields["undeclared"] = json.RawMessage("true")
	image["fields"] = testJSON(t, fields)
	row.Body = testJSON(t, image)
	if _, err := db.ExecContext(ctx, "UPDATE records SET data=? WHERE key=?", testJSON(t, row), key); err != nil {
		t.Fatal(err)
	}
}

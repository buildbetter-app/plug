package scoperehearsal

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestMarkedCommitReadbackProjectsActualReceipt(t *testing.T) {
	ctx := t.Context()
	by := model.PrincipalRef{Kind: "user", ID: "readback-fixture"}
	const child, hidden, allowed, parent = "task-1", "hidden-neighbor", "public-neighbor", "hidden-parent"
	ref := func(id string) model.Ref { return model.RefByID(id, "0") }
	patch := func(id, name string) model.Op {
		return model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: ref(id), Name: name, Fields: map[string]any{}}}
	}
	link := func(id, kind, note string) model.Op {
		return model.Op{Kind: model.OpLink, Link: &model.LinkOp{From: ref(child), To: ref(id), LinkKind: kind, Properties: model.LinkProperties{"note": testJSON(t, note)}}}
	}
	path, _, _ := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		ids := []string{hidden, allowed, parent, parent + ".1"}
		writer := pipeline.New(store, lease, pipeline.WithOntology(service.NewOntology(nil)), pipeline.WithIDGenerator(func() (string, error) {
			id := ids[0]
			ids = ids[1:]
			return id, nil
		}))
		var creates []model.Op
		for _, id := range ids {
			creates = append(creates, model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Type: "issue", Project: "Current", Fields: map[string]any{"title": id}}})
		}
		for i, ops := range [][]model.Op{creates, {link(parent, "parent-child", "parent payload"), link(hidden, "related", "old private payload"), link(allowed, "related", "public payload")}} {
			_, err := writer.Apply(ctx, by, model.ChangeSet{Ops: ops}, model.WriteMeta{Method: "tx.apply", Project: "Current", IdempotencyKey: fmt.Sprintf("%032x", i+30)})
			if err != nil {
				t.Fatal(err)
			}
		}
		return 4, 2
	})
	denied := map[string]bool{hidden: true, parent: true}
	var uncertain bool
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current",
		Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(ref("ontology/test"))},
		NodeReadAccess: func(_ context.Context, actor model.PrincipalRef, current driver.Reader, ref model.Ref) error {
			if actor.ID != by.ID || current.Snapshot().At == nil {
				t.Fatalf("unexpected readback authority %v at %v", actor, current.Snapshot())
			}
			if uncertain {
				return fmt.Errorf("synthetic policy unavailable")
			}
			if denied[ref.ID] {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(ctx)
	caller := rpc.WithPrincipal(ctx, by)
	const key = "01020304050607080900010203040506"
	dispatch := func(method, key string, params map[string]any, dry bool) []byte {
		t.Helper()
		params["_meta"] = map[string]any{"idempotencyKey": key, "return": "full", "dryRun": dry}
		return rt.RPC.Dispatch(caller, testJSON(t, map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
	}
	decode := func(raw []byte, replay bool) (json.RawMessage, model.Commit) {
		t.Helper()
		var response struct {
			Result json.RawMessage
			Error  *wire.Error
			Meta   struct{ Replayed bool } `json:"_meta"`
		}
		var commit model.Commit
		if json.Unmarshal(raw, &response) != nil || response.Error != nil || response.Meta.Replayed != replay || json.Unmarshal(response.Result, &commit) != nil {
			t.Fatalf("expected successful commit (replay=%v): %s", replay, raw)
		}
		return response.Result, commit
	}
	assertHidden := func(raw []byte) {
		t.Helper()
		for _, token := range []string{hidden, parent, "private payload", "parent payload", "parentMetadata"} {
			if bytes.Contains(raw, []byte(token)) {
				t.Fatalf("hidden %q in %s", token, raw)
			}
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	principal, err := driver.PrincipalKey(by)
	if err != nil {
		t.Fatal(err)
	}
	scope := string(driver.ReceiptScopeKey(principal, "", "tx.apply", key))
	readReceipt := func() []byte {
		t.Helper()
		var receipt []byte
		if err := db.QueryRowContext(ctx, `SELECT response FROM replays WHERE scope = ?`, scope).Scan(&receipt); err != nil {
			t.Fatal(err)
		}
		return receipt
	}
	params := map[string]any{"changeSet": model.ChangeSet{Ops: []model.Op{patch(child, "public edit"), link(hidden, "related", "new private payload"), patch(hidden, "private edit")}}}
	preview, commit := decode(dispatch("tx.apply", key, params, true), false)
	assertHidden(preview)
	if commit.WouldCommit || len(commit.Results) != 0 {
		t.Fatalf("preview disclosed a masked change: %s", preview)
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM replays WHERE scope = ?`, scope).Scan(&count); err != nil || count != 0 {
		t.Fatalf("preview created a durable receipt: %d, %v", count, err)
	}
	first, commit := decode(dispatch("tx.apply", key, params, false), false)
	assertHidden(first)
	if len(commit.Results) != 2 || commit.Results[0].Ref.ID != child || commit.Results[1].Ref.ID != child ||
		!bytes.Contains(first, []byte("public payload")) || commit.Results[0].SetBy["name"] != "request" {
		t.Fatalf("lost visible results: %s", first)
	}
	stored := readReceipt()
	for _, token := range []string{hidden, parent, "new private payload", "link:", "private edit"} {
		if !bytes.Contains(stored, []byte(token)) {
			t.Fatalf("durable receipt omitted %q: %s", token, stored)
		}
	}
	if replay, _ := decode(dispatch("tx.apply", key, params, false), true); !bytes.Equal(first, replay) {
		t.Fatalf("unchanged grants changed the projected receipt: %s vs %s", first, replay)
	}
	denied[allowed] = true
	revoked, commit := decode(dispatch("tx.apply", key, params, false), true)
	assertHidden(revoked)
	if bytes.Contains(revoked, []byte(allowed)) || len(commit.Results) != 2 {
		t.Fatalf("endpoint revocation changed visible targets or retained an edge: %s", revoked)
	}
	denied[child] = true
	revoked, commit = decode(dispatch("tx.apply", key, params, false), true)
	if len(commit.Results) != 0 || bytes.Contains(revoked, []byte(child)) {
		t.Fatalf("primary revocation leaked receipt: %s", revoked)
	}
	denied = nil
	uncertain = true
	if lost, _ := decode(dispatch("tx.apply", key, params, false), true); !bytes.Equal(revoked, lost) {
		t.Fatalf("policy failure did not preserve the masked committed success: %s", lost)
	}
	after, err := rt.Store.Meta(ctx)
	if err != nil || after.Head != commit.Revision || !bytes.Equal(stored, readReceipt()) {
		t.Fatalf("preview or replays modified durable state: %v %v", after, err)
	}
	uncertain = false
	memKey := strings.Repeat("b", 32)
	mem, commit := decode(dispatch("memory.save", memKey, map[string]any{"key": "isolated", "content": "memory payload"}, false), false)
	if len(commit.Results) != 0 || bytes.Contains(mem, []byte("memory payload")) {
		t.Fatalf("bead point policy exposed memory: %s", mem)
	}

	// Install a second registry with a standalone Commit handler. Its
	// synthetic response includes a real stored membership edge and a
	// parent-counter identity to exercise both forms of multi-node proof.
	edge := recordimage.Edge{Relation: "assigned", Source: recordimage.NodeRef{ID: child, Type: "issue"}, Target: recordimage.NodeRef{ID: "scope-now", Type: "team"}}
	view, err := service.ReadAsOf(ctx, rt.Store, nil)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := view.Get(ctx, []model.Ref{ref(edge.StorageID())})
	view.Close()
	if err != nil || len(rows) != 1 || rows[0].Kind != "edge" {
		t.Fatalf("expected migrated membership edge: %v, %v", rows, err)
	}
	witness := model.Commit{Revision: commit.Revision, Results: []model.OpResult{
		{Ref: rows[0].Ref, Revision: rows[0].Revision, Record: rows[0].Body},
		{Ref: ref(parent + ".1"), Revision: commit.Revision, PrefixDecision: &model.PrefixDecision{
			Source: "parent-counter", ResolverID: "parent-counter", Counter: "1", Parent: parent, PolicyDigest: strings.Repeat("a", 64),
		}},
	}, Warnings: []model.Warning{{Code: "post_subscriber_failed", Message: "private payload", Details: map[string]any{"id": hidden}}},
		Violations: []model.Violation{{Guard: hidden, Message: "private payload"}}}
	reg, err := rpc.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := rpc.BindService(reg, rt.Service); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("ontology.apply", func(context.Context, rpc.Call) (any, error) { return witness, nil }); err != nil {
		t.Fatal(err)
	}
	s, err := rpc.NewForLease(ctx, reg, rpc.Config{Incarnation: after.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	req := []byte(`{"jsonrpc":"2.0","id":1,"method":"ontology.apply","params":{"planDigest":"synthetic","expect":[],"humanPresence":{"mode":"presence_check","challenge":"","proof":""},"_meta":{"idempotencyKey":"12345678123456781234567812345678"}}}`)
	positive, got := decode(s.Dispatch(caller, req), false)
	if len(got.Results) != 2 || got.Results[1].PrefixDecision == nil || len(got.Warnings) != 1 || got.Warnings[0].Details != nil || len(got.Violations) != 0 || bytes.Contains(positive, []byte("private payload")) {
		t.Fatalf("expected visible endpoint results with safe diagnostics: %s", positive)
	}
	denied = map[string]bool{parent: true, "scope-now": true}
	masked, got := decode(s.Dispatch(caller, req), false)
	if len(got.Results) != 0 || len(got.Warnings) != 0 || bytes.Contains(masked, []byte(edge.StorageID())) || bytes.Contains(masked, []byte(parent)) {
		t.Fatalf("target or prefix parent revocation exposed a dependent result: %s", masked)
	}
	if witness.Results[1].PrefixDecision.Parent != parent || len(witness.Results[0].Record) == 0 || len(witness.Warnings[0].Details) == 0 {
		t.Fatal("projection mutated the handler's retained value")
	}
}

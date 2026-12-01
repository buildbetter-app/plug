package scoperehearsal

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

// Select the marked RPC contract over a disposable legacy compaction partition.
// The migration removes persisted project fields, so this fixture exercises
// readback independently of how compaction resolves migrated projects.
type markedCompactionService struct {
	*service.Service
	scope   model.ScopeSelector
	project string
}

func (markedCompactionService) NodeReferencesEnabled(context.Context) (bool, error) { return true, nil }

func (s markedCompactionService) CompactWithOutcome(ctx context.Context, by model.PrincipalRef, req service.CompactionRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	if meta.Scope == nil || *meta.Scope != s.scope {
		return port.WriteOutcome{}, &model.Error{Data: model.ErrorData{Code: model.CodeScopeSelectorRequired}}
	}
	meta.Project, meta.Scope = s.project, nil
	req.Scope = nil
	return s.Service.CompactWithOutcome(model.WithoutScope(ctx), by, req, meta)
}

func TestMarkedCompactionReadback(t *testing.T) {
	ctx := t.Context()
	const project, hidden, first, next = "Current", "compact-hidden", "compact-first", "compact-next"
	closeTime := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	ref := func(id string) model.Ref { return model.RefByID(id, "0") }
	store := openSQLite(t, filepath.Join(t.TempDir(), "compact.sqlite"))
	defer store.Close()
	lease, err := store.Lease(ctx, "compact-readback", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	ids := []string{hidden, first, next}
	ontology := service.NewOntology(nil)
	seedWriter := pipeline.New(store, lease, pipeline.WithOntology(ontology), pipeline.WithClock(func() time.Time { return closeTime }), pipeline.WithIDGenerator(func() (string, error) {
		id := ids[0]
		ids = ids[1:]
		return id, nil
	}))
	seed := service.New(store, lease, seedWriter)
	by := model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}
	var visibleBoundary model.Revision
	for i, id := range []string{hidden, first, next} {
		meta := model.WriteMeta{Project: project, IdempotencyKey: fmt.Sprintf("%032x", 40+i*2)}
		if _, err := seed.Create(ctx, by, service.CreateRequest{Type: "issue", Fields: map[string]any{"title": id, "description": strings.Repeat("source text ", 10)}}, meta); err != nil {
			t.Fatal(err)
		}
		meta.IdempotencyKey = fmt.Sprintf("%032x", 41+i*2)
		closed, err := seed.Close(ctx, by, service.CloseRequest{ID: ref(id)}, meta)
		if err != nil {
			t.Fatal(err)
		}
		if id == first {
			visibleBoundary = closed.Revision
		}
		closeTime = closeTime.Add(time.Hour)
	}
	current := func() driver.Meta {
		t.Helper()
		meta, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return meta
	}
	denied := map[string]bool{hidden: true}
	var generation uint64
	var revokeAfterRead, revokeOnSummary bool
	var summarized []string
	writer := pipeline.New(&scopedReceiptStore{Store: store}, lease, pipeline.WithOntology(ontology),
		pipeline.WithPostFailureStore(store.(driver.CheckpointStore)), pipeline.WithPostSubscribers(pipeline.PostBinding{ID: "compact-pending", Subscriber: scopedReceiptPost{}}))
	svc := service.New(store, lease, writer, service.WithOntology(ontology), service.WithReadPolicyGeneration(func(context.Context) (uint64, error) { return generation, nil }), service.WithNodeReferenceAccess("", func(_ context.Context, _ model.PrincipalRef, _ driver.Reader, target model.Ref) error {
		if denied[target.ID] {
			return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
		}
		if target.ID == first && revokeAfterRead {
			revokeAfterRead = false
			generation++
			denied[first] = true
		}
		return nil
	}), service.WithClock(func() time.Time { return closeTime.Add(31 * 24 * time.Hour) }), service.WithCompaction(service.CompactionConfig{
		Summary: service.CompactionSummaryFunc(func(_ context.Context, in service.CompactionInput) (string, error) {
			summarized = append(summarized, in.Ref.ID)
			if in.Ref.ID == first {
				if revokeOnSummary {
					generation++
					denied[first] = true
				}
				return in.Text["description"], nil
			}
			return "short summary", nil
		}),
	}))
	registry, err := rpc.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	scope := model.ScopeSelector{Type: "group", ID: "compact-fixture"}
	if err := rpc.BindService(registry, markedCompactionService{Service: svc, scope: scope, project: project}); err != nil {
		t.Fatal(err)
	}
	s, err := rpc.NewForLease(ctx, registry, rpc.Config{
		Incarnation: current().Incarnation, DefaultScope: &scope,
		ScopeProject: func(_ context.Context, id string) (string, error) {
			if id != scope.ID {
				return "", &model.Error{Data: model.ErrorData{Code: "not_found"}}
			}
			return project, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	type reply struct {
		Result *model.Commit
		Error  *wire.Error
		Meta   struct{ Replayed bool } `json:"_meta"`
	}
	dispatch := func(key int, after string, before model.Revision, dry bool) reply {
		t.Helper()
		params := map[string]any{"_meta": map[string]any{"idempotencyKey": fmt.Sprintf("%032x", key)}, "dryRun": dry}
		if after != "" {
			params["afterId"] = after
		}
		if !before.IsZero() {
			params["beforeRevision"] = before
		}
		raw := s.Dispatch(ctx, testJSON(t, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "admin.compact", "params": params}))
		var got reply
		if err := json.Unmarshal(raw, &got); err != nil || bytes.Contains(raw, []byte(hidden)) {
			t.Fatalf("compaction reply: %s, %v", raw, err)
		}
		if got.Error != nil {
			got.Error.Data.TraceID = "" // request-local and independent of the selection
		}
		return got
	}
	head := current().Head
	legacy, err := svc.CompactWithOutcome(ctx, by, service.CompactionRequest{DryRun: true}, model.WriteMeta{Project: project, IdempotencyKey: fmt.Sprintf("%032x", 69)})
	if err != nil || !legacy.Commit.WouldCommit || len(legacy.Commit.Results) != 1 || legacy.Commit.Results[0].Ref.ID != hidden {
		t.Fatalf("unmarked preview changed: %+v, %v", legacy, err)
	}
	if got := dispatch(70, "", "", true); got.Result == nil || !got.Result.WouldCommit || len(got.Result.Results) != 1 || got.Result.Results[0].Ref.ID != first {
		t.Fatalf("preview selected the wrong row: %+v", got)
	}
	if deniedCursor, missingCursor := dispatch(71, hidden, "", true), dispatch(71, "unknown-id", "", true); deniedCursor.Error == nil || deniedCursor.Error.Data.Code != "invalid_params" || !reflect.DeepEqual(deniedCursor, missingCursor) {
		t.Fatalf("denied cursor differs from missing cursor: %+v vs %+v", deniedCursor, missingCursor)
	}
	empty := dispatch(72, "", "1", true)
	if noVisible := dispatch(72, "", visibleBoundary, true); empty.Error == nil || empty.Error.Data.Code != "compaction_unavailable" || !reflect.DeepEqual(empty, noVisible) {
		t.Fatalf("denied-only and empty previews differ: %+v vs %+v", noVisible, empty)
	}
	revokeAfterRead = true
	if revoked := dispatch(76, "", "", true); !reflect.DeepEqual(revoked, empty) || current().Head != head {
		t.Fatalf("revoked preview differs from an empty selection or wrote: %+v", revoked)
	}
	generation++
	delete(denied, first)
	refusal := dispatch(73, "", "", false)
	if refusal.Error == nil || refusal.Error.Data.Code != "compaction_unavailable" || refusal.Error.Data.Retryable || !reflect.DeepEqual(refusal.Error.Data.Details, map[string]any{"id": first, "tier": float64(1)}) {
		t.Fatalf("visible refusal lacks the recovery cursor: %+v", refusal.Error)
	}
	revokeOnSummary = true
	if revoked := dispatch(74, "", "", false); !reflect.DeepEqual(revoked, empty) || current().Head != head {
		t.Fatalf("revoked refusal differs from an empty selection or wrote: %+v", revoked.Error)
	}
	generation++
	delete(denied, first)
	cursor := refusal.Error.Data.Details["id"].(string)
	const key = 75
	pending := dispatch(key, cursor, "", false)
	revision := current().Head
	rev, err := revision.Uint64()
	if err != nil || revision == head {
		t.Fatalf("pending call did not commit: %s, %v", revision, err)
	}
	wantPending := map[string]any{"id": next, "tier": float64(1), "committedRevision": float64(rev), "idempotencyKey": fmt.Sprintf("%032x", key), "responsePending": true}
	if pending.Error == nil || pending.Error.Data.Code != "busy" || !reflect.DeepEqual(pending.Error.Data.Details, wantPending) {
		t.Fatalf("pending write lacks recovery metadata: %+v", pending.Error)
	}
	if replay := dispatch(key, cursor, "", false); !reflect.DeepEqual(pending, replay) {
		t.Fatalf("pending replay lost recovery metadata: %+v", replay.Error)
	}
	generation++
	denied[next] = true
	if revoked := dispatch(key, cursor, "", false); !reflect.DeepEqual(revoked, empty) {
		t.Fatalf("revoked pending replay differs from an empty selection: %+v", revoked.Error)
	}
	generation++
	delete(denied, next)
	principal, err := driver.PrincipalKey(by)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.(driver.ResponseFinalizer).FinalizeResponse(ctx, lease, principal, "", "admin.compact", fmt.Sprintf("%032x", key), revision, nil); err != nil {
		t.Fatal(err)
	}
	if got := dispatch(key, cursor, "", false); !got.Meta.Replayed || got.Result == nil || got.Result.Revision != revision || len(got.Result.Results) != 2 || got.Result.Results[0].Ref.ID != next {
		t.Fatalf("authorized finalized result: %+v", got)
	}
	if !reflect.DeepEqual(summarized, []string{first, first, next}) || current().Head != revision {
		t.Fatalf("unexpected summary calls or publication: %v, %s", summarized, current().Head)
	}
}

func TestUnmarkedDirectServiceReadbackKeepsCommittedResultsWithoutGeneration(t *testing.T) {
	ctx := t.Context()
	store := openSQLite(t, filepath.Join(t.TempDir(), "unmarked-readback.sqlite"))
	defer store.Close()
	lease, err := store.Lease(ctx, "unmarked-readback", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	ontology := service.NewOntology(nil)
	writer := pipeline.New(store, lease, pipeline.WithOntology(ontology), pipeline.WithIDGenerator(func() (string, error) {
		return "unmarked-readback-item", nil
	}))
	svc := service.New(store, lease, writer, service.WithOntology(ontology), service.WithNodeReferenceAccess("", func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error {
		return nil
	}))
	commit, err := svc.Create(ctx, model.PrincipalRef{Kind: "user", ID: "unmarked-reader"}, service.CreateRequest{
		Type: "issue", Fields: map[string]any{"title": "kept"},
	}, model.WriteMeta{Method: "bead.create", Project: "Current", IdempotencyKey: strings.Repeat("r", 32)})
	if err != nil {
		t.Fatal(err)
	}
	results, complete := svc.ProjectCommitResults(ctx, model.PrincipalRef{Kind: "user", ID: "unmarked-reader"}, commit.Results, false)
	if !complete || len(results) != len(commit.Results) || results[0].Ref != commit.Results[0].Ref {
		t.Fatalf("direct unmarked readback lost committed result: complete=%v results=%+v commit=%+v", complete, results, commit)
	}
}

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
	actor := model.PrincipalRef{Kind: "agent", ID: "credited-agent", Caveats: map[string]any{"refs": []model.Ref{ref(hidden), ref(allowed)}},
		Sponsor: &model.PrincipalRef{Kind: "user", ID: "credited-sponsor", Caveats: map[string]any{
			"projects": []model.Ref{ref(parent)}, "scopes": []model.Ref{ref(allowed), ref(hidden)}, "actions": []string{"read"},
		}},
	}
	var commentRevision model.Revision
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
		comment := model.Op{Kind: model.OpComment, Comment: &model.CommentOp{Target: ref(child), Body: "credited comment"}}
		written, err := writer.Apply(ctx, actor, model.ChangeSet{Ops: []model.Op{comment}}, model.WriteMeta{Method: "tx.apply", Project: "Current", IdempotencyKey: strings.Repeat("a", 32)})
		if err != nil {
			t.Fatal(err)
		}
		commentRevision = written.Revision
		return 4, 3
	})
	denied := map[string]bool{hidden: true, parent: true}
	var generation uint64
	var uncertain bool
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current",
		Ontology:             &composition.OntologyConfig{Source: service.StaticOntologySource(ref("ontology/test"))},
		ReadPolicyGeneration: func(context.Context) (uint64, error) { return generation, nil },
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
	// The stored actor and its sponsor survive migration. Read the same
	// version through marked Get (including paging) and historical diffs.
	version, err := rt.Service.HistoryGet(ctx, by, service.HistoryVersionRequest{Ref: ref(child), AsOf: service.AsOf{Revision: commentRevision}})
	var original model.PrincipalRef
	if json.Unmarshal(testJSON(t, actor), &original) != nil || err != nil || !reflect.DeepEqual(version.Principal, original) {
		t.Fatalf("unmarked version lost the original actor: %+v, %v", version, err)
	}
	for _, spec := range []struct {
		method string
		params map[string]any
	}{
		{"bead.get", map[string]any{"id": model.NodeRefByID(child)}},
		{"bead.get", map[string]any{"id": model.NodeRefByID(child), "commentPage": map[string]any{"limit": 1}}},
		{"history.get", map[string]any{"ref": model.NodeRefByID(child), "asOf": map[string]any{"revision": commentRevision}}},
		{"history.diff", map[string]any{"ref": model.NodeRefByID(child), "fromRevision": model.Natural64(3), "toRevision": commentRevision}},
	} {
		response := rt.RPC.Dispatch(caller, testJSON(t, map[string]any{"jsonrpc": "2.0", "id": 1, "method": spec.method, "params": spec.params}))
		var envelope struct{ Result json.RawMessage }
		if json.Unmarshal(response, &envelope) != nil || len(envelope.Result) == 0 {
			t.Fatalf("%s: %s", spec.method, response)
		}
		for _, token := range []string{"credited comment", "credited-agent", "credited-sponsor", allowed, `"actions":["read"]`, `"projects":[]`} {
			if !bytes.Contains(envelope.Result, []byte(token)) {
				t.Fatalf("%s omitted %q: %s", spec.method, token, response)
			}
		}
		assertHidden(envelope.Result)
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
	generation++
	denied[allowed] = true
	revoked, commit := decode(dispatch("tx.apply", key, params, false), true)
	assertHidden(revoked)
	if bytes.Contains(revoked, []byte(allowed)) || len(commit.Results) != 2 {
		t.Fatalf("endpoint revocation changed visible targets or retained an edge: %s", revoked)
	}
	generation++
	denied[child] = true
	revoked, commit = decode(dispatch("tx.apply", key, params, false), true)
	if len(commit.Results) != 0 || bytes.Contains(revoked, []byte(child)) {
		t.Fatalf("primary revocation leaked receipt: %s", revoked)
	}
	generation++
	denied = nil
	uncertain = true
	if lost, _ := decode(dispatch("tx.apply", key, params, false), true); !bytes.Equal(revoked, lost) {
		t.Fatalf("policy failure did not preserve the masked committed success: %s", lost)
	}
	after, err := rt.Store.Meta(ctx)
	if err != nil || after.Head != commit.Revision || !bytes.Equal(stored, readReceipt()) {
		t.Fatalf("preview or replays modified durable state: %v %v", after, err)
	}
	generation++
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
	retained := model.Commit{Revision: commit.Revision, Results: []model.OpResult{
		{Ref: rows[0].Ref, Revision: rows[0].Revision, Record: rows[0].Body},
		{Ref: ref(parent + ".1"), Revision: commit.Revision, Record: testJSON(t, map[string]any{
			"id": parent + ".1", "name": "Readable child", "createdBy": actor, "lease": map[string]any{"principal": actor},
			"parent": ref(parent), "parentMetadata": map[string]any{"note": "parent payload"},
		}), PrefixDecision: &model.PrefixDecision{
			Source: "parent-counter", ResolverID: "parent-counter", Counter: "1", Parent: parent, PolicyDigest: strings.Repeat("a", 64),
		}},
		{Ref: ref(parent + ".1"), Revision: commit.Revision},
	}, Warnings: []model.Warning{{Code: "post_subscriber_failed", Message: "private payload", Details: map[string]any{"id": hidden}}},
		Violations: []model.Violation{{Guard: hidden, Message: "private payload"}}}
	reg, err := rpc.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := rpc.BindService(reg, rt.Service); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("ontology.apply", func(context.Context, rpc.Call) (any, error) { return retained, nil }); err != nil {
		t.Fatal(err)
	}
	s, err := rpc.NewForLease(ctx, reg, rpc.Config{Incarnation: after.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	req := []byte(`{"jsonrpc":"2.0","id":1,"method":"ontology.apply","params":{"planDigest":"synthetic","expect":[],"humanPresence":{"mode":"presence_check","challenge":"","proof":""},"_meta":{"idempotencyKey":"12345678123456781234567812345678"}}}`)
	positive, got := decode(s.Dispatch(caller, req), false)
	if len(got.Results) != 3 || got.Results[1].PrefixDecision == nil || len(got.Warnings) != 1 || got.Warnings[0].Details != nil || len(got.Violations) != 0 || bytes.Contains(positive, []byte("private payload")) {
		t.Fatalf("expected visible endpoint results with safe diagnostics: %s", positive)
	}
	generation++
	denied = map[string]bool{parent: true, "scope-now": true}
	masked, got := decode(s.Dispatch(caller, req), false)
	if len(got.Results) != 2 || got.Results[0].Ref.ID != parent+".1" || got.Results[1].Ref.ID != parent+".1" ||
		got.Results[0].PrefixDecision != nil || got.Results[1].PrefixDecision != nil || len(got.Warnings) != 0 || bytes.Contains(masked, []byte(edge.StorageID())) {
		t.Fatalf("target or prefix parent revocation removed a readable child or exposed allocation details: %s", masked)
	}
	childBody := got.Results[0].Record
	if !bytes.Contains(childBody, []byte("Readable child")) || bytes.Contains(childBody, []byte(`"parent"`)) ||
		bytes.Contains(childBody, []byte("parent payload")) || bytes.Count(childBody, []byte(`"projects":[]`)) != 2 {
		t.Fatalf("child record lost readable fields or disclosed its parent: %s", childBody)
	}
	if !bytes.Contains(retained.Results[1].Record, []byte("parent payload")) || !bytes.Contains(retained.Results[1].Record, testJSON(t, ref(parent))) {
		t.Fatal("actor or parent projection changed the original child record")
	}
	if retained.Results[1].PrefixDecision.Parent != parent || len(retained.Results[0].Record) == 0 || len(retained.Warnings[0].Details) == 0 {
		t.Fatal("projection mutated the handler's retained value")
	}
}

// The second point decision revokes the first without a ledger commit. Both
// decisions return allow in that pass, so only the host generation fences it.
func TestMarkedCommitReadbackFencesHostPolicyGeneration(t *testing.T) {
	ctx := t.Context()
	by := model.PrincipalRef{Kind: "user", ID: "readback-fixture"}
	const first, second = "task-1", "second-readback"
	path, _, _ := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		writer := pipeline.New(store, lease, pipeline.WithOntology(service.NewOntology(nil)), pipeline.WithIDGenerator(func() (string, error) { return second, nil }))
		create := model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Type: "issue", Project: "Current", Fields: map[string]any{"title": second}}}
		_, err := writer.Apply(ctx, by, model.ChangeSet{Ops: []model.Op{create}}, model.WriteMeta{Method: "tx.apply", Project: "Current", IdempotencyKey: strings.Repeat("f", 32)})
		if err != nil {
			t.Fatal(err)
		}
		return 1, 1
	})
	var generation uint64
	var samples, failSample int
	var denyFirst, revoke, sawFirst bool
	cfg := composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current",
		Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
		ReadPolicyGeneration: func(context.Context) (uint64, error) {
			samples++
			if samples == failSample {
				return 0, fmt.Errorf("private authority failure")
			}
			return generation, nil
		},
		NodeReadAccess: func(_ context.Context, _ model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
			if ref.ID == first {
				if denyFirst {
					return ontologyFixtureDenied(first)
				}
				sawFirst = samples == 1
			}
			if revoke && samples == 1 && sawFirst && ref.ID == second {
				denyFirst, revoke = true, false
				generation++
			}
			return nil
		},
	}
	host, err := composition.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if host != nil {
			_ = host.Close(ctx)
		}
	}()
	const key = "111222333444555666777888999000aa"
	var ops []model.Op
	for _, id := range []string{first, second} {
		ops = append(ops, model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: model.RefByID(id, "0"), Name: "written " + id, Fields: map[string]any{}}})
	}
	request := testJSON(t, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tx.apply", "params": map[string]any{
		"_meta": map[string]any{"idempotencyKey": key, "return": "full"}, "changeSet": model.ChangeSet{Ops: ops},
	}})
	call := func(replay bool, ids ...string) json.RawMessage {
		t.Helper()
		samples, sawFirst = 0, false
		raw := host.RPC.Dispatch(rpc.WithPrincipal(ctx, by), request)
		var out struct {
			Result json.RawMessage
			Error  *wire.Error
			Meta   struct{ Replayed bool } `json:"_meta"`
		}
		var commit model.Commit
		if json.Unmarshal(raw, &out) != nil || out.Error != nil || out.Meta.Replayed != replay || json.Unmarshal(out.Result, &commit) != nil ||
			commit.Revision.IsZero() || len(commit.Results) != len(ids) || bytes.Contains(raw, []byte("private authority failure")) {
			t.Fatalf("write readback replay=%t want=%v: %s", replay, ids, raw)
		}
		if len(ids) == 0 && (bytes.Contains(out.Result, []byte(first)) || bytes.Contains(out.Result, []byte(second)) || len(commit.Warnings) != 0 || len(commit.Violations) != 0) {
			t.Fatalf("protected readback survived the failed fence: %s", raw)
		}
		for i, id := range ids {
			if commit.Results[i].Ref.ID != id || !bytes.Contains(commit.Results[i].Record, []byte("written "+id)) {
				t.Fatalf("lost authorized row %q: %s", id, raw)
			}
		}
		return out.Result
	}
	revoke = true
	redacted := call(false)
	if !denyFirst || samples != 2 {
		t.Fatal("fresh publication did not cross both point decisions and generation samples")
	}
	afterWrite, err := host.Store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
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
	readReceipt := func() []byte {
		t.Helper()
		var receipt []byte
		scope := driver.ReceiptScopeKey(principal, "", "tx.apply", key)
		if err := db.QueryRowContext(ctx, "SELECT response FROM replays WHERE scope = ?", string(scope)).Scan(&receipt); err != nil {
			t.Fatal(err)
		}
		return receipt
	}
	receipt := readReceipt()
	var stored struct {
		Revision model.Revision
		Results  []model.OpResult
	}
	if json.Unmarshal(receipt, &stored) != nil || stored.Revision != afterWrite.Head || len(stored.Results) != 2 ||
		stored.Results[0].Ref.ID != first || stored.Results[1].Ref.ID != second {
		t.Fatalf("incomplete published receipt: %s", receipt)
	}
	call(true, second)
	generation++
	denyFirst = false
	full := call(true, first, second)
	if stable := call(true, first, second); !bytes.Equal(stable, full) {
		t.Fatalf("unchanged policy changed the replay: %s vs %s", full, stable)
	}
	revoke = true
	if masked := call(true); !denyFirst || samples != 2 || !bytes.Equal(masked, redacted) {
		t.Fatalf("mid-replay revocation returned %s", masked)
	}
	for _, sample := range []int{1, 2} {
		failSample = sample
		if masked := call(true); !bytes.Equal(masked, redacted) || samples != failSample {
			t.Fatalf("sample %d failure changed redacted success: %s", failSample, masked)
		}
	}
	if err := host.Close(ctx); err != nil {
		t.Fatal(err)
	}
	cfg.ReadPolicyGeneration = nil
	host, err = composition.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if masked := call(true); samples != 0 || !bytes.Equal(masked, redacted) {
		t.Fatalf("missing generation changed redacted success: %s", masked)
	}
	afterReplay, err := host.Store.Meta(ctx)
	if err != nil || afterReplay.Head != afterWrite.Head || afterReplay.Incarnation != afterWrite.Incarnation || !bytes.Equal(receipt, readReceipt()) {
		t.Fatalf("replay changed the published graph or receipt: %+v %v", afterReplay, err)
	}
}

func TestMarkedTxApplyProjectsWorkflowClaimAndRunOnReplay(t *testing.T) {
	ctx := t.Context()
	const project, public, private, visibleScope, sponsorPrivate = "Current", "task-1", "scope-old", "scope-now", "scope-gone"
	const key = "abbacddcabbacddcabbacddcabbacddc"
	ref := func(id string) model.Ref { return model.RefByID(id, "0") }
	sponsor := model.PrincipalRef{Kind: "user", ID: "user:claim-sponsor"}
	owner := model.PrincipalRef{Kind: "agent", ID: "agent:workflow-receipt-owner", Sponsor: &sponsor}
	if err := authn.ValidatePrincipal(owner); err != nil {
		t.Fatal(err)
	}
	// Only the historical claim carries these restrictions. The same
	// sponsored agent performs the transaction with its current credential.
	historicalSponsor := sponsor
	historicalSponsor.Caveats = map[string]any{
		"scopes": []model.Ref{ref(sponsorPrivate), ref(visibleScope)}, "actions": []string{"read", "modify"},
	}
	holder := owner
	holder.Sponsor = &historicalSponsor
	var item model.Ref
	var run string
	path, _, _ := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		provider := openWorkflowProvider(t, store, lease)
		invoked, err := provider.Invoke(ctx, owner, workflow.InvokeRequest{
			Project: project, Mode: "ephemeral", Template: "claimed-task",
			Checklist: []workflow.ChecklistItem{{Type: "issue", Label: "one", Title: "Still readable"}},
		}, model.WriteMeta{Project: project, Method: invokeMethod, IdempotencyKey: strings.Repeat("1", 32)})
		if err != nil || len(invoked.Items) != 1 || invoked.Run == nil {
			t.Fatalf("seed workflow: %+v %v", invoked, err)
		}
		item, run = ref(invoked.Items[0].ID), invoked.Run.ID
		holder.Caveats = map[string]any{"refs": []model.Ref{item, ref(public), ref(private)}}
		if err := authn.ValidatePrincipal(holder); err != nil {
			t.Fatal(err)
		}
		if _, err := provider.Claim(ctx, holder, item, model.WriteMeta{Project: project, Method: "bead.claim", IdempotencyKey: strings.Repeat("2", 32)}); err != nil {
			t.Fatal(err)
		}
		return 1, 0
	})
	var generation uint64
	denied := map[string]bool{run: true, private: true, sponsorPrivate: true}
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: project,
		Ontology:             &composition.OntologyConfig{Source: service.StaticOntologySource(ref("ontology/test"))},
		ReadPolicyGeneration: func(context.Context) (uint64, error) { return generation, nil },
		NodeReadAccess: func(_ context.Context, by model.PrincipalRef, current driver.Reader, target model.Ref) error {
			if !reflect.DeepEqual(by, owner) || current.Snapshot().At == nil {
				t.Fatal("workflow receipt projection used an unbound reader or principal")
			}
			if denied[target.ID] {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(ctx)
	req := testJSON(t, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tx.apply", "params": map[string]any{
		"_meta":     map[string]any{"idempotencyKey": key, "return": "full"},
		"changeSet": model.ChangeSet{Ops: []model.Op{{Kind: model.OpComment, Comment: &model.CommentOp{Target: item, Body: "Published once"}}}},
	}})
	caller := rpc.WithPrincipal(ctx, owner)
	call := func(replay bool) json.RawMessage {
		t.Helper()
		raw := rt.RPC.Dispatch(caller, req)
		var response struct {
			Result model.Commit
			Error  *wire.Error
			Meta   struct{ Replayed bool } `json:"_meta"`
		}
		if err := json.Unmarshal(raw, &response); err != nil || response.Error != nil || response.Meta.Replayed != replay ||
			len(response.Result.Results) != 1 || response.Result.Results[0].Ref.ID != item.ID {
			t.Fatalf("tx.apply (replay=%t): %s, %v", replay, raw, err)
		}
		return response.Result.Results[0].Record
	}
	check := func(raw []byte, wantRun string, wantRefs, wantScopes []model.Ref) {
		t.Helper()
		var result workflow.ItemView
		if err := json.Unmarshal(raw, &result); err != nil || result.ID != item.ID || result.RunID != wantRun || result.Title != "Still readable" ||
			result.Claim == nil || result.Claim.ExpiresAt.IsZero() || result.Claim.Principal.Kind != holder.Kind || result.Claim.Principal.ID != holder.ID ||
			result.Claim.Principal.Sponsor == nil || result.Claim.Principal.Sponsor.ID != holder.Sponsor.ID ||
			len(result.Comments) != 1 || result.Comments[0].Body != "Published once" || !reflect.DeepEqual(result.Comments[0].Principal, owner) {
			t.Fatalf("unexpected visible workflow record: %s, %v", raw, err)
		}
		actor := result.Claim.Principal
		if err := authn.ValidatePrincipal(actor); err != nil {
			t.Fatal(err)
		}
		checkRefs := func(got any, want []model.Ref) {
			t.Helper()
			var refs []model.Ref
			if err := json.Unmarshal(testJSON(t, got), &refs); err != nil || !reflect.DeepEqual(refs, want) {
				t.Fatalf("unexpected claim references: %v, want %v", got, want)
			}
		}
		checkRefs(actor.Caveats["refs"], wantRefs)
		checkRefs(actor.Sponsor.Caveats["scopes"], wantScopes)
		if string(testJSON(t, actor.Sponsor.Caveats["actions"])) != `["read","modify"]` {
			t.Fatalf("claim lost its non-reference caveats: %s", raw)
		}
		if wantRun == "" && bytes.Contains(raw, []byte(`"runId"`)) {
			t.Fatalf("denied run field retained: %s", raw)
		}
	}
	first := call(false)
	check(first, "", []model.Ref{item, ref(public)}, []model.Ref{ref(visibleScope)})
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	principal, err := driver.PrincipalKey(owner)
	if err != nil {
		t.Fatal(err)
	}
	readReceipt := func() []byte {
		t.Helper()
		var raw []byte
		if err := db.QueryRowContext(ctx, "SELECT response FROM replays WHERE scope = ?", string(driver.ReceiptScopeKey(principal, "", "tx.apply", key))).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	original := readReceipt()
	// The SQLite receipt also contains private invocation metadata.
	var stored struct {
		Revision model.Revision
		Results  []model.OpResult
	}
	if err := json.Unmarshal(original, &stored); err != nil || len(stored.Results) != 1 {
		t.Fatalf("malformed retained commit: %s, %v", original, err)
	}
	check(stored.Results[0].Record, run, []model.Ref{item, ref(public), ref(private)}, []model.Ref{ref(sponsorPrivate), ref(visibleScope)})
	generation++
	denied = map[string]bool{public: true, visibleScope: true}
	check(call(true), run, []model.Ref{item, ref(private)}, []model.Ref{ref(sponsorPrivate)})
	generation++
	clear(denied)
	full := call(true)
	if !bytes.Equal(full, stored.Results[0].Record) || !bytes.Equal(original, readReceipt()) {
		t.Fatalf("replay changed the readable or retained workflow image: %s", full)
	}
	after, err := rt.Store.Meta(ctx)
	if err != nil || after.Head != stored.Revision {
		t.Fatalf("replay published another revision: %+v %v", after, err)
	}
}

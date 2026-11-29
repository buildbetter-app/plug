package rpc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type commitReadbackProbe struct{ nodeProbe }

func (*commitReadbackProbe) ClaimNextWithOutcome(context.Context, model.PrincipalRef, service.ClaimNextRequest, model.WriteMeta) (*port.WriteOutcome, error) {
	return &port.WriteOutcome{Commit: model.Commit{
		Results: []model.OpResult{{Ref: model.RefByID("workflow:item/private", "0"), Revision: "3"}},
	}, Replayed: true}, nil
}

type compactionReadbackProbe struct {
	nodeProbe
	readable bool
}

func (p *compactionReadbackProbe) ProjectCommitResults(_ context.Context, _ model.PrincipalRef, results []model.OpResult, _ bool) ([]model.OpResult, bool) {
	if !p.readable {
		return nil, false
	}
	return results, true
}

type indeterminateCompaction struct{ driver.ErrIndeterminate }

func (e indeterminateCompaction) Unwrap() error { return e.ErrIndeterminate }
func (indeterminateCompaction) CompactionSelection() (string, int) {
	return "visible-row", 2
}

func TestMarkedCompactionErrorDetailsAreDetached(t *testing.T) {
	probe := &compactionReadbackProbe{readable: true}
	reg := registry(t)
	if err := rpc.BindService(reg, probe); err != nil {
		t.Fatal(err)
	}
	handlerError := &wire.Error{Data: wire.ErrorData{Code: "busy", Hint: "private-row", TraceID: "private-trace", Details: map[string]any{
		"id": "visible-row", "tier": 2, "committedRevision": json.Number("9007199254740993"), "otherRows": []string{"private-row"}, "count": 1,
	}}}
	before, err := json.Marshal(handlerError)
	if err != nil {
		t.Fatal(err)
	}
	var refusal error = handlerError
	if err := reg.Register("admin.compact", func(context.Context, rpc.Call) (any, error) { return nil, refusal }); err != nil {
		t.Fatal(err)
	}
	s := server(t, reg, rpc.Config{})
	const params = `{"_meta":{"idempotencyKey":"550e8400-e29b-41d4-a716-446655440000"}}`
	data := func() map[string]any {
		t.Helper()
		got := call(t, s, t.Context(), "admin.compact", params)
		return got["error"].(map[string]any)["data"].(map[string]any)
	}
	legacy := data()
	if legacy["hint"] != "private-row" || legacy["traceId"] != "private-trace" || legacy["details"].(map[string]any)["count"] != json.Number("1") {
		t.Fatalf("unmarked diagnostics changed: %v", legacy)
	}
	probe.enabled = true
	marked := data()
	want := map[string]any{"id": "visible-row", "tier": json.Number("2"), "committedRevision": json.Number("9007199254740993")}
	if marked["code"] != "busy" || marked["hint"] != nil || marked["traceId"] == "private-trace" || !reflect.DeepEqual(marked["details"], want) {
		t.Fatalf("unexpected projected details: %v", marked)
	}
	probe.readable = false
	if revoked := data(); revoked["code"] != "compaction_unavailable" || revoked["retryable"] != true || revoked["details"] != nil || revoked["hint"] != nil || revoked["traceId"] == "private-trace" {
		t.Fatalf("revoked details can distinguish the selected row: %v", revoked)
	}
	if after, err := json.Marshal(handlerError); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("projection mutated the handler error: %s vs %s", before, after)
	}
	refusal = indeterminateCompaction{driver.ErrIndeterminate{IdempotencyKey: "550e8400-e29b-41d4-a716-446655440000"}}
	if revoked := data(); revoked["code"] != "compaction_unavailable" || revoked["details"] != nil {
		t.Fatalf("indeterminate response disclosed a denied selection: %v", revoked)
	}
	probe.readable = true
	if visible := data(); visible["code"] != "busy" || visible["details"].(map[string]any)["outcome"] != "unknown" {
		t.Fatalf("indeterminate response lost its retry contract: %v", visible)
	}
}

func TestMarkedCommitReadbackAcrossBindings(t *testing.T) {
	ctx := t.Context()
	probe := new(commitReadbackProbe)
	reg := registry(t)
	if err := rpc.BindService(reg, probe); err != nil {
		t.Fatal(err)
	}
	const hidden = "private-fixture-id"
	commit := model.Commit{
		Revision: "9",
		Results:  []model.OpResult{{Ref: model.RefByID(hidden, "0"), Revision: "9", Record: json.RawMessage(`{"detail":"private-fixture-id"}`)}},
		Warnings: []model.Warning{{Code: "subscriber_skipped", Message: hidden, Details: map[string]any{"id": hidden}}},
	}
	gate := map[string]any{"commit": commit, "state": hidden, "approvals": 4}
	for _, tc := range []struct {
		method, args string
		value        any
		want         string
	}{
		{"gate.approve", `"id":{"id":"private-fixture-id"},`, gate, `{"approvals":0,"commit":{"results":[],"revision":9,"warnings":[]},"state":""}`},
		{"ontology.apply", `"planDigest":"synthetic","expect":[],"humanPresence":{"mode":"presence_check","challenge":"","proof":""},`, commit, `{"results":[],"revision":9,"warnings":[]}`},
		{"admin.compact", "", commit, `{"results":[],"revision":9,"warnings":[]}`},
		{"bead.release", `"id":{"id":"private-fixture-id"},`, commit, `{"results":[],"revision":9,"warnings":[]}`},
		{"bead.claimNext", "", nil, `{"results":[],"revision":0,"warnings":[]}`},
	} {
		if tc.value != nil {
			if err := reg.Register(tc.method, func(_ context.Context, call rpc.Call) (any, error) {
				return rpc.Outcome{Result: tc.value, Replayed: !call.Meta.DryRun}, nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		t.Run(tc.method, func(t *testing.T) {
			s := server(t, reg, rpc.Config{})
			params := "{" + tc.args + `"_meta":{"idempotencyKey":"550e8400-e29b-41d4-a716-446655440000"}}`
			legacyBytes := s.Dispatch(ctx, request(tc.method, params))
			var legacy struct{ Result json.RawMessage }
			if err := json.Unmarshal(legacyBytes, &legacy); err != nil || len(legacy.Result) == 0 {
				t.Fatalf("legacy response: %s", legacyBytes)
			}
			if tc.value != nil {
				want, err := json.Marshal(tc.value)
				if err != nil || !bytes.Equal(want, legacy.Result) {
					t.Fatalf("unmarked result changed: %s, want %s", legacy.Result, want)
				}
			}
			probe.enabled = true
			t.Cleanup(func() { probe.enabled = false })
			raw := s.Dispatch(ctx, request(tc.method, params))
			var marked struct {
				Result json.RawMessage
				Meta   struct{ Replayed bool } `json:"_meta"`
			}
			if err := json.Unmarshal(raw, &marked); err != nil || string(marked.Result) != tc.want || !marked.Meta.Replayed {
				t.Fatalf("projected %s: %s", tc.method, raw)
			}
			if tc.method == "admin.compact" {
				preview := call(t, s, ctx, tc.method, `{"_meta":{"idempotencyKey":"550e8400-e29b-41d4-a716-446655440000","dryRun":true}}`)
				requireCode(t, preview, "compaction_unavailable")
			}
		})
	}
}

package rpc_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

// TestNodeTransitionHandlerForwardsExplicitTargetStatus verifies that
// NodeTransitionHandler decodes optional targetStatus into
// service.TransitionRequest.TargetStatus (keeping WriteMeta.TargetStatus nil at
// the RPC boundary) while the unmarked catalog still refuses targetStatus.
func TestNodeTransitionHandlerForwardsExplicitTargetStatus(t *testing.T) {
	probe := &nodeTransitionProbe{out: port.WriteOutcome{Commit: model.Commit{
		Revision: model.Natural64(7),
		Results:  []model.OpResult{{Ref: model.RefByID("pl-9", model.Natural64(0)), Revision: model.Natural64(7)}},
		Warnings: []model.Warning{},
	}}}
	handler, err := rpc.NodeTransitionHandler(probe, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := rpc.Call{
		Method:    service.NodeTransitionMethod,
		Params:    json.RawMessage(`{"id":{"id":"pl-9"},"action":"decide","targetStatus":"rejected","_meta":{"idempotencyKey":"` + nodeTransitionKey + `"}}`),
		Meta:      wire.Meta{IdempotencyKey: nodeTransitionKey, Project: "g-proj", Agent: "reviewer"},
		Principal: nodeTransitionAgent,
	}
	if _, err := handler(context.Background(), c); err != nil {
		t.Fatalf("NodeTransitionHandler failed: %v", err)
	}
	if probe.calls != 1 {
		t.Fatalf("calls = %d, want 1", probe.calls)
	}
	if probe.req.TargetStatus == nil || *probe.req.TargetStatus != "rejected" {
		t.Fatalf("req.TargetStatus = %v, want %q", probe.req.TargetStatus, "rejected")
	}
	if probe.meta.TargetStatus != nil {
		t.Fatalf("meta.TargetStatus should stay nil from RPC binder, got %v", *probe.meta.TargetStatus)
	}
}

// TestNodeTransitionFormatGEndToEnd verifies node.transition over real JSON-RPC
// against a Format-G service (including default action dispatch, guard refusal,
// and explicit targetStatus dispatch through NodeTransitionHandler).
func TestNodeTransitionFormatGEndToEnd(t *testing.T) {
	envJSON := `{
		"format": "plug.ontology/2",
		"base": {
			"format": "plug.ontology/2",
			"statuses": {
				"draft": {"name": "Draft"},
				"approved": {"name": "Approved"},
				"rejected": {"name": "Rejected"}
			},
			"guards": {
				"has_summary": {"op": "field_present", "path": "fields.summary"}
			},
			"workflows": {
				"proposal": {
					"statuses": ["draft", "approved", "rejected"],
					"initial": "draft",
					"state_sets": {"terminal": ["approved", "rejected"]},
					"actions": {
						"decide": {
							"from": ["draft"],
							"targets": ["approved", "rejected"],
							"default": "approved",
							"guards": ["has_summary"],
							"effects": [{"op": "stamp_close", "when": "changed"}]
						}
					}
				}
			},
			"types": {
				"proposal": {
					"name": "Proposal",
					"workflow": "proposal",
					"fields": {
						"title": {"type": "string", "required": true},
						"summary": {"type": "string"}
					}
				}
			}
		}
	}`
	env, err := edition2.CompileEnvelopeG([]byte(envJSON))
	if err != nil {
		t.Fatal(err)
	}
	snap, problems := ontology.CompileEdition2G(env)
	if len(problems) != 0 {
		t.Fatalf("CompileEdition2G: %v", problems)
	}

	ctx := context.Background()
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	store := memory.New()
	lease, err := store.Lease(ctx, "rpc-g-test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ont := service.NewOntology(snap.Effective, service.WithOntologyClock(func() time.Time { return now }))
	w := pipeline.New(store, lease, pipeline.WithClock(func() time.Time { return now }), pipeline.WithOntology(ont))
	svc := service.New(store, lease, w, service.WithOntology(ont), service.WithClock(func() time.Time { return now }))

	// Create two proposals (one without summary to test guard refusal, one with summary).
	c1, err := svc.CreateWithOutcome(ctx, nodeTransitionAgent, service.CreateRequest{
		Type: "proposal", Fields: map[string]any{"title": "No summary"},
	}, model.WriteMeta{Method: "bead.create", Project: "g-proj", IdempotencyKey: "550e8400-e29b-41d4-a716-446655440101", Agent: "author", AgentLabel: "author"})
	if err != nil {
		t.Fatalf("create c1: %v", err)
	}
	id1 := c1.Commit.Results[0].Ref.ID

	c2, err := svc.CreateWithOutcome(ctx, nodeTransitionAgent, service.CreateRequest{
		Type: "proposal", Fields: map[string]any{"title": "With summary", "summary": "Ready"},
	}, model.WriteMeta{Method: "bead.create", Project: "g-proj", IdempotencyKey: "550e8400-e29b-41d4-a716-446655440102", Agent: "author", AgentLabel: "author"})
	if err != nil {
		t.Fatalf("create c2: %v", err)
	}
	id2 := c2.Commit.Results[0].Ref.ID

	r := registry(t)
	if err := rpc.BindNodeTransition(r, svc, nil); err != nil {
		t.Fatal(err)
	}
	s := server(t, r, rpc.Config{DefaultProject: "g-proj"})
	rpcCtx := rpc.WithPrincipal(ctx, nodeTransitionAgent)

	// Guard refusal on c1 over real JSON-RPC.
	reply := call(t, s, rpcCtx, "node.transition", `{"id":{"id":"`+id1+`"},"action":"decide","_meta":{"idempotencyKey":"550e8400-e29b-41d4-a716-446655440103"}}`)
	requireCode(t, reply, "ontology_guard_failed")

	// Default target ("approved") on c2 over real JSON-RPC.
	reply = call(t, s, rpcCtx, "node.transition", `{"id":{"id":"`+id2+`"},"action":"decide","_meta":{"idempotencyKey":"550e8400-e29b-41d4-a716-446655440104"}}`)
	result(t, reply)
	readDoc := func(id string) pipeline.Document {
		t.Helper()
		meta, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rdr, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
		if err != nil {
			t.Fatal(err)
		}
		defer rdr.Close()
		rows, err := rdr.Get(ctx, []model.Ref{model.RefByID(id, "0")})
		if err != nil || len(rows) != 1 {
			t.Fatalf("get stored %s: rows=%d err=%v", id, len(rows), err)
		}
		doc, err := pipeline.DecodeDocument(rows[0].Body)
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	got2, err := svc.Get(ctx, nodeTransitionAgent, service.GetRequest{ID: model.RefByID(id2, "0")})
	if err != nil {
		t.Fatal(err)
	}
	if doc2 := readDoc(id2); got2.Bead.Status != "approved" || doc2.ClosedAt == nil {
		t.Fatalf("c2 after default decide = (status=%q, closedAt=%v), want approved + stamped closedAt", got2.Bead.Status, doc2.ClosedAt)
	}

	// Explicit non-default targetStatus ("rejected") via NodeTransitionHandler on a fresh proposal.
	c3, err := svc.CreateWithOutcome(ctx, nodeTransitionAgent, service.CreateRequest{
		Type: "proposal", Fields: map[string]any{"title": "Reject me", "summary": "Nope"},
	}, model.WriteMeta{Method: "bead.create", Project: "g-proj", IdempotencyKey: "550e8400-e29b-41d4-a716-446655440105", Agent: "author", AgentLabel: "author"})
	if err != nil {
		t.Fatal(err)
	}
	id3 := c3.Commit.Results[0].Ref.ID
	handler, err := rpc.NodeTransitionHandler(svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := handler(ctx, rpc.Call{
		Method:    service.NodeTransitionMethod,
		Params:    json.RawMessage(`{"id":{"id":"` + id3 + `"},"action":"decide","targetStatus":"rejected","_meta":{"idempotencyKey":"550e8400-e29b-41d4-a716-446655440106"}}`),
		Meta:      wire.Meta{IdempotencyKey: "550e8400-e29b-41d4-a716-446655440106", Project: "g-proj", Agent: "reviewer"},
		Principal: nodeTransitionAgent,
	}); err != nil {
		t.Fatalf("explicit targetStatus decide failed: %v", err)
	}
	got3, err := svc.Get(ctx, nodeTransitionAgent, service.GetRequest{ID: model.RefByID(id3, "0")})
	if err != nil {
		t.Fatal(err)
	}
	if doc3 := readDoc(id3); got3.Bead.Status != "rejected" || doc3.ClosedAt == nil {
		t.Fatalf("c3 after explicit rejected = (status=%q, closedAt=%v), want rejected + stamped closedAt", got3.Bead.Status, doc3.ClosedAt)
	}
}

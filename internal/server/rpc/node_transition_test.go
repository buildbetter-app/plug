package rpc_test

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// nodeTransitionProbe records the domain call of one node.transition request.
type nodeTransitionProbe struct {
	calls int
	by    model.PrincipalRef
	req   service.TransitionRequest
	meta  model.WriteMeta
	hook  gatestate.ObligationHook
	out   port.WriteOutcome
	err   error
}

func (p *nodeTransitionProbe) TransitionWithObligations(_ context.Context, by model.PrincipalRef, req service.TransitionRequest, meta model.WriteMeta, hook gatestate.ObligationHook) (port.WriteOutcome, error) {
	p.calls++
	p.by, p.req, p.meta, p.hook = by, req, meta, hook
	return p.out, p.err
}

type nodeTransitionHook struct{ name string }

func (nodeTransitionHook) PlanObligation(context.Context, gatestate.TxReader, gatestate.ObligationRequest) ([]driver.LockRequest, error) {
	return nil, nil
}

func (nodeTransitionHook) ConsumeObligation(context.Context, driver.WriteTx, gatestate.ObligationRequest) (gatestate.ObligationReceipt, error) {
	return gatestate.ObligationReceipt{}, nil
}

const nodeTransitionKey = "550e8400-e29b-41d4-a716-446655440000"

var nodeTransitionAgent = model.PrincipalRef{Kind: "agent", ID: "agent:v1-author", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}}

func nodeTransitionServer(t *testing.T, hook gatestate.ObligationHook) (*rpc.Server, *rpc.Registry, *nodeTransitionProbe) {
	t.Helper()
	r := registry(t)
	probe := &nodeTransitionProbe{out: port.WriteOutcome{Commit: model.Commit{
		Revision: model.Natural64(5),
		Results:  []model.OpResult{{Ref: model.RefByID("pl-1", model.Natural64(0)), Revision: model.Natural64(5)}},
		Warnings: []model.Warning{},
	}}}
	if err := rpc.BindNodeTransition(r, probe, hook); err != nil {
		t.Fatal(err)
	}
	return server(t, r, rpc.Config{DefaultProject: "v1-project"}), r, probe
}

func TestNodeTransitionBindsTheCatalogDescriptor(t *testing.T) {
	_, r, probe := nodeTransitionServer(t, nil)
	bound := r.Descriptors()
	if len(bound) != 1 || bound[0].Name != "node.transition" {
		t.Fatalf("bound descriptors = %+v", bound)
	}
	want, ok := r.Catalog().Descriptor("node.transition")
	if !ok || !reflect.DeepEqual(bound[0], want) {
		t.Fatalf("binding does not carry the catalog descriptor: %+v", bound[0])
	}
	d := bound[0]
	params := []string{}
	for _, p := range d.Params {
		params = append(params, p.Name)
	}
	if d.Effect != "write" || d.Idempotency != "required" || d.Permission != "transition" || d.Stability != "v1" || !reflect.DeepEqual(params, []string{"id", "action", "expect", "_meta"}) || !d.Params[0].Required || !d.Params[1].Required || d.Params[2].Required || string(d.Result) != `{"$ref":"#/components/schemas/Commit"}` {
		t.Fatalf("node.transition descriptor drifted: %+v", d)
	}
	if err := rpc.BindNodeTransition(r, probe, nil); err == nil || !strings.Contains(err.Error(), "duplicate handler") {
		t.Fatalf("second binding = %v", err)
	}
	if len(r.Descriptors()) != 1 {
		t.Fatal("refused binding changed the registry")
	}
	var typedNil *nodeTransitionProbe
	for name, bind := range map[string]func(*rpc.Registry) error{
		"nil registry":   func(*rpc.Registry) error { return rpc.BindNodeTransition(nil, probe, nil) },
		"nil service":    func(r *rpc.Registry) error { return rpc.BindNodeTransition(r, nil, nil) },
		"typed nil":      func(r *rpc.Registry) error { return rpc.BindNodeTransition(r, typedNil, nil) },
		"typed nil hook": func(r *rpc.Registry) error { return rpc.BindNodeTransition(r, probe, (*nodeTransitionHook)(nil)) },
	} {
		fresh := registry(t)
		if err := bind(fresh); err == nil {
			t.Fatalf("%s: binding accepted", name)
		}
		if len(fresh.Descriptors()) != 0 {
			t.Fatalf("%s: refused binding changed the registry", name)
		}
	}
}

func TestNodeTransitionLowersParamsAndMeta(t *testing.T) {
	hook := nodeTransitionHook{name: "host"}
	s, _, probe := nodeTransitionServer(t, hook)
	probe.out.Replayed = true
	ctx := rpc.WithPrincipal(context.Background(), nodeTransitionAgent)
	reply := call(t, s, ctx, "node.transition", `{"id":{"id":"pl-1"},"action":"publish","expect":[{"ref":{"id":"pl-1"},"revision":4}],"_meta":{"idempotencyKey":"`+nodeTransitionKey+`","agent":"author-label","return":"minimal","dryRun":true,"traceparent":"00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"}}`)
	got := result(t, reply)
	if probe.calls != 1 {
		t.Fatalf("domain calls = %d", probe.calls)
	}
	revision := model.Natural64(4)
	wantReq := service.TransitionRequest{ID: model.Ref{ID: "pl-1"}, Action: "publish", Expect: []model.Precondition{{Ref: model.Ref{ID: "pl-1"}, Revision: &revision}}}
	if encodedReq, encodedWant := mustJSON(t, probe.req), mustJSON(t, wantReq); encodedReq != encodedWant {
		t.Fatalf("transition request = %s, want %s", encodedReq, encodedWant)
	}
	wantMeta := model.WriteMeta{Method: "node.transition", AgentLabel: "author-label", Project: "v1-project", IdempotencyKey: nodeTransitionKey, DryRun: true, Return: "minimal", Traceparent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01", Agent: "author-label"}
	if !reflect.DeepEqual(probe.meta, wantMeta) {
		t.Fatalf("write meta = %+v, want %+v", probe.meta, wantMeta)
	}
	if probe.meta.Action != "" || probe.meta.TargetStatus != nil {
		t.Fatal("the RPC layer must not supply trusted lowering context")
	}
	if !reflect.DeepEqual(probe.by, nodeTransitionAgent) {
		t.Fatalf("principal = %+v", probe.by)
	}
	if probe.hook != gatestate.ObligationHook(hook) {
		t.Fatalf("hook = %#v, want the bound host hook", probe.hook)
	}
	if mustJSON(t, got) != `{"results":[{"ref":{"branch":0,"id":"pl-1"},"revision":5}],"revision":5,"warnings":[]}` {
		t.Fatalf("commit result = %s", mustJSON(t, got))
	}
	meta, _ := reply["_meta"].(map[string]any)
	if meta["replayed"] != true {
		t.Fatalf("replayed flag lost: %v", reply)
	}

	probe.out.Replayed = false
	reply = call(t, s, ctx, "node.transition", `{"id":{"id":"pl-1"},"action":"publish","_meta":{"idempotencyKey":"`+nodeTransitionKey+`","project":"other"}}`)
	result(t, reply)
	if _, replayed := reply["_meta"]; replayed || probe.meta.Project != "other" || probe.req.Expect != nil {
		t.Fatalf("fresh outcome or explicit project not preserved: reply=%v meta=%+v req=%+v", reply, probe.meta, probe.req)
	}
}

func TestNodeTransitionDefaultHookRefuses(t *testing.T) {
	s, _, probe := nodeTransitionServer(t, nil)
	ctx := rpc.WithPrincipal(context.Background(), nodeTransitionAgent)
	result(t, call(t, s, ctx, "node.transition", `{"id":{"id":"pl-1"},"action":"deploy","_meta":{"idempotencyKey":"`+nodeTransitionKey+`"}}`))
	if _, ok := probe.hook.(gatestate.RefuseObligations); !ok {
		t.Fatalf("unconfigured hook = %#v, want gatestate.RefuseObligations", probe.hook)
	}
}

func TestNodeTransitionRefusesInvalidParamsBeforeTheDomain(t *testing.T) {
	s, _, probe := nodeTransitionServer(t, nodeTransitionHook{name: "host"})
	ctx := rpc.WithPrincipal(context.Background(), nodeTransitionAgent)
	meta := `"_meta":{"idempotencyKey":"` + nodeTransitionKey + `"}`
	for name, params := range map[string]string{
		"unknown param":            `{"id":{"id":"pl-1"},"action":"publish","targetStatus":"published",` + meta + `}`,
		"caller fields":            `{"id":{"id":"pl-1"},"action":"publish","fields":{"status":"published"},` + meta + `}`,
		"missing action":           `{"id":{"id":"pl-1"},` + meta + `}`,
		"empty action":             `{"id":{"id":"pl-1"},"action":"",` + meta + `}`,
		"non-string action":        `{"id":{"id":"pl-1"},"action":7,` + meta + `}`,
		"missing id":               `{"action":"publish",` + meta + `}`,
		"id and key":               `{"id":{"id":"pl-1","key":"k"},"action":"publish",` + meta + `}`,
		"mixed expectation":        `{"id":{"id":"pl-1"},"action":"publish","expect":[{"ref":{"id":"pl-1"},"revision":1,"field":"status","hash":"x"}],` + meta + `}`,
		"missing idempotency key":  `{"id":{"id":"pl-1"},"action":"publish"}`,
		"empty idempotency key":    `{"id":{"id":"pl-1"},"action":"publish","_meta":{"idempotencyKey":""}}`,
		"short idempotency key":    `{"id":{"id":"pl-1"},"action":"publish","_meta":{"idempotencyKey":"00112233445566778899aabbccddee"}}`,
		"non-v4 idempotency UUID":  `{"id":{"id":"pl-1"},"action":"publish","_meta":{"idempotencyKey":"550e8400-e29b-11d4-a716-446655440000"}}`,
		"unknown meta member":      `{"id":{"id":"pl-1"},"action":"publish","_meta":{"idempotencyKey":"` + nodeTransitionKey + `","actor":"user:v1-owner"}}`,
		"caller replayed flag":     `{"id":{"id":"pl-1"},"action":"publish","_meta":{"idempotencyKey":"` + nodeTransitionKey + `","replayed":true}}`,
		"duplicate action member":  `{"id":{"id":"pl-1"},"action":"publish","action":"deploy",` + meta + `}`,
		"params not an object":     `[{"id":{"id":"pl-1"}}]`,
		"unknown return selection": `{"id":{"id":"pl-1"},"action":"publish","_meta":{"idempotencyKey":"` + nodeTransitionKey + `","return":"everything"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			probe.calls = 0
			reply := call(t, s, ctx, "node.transition", params)
			code := "invalid_params"
			if name == "duplicate action member" {
				// The strict envelope decoder refuses duplicate members
				// before any method is selected.
				code = "invalid_request"
			}
			requireCode(t, reply, code)
			if probe.calls != 0 {
				t.Fatal("refused params reached the domain")
			}
		})
	}
}

func TestNodeTransitionPropagatesTypedDomainRefusals(t *testing.T) {
	s, _, probe := nodeTransitionServer(t, nil)
	ctx := rpc.WithPrincipal(context.Background(), nodeTransitionAgent)
	for _, refusal := range []*model.Error{
		{Message: "private text", Data: model.ErrorData{Code: "precondition_failed", Details: map[string]any{"reason": "wrong_source_state"}}},
		{Message: "private text", Data: model.ErrorData{Code: "ontology_guard_failed", Details: map[string]any{"reason": "guard_failed", "guard": "brief_text_approved"}}},
		{Message: "private text", Data: model.ErrorData{Code: "invalid_params", Details: map[string]any{"reason": "unknown_action", "action": "ship"}}},
		{Message: "authorization denied", Data: model.ErrorData{Code: "forbidden", Hint: "no permit"}},
		gatestate.ObligationUnsatisfied("no sealed gate decision route is installed").(*model.Error),
	} {
		t.Run(string(refusal.Data.Code), func(t *testing.T) {
			probe.err = refusal
			reply := call(t, s, ctx, "node.transition", `{"id":{"id":"pl-1"},"action":"publish","_meta":{"idempotencyKey":"`+nodeTransitionKey+`"}}`)
			requireCode(t, reply, string(refusal.Data.Code))
			if _, ok := reply["result"]; ok {
				t.Fatalf("refusal carried a result: %v", reply)
			}
			data := reply["error"].(map[string]any)["data"].(map[string]any)
			details, _ := data["details"].(map[string]any)
			if mustJSON(t, details) != mustJSON(t, refusal.Data.Details) {
				t.Fatalf("typed details changed: %v, want %v", details, refusal.Data.Details)
			}
			if strings.Contains(mustJSON(t, reply), "private text") {
				t.Fatal("domain message reached the wire")
			}
		})
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := wire.DecodeJSON(encoded)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err = json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

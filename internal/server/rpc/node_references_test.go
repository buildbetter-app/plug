package rpc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
)

type nodeProbe struct {
	serviceProbe
	enabled bool
	lookups int
	actor   string
	at      *service.AsOf
}

func (*nodeProbe) NodeReferenceAccessConfigured() bool { return true }

func (p *nodeProbe) NodeReferencesEnabled(context.Context) (bool, error) { return p.enabled, nil }
func (p *nodeProbe) ResolveNodeReference(_ context.Context, actor model.PrincipalRef, ref model.NodeRef, at *service.AsOf) (model.Ref, error) {
	p.lookups++
	p.actor, p.at = actor.ID, at
	switch *ref.Slug {
	case "public":
		return model.RefByID("immutable", model.Natural64(0)), nil
	case "gone":
		return model.Ref{}, &model.Error{Data: model.ErrorData{Code: model.CodeSlugRetired, Details: map[string]any{"id": "immutable", "canonicalURI": "plug:///immutable"}}}
	default:
		return model.Ref{}, &model.Error{Data: model.ErrorData{Code: "not_found"}}
	}
}
func (p *nodeProbe) ResolveScalarNodeReference(ctx context.Context, actor model.PrincipalRef, value string, at *service.AsOf) (model.Ref, error) {
	return p.ResolveNodeReference(ctx, actor, model.NodeRefBySlug(value), at)
}

type leaseProbe struct {
	nodeProbe
	readEpoch func(context.Context) (bool, error)
}

func (p *leaseProbe) NodeReferencesEnabled(ctx context.Context) (bool, error) {
	return p.readEpoch(ctx)
}

func TestLeaseCatalogSkipsSlowEpochReadAndRebindsMarkedAddresses(t *testing.T) {
	ctx := t.Context()
	var reads int
	p := &leaseProbe{readEpoch: func(context.Context) (bool, error) {
		reads++
		return false, nil
	}}
	r := registry(t)
	if err := rpc.BindService(r, p); err != nil {
		t.Fatal(err)
	}
	config := rpc.Config{Incarnation: "same-store", AuthMode: "authenticated"}
	legacy, err := rpc.NewForLease(ctx, r, config)
	if err != nil || reads != 1 {
		t.Fatalf("unmarked lease bind: reads=%d err=%v", reads, err)
	}
	// A stalled marker read would outlive the request's deadline budget.
	p.readEpoch = func(ctx context.Context) (bool, error) {
		reads++
		<-ctx.Done()
		return false, ctx.Err()
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	by := model.PrincipalRef{Kind: "user", ID: "reader"}
	caller := rpc.WithPrincipal(bounded, by)
	result(t, call(t, legacy, caller, "rpc.methods", `{"_meta":{"deadlineMs":1000}}`))
	document, err := legacy.OpenRPC(caller, by)
	if err != nil || bytes.Contains(document, []byte(`"node.resolve"`)) || reads != 1 {
		t.Fatalf("unmarked discovery read the epoch: reads=%d err=%v", reads, err)
	}
	// The same slow verifier must fail a new bind instead of granting either
	// contract. Cancel as soon as it enters the simulated store read.
	bindCtx, stopBind := context.WithCancel(ctx)
	stalled := p.readEpoch
	p.readEpoch = func(ctx context.Context) (bool, error) {
		stopBind()
		return stalled(ctx)
	}
	if bad, err := rpc.NewForLease(bindCtx, r, config); bad != nil || !errors.Is(err, context.Canceled) || reads != 2 {
		t.Fatalf("canceled bind: server=%p reads=%d err=%v", bad, reads, err)
	}
	p.readEpoch = func(context.Context) (bool, error) {
		reads++
		return true, nil
	}
	marked, err := rpc.NewForLease(ctx, r, config)
	if err != nil || reads != 3 {
		t.Fatalf("marked lease bind: reads=%d err=%v", reads, err)
	}
	caller = rpc.WithPrincipal(ctx, by)
	const slug = `{"id":{"slug":"public"}}`
	requireCode(t, call(t, legacy, caller, "bead.get", slug), "invalid_params")
	requireCode(t, call(t, marked, ctx, "bead.get", slug), "unauthenticated")
	if p.lookups != 0 {
		t.Fatal("unauthorized or unmarked request resolved a slug")
	}
	result(t, call(t, marked, caller, "bead.get", slug))
	if p.actor != by.ID || p.lookups != 1 || p.request.(service.GetRequest).ID.ID != "immutable" || reads != 3 {
		t.Fatalf("marked lookup actor=%s lookups=%d reads=%d", p.actor, p.lookups, reads)
	}
}

func TestInvalidDiscoveryPrecedesDynamicEpochFailure(t *testing.T) {
	p := &leaseProbe{readEpoch: func(context.Context) (bool, error) {
		t.Fatal("invalid discovery consulted the epoch")
		return false, context.DeadlineExceeded
	}}
	r := registry(t)
	if err := rpc.BindService(r, p); err != nil {
		t.Fatal(err)
	}
	s := server(t, r, rpc.Config{})
	requireCode(t, call(t, s, context.Background(), "rpc.describe", `{"method":123}`), "invalid_params")
	requireCode(t, call(t, s, context.Background(), "method.absent", `{}`), "method_not_found")
}

func TestNodeReferenceDispatchTracksDurableEpochAndAuthentication(t *testing.T) {
	probe := new(nodeProbe)
	r := registry(t)
	if err := rpc.BindService(r, probe); err != nil {
		t.Fatal(err)
	}
	s := server(t, r, rpc.Config{AuthMode: "authenticated", DefaultProject: "demo"})
	actor := model.PrincipalRef{Kind: "user", ID: "reader"}
	ctx := rpc.WithPrincipal(context.Background(), actor)
	before, err := s.OpenRPC(ctx, actor)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(before, []byte(`"node.resolve"`)) || bytes.Contains(before, []byte(`"slug_retired"`)) {
		t.Fatal("pre-migration discovery exposed node reference contract")
	}
	requireCode(t, call(t, s, ctx, "node.resolve", `{"value":"public"}`), "method_not_found")
	requireCode(t, call(t, s, ctx, "node.capabilities", `{}`), "method_not_found")
	const get = `{"id":{"slug":"public"},"asOf":{"revision":9007199254740993}}`
	requireCode(t, call(t, s, ctx, "bead.get", get), "invalid_params")
	probe.enabled = true
	after, err := s.OpenRPC(ctx, actor)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(after, []byte(`"node.resolve"`)) || !bytes.Contains(after, []byte(`"slug_retired"`)) {
		t.Fatal("marked discovery missing node reference contract")
	}
	if value := result(t, call(t, s, ctx, "node.capabilities", `{}`)); value["scalarWriteReferences"] != true {
		t.Fatal("missing marked write syntax", value)
	}
	requireCode(t, call(t, s, ctx, "node.capabilities", `{"value":"private"}`), "invalid_params")
	requireCode(t, call(t, s, context.Background(), "bead.get", get), "unauthenticated")
	for _, invalid := range []string{`{}`, `{"id":"immutable","slug":"public"}`, `{"slug":"Public"}`, `{"slug":null}`} {
		requireCode(t, call(t, s, ctx, "bead.get", `{"id":`+invalid+`}`), "invalid_params")
	}
	if probe.lookups != 0 {
		t.Fatal("resolved unauthorized or malformed references")
	}
	result(t, call(t, s, ctx, "bead.get", get))
	if probe.lookups != 1 || probe.actor != actor.ID || probe.at == nil || probe.at.Revision != "9007199254740993" || probe.request.(service.GetRequest).ID.ID != "immutable" {
		t.Fatalf("bad request, actor or historical selector: %+v", probe)
	}
	result(t, call(t, s, ctx, "bead.get", `{"id":{"id":"public"}}`))
	if probe.lookups != 1 || probe.request.(service.GetRequest).ID.ID != "public" {
		t.Fatal("explicit ID fell back to slug lookup")
	}
	retired := call(t, s, ctx, "node.resolve", `{"value":"gone"}`)
	requireCode(t, retired, "slug_retired")
	retiredData := retired["error"].(map[string]any)["data"].(map[string]any)
	if retiredData["details"].(map[string]any)["canonicalURI"] != "plug:///immutable" {
		t.Fatal("missing canonical replacement", retired)
	}
	hidden := call(t, s, ctx, "bead.get", `{"id":{"slug":"hidden"}}`)
	requireCode(t, hidden, "not_found")
	if _, present := hidden["error"].(map[string]any)["data"].(map[string]any)["details"]; present {
		t.Fatal("absent or hidden reference exposed details")
	}
	probe.enabled = false
	restored, err := s.OpenRPC(ctx, actor)
	if err != nil || !bytes.Equal(before, restored) {
		t.Fatal("pre-migration discovery changed", err)
	}
}

func TestNodeReferenceLoweringLeavesOpaqueFieldsAndTransactionKeysAlone(t *testing.T) {
	probe := &nodeProbe{enabled: true}
	r := registry(t)
	if err := rpc.BindService(r, probe); err != nil {
		t.Fatal(err)
	}
	s := server(t, r, rpc.Config{DefaultProject: "demo"})
	ctx := context.Background()
	params := `{"_meta":{"idempotencyKey":"305fc179-e43f-43df-b556-87bb73436719"},"changeSet":{"ops":[
		{"kind":"create","type":"issue","key":"draft","name":"Draft","fields":{"custom":{"slug":"private"},"large":9007199254740993}},
		{"kind":"patch","target":{"key":"draft"},"slug":null},
		{"kind":"link","from":{"key":"draft"},"to":{"slug":"public"},"linkKind":"related","properties":{"literal":{"slug":"private"}}}
	],"expect":[{"ref":{"slug":"public"},"revision":7}]}}`
	result(t, call(t, s, ctx, "tx.apply", params))
	cs := probe.request.(model.ChangeSet)
	if len(cs.Ops) != 3 || cs.Ops[0].Create.Name != "Draft" || cs.Ops[0].Create.Fields["large"] != json.Number("9007199254740993") || cs.Ops[0].Create.Fields["custom"].(map[string]any)["slug"] != "private" {
		t.Fatal("changed caller fields", cs.Ops[0])
	}
	if cs.Ops[1].Patch.Target.Key != "draft" || string(cs.Ops[1].Patch.Slug) != "null" || cs.Ops[1].Patch.Fields == nil {
		t.Fatal("lost null or local key", cs.Ops[1])
	}
	if cs.Ops[2].Link.To.ID != "immutable" || cs.Expect[0].Ref.ID != "immutable" || probe.lookups != 1 {
		t.Fatal("transaction resolution", cs, probe.lookups)
	}
	if string(cs.Ops[2].Link.Properties["literal"]) != `{"slug":"private"}` {
		t.Fatal("rewrote a literal property")
	}
	external := `{"from":{"id":"immutable"},"to":{"slug":"hidden"},"targetKind":"external","kind":"related","_meta":{"idempotencyKey":"9f52e56c-7c51-4a54-85e4-d45444f35d22"}}`
	requireCode(t, call(t, s, ctx, "bead.link", external), "invalid_params")
	if probe.lookups != 1 {
		t.Fatal("resolved a slug in an external endpoint")
	}
}

func TestLeaseBoundMarkedCatalogReportsRemovedProjectSelectors(t *testing.T) {
	p := &nodeProbe{enabled: true}
	reg := registry(t)
	if err := rpc.BindService(reg, p); err != nil {
		t.Fatal(err)
	}
	s, err := rpc.NewForLease(t.Context(), reg, rpc.Config{Incarnation: "marked"})
	if err != nil {
		t.Fatal(err)
	}
	const key = `"idempotencyKey":"305fc179-e43f-43df-b556-87bb73436719"`
	const scope = `"scope":{"type":"group","id":"team-1"}`
	for _, tc := range []struct{ method, params, input string }{
		{"bead.create", `{"type":"task","name":"Create","_meta":{` + key + `,"project":"old"}}`, "_meta.project"},
		{"bead.create", `{"type":"task","name":"Create","_meta":{` + key + `,` + scope + `,"project":""}}`, "_meta.project"},
		{"ontology.get", `{"project":"old","_meta":{` + scope + `}}`, "project"},
		{"tx.apply", `{"changeSet":{"ops":[{"kind":"create","type":"task","name":"Create","project":"old"}]},"_meta":{` + key + `,` + scope + `}}`, "changeSet.ops[0].project"},
	} {
		reply := call(t, s, t.Context(), tc.method, tc.params)
		if tc.method == "ontology.get" {
			// This service does not install an ontology handler.
			requireCode(t, reply, "method_not_found")
			continue
		}
		requireCode(t, reply, "scope_selector_removed")
		data := reply["error"].(map[string]any)["data"].(map[string]any)
		details := data["details"].(map[string]any)
		if details["input"] != tc.input || details["replacement"] != "_meta.scope" || p.request != nil {
			t.Fatalf("%s selector refusal: %v", tc.method, reply)
		}
	}
}

func TestScopeSelectorSwitchesWithThePinnedCatalog(t *testing.T) {
	ctx := context.Background()
	probe := new(nodeProbe)
	r := registry(t)
	if err := rpc.BindService(r, probe); err != nil {
		t.Fatal(err)
	}
	const key = "305fc179-e43f-43df-b556-87bb73436719"
	scope := model.ScopeSelector{Type: "group", ID: "team-1"}
	visible := true
	s := server(t, r, rpc.Config{DefaultProject: "before", DefaultScope: &scope, GraphWriteCapacity: 1, ScopeVisible: func(_ context.Context, _ model.PrincipalRef, got model.ScopeSelector) error {
		if !visible || got != scope {
			return &model.Error{Data: model.ErrorData{Code: "not_found"}}
		}
		return nil
	}})
	const oldCreate = `{"type":"task","fields":{"title":"Old"},"_meta":{"idempotencyKey":"` + key + `","project":"legacy"}}`
	const scopedCreate = `{"type":"task","name":"Named","membership":{"relation":"assigned","properties":{"primary":true}},"_meta":{"scope":{"type":"group","id":"team-1"},"idempotencyKey":"` + key + `"}}`
	result(t, call(t, s, ctx, "bead.create", oldCreate))
	if probe.meta.Project != "legacy" || probe.meta.Scope != nil {
		t.Fatal(probe.meta)
	}
	requireCode(t, call(t, s, ctx, "bead.create", scopedCreate), "invalid_params")
	if got := result(t, call(t, s, ctx, "server.hello", `{}`)); got["defaultProject"] != "before" || got["defaultScope"] != nil {
		t.Fatal(got)
	}
	probe.enabled = true
	hello := result(t, call(t, s, ctx, "server.hello", `{}`))
	if hello["defaultProject"] != nil || hello["defaultScope"].(map[string]any)["id"] != scope.ID {
		t.Fatal(hello)
	}
	const explicitScope = `{"_meta":{"scope":{"type":"group","id":"another-team"}}}`
	hello = result(t, call(t, s, ctx, "server.hello", explicitScope))
	if hello["defaultScope"].(map[string]any)["id"] != scope.ID {
		t.Fatalf("request selector changed the configured default: %v", hello)
	}
	withoutDefault := server(t, r, rpc.Config{ScopeVisible: func(context.Context, model.PrincipalRef, model.ScopeSelector) error {
		t.Fatal("scope visibility called with no configured default")
		return nil
	}})
	if got := result(t, call(t, withoutDefault, ctx, "server.hello", explicitScope)); got["defaultScope"] != nil {
		t.Fatalf("request invented a server default: %v", got)
	}
	visible = false
	if got := result(t, call(t, s, ctx, "server.hello", explicitScope)); got["defaultScope"] != nil || got["defaultProject"] != nil {
		t.Fatal("denied default disclosed", got)
	}
	visible = true
	for _, old := range []string{oldCreate, `{"type":"task","name":"Mixed","_meta":{"project":"","scope":{"type":"group","id":"team-1"},"idempotencyKey":"` + key + `"}}`} {
		got := call(t, s, ctx, "bead.create", old)
		requireCode(t, got, "scope_selector_removed")
		details := got["error"].(map[string]any)["data"].(map[string]any)["details"].(map[string]any)
		if details["input"] != "_meta.project" || details["replacement"] != "_meta.scope" {
			t.Fatal(details)
		}
	}
	result(t, call(t, s, ctx, "bead.create", scopedCreate))
	req := probe.request.(service.CreateRequest)
	if probe.meta.Project != "" || probe.meta.Scope == nil || *probe.meta.Scope != scope || req.Membership == nil || req.Membership.Relation != "assigned" || string(req.Membership.Properties["primary"]) != "true" {
		t.Fatalf("typed request lost scope or membership: %+v, %+v", probe.meta, req)
	}
	const tx = `{"_meta":{"idempotencyKey":"` + key + `"},"changeSet":{"ops":[{"kind":"create","type":"task","name":"Mixed","project":"legacy"}]}}`
	requireCode(t, call(t, s, ctx, "tx.apply", tx), "scope_selector_removed")
	requireCode(t, call(t, s, ctx, "bead.create", `{"type":"task","name":"Invalid","_meta":{"scope":{"id":"team-1"},"idempotencyKey":"`+key+`"}}`), "invalid_params")
	probe.enabled = false
	result(t, call(t, s, ctx, "bead.create", oldCreate))
}

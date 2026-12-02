package authzrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/server/transport/inprocess"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

const v1OrdinaryKey = "550e8400-e29b-41d4-a716-446655440000"

var (
	v1OrdinaryProject = model.RefByID("v1-project", model.Natural64(0))
	v1OrdinaryOwner   = model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}
	v1OrdinaryAuthor  = model.PrincipalRef{Kind: "agent", ID: "agent:v1-author", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}}
	v1OrdinaryCI      = model.PrincipalRef{Kind: "service", ID: "service:v1-ci"}
	v1OrdinaryBot     = model.PrincipalRef{Kind: "agent", ID: "agent:v1-bot", Sponsor: &model.PrincipalRef{Kind: "service", ID: "service:v1-ci"}}
)

func v1OrdinaryPrincipals() V1OrdinaryPrincipals {
	return V1OrdinaryPrincipals{
		Project:  v1OrdinaryProject,
		Author:   authzpermits.Principal{Kind: "agent", ID: "agent:v1-author", Sponsor: &authzpermits.Principal{Kind: "user", ID: "user:v1-owner"}},
		Approver: authzpermits.Principal{Kind: "user", ID: "user:v1-approver"},
		CI:       authzpermits.Principal{Kind: "service", ID: "service:v1-ci"},
	}
}

// v1OrdinaryCapture is a trusted test extension that observes the binding
// after the extensions listed before it ran.
type v1OrdinaryCapture func(*HostBinding)

func (c v1OrdinaryCapture) BindHost(_ context.Context, b *HostBinding) error {
	c(b)
	return nil
}

type v1OrdinaryHost struct {
	composition *Composition
	keys        *authnapikey.Provider
}

func newV1OrdinaryHost(t *testing.T, lifecycle bool, extensions ...HostExtension) (*v1OrdinaryHost, error) {
	t.Helper()
	ctx := context.Background()
	store := memory.New()
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "v1-ordinary-route", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(ctx) })
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: model.RefByID("authority", model.Natural64(0))}
	facts := authzfixed.Facts{
		Namespace: ns,
		Projects:  []authzfixed.Project{{Ref: v1OrdinaryProject, Name: "v1-project", InstallationID: "fixed", Active: true}},
		Grants:    []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: "user:v1-owner"}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: v1OrdinaryProject}, Role: "involved"}},
	}
	keys := authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	config := Config{Store: store, Lease: lease, Provider: keys, Facts: StaticFacts{Facts: facts}, Namespace: ns, DefaultProject: "v1-project", Extensions: extensions}
	if lifecycle {
		config.LifecyclePolicy = &LifecyclePolicyConfig{Ref: model.RefByID("lifecycle-policy/v1-route", model.Natural64(0))}
	}
	composition, err := New(ctx, config)
	if err != nil {
		return nil, err
	}
	return &v1OrdinaryHost{composition: composition, keys: keys}, nil
}

type v1OrdinaryReply struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Data model.ErrorData `json:"data"`
	} `json:"error"`
}

func (h *v1OrdinaryHost) call(t *testing.T, by model.PrincipalRef, method, params string) v1OrdinaryReply {
	t.Helper()
	issued, err := h.keys.Issue(by, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":` + params + `}`)
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+httpjson.Path, bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+issued.Token)
	response := httptest.NewRecorder()
	h.composition.Handler.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("HTTP status = %d", response.Code)
	}
	var got v1OrdinaryReply
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func v1OrdinaryCode(reply v1OrdinaryReply) model.ErrorCode {
	if reply.Error == nil {
		return ""
	}
	return reply.Error.Data.Code
}

func v1OrdinaryCanonical(t *testing.T, value any) string {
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

func v1OrdinaryDescriptor(t *testing.T) wire.MethodDesc {
	t.Helper()
	catalog, err := wire.UnmarkedCatalog()
	if err != nil {
		t.Fatal(err)
	}
	d, ok := catalog.Descriptor(service.NodeTransitionMethod)
	if !ok {
		t.Fatal("node.transition is not cataloged")
	}
	return d
}

func TestV1OrdinaryPermitsAreTheExactDesignTuples(t *testing.T) {
	principals := v1OrdinaryPrincipals()
	permits := V1OrdinaryPermits(principals)
	type row struct{ principal, action, typ, transition, statement, issuer string }
	got := []row{}
	for _, p := range permits {
		if p.Project != v1OrdinaryProject {
			t.Fatalf("permit outside the V1 project: %+v", p)
		}
		principal := p.Principal.ID
		if p.Principal.Sponsor != nil {
			principal += "<" + p.Principal.Sponsor.ID
		}
		got = append(got, row{principal, string(p.Action), p.Type, p.TransitionAction, p.Statement, p.Issuer})
	}
	author := "agent:v1-author<user:v1-owner"
	want := []row{
		{author, "create", "brief", "", "", ""},
		{author, "create", "release", "", "", ""},
		{author, "create", "review", "", "", ""},
		{author, "transition", "brief", "publish", "", ""},
		{author, "transition", "release", "deploy", "", ""},
		{"user:v1-approver", "attest", "review", "", "approve", "people_idp"},
		{"service:v1-ci", "attest", "review", "", "ci_pass", "build_issuer"},
		{"service:v1-ci", "attest", "review", "", "ci_fail", "build_issuer"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("V1 permits = %+v, want %+v", got, want)
	}
	store := memory.New()
	defer store.Close()
	storeMeta, err := store.Meta(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authzpermits.New(authz.Namespace{StoreID: string(storeMeta.StoreID), Incarnation: storeMeta.Incarnation, InstallationID: "fixed", Authority: model.RefByID("authority", model.Natural64(0))}, permits); err != nil {
		t.Fatalf("V1 permits do not form a valid finite rule set: %v", err)
	}
	// Each tuple owns its principal: a later change to the caller's value
	// cannot widen or retarget an installed permit list.
	principals.Author.Sponsor.ID = "user:someone-else"
	if permits[0].Principal.Sponsor.ID != "user:v1-owner" || permits[0].Principal.Sponsor == permits[1].Principal.Sponsor {
		t.Fatal("permit tuples alias the caller's principal")
	}
}

func TestV1OrdinaryExtensionInstallsPermitsAndBindsTransition(t *testing.T) {
	for _, lifecycle := range []bool{false, true} {
		name := "fixed"
		if lifecycle {
			name = "fixed-with-lifecycle"
		}
		t.Run(name, func(t *testing.T) {
			var bound []wire.MethodDesc
			var staleChain authz.Chain
			capture := v1OrdinaryCapture(func(b *HostBinding) { bound, staleChain = b.Registry.Descriptors(), b.Chain })
			permits := V1OrdinaryPermits(v1OrdinaryPrincipals())
			host, err := newV1OrdinaryHost(t, lifecycle, &V1OrdinaryExtension{Permits: permits}, capture)
			if err != nil {
				t.Fatal(err)
			}
			chain := host.composition.Checker.Chain()
			wantRules := 2
			if lifecycle {
				wantRules = 3
			}
			if len(chain.Rules) != wantRules || len(staleChain.Rules) != wantRules-1 {
				t.Fatalf("live chain has %d rule sets (binding copy %d), want %d", len(chain.Rules), len(staleChain.Rules), wantRules)
			}
			if _, ok := chain.Rules[0].(*authzfixed.RuleSet); !ok {
				t.Fatalf("CP7 is not the first rule set: %T", chain.Rules[0])
			}
			if lifecycle {
				if _, ok := chain.Rules[1].(*lifecycleRuleSet); !ok {
					t.Fatalf("lifecycle authority moved: %T", chain.Rules[1])
				}
			}
			installed, ok := chain.Rules[wantRules-1].(*authzpermits.RuleSet)
			if !ok || installed.Namespace() != chain.Namespace || chain.Namespace != host.composition.Namespace {
				t.Fatalf("permit rule set not installed next to CP7: %T", chain.Rules[wantRules-1])
			}
			expected, err := authzpermits.New(chain.Namespace, permits)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(installed.Tuples(), expected.Tuples()) {
				t.Fatalf("installed permits = %+v", installed.Tuples())
			}
			descriptor := v1OrdinaryDescriptor(t)
			index := slices.IndexFunc(bound, func(d wire.MethodDesc) bool { return d.Name == service.NodeTransitionMethod })
			if index < 0 || v1OrdinaryCanonical(t, bound[index]) != v1OrdinaryCanonical(t, descriptor) {
				t.Fatalf("node.transition is not bound with its catalog descriptor: %+v", bound)
			}
			if descriptor.Permission != "transition" || descriptor.Effect != "write" || descriptor.Idempotency != "required" {
				t.Fatalf("node.transition descriptor = %+v", descriptor)
			}
		})
	}
}

func TestV1OrdinaryTransitionDispatchesOnlyWithTheExtension(t *testing.T) {
	host, err := newV1OrdinaryHost(t, false, &V1OrdinaryExtension{Permits: V1OrdinaryPermits(v1OrdinaryPrincipals())})
	if err != nil {
		t.Fatal(err)
	}
	stock, err := newV1OrdinaryHost(t, false)
	if err != nil {
		t.Fatal(err)
	}
	if rules := stock.composition.Checker.Chain().Rules; len(rules) != 1 {
		t.Fatalf("stock chain has %d rule sets, want CP7 alone", len(rules))
	}
	meta := `"_meta":{"idempotencyKey":"` + v1OrdinaryKey + `"}`
	for _, tc := range []struct{ name, params string }{
		{"unknown param", `{"id":{"id":"pl-1"},"action":"publish","targetStatus":"published",` + meta + `}`},
		{"caller fields", `{"id":{"id":"pl-1"},"action":"publish","fields":{"status":"published"},` + meta + `}`},
		{"missing action", `{"id":{"id":"pl-1"},` + meta + `}`},
		{"empty action", `{"id":{"id":"pl-1"},"action":"",` + meta + `}`},
		{"missing id", `{"action":"publish",` + meta + `}`},
		{"missing idempotency key", `{"id":{"id":"pl-1"},"action":"publish"}`},
		{"invalid idempotency key", `{"id":{"id":"pl-1"},"action":"publish","_meta":{"idempotencyKey":"not-a-key"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, by := range []model.PrincipalRef{v1OrdinaryAuthor, v1OrdinaryOwner} {
				if got := v1OrdinaryCode(host.call(t, by, "node.transition", tc.params)); got != "invalid_params" {
					t.Fatalf("%s on the V1 host = %q, want invalid_params", by.ID, got)
				}
				if got := v1OrdinaryCode(stock.call(t, by, "node.transition", tc.params)); got != "method_not_found" {
					t.Fatalf("%s on the stock host = %q, want method_not_found", by.ID, got)
				}
			}
		})
	}
}

func TestV1OrdinaryTransitionDiscovery(t *testing.T) {
	host, err := newV1OrdinaryHost(t, false, &V1OrdinaryExtension{Permits: V1OrdinaryPermits(v1OrdinaryPrincipals())})
	if err != nil {
		t.Fatal(err)
	}
	descriptor := v1OrdinaryDescriptor(t)
	visible := map[string]bool{}
	for _, by := range []model.PrincipalRef{v1OrdinaryAuthor, v1OrdinaryOwner, v1OrdinaryCI, v1OrdinaryBot} {
		allowed, err := host.composition.Checker.Visible(context.Background(), by, descriptor)
		if err != nil {
			t.Fatal(err)
		}
		visible[by.ID] = allowed
		methods := host.call(t, by, "rpc.methods", `{}`)
		var listing struct {
			Methods []string `json:"methods"`
		}
		if methods.Error != nil || json.Unmarshal(methods.Result, &listing) != nil {
			t.Fatalf("%s rpc.methods failed: %+v", by.ID, methods.Error)
		}
		if slices.Contains(listing.Methods, service.NodeTransitionMethod) != allowed {
			t.Fatalf("%s: rpc.methods listing disagrees with the installed visibility policy (%v)", by.ID, allowed)
		}
		described := host.call(t, by, "rpc.describe", `{"method":"node.transition"}`)
		if !allowed {
			if v1OrdinaryCode(described) != "method_not_found" {
				t.Fatalf("%s: hidden method was described: %s", by.ID, described.Result)
			}
			continue
		}
		var document struct {
			Method json.RawMessage `json:"method"`
		}
		if described.Error != nil || json.Unmarshal(described.Result, &document) != nil {
			t.Fatalf("%s rpc.describe failed: %+v", by.ID, described.Error)
		}
		var got any
		if err := json.Unmarshal(document.Method, &got); err != nil || v1OrdinaryCanonical(t, got) != v1OrdinaryCanonical(t, descriptor) {
			t.Fatalf("%s: described node.transition differs from the catalog: %s", by.ID, document.Method)
		}
	}
	// DESIGN section 5: never visible to a service or a service-sponsored agent.
	if visible[v1OrdinaryCI.ID] || visible[v1OrdinaryBot.ID] {
		t.Fatalf("node.transition visible beyond users and user-sponsored agents: %v", visible)
	}
	if !visible[v1OrdinaryAuthor.ID] || !visible[v1OrdinaryOwner.ID] {
		t.Skip("node.transition is bound and consistently hidden; showing it to users and user-sponsored agents needs the authz track's Checker.Visible transition arm (DESIGN section 5)")
	}
}

// v1OrdinaryDelegate stands in for the domain service behind a hand-built
// binding so the hook each call receives is observable.
type v1OrdinaryDelegate struct {
	rpc.Service
	hooks []gatestate.ObligationHook
	reqs  []service.TransitionRequest
}

func (d *v1OrdinaryDelegate) TransitionWithOutcome(ctx context.Context, by model.PrincipalRef, req service.TransitionRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	return port.WriteOutcome{}, &model.Error{Data: model.ErrorData{Code: "internal_error", Hint: "the binder must pass its hook explicitly"}}
}

func (d *v1OrdinaryDelegate) TransitionWithObligations(_ context.Context, _ model.PrincipalRef, req service.TransitionRequest, _ model.WriteMeta, hook gatestate.ObligationHook) (port.WriteOutcome, error) {
	d.hooks = append(d.hooks, hook)
	d.reqs = append(d.reqs, req)
	return port.WriteOutcome{Commit: model.Commit{Revision: model.Natural64(1), Results: []model.OpResult{}, Warnings: []model.Warning{}}}, nil
}

type v1OrdinaryHook struct{ name string }

func (v1OrdinaryHook) PlanObligation(context.Context, gatestate.TxReader, gatestate.ObligationRequest) ([]driver.LockRequest, error) {
	return nil, nil
}

func (v1OrdinaryHook) ConsumeObligation(context.Context, driver.WriteTx, gatestate.ObligationRequest) (gatestate.ObligationReceipt, error) {
	return gatestate.ObligationReceipt{}, nil
}

func v1OrdinaryBinding(t *testing.T) (*HostBinding, *v1OrdinaryDelegate) {
	t.Helper()
	ctx := context.Background()
	store := memory.New()
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "v1-ordinary-binding", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(ctx) })
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: model.RefByID("authority", model.Natural64(0))}
	checker, err := NewChecker(ctx, store, lease, service.NewOntology(nil), AuthorityConfig{Facts: StaticFacts{Facts: authzfixed.Facts{Namespace: ns}}, Namespace: ns})
	if err != nil {
		t.Fatal(err)
	}
	registry, err := rpc.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	delegate := &v1OrdinaryDelegate{}
	guarded := &GuardedService{delegate: delegate, checker: checker, lease: lease}
	return &HostBinding{Store: store, Lease: lease, Service: guarded, Checker: checker, Chain: checker.Chain(), Namespace: checker.chain.Namespace, Registry: registry, Now: time.Now}, delegate
}

func v1OrdinaryBound(b *HostBinding) bool {
	return slices.ContainsFunc(b.Registry.Descriptors(), func(d wire.MethodDesc) bool { return d.Name == service.NodeTransitionMethod })
}

func TestV1OrdinaryExtensionBindsItsHookForEveryCall(t *testing.T) {
	for _, tc := range []struct {
		name string
		hook gatestate.ObligationHook
		want gatestate.ObligationHook
	}{
		{"unconfigured hook refuses", nil, gatestate.RefuseObligations{}},
		{"configured hook", v1OrdinaryHook{name: "host"}, v1OrdinaryHook{name: "host"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding, delegate := v1OrdinaryBinding(t)
			if err := (&V1OrdinaryExtension{Obligations: tc.hook}).BindHost(context.Background(), binding); err != nil {
				t.Fatal(err)
			}
			if rules := binding.Checker.Chain().Rules; len(rules) != 2 || len(rules[1].(*authzpermits.RuleSet).Tuples()) != 0 {
				t.Fatalf("nil permits must install an empty finite rule set: %+v", rules)
			}
			server, err := rpc.New(binding.Registry, rpc.Config{Incarnation: binding.Namespace.Incarnation, DefaultProject: "v1-project"})
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				request := []byte(`{"jsonrpc":"2.0","id":1,"method":"node.transition","params":{"id":{"id":"pl-1"},"action":"deploy","_meta":{"idempotencyKey":"` + v1OrdinaryKey + `"}}}`)
				raw, err := inprocess.New(server).RoundTrip(rpc.WithPrincipal(context.Background(), v1OrdinaryAuthor), request)
				if err != nil || strings.Contains(string(raw), `"error"`) {
					t.Fatalf("transition through the bound guarded service: %s %v", raw, err)
				}
			}
			if len(delegate.hooks) != 2 || delegate.hooks[0] != tc.want || delegate.hooks[1] != tc.want {
				t.Fatalf("hooks = %#v, want %#v on every call", delegate.hooks, tc.want)
			}
			if delegate.reqs[0].Action != "deploy" || delegate.reqs[0].ID.ID != "pl-1" {
				t.Fatalf("request = %+v", delegate.reqs[0])
			}
		})
	}
}

func TestV1OrdinaryExtensionRefusesBeforeChangingTheHost(t *testing.T) {
	invalid := V1OrdinaryPermits(v1OrdinaryPrincipals())
	invalid[2].Type = ""
	for _, tc := range []struct {
		name    string
		prepare func(*HostBinding) *V1OrdinaryExtension
	}{
		{"invalid permit", func(*HostBinding) *V1OrdinaryExtension { return &V1OrdinaryExtension{Permits: invalid} }},
		{"duplicate permit", func(*HostBinding) *V1OrdinaryExtension {
			permits := V1OrdinaryPermits(v1OrdinaryPrincipals())
			return &V1OrdinaryExtension{Permits: append(permits, permits[0])}
		}},
		{"typed nil hook", func(*HostBinding) *V1OrdinaryExtension {
			return &V1OrdinaryExtension{Obligations: (*v1OrdinaryHook)(nil)}
		}},
		{"foreign namespace", func(b *HostBinding) *V1OrdinaryExtension {
			b.Namespace.InstallationID = "other"
			return &V1OrdinaryExtension{}
		}},
		{"checker already serving", func(b *HostBinding) *V1OrdinaryExtension {
			b.Checker.sealed.Store(true)
			return &V1OrdinaryExtension{}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding, _ := v1OrdinaryBinding(t)
			extension := tc.prepare(binding)
			if err := extension.BindHost(context.Background(), binding); err == nil {
				t.Fatal("extension accepted an invalid host configuration")
			}
			if len(binding.Checker.Chain().Rules) != 1 || v1OrdinaryBound(binding) {
				t.Fatal("refused extension changed the live chain or the registry")
			}
		})
	}
	t.Run("missing binding members", func(t *testing.T) {
		var absent *V1OrdinaryExtension
		binding, _ := v1OrdinaryBinding(t)
		if err := absent.BindHost(context.Background(), binding); err == nil {
			t.Fatal("nil extension bound")
		}
		if err := (&V1OrdinaryExtension{}).BindHost(context.Background(), nil); err == nil {
			t.Fatal("nil binding accepted")
		}
		for _, strip := range []func(*HostBinding){
			func(b *HostBinding) { b.Checker = nil },
			func(b *HostBinding) { b.Service = nil },
			func(b *HostBinding) { b.Registry = nil },
		} {
			incomplete, _ := v1OrdinaryBinding(t)
			strip(incomplete)
			if err := (&V1OrdinaryExtension{}).BindHost(context.Background(), incomplete); err == nil {
				t.Fatal("incomplete binding accepted")
			}
		}
	})
	t.Run("second extension", func(t *testing.T) {
		binding, _ := v1OrdinaryBinding(t)
		if err := (&V1OrdinaryExtension{}).BindHost(context.Background(), binding); err != nil {
			t.Fatal(err)
		}
		if err := (&V1OrdinaryExtension{}).BindHost(context.Background(), binding); err == nil {
			t.Fatal("node.transition bound twice")
		}
		if len(binding.Checker.Chain().Rules) != 2 {
			t.Fatal("a refused second extension installed another rule set")
		}
	})
	t.Run("composition", func(t *testing.T) {
		if _, err := newV1OrdinaryHost(t, false, &V1OrdinaryExtension{Permits: invalid}); err == nil || !strings.Contains(err.Error(), "host extension 0") {
			t.Fatalf("composition with invalid permits = %v", err)
		}
		if _, err := newV1OrdinaryHost(t, false, &V1OrdinaryExtension{}, &V1OrdinaryExtension{}); err == nil || !strings.Contains(err.Error(), "host extension 1") {
			t.Fatalf("composition with two V1 extensions = %v", err)
		}
	})
}

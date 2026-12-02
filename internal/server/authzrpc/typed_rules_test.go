package authzrpc

import (
	"context"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
)

func TestTypedInstallRuleSetIsSealedAndNamespaceBound(t *testing.T) {
	f := newTypedFixture(t, true, true)
	checker := f.app.Checker
	installed := len(checker.Chain().Rules)
	if err := checker.InstallRuleSet(nil); err == nil {
		t.Fatal("nil rule set installed")
	}
	var absent *authzpermits.RuleSet
	if err := checker.InstallRuleSet(absent); err == nil {
		t.Fatal("typed nil rule set installed")
	}
	foreign := f.app.Namespace
	foreign.InstallationID = "foreign"
	other, err := authzpermits.New(foreign, typedV1Tuples())
	if err != nil {
		t.Fatal(err)
	}
	if err := checker.InstallRuleSet(other); err == nil || !strings.Contains(err.Error(), "namespace") {
		t.Fatalf("foreign namespace rule set: %v", err)
	}
	if got := len(checker.Chain().Rules); got != installed {
		t.Fatalf("refused installs changed the live chain: %d rule sets, want %d", got, installed)
	}
	rules, err := authzpermits.New(f.app.Namespace, typedV1Tuples())
	if err != nil {
		t.Fatal(err)
	}
	if err := checker.InstallRuleSet(rules); err != nil {
		t.Fatal(err)
	}
	live := checker.Chain()
	if len(live.Rules) != installed+1 || live.Rules[installed] != authz.RuleSet(rules) {
		t.Fatalf("live chain = %d rule sets, want the permits appended after %d", len(live.Rules), installed)
	}
	// Chain returns a copy, and the composition's construction-time copy
	// never gains the extension's rule set.
	live.Rules[installed] = nil
	if checker.Chain().Rules[installed] != authz.RuleSet(rules) || len(f.app.Chain.Rules) != installed {
		t.Fatal("chain copies alias the live installation")
	}
	if err := f.authorize(t, port.AuthorizeBefore, typedProposal(typedAuthor(), "bead.create", typedBriefCreate(t, "brief-m", typedTestProject))); err != nil {
		t.Fatalf("installed permit: %v", err)
	}
	again, err := authzpermits.New(f.app.Namespace, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := checker.InstallRuleSet(again); err == nil || !strings.Contains(err.Error(), "before the checker serves a decision") {
		t.Fatalf("install after a served decision: %v", err)
	}
	if len(checker.Chain().Rules) != installed+1 {
		t.Fatal("a refused install changed the live chain")
	}

	// A denied decision seals the checker too: CP7 alone cannot be widened
	// after it has answered.
	g := newTypedFixture(t, true, true)
	typedRequireDenied(t, g.authorize(t, port.AuthorizeBefore, typedProposal(typedAuthor(), "bead.create", typedBriefCreate(t, "brief-n", typedTestProject))), "typed create is not permitted")
	late, err := authzpermits.New(g.app.Namespace, typedV1Tuples())
	if err != nil {
		t.Fatal(err)
	}
	if err := g.app.Checker.InstallRuleSet(late); err == nil {
		t.Fatal("rule set installed after a denied decision")
	}
	typedRequireDenied(t, g.authorize(t, port.AuthorizeBefore, typedProposal(typedAuthor(), "bead.create", typedBriefCreate(t, "brief-n", typedTestProject))), "typed create is not permitted")
}

func TestTypedVisibleAdvertisesNodeTransitionOnly(t *testing.T) {
	user := model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}
	sponsored := typedAuthor()
	serviceSponsored := model.PrincipalRef{Kind: "agent", ID: "agent:v1-author", Sponsor: &model.PrincipalRef{Kind: "service", ID: "service:v1-ci"}}
	unsponsored := model.PrincipalRef{Kind: "agent", ID: "agent:v1-author"}
	service := model.PrincipalRef{Kind: "service", ID: "service:v1-ci"}
	principals := []model.PrincipalRef{user, sponsored, serviceSponsored, unsponsored, service}
	for _, lifecycle := range []bool{false, true} {
		f := newTypedFixture(t, true, lifecycle)
		for _, row := range []struct {
			desc wire.MethodDesc
			want []bool // user, sponsored agent, service-sponsored agent, unsponsored agent, service
		}{
			{wire.MethodDesc{Name: "node.transition", Permission: "transition"}, []bool{true, true, false, false, false}},
			// Every other method keeps its existing discovery policy.
			{wire.MethodDesc{Name: "x.transition", Permission: "transition"}, []bool{false, false, false, false, false}},
			{wire.MethodDesc{Name: "bead.create", Permission: "write"}, []bool{false, false, false, false, false}},
			{wire.MethodDesc{Name: "bead.update", Permission: "write"}, []bool{false, true, false, false, false}},
			{wire.MethodDesc{Name: "bead.close", Permission: "write"}, []bool{lifecycle, false, false, false, false}},
			{wire.MethodDesc{Name: "tx.apply", Permission: "write"}, []bool{lifecycle, false, false, false, false}},
			{wire.MethodDesc{Name: "x.workflow.invoke", Permission: "write"}, []bool{true, true, false, false, false}},
			{wire.MethodDesc{Name: "bead.get", Permission: "read"}, []bool{true, false, false, false, false}},
			{wire.MethodDesc{Name: "gate.approve", Permission: "approve"}, []bool{false, false, false, false, false}},
			{wire.MethodDesc{Name: "rpc.methods", Permission: "none"}, []bool{true, true, true, true, true}},
		} {
			for i, principal := range principals {
				got, err := f.app.Checker.Visible(context.Background(), principal, row.desc)
				if err != nil {
					t.Fatal(err)
				}
				if got != row.want[i] {
					t.Fatalf("lifecycle=%v %s for %s/%s (sponsor %v) = %v, want %v", lifecycle, row.desc.Name, principal.Kind, principal.ID, principal.Sponsor != nil, got, row.want[i])
				}
			}
		}
	}
}

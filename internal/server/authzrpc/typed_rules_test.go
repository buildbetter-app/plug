package authzrpc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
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
			// The V1 attestation route is listed for the principal kinds its
			// explicit permits can name: people_idp users and build_issuer services.
			{wire.MethodDesc{Name: "gate.attest", Permission: "approve"}, []bool{true, false, false, false, true}},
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

// typedBudgetReader enforces the Writer's bounded callback snapshot limit:
// 32 point reads (Get refs and Observe keys) per invocation.
type typedBudgetReader struct {
	port.SnapshotReader
	points int
}

func (r *typedBudgetReader) spend(points int) error {
	r.points += points
	if r.points > 32 {
		return errors.New("subscriber snapshot read budget exceeded")
	}
	return nil
}

func (r *typedBudgetReader) Get(ctx context.Context, refs []model.Ref) ([]driver.Record, error) {
	if err := r.spend(len(refs)); err != nil {
		return nil, err
	}
	return r.SnapshotReader.Get(ctx, refs)
}

func (r *typedBudgetReader) Observe(ctx context.Context, keys []driver.LockKey) ([]driver.LockState, error) {
	if err := r.spend(len(keys)); err != nil {
		return nil, err
	}
	return r.SnapshotReader.Observe(ctx, keys)
}

func TestTypedAuthorizationFitsTheBoundedEventContextSnapshot(t *testing.T) {
	f := newTypedFixture(t, true, true)
	f.install(t, typedV1Tuples()...)
	var changes []port.Change
	for _, suffix := range []string{"p", "q", "r"} {
		changes = append(changes, typedReleaseChanges(t, "release-"+suffix, "review-"+suffix, typedTestProject)...)
	}
	// Distinct create keys per subject keep the batch well formed.
	for i := range changes {
		if changes[i].Op.Create != nil && changes[i].Op.Create.Key == "release" {
			changes[i].Op.Create.Key = changes[i].Resource.Ref.ID
		}
		if changes[i].Op.Create != nil && changes[i].Op.Create.Key == typedGateKey {
			changes[i].Op.Create.Key = typedGateKey + "/" + changes[i].Resource.Ref.ID
		}
		if changes[i].Op.Link != nil {
			changes[i].Op.Link.From = changes[i].Resource.Ref
			changes[i].Op.Link.To = model.RefByKey(typedGateKey + "/review-" + strings.TrimPrefix(changes[i].Resource.Ref.ID, "release-"))
		}
	}
	changes = append(changes, typedBriefCreate(t, "brief-o", typedTestProject))
	for _, proposal := range []port.ProposedChange{
		typedProposal(typedAuthor(), "tx.apply", changes...),
		typedTransitionProposal(typedAuthor(), "publish", f.typedTransitionChange(t, "brief-draft", typedSetStatus("published"))),
	} {
		var reader *typedBudgetReader
		got, err := typedRetry(t, func() (port.EventContext, error) {
			reader = &typedBudgetReader{SnapshotReader: f.reader(t)}
			return f.app.Checker.EventContext(context.Background(), typedDetach(t, proposal), reader)
		})
		if err != nil {
			t.Fatalf("%s event context after %d point reads: %v", proposal.Meta.Method, reader.points, err)
		}
		if len(got.Chain) != 1 || got.Chain[0] != "authz/fixed" {
			t.Fatalf("event context chain = %v", got.Chain)
		}
		t.Logf("%s typed event context used %d point reads", proposal.Meta.Method, reader.points)
	}
}

// The permit component contributes nothing to reads, lists or claims: point
// checks and compiled filters keep the fixed CP7 answers once it is installed.
func TestTypedPermitsLeaveFixedReadsAndFiltersUnchanged(t *testing.T) {
	ctx := context.Background()
	refs := []model.Ref{typedRef("brief-draft"), typedRef("issue-open"), typedRef("brief-other"), typedRef("brief-closed"), typedRef("release-staged")}
	user := model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}
	for _, hierarchy := range []bool{false, true} {
		for _, installed := range []bool{false, true} {
			f := newTypedFixture(t, hierarchy, true)
			if installed {
				f.install(t, typedV1Tuples()...)
			}
			for _, row := range []struct {
				principal model.PrincipalRef
				action    authz.Action
				method    string
				want      []bool
			}{
				{user, authz.Read, "bead.ready", []bool{true, true, true, true, true}},
				{user, authz.Read, "bead.get", []bool{true, true, true, true, true}},
				{typedAuthor(), authz.Read, "bead.ready", []bool{false, false, false, false, false}},
				{typedAuthor(), authz.Modify, "bead.claimNext", []bool{true, true, true, false, true}},
				{typedWorker(), authz.Modify, "bead.update", []bool{true, true, true, false, true}},
				{user, authz.Modify, "bead.update", []bool{false, false, false, false, false}},
				{typedAuthor(), authz.Modify, "bead.create", []bool{false, false, false, false, false}},
			} {
				type bound struct {
					binding *BoundAuthorization
					checks  []bool
					filter  *authz.PreparedFilter
				}
				// A fresh binding per attempt: Filter seals its compile result.
				result, err := typedRetry(t, func() (bound, error) {
					binding, err := f.app.Checker.BindAuthorization(ctx, f.reader(t), row.principal, row.action, authz.Bead, row.method)
					if err != nil {
						return bound{}, err
					}
					checks, err := binding.Check(ctx, refs)
					if err != nil {
						return bound{}, err
					}
					filter, err := binding.Filter()
					return bound{binding, checks, filter}, err
				})
				if err != nil {
					t.Fatalf("hierarchy=%v permits=%v %s %s: %v", hierarchy, installed, row.action, row.method, err)
				}
				binding, got, filter := result.binding, result.checks, result.filter
				for i, ref := range refs {
					matched, err := filter.Match(ctx, binding.slice, authz.Resource{Kind: authz.Bead, Ref: ref})
					if err != nil {
						t.Fatal(err)
					}
					if got[i] != row.want[i] || matched != row.want[i] {
						t.Fatalf("hierarchy=%v permits=%v %s %s %s on %s: check=%v filter=%v, want %v", hierarchy, installed, row.principal.ID, row.action, row.method, ref.ID, got[i], matched, row.want[i])
					}
				}
			}
		}
	}
}

// typedSlowRules outlasts the chain's per-component budget.
type typedSlowRules struct{ delay time.Duration }

func (r typedSlowRules) Eval(ctx context.Context, _ authz.Slice, requests []authz.CheckRequest) ([]authz.Decision, error) {
	select {
	case <-time.After(r.delay):
	case <-ctx.Done():
	}
	out := make([]authz.Decision, len(requests))
	for i := range out {
		out[i].Effect = authz.NoDecision
	}
	return out, nil
}

func (typedSlowRules) Compile(q authz.ListRequest) (authz.FilterTemplate, error) {
	q, err := authz.FreezeList(q)
	return authz.FilterTemplate{Request: q, Permit: authz.FilterExpr{Op: authz.False}, Forbid: authz.FilterExpr{Op: authz.False}}, err
}

// The test retry recognizes exactly the chain's real budget expiry and never
// hides a persistent one or any other refusal.
func TestTypedRetryCoversOnlyTheChainBudget(t *testing.T) {
	f := newTypedFixture(t, true, true)
	f.install(t, typedV1Tuples()...)
	if err := f.app.Checker.InstallRuleSet(typedSlowRules{delay: 200 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	proposal := typedProposal(typedAuthor(), "bead.create", typedBriefCreate(t, "brief-s", typedTestProject))
	err := f.app.Checker.Authorize(context.Background(), port.AuthorizeBefore, typedDetach(t, proposal), f.reader(t))
	typedRequireCode(t, err, "authz_unavailable")
	if !typedBudgetExpired(err) {
		t.Fatalf("the chain budget expiry was not recognized: %v", err)
	}
	typedRequireCode(t, f.authorize(t, port.AuthorizeBefore, proposal), "authz_unavailable")
	for _, other := range []error{nil, forbidden("typed create is not permitted"), typedUnavailable(), hierarchyUnavailable()} {
		if typedBudgetExpired(other) {
			t.Fatalf("%v treated as a budget expiry", other)
		}
	}
}

// Installed rule sets serve only typed decisions. The base chain that the
// CP7, lifecycle, hierarchy, claim and read routes evaluate stays exactly the
// composition's chain, so on the profile without a lifecycle policy the
// hierarchy adapter keeps its request batching and the base chain keeps its
// finite preparation, while the installed permits still decide the typed
// route.
func TestTypedRulesLeaveTheBaseChain(t *testing.T) {
	f := newTypedFixture(t, true, false)
	checker := f.app.Checker
	base := append([]authz.RuleSet(nil), checker.chain.Rules...)
	if !checker.canBatchHierarchyChecks() {
		t.Fatal("hierarchy batching is disabled before any install")
	}
	f.install(t, typedV1Tuples()...)
	if len(checker.chain.Rules) != len(base) || checker.chain.Rules[0] != base[0] {
		t.Fatalf("the base chain changed: %d rule sets, want %d", len(checker.chain.Rules), len(base))
	}
	if !checker.canBatchHierarchyChecks() {
		t.Fatal("an installed rule set disabled hierarchy batching")
	}
	typed := checker.typedChain()
	if len(typed.Rules) != len(base)+1 || typed.Rules[0] != base[0] {
		t.Fatalf("typed chain = %d rule sets, want the base followed by the permits", len(typed.Rules))
	}
	if _, ok := typed.Rules[len(base)].(*authzpermits.RuleSet); !ok {
		t.Fatalf("typed chain tail = %T", typed.Rules[len(base)])
	}
	if err := f.authorize(t, port.AuthorizeBefore, typedProposal(typedAuthor(), "bead.create", typedBriefCreate(t, "brief-q", typedTestProject))); err != nil {
		t.Fatalf("installed permit: %v", err)
	}
}

// countingReader counts the snapshot points one authorization call reads.
type countingReader struct {
	port.SnapshotReader
	points int
}

func (r *countingReader) Get(ctx context.Context, refs []model.Ref) ([]driver.Record, error) {
	r.points += len(refs)
	return r.SnapshotReader.Get(ctx, refs)
}

func (r *countingReader) Observe(ctx context.Context, keys []driver.LockKey) ([]driver.LockState, error) {
	r.points += len(keys)
	return r.SnapshotReader.Observe(ctx, keys)
}

// An allowed untyped write costs exactly the same snapshot reads with the
// permits installed as with CP7 alone. The Writer's event-context check runs
// AuthorizeAfter on a bounded snapshot; extra reads there refuse ordinary
// writes with authz_unavailable.
func TestTypedRulesAddNoReadsToUntypedDecisions(t *testing.T) {
	points := func(installed bool) int {
		f := newTypedFixture(t, true, false)
		if installed {
			f.install(t, typedV1Tuples()...)
		}
		update := port.Change{Resource: model.ResourceRef{Kind: "bead", Ref: typedRef("issue-open")},
			Op:     model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Kind: model.OpPatch, Target: typedRef("issue-open"), Fields: map[string]any{"title": "Renamed"}}},
			Before: f.bodies["issue-open"],
			After:  typedJSON(t, typedNode("issue-open", "issue", typedTestProject, map[string]any{"title": "Renamed", "status": "open", "priority": 2})),
			SetBy:  map[string]string{"fields.title": "request"}}
		proposal := typedProposal(typedWorker(), "bead.update", update)
		proposal.Expect = []model.Precondition{typedExpect("issue-open"), typedExpect("brief-draft")}
		counter := &countingReader{SnapshotReader: f.reader(t)}
		if _, err := typedRetry(t, func() (struct{}, error) {
			counter.points = 0
			return struct{}{}, f.app.Checker.Authorize(context.Background(), port.AuthorizeAfter, typedDetach(t, proposal), counter)
		}); err != nil {
			t.Fatalf("installed=%v: untyped update: %v", installed, err)
		}
		return counter.points
	}
	alone, installed := points(false), points(true)
	if alone == 0 || installed != alone {
		t.Fatalf("untyped AuthorizeAfter reads %d points with the permits installed, %d with CP7 alone", installed, alone)
	}
}

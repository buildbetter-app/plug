package authzpermits

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
)

// recordingSlice is a minimal pinned-authority double. It admits every
// caller context, holds no grant and records each project activity read.
type recordingSlice struct {
	namespace authz.Namespace
	active    map[string]bool
	mu        sync.Mutex
	checked   []string
}

func (s *recordingSlice) Namespace() authz.Namespace { return s.namespace }
func (s *recordingSlice) Record(context.Context, authz.Dependency) error {
	return nil
}
func (s *recordingSlice) CheckContext(context.Context, authz.Caller) (bool, error) {
	return true, nil
}
func (s *recordingSlice) HasGrant(context.Context, authz.SubjectRef, authz.Scope, string) (bool, error) {
	return false, nil
}
func (s *recordingSlice) Groups(context.Context, authz.SubjectRef) ([]model.Ref, error) {
	return []model.Ref{}, nil
}
func (s *recordingSlice) TeamActive(context.Context, model.Ref) (bool, error) { return false, nil }
func (s *recordingSlice) ProjectActive(_ context.Context, ref model.Ref) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checked = append(s.checked, ref.ID)
	return s.active[ref.ID], nil
}
func (s *recordingSlice) ProjectForBead(context.Context, model.Ref) (authz.ProjectBinding, error) {
	return authz.ProjectBinding{}, nil
}

func (s *recordingSlice) reads() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.checked...)
}

func chainRef(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

// chainRetry repeats a chain check only when the chain's 50 ms per-component
// wall-clock budget expired, which a heavily loaded host can cause. Every
// other result, including any other unavailable error, is returned as is.
func chainRetry(t *testing.T, check func() error) error {
	t.Helper()
	var err error
	for attempt := 1; attempt <= 5; attempt++ {
		started := time.Now()
		err = check()
		var unavailable *authz.Error
		if !errors.As(err, &unavailable) || unavailable.Code != "authz_unavailable" || !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		// Package unit tests only (owner rule): retry solely an
		// authz_unavailable whose cause is the chain's wall-clock deadline,
		// logging the attempt number, error code and elapsed time.
		t.Logf("chain retry attempt %d: code=%s cause=%v elapsed=%s", attempt, unavailable.Code, context.DeadlineExceeded, time.Since(started))
	}
	return err
}

func chainCaller(p model.PrincipalRef) authz.Caller {
	return authz.Caller{Principal: p, VerificationID: "verified-" + p.ID, CapturedEpoch: model.Natural64(1)}
}

func chainAuthor() model.PrincipalRef {
	return model.PrincipalRef{Kind: "agent", ID: "agent:v1-author", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}}
}

func chainTuples() []Tuple {
	author := Principal{Kind: "agent", ID: "agent:v1-author", Sponsor: &Principal{Kind: "user", ID: "user:v1-owner"}}
	project := chainRef("v1-project")
	closed := chainRef("closed-project")
	return []Tuple{
		{Principal: author, Action: authz.Create, Type: "release", Project: project},
		{Principal: author, Action: authz.Create, Type: "review", Project: project},
		{Principal: author, Action: authz.Create, Type: "brief", Project: closed},
		{Principal: author, Action: authz.Transition, Type: "brief", Project: project, TransitionAction: "publish"},
		{Principal: Principal{Kind: "user", ID: "user:v1-approver"}, Action: authz.Attest, Type: "review", Project: project, Statement: "approve", Issuer: "people_idp"},
		{Principal: Principal{Kind: "service", ID: "service:v1-ci"}, Action: authz.Attest, Type: "review", Project: project, Statement: "ci_pass", Issuer: "build_issuer"},
	}
}

func TestChainAdmitsOnlyExactTuplesInActiveProjects(t *testing.T) {
	ns := testNamespace()
	fixed, err := authzfixed.New(ns)
	if err != nil {
		t.Fatal(err)
	}
	permits, err := New(ns, chainTuples())
	if err != nil {
		t.Fatal(err)
	}
	project := chainRef("v1-project")
	typed := func(caller model.PrincipalRef, action authz.Action, typedContext authz.TypedContext) authz.CheckRequest {
		return authz.CheckRequest{Caller: chainCaller(caller), Action: action, Resource: authz.Resource{Kind: authz.Bead, Ref: chainRef("node-1")}, Method: "bead.create", Typed: typedContext}
	}
	otherSponsor := chainAuthor()
	otherSponsor.Sponsor = &model.PrincipalRef{Kind: "user", ID: "user:v1-reader"}
	unsponsored := chainAuthor()
	unsponsored.Sponsor = nil
	caveated := chainAuthor()
	caveated.Caveats = map[string]any{"actions": []any{"create"}}
	approver := model.PrincipalRef{Kind: "user", ID: "user:v1-approver"}
	ci := model.PrincipalRef{Kind: "service", ID: "service:v1-ci"}
	for _, row := range []struct {
		name    string
		request authz.CheckRequest
		allow   bool
		reads   []string
	}{
		{"exact create", typed(chainAuthor(), authz.Create, authz.TypedContext{Type: "release", Project: project}), true, []string{"v1-project"}},
		{"exact gate create", typed(chainAuthor(), authz.Create, authz.TypedContext{Type: "review", Project: project}), true, []string{"v1-project"}},
		{"exact transition", typed(chainAuthor(), authz.Transition, authz.TypedContext{Type: "brief", Project: project, Action: "publish", FromStatus: "draft", ToStatus: "published"}), true, []string{"v1-project"}},
		{"exact attest", typed(approver, authz.Attest, authz.TypedContext{Type: "review", Project: project, Statement: "approve", Issuer: "people_idp"}), true, []string{"v1-project"}},
		{"exact service attest", typed(ci, authz.Attest, authz.TypedContext{Type: "review", Project: project, Statement: "ci_pass", Issuer: "build_issuer"}), true, []string{"v1-project"}},
		{"inactive project", typed(chainAuthor(), authz.Create, authz.TypedContext{Type: "brief", Project: chainRef("closed-project")}), false, []string{"closed-project"}},
		{"unknown project", typed(chainAuthor(), authz.Create, authz.TypedContext{Type: "release", Project: chainRef("other-project")}), false, nil},
		{"wrong type", typed(chainAuthor(), authz.Create, authz.TypedContext{Type: "brief", Project: project}), false, nil},
		{"another sponsor", typed(otherSponsor, authz.Create, authz.TypedContext{Type: "release", Project: project}), false, nil},
		{"no sponsor", typed(unsponsored, authz.Create, authz.TypedContext{Type: "release", Project: project}), false, nil},
		{"caveated principal", typed(caveated, authz.Create, authz.TypedContext{Type: "release", Project: project}), false, nil},
		{"the sponsor user", typed(model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}, authz.Create, authz.TypedContext{Type: "release", Project: project}), false, nil},
		{"another action", typed(chainAuthor(), authz.Transition, authz.TypedContext{Type: "brief", Project: project, Action: "retract"}), false, nil},
		{"action on another type", typed(chainAuthor(), authz.Transition, authz.TypedContext{Type: "release", Project: project, Action: "publish"}), false, nil},
		{"create naming an action", typed(chainAuthor(), authz.Create, authz.TypedContext{Type: "release", Project: project, Action: "deploy"}), false, nil},
		{"transition without action", typed(chainAuthor(), authz.Transition, authz.TypedContext{Type: "brief", Project: project}), false, nil},
		{"another statement", typed(approver, authz.Attest, authz.TypedContext{Type: "review", Project: project, Statement: "ci_pass", Issuer: "people_idp"}), false, nil},
		{"another issuer", typed(ci, authz.Attest, authz.TypedContext{Type: "review", Project: project, Statement: "ci_pass", Issuer: "people_idp"}), false, nil},
		{"untyped modify", typed(chainAuthor(), authz.Modify, authz.TypedContext{}), false, nil},
		{"unbound typed context", typed(chainAuthor(), authz.Create, authz.TypedContext{}), false, nil},
		{"project resource", authz.CheckRequest{Caller: chainCaller(chainAuthor()), Action: authz.Create, Resource: authz.Resource{Kind: authz.Project, Ref: project},
			Method: "bead.create", Typed: authz.TypedContext{Type: "release", Project: project}}, false, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			for _, chain := range []struct {
				name  string
				rules []authz.RuleSet
				allow bool
			}{
				{"cp7+permits", []authz.RuleSet{fixed, permits}, row.allow},
				{"permits+cp7", []authz.RuleSet{permits, fixed}, row.allow},
				{"cp7", []authz.RuleSet{fixed}, false},
			} {
				// Each attempt owns a fresh snapshot: a component that outlived
				// an expired budget cannot record into the next attempt.
				var s *recordingSlice
				var decisions []authz.Decision
				err := chainRetry(t, func() error {
					s = &recordingSlice{namespace: ns, active: map[string]bool{"v1-project": true, "other-project": true}}
					var err error
					decisions, err = (authz.Chain{Namespace: ns, Rules: chain.rules}).Check(context.Background(), s, []authz.CheckRequest{row.request})
					return err
				})
				if err != nil {
					t.Fatalf("%s: %v", chain.name, err)
				}
				if len(decisions) != 1 || (decisions[0].Effect == authz.Allow) != chain.allow {
					t.Fatalf("%s decision = %+v, want allow=%v", chain.name, decisions, chain.allow)
				}
				if chain.allow && (len(decisions[0].Reasons) != 1 || decisions[0].Reasons[0] != "v1permit."+string(row.request.Action)) {
					t.Fatalf("%s reasons = %v", chain.name, decisions[0].Reasons)
				}
				want := row.reads
				if chain.name == "cp7" {
					want = nil
				}
				if got := s.reads(); len(got) != len(want) || len(want) == 1 && got[0] != want[0] {
					t.Fatalf("%s project activity reads = %v, want %v", chain.name, got, want)
				}
			}
		})
	}
}

func TestEvalRefusesAnUnboundSnapshot(t *testing.T) {
	ns := testNamespace()
	permits, err := New(ns, chainTuples())
	if err != nil {
		t.Fatal(err)
	}
	request := authz.CheckRequest{Caller: chainCaller(chainAuthor()), Action: authz.Create, Resource: authz.Resource{Kind: authz.Bead, Ref: chainRef("node-1")},
		Method: "bead.create", Typed: authz.TypedContext{Type: "release", Project: chainRef("v1-project")}}
	if _, err := permits.Eval(context.Background(), nil, []authz.CheckRequest{request}); err == nil {
		t.Fatal("nil snapshot evaluated")
	}
	foreign := ns
	foreign.InstallationID = "foreign"
	if _, err := permits.Eval(context.Background(), &recordingSlice{namespace: foreign}, []authz.CheckRequest{request}); err == nil {
		t.Fatal("foreign namespace snapshot evaluated")
	}
	// Through the chain, a component error is unavailable, never a permit.
	fixed, err := authzfixed.New(foreign)
	if err != nil {
		t.Fatal(err)
	}
	err = chainRetry(t, func() error {
		_, err := (authz.Chain{Namespace: foreign, Rules: []authz.RuleSet{fixed, permits}}).Check(context.Background(), &recordingSlice{namespace: foreign, active: map[string]bool{"v1-project": true}}, []authz.CheckRequest{request})
		return err
	})
	var unavailable *authz.Error
	if !errors.As(err, &unavailable) || unavailable.Code != "authz_unavailable" || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("foreign namespace chain error = %v", err)
	}
}

func TestCompileGrantsNoListAndTuplesAreOwned(t *testing.T) {
	ns := testNamespace()
	permits, err := New(ns, chainTuples())
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []authz.Action{authz.Read, authz.Modify, authz.Create, authz.Transition, authz.Attest} {
		template, err := permits.Compile(authz.ListRequest{Caller: chainCaller(chainAuthor()), Action: action, ResourceKind: authz.Bead, Method: "bead.ready"})
		if err != nil {
			t.Fatal(err)
		}
		if template.Permit.Op != authz.False || template.Forbid.Op != authz.False || len(template.Restrictions) != 0 || template.Namespace != ns {
			t.Fatalf("%s compiled to %+v", action, template)
		}
	}
	tuples := permits.Tuples()
	if len(tuples) != len(chainTuples()) {
		t.Fatalf("tuples = %d", len(tuples))
	}
	for i := range tuples {
		if tuples[i].Principal.Sponsor != nil {
			tuples[i].Principal.Sponsor.ID = "user:mallory"
		}
		tuples[i].Type = "issue"
	}
	for _, tuple := range permits.Tuples() {
		if tuple.Type == "issue" || tuple.Principal.Sponsor != nil && tuple.Principal.Sponsor.ID == "user:mallory" {
			t.Fatal("Tuples returned shared installation state")
		}
	}
	if permits.Namespace() != ns {
		t.Fatal("namespace binding changed")
	}
}

package v1attestcompose

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The V1 principals and project of the v1ordinary Profile I host.
const (
	unitProject         = "v1-project"
	unitOtherProject    = "v1-other-project"
	unitDormantProject  = "v1-dormant-project"
	unitUnknownProject  = "v1-unregistered-project"
	unitGateBead        = "review-gate-1"
	unitLooseBead       = "loose-node-1"
	unitProjectlessBead = "bare-node-1"
)

func unitRef(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

func unitOwner() model.PrincipalRef { return model.PrincipalRef{Kind: "user", ID: "user:v1-owner"} }
func unitApprover() model.PrincipalRef {
	return model.PrincipalRef{Kind: "user", ID: "user:v1-approver"}
}
func unitCI() model.PrincipalRef { return model.PrincipalRef{Kind: "service", ID: "service:v1-ci"} }
func unitAuthor() model.PrincipalRef {
	owner := unitOwner()
	return model.PrincipalRef{Kind: "agent", ID: "agent:v1-author", Sponsor: &owner}
}

// unitPermits are the production V1 permit tuples for these principals.
func unitPermits() []authzpermits.Tuple {
	return authzrpc.V1OrdinaryPermits(authzrpc.V1OrdinaryPrincipals{
		Project:  unitRef(unitProject),
		Author:   authzpermits.Principal{Kind: "agent", ID: "agent:v1-author", Sponsor: &authzpermits.Principal{Kind: "user", ID: "user:v1-owner"}},
		Approver: authzpermits.Principal{Kind: "user", ID: "user:v1-approver"},
		CI:       authzpermits.Principal{Kind: "service", ID: "service:v1-ci"},
	})
}

// seedUnitNodes writes, as a labelled fixture, the review gate node in the
// V1 project, a node in a project the registry does not know, and a node
// without a project.
func seedUnitNodes(t *testing.T, store driver.Store, lease driver.ActiveLease) {
	t.Helper()
	body := func(id, project string) []byte {
		member := ""
		if project != "" {
			member = `"project":"` + project + `",`
		}
		return []byte(`{"id":"` + id + `","type":"review",` + member + `"createdAt":"2026-12-01T00:00:00Z","fields":{"title":"deploy review","status":"pending"}}`)
	}
	if _, err := conformance.Seed(context.Background(), store, lease,
		driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "v1attestcompose-unit-fixture"}},
		[]conformance.FixtureChange{
			{Ref: unitRef(unitGateBead), Kind: "bead", Op: model.OpCreate, Body: body(unitGateBead, unitProject)},
			{Ref: unitRef(unitLooseBead), Kind: "bead", Op: model.OpCreate, Body: body(unitLooseBead, unitUnknownProject)},
			{Ref: unitRef(unitProjectlessBead), Kind: "bead", Op: model.OpCreate, Body: body(unitProjectlessBead, "")},
		}); err != nil {
		t.Fatal("seed the unit nodes:", err)
	}
}

// unitAuthorityFacts are the fixed authority facts of the store: the V1
// project, another active project, an inactive one, two teams and the
// approver's grants.
func unitAuthorityFacts(t *testing.T, store driver.Store) authzfixed.Facts {
	t.Helper()
	meta, err := store.Meta(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: unitRef("authority")}
	approver := authz.SubjectRef{Kind: "user", ID: unitApprover().ID}
	facts := authzfixed.Facts{
		Namespace: ns,
		Teams: []authzfixed.Team{
			{Ref: unitRef("team-active"), InstallationID: "fixed", Active: true},
			{Ref: unitRef("team-retired"), InstallationID: "fixed", Active: false},
		},
		Projects: []authzfixed.Project{
			{Ref: unitRef(unitProject), Name: unitProject, InstallationID: "fixed", Active: true},
			{Ref: unitRef(unitOtherProject), Name: unitOtherProject, InstallationID: "fixed", Active: true},
			{Ref: unitRef(unitDormantProject), Name: unitDormantProject, InstallationID: "fixed", Active: false},
		},
		Grants: []authz.Grant{
			{Subject: approver, Scope: authz.Scope{Kind: authz.TeamScope, Ref: unitRef("team-active")}, Role: "member"},
			{Subject: approver, Scope: authz.Scope{Kind: authz.TeamScope, Ref: unitRef("team-retired")}, Role: "member"},
			{Subject: approver, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: unitRef(unitProject)}, Role: "involved"},
		},
	}
	if err := facts.Validate(); err != nil {
		t.Fatal("unit authority facts:", err)
	}
	return facts
}

// unitHost composes the production authzrpc host on store. With the V1
// extension it is Profile I (the V1 permit tuples installed with
// InstallRuleSet, no lifecycle policy); without it, CP7 alone.
func unitHost(t *testing.T, store driver.Store, lease driver.ActiveLease, facts authzfixed.Facts, extensions ...authzrpc.HostExtension) (*authzrpc.Composition, *authzrpc.MutableFacts) {
	t.Helper()
	source, err := authzrpc.NewMutableFacts(facts)
	if err != nil {
		t.Fatal(err)
	}
	host, err := authzrpc.New(context.Background(), authzrpc.Config{
		Store: store, Lease: lease, Facts: source, Namespace: facts.Namespace, DefaultProject: unitProject,
		Provider:   authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }}),
		Extensions: extensions,
	})
	if err != nil {
		t.Fatal("compose the host:", err)
	}
	return host, source
}

// planningSnapshot opens the snapshot the attest writer plans on: the head
// of the current incarnation.
func planningSnapshot(t *testing.T, store driver.Store) driver.Reader {
	t.Helper()
	meta, err := store.Meta(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Read(context.Background(), driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

// decide asks the authority on a fresh planning snapshot. The authorization
// chain bounds each component to 50 ms; on this shared host a component can
// overrun it, so, as the authzrpc package tests do (owner rule: package
// unit tests only), an expired budget is retried and every retry is logged
// with its attempt number, code and elapsed time. No other error is retried.
func decide(t *testing.T, a *Authority, store driver.Store, by model.PrincipalRef, target gateattest.AttestTarget) (gateattest.AuthorityDecision, error) {
	t.Helper()
	var decision gateattest.AuthorityDecision
	var err error
	for attempt := 1; attempt <= 5; attempt++ {
		started := time.Now()
		snapshot := planningSnapshot(t, store)
		decision, err = a.Decide(context.Background(), snapshot, by, target)
		_ = snapshot.Close()
		if !budgetExpired(err) {
			return decision, err
		}
		t.Logf("budget retry attempt %d: code=authz_unavailable cause=%v elapsed=%s", attempt, context.DeadlineExceeded, time.Since(started))
	}
	return decision, err
}

func budgetExpired(err error) bool {
	var failure *model.Error
	return errors.As(err, &failure) && failure.Data.Code == "authz_unavailable" && failure.Data.Retryable &&
		strings.Contains(failure.Message, context.DeadlineExceeded.Error())
}

func unavailableCode(err error) bool {
	var failure *model.Error
	return errors.As(err, &failure) && failure.Data.Code == "authz_unavailable" && failure.Data.Retryable
}

func attestTarget(statement, issuer, project string) gateattest.AttestTarget {
	return gateattest.AttestTarget{
		Gate: unitRef(unitGateBead), Subject: unitRef("release-1"), GateType: "review", Project: project,
		Policy: "deploy_review", Statement: statement, Issuer: issuer,
	}
}

// checkFence requires a valid decision whose fence is a sorted,
// duplicate-free lock key set holding the namespace's ACL and context read
// facts and the plugins and ontology sentinels, with the checker's chain
// marker.
func checkFence(t *testing.T, ns authz.Namespace, d gateattest.AuthorityDecision) {
	t.Helper()
	if err := d.Validate(); err != nil {
		t.Fatalf("invalid decision: %v", err)
	}
	if err := driver.ValidateLockKeys(d.Fence); err != nil {
		t.Fatalf("fence is not a sorted, duplicate-free key set: %v", err)
	}
	encoded := map[string]bool{}
	for _, key := range d.Fence {
		value, err := driver.EncodeLockKey(key)
		if err != nil {
			t.Fatal(err)
		}
		encoded[value] = true
	}
	for _, want := range []driver.LockKey{
		{Kind: driver.LockReadFact, Fact: driver.ReadFact(authz.ACLDependency(ns).Key)},
		{Kind: driver.LockReadFact, Fact: driver.ReadFact(authz.ContextDependency(ns).Key)},
		driver.PluginsSentinelLock,
		driver.OntologySentinelLock,
	} {
		value, err := driver.EncodeLockKey(want)
		if err != nil {
			t.Fatal(err)
		}
		if !encoded[value] {
			t.Fatalf("fence %v lacks %s", d.Fence, value)
		}
	}
	if !slices.Equal(d.Chain, []string{"authz/fixed"}) {
		t.Fatalf("chain %v, want [authz/fixed]", d.Chain)
	}
}

// bindingProbe is a host extension that builds the authority adapter while
// the host binds, before the V1 extension installs its permit tuples.
type bindingProbe struct {
	facts     authzrpc.FactsSource
	authority *Authority
	err       error
}

func (p *bindingProbe) BindHost(_ context.Context, b *authzrpc.HostBinding) error {
	p.authority, p.err = newAuthority(b.Checker, p.facts, nil, b.Namespace, b.Lease, true)
	return p.err
}

func TestAuthorityOnBothEngines(t *testing.T) {
	onBothEngines(t, func(t *testing.T, open storeOpener) {
		store := open(t)
		lease := unitLease(t, store)
		seedUnitNodes(t, store, lease)
		facts := unitAuthorityFacts(t, store)
		ns := facts.Namespace
		v1, v1Facts := unitHost(t, store, lease, facts, &authzrpc.V1OrdinaryExtension{Permits: unitPermits()})
		cp7, cp7Facts := unitHost(t, store, lease, facts)
		v1Authority, err := NewAuthority(t.Context(), AuthorityConfig{Checker: v1.Checker, Facts: v1Facts, Namespace: v1.Namespace, Store: store, Lease: lease})
		if err != nil {
			t.Fatal("construct the Profile I authority:", err)
		}
		cp7Authority, err := NewAuthority(t.Context(), AuthorityConfig{Checker: cp7.Checker, Facts: cp7Facts, Namespace: cp7.Namespace, Store: store, Lease: lease})
		if err != nil {
			t.Fatal("construct the CP7-alone authority:", err)
		}
		// Structure: the typed chain is CP7 plus the installed permits on
		// Profile I and CP7 alone without the extension; the base chain copy
		// never carries the permits.
		if got := len(v1.Checker.Chain().Rules); got != 2 {
			t.Fatalf("Profile I typed chain has %d rule sets, want CP7 and the permits", got)
		}
		if got := len(cp7.Checker.Chain().Rules); got != 1 {
			t.Fatalf("CP7-alone typed chain has %d rule sets, want CP7 only", got)
		}
		if got := len(v1.Chain.Rules); got != 1 {
			t.Fatalf("Profile I base chain copy has %d rule sets, want CP7 only", got)
		}

		otherUser := model.PrincipalRef{Kind: "user", ID: "user:v1-other"}
		otherService := model.PrincipalRef{Kind: "service", ID: "service:v1-other-ci"}
		for _, row := range []struct {
			statement, issuer, wrongIssuer string
			by, stranger, holder           model.PrincipalRef // holder holds another statement's tuple
			visible                        bool
		}{
			{statement: "approve", issuer: "people_idp", wrongIssuer: "build_issuer", by: unitApprover(), stranger: otherUser, holder: unitCI(), visible: true},
			{statement: "ci_pass", issuer: "build_issuer", wrongIssuer: "people_idp", by: unitCI(), stranger: otherService, holder: unitApprover(), visible: false},
			{statement: "ci_fail", issuer: "build_issuer", wrongIssuer: "people_idp", by: unitCI(), stranger: otherService, holder: unitApprover(), visible: false},
		} {
			t.Run(row.statement, func(t *testing.T) {
				expect := func(t *testing.T, name string, a *Authority, by model.PrincipalRef, target gateattest.AttestTarget, permit, visible bool) {
					t.Helper()
					d, err := decide(t, a, store, by, target)
					if err != nil {
						t.Fatalf("%s: %v", name, err)
					}
					if d.Permit != permit || d.Visible != visible {
						t.Fatalf("%s: permit=%t visible=%t, want permit=%t visible=%t", name, d.Permit, d.Visible, permit, visible)
					}
					checkFence(t, ns, d)
				}
				right := attestTarget(row.statement, row.issuer, unitProject)
				expect(t, "the right issuer on Profile I", v1Authority, row.by, right, true, row.visible)
				expect(t, "the wrong issuer on Profile I", v1Authority, row.by, attestTarget(row.statement, row.wrongIssuer, unitProject), false, row.visible)
				expect(t, "the right issuer on CP7 alone", cp7Authority, row.by, right, false, row.visible)
				expect(t, "the wrong issuer on CP7 alone", cp7Authority, row.by, attestTarget(row.statement, row.wrongIssuer, unitProject), false, row.visible)
				expect(t, "a principal outside the tuple", v1Authority, row.stranger, right, false, row.stranger.Kind == "user")
				expect(t, "the holder of another statement's tuple", v1Authority, row.holder, right, false, row.holder.Kind == "user")
				expect(t, "the author", v1Authority, unitAuthor(), right, false, false)
				expect(t, "another active project", v1Authority, row.by, attestTarget(row.statement, row.issuer, unitOtherProject), false, row.visible)
				expect(t, "an inactive project", v1Authority, row.by, attestTarget(row.statement, row.issuer, unitDormantProject), false, row.visible)
				expect(t, "an unregistered project", v1Authority, row.by, attestTarget(row.statement, row.issuer, unitUnknownProject), false, row.visible)
				expect(t, "no project", v1Authority, row.by, attestTarget(row.statement, row.issuer, ""), false, row.visible)
				wrongType := right
				wrongType.GateType = "brief"
				expect(t, "another gate type", v1Authority, row.by, wrongType, false, row.visible)
				caveated := row.by
				caveated.Caveats = map[string]any{"refs": []model.Ref{unitRef(unitGateBead)}}
				expect(t, "the right principal with caveats", v1Authority, caveated, right, false, row.visible)
			})
		}

		t.Run("unknown_statement_and_empty_issuer", func(t *testing.T) {
			for _, target := range []gateattest.AttestTarget{
				attestTarget("ci_skip", "build_issuer", unitProject),
				attestTarget("approve", "", unitProject),
				attestTarget("", "people_idp", unitProject),
			} {
				d, err := decide(t, v1Authority, store, unitApprover(), target)
				if err != nil || d.Permit {
					t.Fatalf("statement %q issuer %q: permit=%t err=%v, want refused", target.Statement, target.Issuer, d.Permit, err)
				}
				checkFence(t, ns, d)
			}
		})

		t.Run("chain_read_at_decision_time", func(t *testing.T) {
			// The probe builds its adapter while the host binds, before the
			// V1 extension installs the permits; Checker.Chain() is read at
			// every decision, so the permits still decide.
			probeFacts, err := authzrpc.NewMutableFacts(facts)
			if err != nil {
				t.Fatal(err)
			}
			probe := &bindingProbe{facts: probeFacts}
			if _, err := authzrpc.New(context.Background(), authzrpc.Config{
				Store: store, Lease: lease, Facts: probeFacts, Namespace: ns, DefaultProject: unitProject,
				Provider:   authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }}),
				Extensions: []authzrpc.HostExtension{probe, &authzrpc.V1OrdinaryExtension{Permits: unitPermits()}},
			}); err != nil || probe.err != nil {
				t.Fatalf("compose the probe host: %v %v", err, probe.err)
			}
			d, err := decide(t, probe.authority, store, unitApprover(), attestTarget("approve", "people_idp", unitProject))
			if err != nil || !d.Permit || !d.Visible {
				t.Fatalf("an adapter built before InstallRuleSet: permit=%t visible=%t err=%v, want permitted", d.Permit, d.Visible, err)
			}
		})

		t.Run("source_failures", func(t *testing.T) {
			target := attestTarget("approve", "people_idp", unitProject)
			failing := func(context.Context, model.PrincipalRef) (authz.Caller, error) {
				return authz.Caller{}, errors.New("no admission binding")
			}
			a, err := newAuthority(v1.Checker, v1Facts, failing, ns, lease, true)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decide(t, a, store, unitApprover(), target); !unavailableCode(err) {
				t.Fatalf("a failing caller source = %v, want authz_unavailable", err)
			}
			swap := func(ctx context.Context, _ model.PrincipalRef) (authz.Caller, error) {
				return authzrpc.DefaultCallerSource(model.Natural64(1))(ctx, otherUser)
			}
			if a, err = newAuthority(v1.Checker, v1Facts, swap, ns, lease, true); err != nil {
				t.Fatal(err)
			}
			if _, err := decide(t, a, store, unitApprover(), target); err == nil || unavailableCode(err) || !strings.Contains(err.Error(), "changed the authenticated principal") {
				t.Fatalf("a caller source that changes the principal = %v, want an internal error", err)
			}
			if a, err = newAuthority(v1.Checker, failingFacts{}, nil, ns, lease, true); err != nil {
				t.Fatal(err)
			}
			if _, err := decide(t, a, store, unitApprover(), target); !unavailableCode(err) {
				t.Fatalf("a failing facts source = %v, want authz_unavailable", err)
			}
			// Valid facts of another installation, built from copies.
			foreign := facts
			foreign.Namespace.InstallationID = "foreign"
			foreign.Teams = append([]authzfixed.Team(nil), facts.Teams...)
			for i := range foreign.Teams {
				foreign.Teams[i].InstallationID = "foreign"
			}
			foreign.Projects = append([]authzfixed.Project(nil), facts.Projects...)
			for i := range foreign.Projects {
				foreign.Projects[i].InstallationID = "foreign"
			}
			if a, err = newAuthority(v1.Checker, authzrpc.StaticFacts{Facts: foreign}, nil, ns, lease, true); err != nil {
				t.Fatal(err)
			}
			if _, err := decide(t, a, store, unitApprover(), target); !unavailableCode(err) {
				t.Fatalf("facts of another namespace = %v, want authz_unavailable", err)
			}
		})

		t.Run("construction", func(t *testing.T) {
			ctx := t.Context()
			if _, err := NewAuthority(ctx, AuthorityConfig{Facts: v1Facts, Namespace: ns, Store: store, Lease: lease}); err == nil {
				t.Error("an authority without a checker was constructed")
			}
			if _, err := NewAuthority(ctx, AuthorityConfig{Checker: v1.Checker, Namespace: ns, Store: store, Lease: lease}); err == nil {
				t.Error("an authority without a facts source was constructed")
			}
			if _, err := NewAuthority(ctx, AuthorityConfig{Checker: v1.Checker, Facts: v1Facts, Namespace: ns, Store: store}); err == nil {
				t.Error("an authority without a lease was constructed")
			}
			if _, err := NewAuthority(ctx, AuthorityConfig{Checker: v1.Checker, Facts: v1Facts, Namespace: ns, Lease: lease}); err == nil {
				t.Error("an authority without a store was constructed")
			}
			var typed *authzrpc.MutableFacts
			if _, err := NewAuthority(ctx, AuthorityConfig{Checker: v1.Checker, Facts: typed, Namespace: ns, Store: store, Lease: lease}); err == nil {
				t.Error("an authority with a typed nil facts source was constructed")
			}
			if _, err := NewAuthority(ctx, AuthorityConfig{Checker: v1.Checker, Facts: v1Facts, Store: store, Lease: lease}); err == nil {
				t.Error("an authority without a namespace was constructed")
			}
			other := ns
			other.InstallationID = "another-installation"
			if _, err := NewAuthority(ctx, AuthorityConfig{Checker: v1.Checker, Facts: v1Facts, Namespace: other, Store: store, Lease: lease}); err == nil {
				t.Error("an authority in another namespace than the checker's was constructed")
			}
			if _, err := newAuthority(v1.Checker, v1Facts, nil, ns, lease, false); !errors.Is(err, ErrMarkedAuthority) {
				t.Errorf("a marked authority = %v, want ErrMarkedAuthority", err)
			}
		})

		t.Run("marked_store", func(t *testing.T) {
			// The refusal branch is covered above through newAuthority. An
			// end-to-end marked store needs the offline scope migration
			// fixture internal/integration/scoperehearsal.MigrateFixture,
			// whose Bazel visibility admits only converterroundtrip,
			// scopequeryperf and the scope-rehearsal command; a marker
			// must not be faked.
			t.Skip("NOT_RUN: no marked-store fixture is visible to this package (scoperehearsal.MigrateFixture is visibility-restricted); refusal unit-tested through newAuthority(unmarked=false)")
		})

		t.Run("lost_lease", func(t *testing.T) {
			// Last: releasing the lease ends this engine's host. The
			// planning snapshot is opened while the lease is held.
			snapshot := planningSnapshot(t, store)
			defer snapshot.Close()
			if err := lease.Release(context.Background()); err != nil {
				t.Fatal(err)
			}
			if _, err := v1Authority.Decide(context.Background(), snapshot, unitApprover(), attestTarget("approve", "people_idp", unitProject)); !unavailableCode(err) {
				t.Fatalf("a lost lease = %v, want authz_unavailable", err)
			}
		})
	})
}

// failingFacts is a facts source that cannot load.
type failingFacts struct{}

func (failingFacts) Load(context.Context, authzrpc.Snapshot) (authzfixed.Facts, error) {
	return authzfixed.Facts{}, errors.New("authority facts are unavailable")
}

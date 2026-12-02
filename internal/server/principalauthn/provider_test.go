package principalauthn

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
)

// An active human (people_idp) and an active CI verifier (build_issuer) each
// admit as the actor of their own protected binding, with the
// issuer-verified credential on the admitted Identity.
func TestActiveHumanAndServiceAdmitAsBindingActors(t *testing.T) {
	f := newFixture(t)
	human, humanIssued := f.enroll(f.people, "alice", principal.KindUser, nodeID(1), "human")
	ci, ciIssued := f.enroll(f.build, "ci-runner", principal.KindService, nodeID(2), "ci_verifier")
	p := f.provider(f.people, f.build)
	for _, test := range []struct {
		name    string
		issued  Issued
		node    model.Ref
		kind    principal.Kind
		issuer  string
		subject string
	}{
		{"human", humanIssued, human, principal.KindUser, peopleIssuer, "alice"},
		{"service", ciIssued, ci, principal.KindService, buildIssuer, "ci-runner"},
	} {
		t.Run(test.name, func(t *testing.T) {
			identity, err := f.admit(p, test.issued.Token)
			if err != nil {
				t.Fatal(err)
			}
			want := model.PrincipalRef{Kind: string(test.kind), ID: string(test.kind) + ":" + test.node.ID}
			if got := identity.Principal(); got.Kind != want.Kind || got.ID != want.ID || got.Sponsor != nil || len(got.Caveats) != 0 {
				t.Fatalf("admitted principal = %+v, want %+v", got, want)
			}
			credential, ok := identity.Credential()
			wantCredential := authn.Credential{
				Issuer: test.issuer, Subject: test.subject, Kind: string(test.kind), ID: test.issued.Credential.ID,
				Audience: audience, ExpiresAt: test.issued.Credential.ExpiresAt,
			}
			if !ok || credential.Issuer != wantCredential.Issuer || credential.Subject != wantCredential.Subject ||
				credential.Kind != wantCredential.Kind || credential.ID != wantCredential.ID || credential.Audience != wantCredential.Audience ||
				credential.Session != "" || !credential.ExpiresAt.Equal(wantCredential.ExpiresAt) {
				t.Fatalf("admitted credential = %+v, %v; want %+v", credential, ok, wantCredential)
			}
			// Handlers reach the credential only for the exact admitted actor.
			ctx := authn.WithIdentity(context.Background(), identity)
			if got, ok := authn.CredentialFor(ctx, want); !ok || got != credential {
				t.Fatal("CredentialFor lost the admitted credential")
			}
			if !errors.Is(identity.RequireInteractiveUser(), authn.ErrHumanPresenceRequired) {
				t.Fatal("an issuer-verified bearer supplied interactive human proof")
			}
		})
	}
	// The two admissions are independent: neither actor is the other's.
	humanIdentity, err := f.admit(p, humanIssued.Token)
	if err != nil {
		t.Fatal(err)
	}
	ciIdentity, err := f.admit(p, ciIssued.Token)
	if err != nil {
		t.Fatal(err)
	}
	if humanIdentity.Principal().ID == ciIdentity.Principal().ID {
		t.Fatal("the service resolved to the human actor")
	}
	if _, ok := authn.CredentialFor(authn.WithIdentity(context.Background(), ciIdentity), humanIdentity.Principal()); ok {
		t.Fatal("the service context yielded the human's credential")
	}
}

// The executing actor is derived from the protected binding and the recorded
// credential, never from the ring's issuer-scoped subject. Admission reads no
// request params at all; the only input is the bearer.
func TestActorComesFromBindingNotRingSubject(t *testing.T) {
	f := newFixture(t)
	node, issued := f.enroll(f.people, "alice", principal.KindUser, nodeID(1), "human")
	key, err := f.people.Ring().AuthenticateKey(f.ctx, issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	if key.Principal.Kind != "user" || key.Principal.ID != "user:alice" {
		t.Fatalf("ring subject = %+v, want the issuer-scoped external subject", key.Principal)
	}
	identity, err := f.admit(f.provider(f.people), issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	if got := identity.Principal(); got.ID != "user:"+node.ID || got.ID == key.Principal.ID {
		t.Fatalf("admitted actor %q is not the binding actor user:%s", got.ID, node.ID)
	}
	if issued.Credential.Actor.ID != "user:"+node.ID {
		t.Fatal("the recorded credential actor is not the binding actor")
	}
	// Rebinding the subject to another node does not move the credential: the
	// old credential stays bound to its recorded principal and refuses, and
	// the new node is never admitted through it.
	other := f.node(nodeID(2), "human")
	if _, err := f.registry.RetireTarget(f.ctx, peopleIssuer, "alice", principal.KindUser, node); err != nil {
		t.Fatal(err)
	}
	f.bind(f.people, "alice", principal.KindUser, other)
	identity, err = f.admit(f.provider(f.people), issued.Token)
	requireZeroAuthority(t, identity, err, authn.ErrUnauthenticated)
	if got := f.reason(verified(issued)); got != principal.ReasonMismatched {
		t.Fatalf("rebound credential reason = %q, want mismatched", got)
	}
}

// Unknown, ambiguous, retired, inactive, mismatched and revoked credentials
// and a cross-issuer replay all admit nothing: unauthenticated and the exact
// zero Identity. Each case first proves its token was otherwise admissible.
func TestZeroAuthorityOutcomes(t *testing.T) {
	type outcome struct {
		token  string
		issuer []*Issuer
		reason principal.Reason
		check  *principal.Verified
	}
	for _, test := range []struct {
		name string
		run  func(f *fixture) outcome
	}{
		{"unknown credential", func(f *fixture) outcome {
			// A genuine ring key for a bound subject whose credential was
			// never recorded in the protected registry.
			node := f.node(nodeID(1), "human")
			f.bind(f.people, "mallory", principal.KindUser, node)
			key, err := f.people.Ring().Issue(model.PrincipalRef{Kind: "user", ID: "user:mallory"}, f.clock.Now().Add(time.Hour))
			if err != nil {
				f.t.Fatal(err)
			}
			if _, err := f.people.Ring().AuthenticateKey(f.ctx, key.Token); err != nil {
				f.t.Fatal("the unrecorded ring key is not genuine")
			}
			v := principal.Verified{Issuer: peopleIssuer, CredentialID: key.ID, Subject: "mallory", Kind: principal.KindUser, ExpiresAt: key.ExpiresAt}
			return outcome{token: key.Token, issuer: []*Issuer{f.people, f.build}, reason: principal.ReasonUnknown, check: &v}
		}},
		{"ambiguous binding", func(f *fixture) outcome {
			_, issued := f.enroll(f.people, "carol", principal.KindUser, nodeID(1), "human")
			f.requireAdmitted(issued)
			f.bind(f.people, "carol", principal.KindUser, f.node(nodeID(2), "human"))
			v := verified(issued)
			return outcome{token: issued.Token, issuer: []*Issuer{f.people}, reason: principal.ReasonAmbiguous, check: &v}
		}},
		{"retired target", func(f *fixture) outcome {
			node, issued := f.enroll(f.people, "dave", principal.KindUser, nodeID(1), "human")
			f.requireAdmitted(issued)
			if _, err := f.registry.RetireTarget(f.ctx, peopleIssuer, "dave", principal.KindUser, node); err != nil {
				f.t.Fatal(err)
			}
			v := verified(issued)
			return outcome{token: issued.Token, issuer: []*Issuer{f.people}, reason: principal.ReasonRetired, check: &v}
		}},
		{"inactive node", func(f *fixture) outcome {
			node, issued := f.enroll(f.people, "erin", principal.KindUser, nodeID(1), "human")
			f.requireAdmitted(issued)
			if _, err := f.registry.SetNodeStatus(f.ctx, node, principal.StatusInactive); err != nil {
				f.t.Fatal(err)
			}
			v := verified(issued)
			return outcome{token: issued.Token, issuer: []*Issuer{f.people}, reason: principal.ReasonInactive, check: &v}
		}},
		{"node type mismatches issuer kind map", func(f *fixture) outcome {
			// Node types are immutable, so re-pin the issuer's declared type for
			// user credentials: the human node no longer matches it.
			_, issued := f.enroll(f.people, "frank", principal.KindUser, nodeID(1), "human")
			f.requireAdmitted(issued)
			entry := f.people.Entry()
			entry.Kinds = map[principal.Kind]string{principal.KindUser: "contractor"}
			if _, err := f.registry.PutIssuer(f.ctx, entry); err != nil {
				f.t.Fatal(err)
			}
			v := verified(issued)
			return outcome{token: issued.Token, issuer: []*Issuer{f.people}, reason: principal.ReasonMismatched, check: &v}
		}},
		{"revoked credential", func(f *fixture) outcome {
			_, issued := f.enroll(f.people, "gina", principal.KindUser, nodeID(1), "human")
			f.requireAdmitted(issued)
			if _, err := f.registry.RevokeCredential(f.ctx, peopleIssuer, issued.Credential.ID); err != nil {
				f.t.Fatal(err)
			}
			v := verified(issued)
			return outcome{token: issued.Token, issuer: []*Issuer{f.people}, reason: principal.ReasonRetired, check: &v}
		}},
		{"human token replayed against build issuer only", func(f *fixture) outcome {
			_, issued := f.enroll(f.people, "alice", principal.KindUser, nodeID(1), "human")
			f.requireAdmitted(issued)
			return outcome{token: issued.Token, issuer: []*Issuer{f.build}}
		}},
		{"service token replayed against people issuer only", func(f *fixture) outcome {
			_, issued := f.enroll(f.build, "ci-runner", principal.KindService, nodeID(2), "ci_verifier")
			f.requireAdmitted(issued)
			return outcome{token: issued.Token, issuer: []*Issuer{f.people}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFixture(t)
			out := test.run(f)
			p := f.provider(out.issuer...)
			identity, err := f.admit(p, out.token)
			requireZeroAuthority(t, identity, err, authn.ErrUnauthenticated)
			actor, credential, err := p.AuthenticateCredential(f.ctx, out.token)
			if !errors.Is(err, authn.ErrUnauthenticated) || actor.ID != "" || credential != (authn.Credential{}) {
				t.Fatal("the provider returned authority alongside a refusal")
			}
			if out.check != nil {
				if got := f.reason(*out.check); got != out.reason {
					t.Fatalf("registry reason = %q, want %q", got, out.reason)
				}
			}
		})
	}
}

// requireAdmitted proves a token admits before the case changes protected
// state, so the later refusal is caused by that change.
func (f *fixture) requireAdmitted(issued Issued) {
	f.t.Helper()
	identity, err := f.admit(f.provider(f.people, f.build), issued.Token)
	if err != nil || identity.Principal().ID != issued.Credential.Actor.ID {
		f.t.Fatalf("token was not admissible before the change: %v", err)
	}
}

func TestExpiryIsTokenExpired(t *testing.T) {
	t.Run("ring key expired", func(t *testing.T) {
		f := newFixture(t)
		node := f.node(nodeID(1), "human")
		f.bind(f.people, "alice", principal.KindUser, node)
		issued, err := f.people.Issue(f.ctx, f.registry, IssueRequest{Subject: "alice", Kind: principal.KindUser, Principal: node, ExpiresAt: f.clock.Now().Add(time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		p := f.provider(f.people, f.build)
		f.clock.Advance(time.Minute - time.Nanosecond)
		if _, err := f.admit(p, issued.Token); err != nil {
			t.Fatalf("credential expired early: %v", err)
		}
		f.clock.Advance(time.Nanosecond)
		identity, err := f.admit(p, issued.Token)
		requireZeroAuthority(t, identity, err, authn.ErrTokenExpired)
		if got := f.reason(verified(issued)); got != principal.ReasonExpired {
			t.Fatalf("registry reason = %q, want expired", got)
		}
	})
	t.Run("registry credential expired", func(t *testing.T) {
		// The ring still accepts the key, but the protected registry is
		// consulted at a host time past the recorded credential expiry.
		f := newFixture(t)
		_, issued := f.enroll(f.people, "alice", principal.KindUser, nodeID(1), "human")
		p, err := NewProvider(ProviderConfig{Issuers: []*Issuer{f.people}, Resolver: f.registry, Now: func() time.Time { return f.clock.Now().Add(2 * time.Hour) }})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.people.Ring().AuthenticateKey(f.ctx, issued.Token); err != nil {
			t.Fatal(err)
		}
		identity, err := f.admit(p, issued.Token)
		requireZeroAuthority(t, identity, err, authn.ErrTokenExpired)
	})
}

// fakeResolver returns a fixed resolution, for failures a real registry
// cannot produce on demand.
type fakeResolver struct {
	caller principal.Caller
	err    error
	calls  int
}

func (r *fakeResolver) Resolve(context.Context, principal.Verified, time.Time) (principal.Caller, error) {
	r.calls++
	return r.caller, r.err
}

func TestProviderRefusesFailedOrInconsistentResolutions(t *testing.T) {
	f := newFixture(t)
	_, issued := f.enroll(f.people, "alice", principal.KindUser, nodeID(1), "human")
	good, err := f.registry.Resolve(f.ctx, verified(issued), f.clock.Now())
	if err != nil || !good.Active {
		t.Fatalf("registry did not resolve the issued credential: %v", err)
	}
	change := func(edit func(*principal.Caller)) principal.Caller {
		caller := good
		edit(&caller)
		return caller
	}
	for _, test := range []struct {
		name     string
		resolver *fakeResolver
		want     authn.Failure
	}{
		{"registry failure", &fakeResolver{err: errors.New("storage detail")}, authn.ErrUnavailable},
		{"inactive", &fakeResolver{caller: change(func(c *principal.Caller) { c.Active, c.Reason = false, principal.ReasonInactive })}, authn.ErrUnauthenticated},
		{"ambiguous", &fakeResolver{caller: change(func(c *principal.Caller) { c.Active, c.Reason = false, principal.ReasonAmbiguous })}, authn.ErrUnauthenticated},
		{"expired", &fakeResolver{caller: change(func(c *principal.Caller) { c.Active, c.Reason = false, principal.ReasonExpired })}, authn.ErrTokenExpired},
		{"other credential", &fakeResolver{caller: change(func(c *principal.Caller) { c.CredentialID = "other" })}, authn.ErrUnauthenticated},
		{"other issuer", &fakeResolver{caller: change(func(c *principal.Caller) { c.Issuer = buildIssuer })}, authn.ErrUnauthenticated},
		{"other subject", &fakeResolver{caller: change(func(c *principal.Caller) { c.Subject = "bob" })}, authn.ErrUnauthenticated},
		{"other kind", &fakeResolver{caller: change(func(c *principal.Caller) { c.Kind = principal.KindService })}, authn.ErrUnauthenticated},
		{"actor of another kind", &fakeResolver{caller: change(func(c *principal.Caller) { c.Actor = model.PrincipalRef{Kind: "service", ID: "service:" + nodeID(1)} })}, authn.ErrUnauthenticated},
		{"unexpected sponsor", &fakeResolver{caller: change(func(c *principal.Caller) {
			c.Sponsor = &model.PrincipalRef{Kind: "user", ID: "user:other"}
			c.SponsorPresent = true
		})}, authn.ErrUnauthenticated},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, err := NewProvider(ProviderConfig{Issuers: []*Issuer{f.people}, Resolver: test.resolver, Now: f.clock.Now})
			if err != nil {
				t.Fatal(err)
			}
			identity, err := f.admit(p, issued.Token)
			requireZeroAuthority(t, identity, err, test.want)
			if test.resolver.calls != 1 {
				t.Fatalf("resolver calls = %d, want 1", test.resolver.calls)
			}
		})
	}
	t.Run("canceled", func(t *testing.T) {
		resolver := &fakeResolver{caller: good}
		p, err := NewProvider(ProviderConfig{Issuers: []*Issuer{f.people}, Resolver: resolver, Now: f.clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		actor, credential, err := p.AuthenticateCredential(ctx, issued.Token)
		if !errors.Is(err, authn.ErrUnavailable) || actor.ID != "" || credential != (authn.Credential{}) || resolver.calls != 0 {
			t.Fatal("a canceled check was admitted or reached the registry")
		}
	})
	t.Run("malformed and foreign bearers", func(t *testing.T) {
		resolver := &fakeResolver{caller: good}
		p, err := NewProvider(ProviderConfig{Issuers: []*Issuer{f.people}, Resolver: resolver, Now: f.clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		foreign, err := authnapikey.New(authnapikey.Config{}).Issue(model.PrincipalRef{Kind: "user", ID: "user:alice"}, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		for _, token := range []string{"unsupported", tamper(issued.Token), foreign.Token} {
			identity, err := f.admit(p, token)
			requireZeroAuthority(t, identity, err, authn.ErrUnauthenticated)
		}
		if resolver.calls != 0 {
			t.Fatal("an unverified bearer reached the protected registry")
		}
	})
}

func TestAgentCredentialCarriesExactSponsor(t *testing.T) {
	f := newFixture(t)
	agents := f.newIssuer("agent_idp", map[principal.Kind]string{principal.KindAgent: "assistant"}, func() bool { return true })
	if _, err := f.registry.PutIssuer(f.ctx, agents.Entry()); err != nil {
		t.Fatal(err)
	}
	human, _ := f.enroll(f.people, "alice", principal.KindUser, nodeID(1), "human")
	sponsor := model.PrincipalRef{Kind: "user", ID: "user:" + human.ID}
	assistant := f.node(nodeID(3), "assistant")
	f.bind(agents, "helper", principal.KindAgent, assistant)
	if _, err := agents.Issue(f.ctx, f.registry, IssueRequest{Subject: "helper", Kind: principal.KindAgent, Principal: assistant, ExpiresAt: f.clock.Now().Add(time.Hour)}); err == nil {
		t.Fatal("an agent credential was issued without a sponsor")
	}
	issued, err := agents.Issue(f.ctx, f.registry, IssueRequest{Subject: "helper", Kind: principal.KindAgent, Principal: assistant, Sponsor: &sponsor, ExpiresAt: f.clock.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if !issued.Credential.SponsorPresent || issued.Credential.Sponsor == nil || issued.Credential.Sponsor.ID != sponsor.ID {
		t.Fatal("the recorded credential lost its exact sponsor")
	}
	identity, err := f.admit(f.provider(f.people, agents), issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	got := identity.Principal()
	if got.Kind != "agent" || got.ID != "agent:"+assistant.ID || got.Sponsor == nil || got.Sponsor.ID != sponsor.ID {
		t.Fatalf("admitted agent = %+v", got)
	}
	if credential, ok := identity.Credential(); !ok || credential.Kind != "agent" || credential.Issuer != "agent_idp" {
		t.Fatal("the agent credential was not carried")
	}
	if _, err := f.people.Issue(f.ctx, f.registry, IssueRequest{Subject: "alice", Kind: principal.KindUser, Principal: human, Sponsor: &sponsor, ExpiresAt: f.clock.Now().Add(time.Hour)}); err == nil {
		t.Fatal("a user credential was issued with a sponsor")
	}
}

func TestProviderConfiguration(t *testing.T) {
	f := newFixture(t)
	shared := f.newIssuer("shared_idp", map[principal.Kind]string{principal.KindUser: "human"}, nil)
	twin, err := NewIssuer(IssuerConfig{Name: "twin_idp", Audience: audience, Kinds: map[principal.Kind]string{principal.KindUser: "human"}, Ring: shared.Ring(), SigningKey: shared.key})
	if err != nil {
		t.Fatal(err)
	}
	var typedNil *principal.Registry
	for name, config := range map[string]ProviderConfig{
		"no issuers":     {Resolver: f.registry},
		"nil resolver":   {Issuers: []*Issuer{f.people}},
		"typed nil":      {Issuers: []*Issuer{f.people}, Resolver: typedNil},
		"nil issuer":     {Issuers: []*Issuer{f.people, nil}, Resolver: f.registry},
		"duplicate name": {Issuers: []*Issuer{f.people, f.people}, Resolver: f.registry},
		"shared ring":    {Issuers: []*Issuer{shared, twin}, Resolver: f.registry},
		"zero issuer":    {Issuers: []*Issuer{{}}, Resolver: f.registry},
		"empty issuers":  {Issuers: []*Issuer{}, Resolver: f.registry},
	} {
		if p, err := NewProvider(config); err == nil || p != nil {
			t.Fatalf("%s: provider configuration was accepted", name)
		}
	}
}

// tamper changes the final secret character to another canonical base64url
// character (both carry zero padding bits), so the result always differs.
func tamper(token string) string {
	last := token[len(token)-1]
	replacement := byte('A')
	if last == 'A' {
		replacement = 'E'
	}
	return token[:len(token)-1] + string(replacement)
}

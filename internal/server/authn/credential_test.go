package authn

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// credentialProvider is a CredentialProvider whose plain Authenticate must
// never run once admission selects the credential path.
type credentialProvider struct {
	authenticate    func(context.Context, string) (model.PrincipalRef, Credential, error)
	plainCalls      int
	credentialCalls int
}

func (p *credentialProvider) Authenticate(context.Context, string) (model.PrincipalRef, error) {
	p.plainCalls++
	return model.PrincipalRef{Kind: "user", ID: "user:plain-path"}, nil
}

func (p *credentialProvider) AuthenticateCredential(ctx context.Context, token string) (model.PrincipalRef, Credential, error) {
	p.credentialCalls++
	return p.authenticate(ctx, token)
}

func fixedCredentialProvider(principal model.PrincipalRef, credential Credential, err error) *credentialProvider {
	return &credentialProvider{authenticate: func(context.Context, string) (model.PrincipalRef, Credential, error) {
		return principal, credential, err
	}}
}

var testExpiry = time.Date(2026, 12, 2, 21, 0, 0, 0, time.UTC)

func userCredential() Credential {
	return Credential{Issuer: "people_idp", Subject: "alice", Kind: "user", ID: "key-1", Audience: "plug", ExpiresAt: testExpiry}
}

// assertZero requires the exact zero Identity on every refusal.
func assertZero(t *testing.T, identity Identity, err error, want Failure) {
	t.Helper()
	if !errors.Is(err, want) || err.Error() != string(want) {
		t.Fatalf("admission error = %v, want %v", err, want)
	}
	if !reflect.DeepEqual(identity, Identity{}) {
		t.Fatal("refused admission returned a non-zero Identity")
	}
	if _, ok := identity.Credential(); ok {
		t.Fatal("refused admission exposed a credential")
	}
}

func TestCredentialProviderAdmissionCarriesCredential(t *testing.T) {
	user := model.PrincipalRef{Kind: "user", ID: "user:node-1"}
	provider := fixedCredentialProvider(user, userCredential(), nil)
	a := newAuthenticator(t, Config{Provider: provider})
	identity, err := a.Admit(context.Background(), "placeholder")
	if err != nil {
		t.Fatal(err)
	}
	if provider.plainCalls != 0 || provider.credentialCalls != 1 {
		t.Fatal("admission used Authenticate instead of AuthenticateCredential")
	}
	if got := identity.Principal(); got.Kind != "user" || got.ID != "user:node-1" {
		t.Fatalf("admitted principal = %+v", got)
	}
	credential, ok := identity.Credential()
	if !ok || credential != userCredential() {
		t.Fatalf("admitted credential = %+v, %v", credential, ok)
	}
	// The returned value is detached from the identity.
	credential.Issuer = "changed"
	if again, _ := identity.Credential(); again.Issuer != "people_idp" {
		t.Fatal("caller mutated the admitted credential")
	}
	if !errors.Is(identity.RequireInteractiveUser(), ErrHumanPresenceRequired) {
		t.Fatal("an issuer-verified credential supplied interactive human proof")
	}
}

func TestPlainProviderAndSessionsCarryNoCredential(t *testing.T) {
	plain := newAuthenticator(t, Config{Provider: providerFunc(func(context.Context, string) (model.PrincipalRef, error) {
		return model.PrincipalRef{Kind: "user", ID: "user:plain"}, nil
	})})
	identity, err := plain.Admit(context.Background(), "placeholder")
	if err != nil || identity.Principal().ID != "user:plain" {
		t.Fatal("plain provider admission changed")
	}
	if !reflect.DeepEqual(identity, Identity{principal: model.PrincipalRef{Kind: "user", ID: "user:plain"}}) {
		t.Fatal("plain provider identity gained state")
	}
	if _, ok := identity.Credential(); ok {
		t.Fatal("plain provider identity reported a credential")
	}
	anonymous := newAuthenticator(t, Config{})
	identity, err = anonymous.Admit(context.Background(), "")
	if err != nil || identity.Principal().Kind != "anonymous" {
		t.Fatal("anonymous admission changed")
	}
	if _, ok := identity.Credential(); ok {
		t.Fatal("anonymous identity reported a credential")
	}
	// A core-session credential never reaches the credential provider.
	provider := fixedCredentialProvider(model.PrincipalRef{Kind: "user", ID: "user:one"}, userCredential(), nil)
	session := &testSession{user: model.PrincipalRef{Kind: "user", ID: "user:one"}}
	a := newAuthenticator(t, Config{Provider: provider, CoreSessions: sessionSourceFunc(func(context.Context, string) (CoreSession, error) { return session, nil })})
	identity, err = a.Admit(context.Background(), CoreSessionPrefix+"test")
	if err != nil || identity.RequireInteractiveUser() != nil {
		t.Fatal("core session admission changed")
	}
	if _, ok := identity.Credential(); ok || provider.plainCalls != 0 || provider.credentialCalls != 0 {
		t.Fatal("core session admission reported a provider credential")
	}
	if _, ok := (Identity{}).Credential(); ok {
		t.Fatal("zero identity reported a credential")
	}
}

func TestCredentialProviderFailuresAreSanitized(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want Failure
	}{
		{"bad credential", ErrUnauthenticated, ErrUnauthenticated},
		{"expired", ErrTokenExpired, ErrTokenExpired},
		{"wrapped expired", fmt.Errorf("private detail: %w", ErrTokenExpired), ErrTokenExpired},
		{"catalog expired", &model.Error{Message: "sensitive-provider-detail", Data: model.ErrorData{Code: "token_expired"}}, ErrTokenExpired},
		{"nil catalog error", (*model.Error)(nil), ErrUnavailable},
		{"scoped refusal", ErrAuthzNotInstalled, ErrAuthzNotInstalled},
		{"provider failure", errors.New("sensitive-provider-detail"), ErrUnavailable},
		{"canceled provider", context.Canceled, ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			// A provider error discards whatever principal and credential it
			// returned alongside it.
			a := newAuthenticator(t, Config{Provider: fixedCredentialProvider(model.PrincipalRef{Kind: "user", ID: "user:test"}, userCredential(), test.err)})
			identity, err := a.Admit(context.Background(), "placeholder")
			assertZero(t, identity, err, test.want)
		})
	}
}

func TestCredentialMustMatchAdmittedPrincipal(t *testing.T) {
	user := model.PrincipalRef{Kind: "user", ID: "user:node-1"}
	for _, test := range []struct {
		name   string
		change func(*Credential)
	}{
		{"kind differs", func(c *Credential) { c.Kind = "service" }},
		{"kind absent", func(c *Credential) { c.Kind = "" }},
		{"issuer absent", func(c *Credential) { c.Issuer = "" }},
		{"id absent", func(c *Credential) { c.ID = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			credential := userCredential()
			test.change(&credential)
			a := newAuthenticator(t, Config{Provider: fixedCredentialProvider(user, credential, nil)})
			identity, err := a.Admit(context.Background(), "placeholder")
			assertZero(t, identity, err, ErrUnauthenticated)
		})
	}
	// Principal validation still runs on the credential path.
	for _, p := range []model.PrincipalRef{
		{},
		{Kind: "system", ID: "system:core"},
		{Kind: "user", ID: "service:node-1"},
		{Kind: "agent", ID: "agent:worker"},
	} {
		credential := userCredential()
		credential.Kind = p.Kind
		a := newAuthenticator(t, Config{Provider: fixedCredentialProvider(p, credential, nil)})
		identity, err := a.Admit(context.Background(), "placeholder")
		assertZero(t, identity, err, ErrUnauthenticated)
	}
}

func TestCredentialProviderScopedAdmissionAndDeepCopy(t *testing.T) {
	agent := model.PrincipalRef{
		Kind: "agent", ID: "agent:node-2",
		Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:node-1"},
		Caveats: map[string]any{"projects": []any{"project:one"}},
	}
	credential := Credential{Issuer: "agent_idp", Subject: "worker", Kind: "agent", ID: "key-2", Audience: "plug", ExpiresAt: testExpiry}
	installed := false
	a := newAuthenticator(t, Config{Provider: fixedCredentialProvider(agent, credential, nil), AuthorizationInstalled: func() bool { return installed }})
	identity, err := a.Admit(context.Background(), "placeholder")
	assertZero(t, identity, err, ErrAuthzNotInstalled)
	installed = true
	identity, err = a.Admit(context.Background(), "placeholder")
	if err != nil {
		t.Fatal(err)
	}
	agent.Sponsor.ID = "user:changed"
	agent.Caveats["projects"].([]any)[0] = "project:changed"
	if got := identity.Principal(); got.Sponsor.ID != "user:node-1" || got.Caveats["projects"].([]any)[0] != "project:one" {
		t.Fatal("provider mutated the admitted identity")
	}
	if got, ok := identity.Credential(); !ok || got != credential {
		t.Fatal("scoped admission lost its credential")
	}
}

func TestCredentialProviderHonorsDeadline(t *testing.T) {
	var deadline time.Duration
	blocking := &credentialProvider{authenticate: func(ctx context.Context, _ string) (model.PrincipalRef, Credential, error) {
		when, ok := ctx.Deadline()
		if !ok {
			return model.PrincipalRef{}, Credential{}, errors.New("no deadline")
		}
		deadline = time.Until(when)
		<-ctx.Done()
		return model.PrincipalRef{}, Credential{}, ctx.Err()
	}}
	a := newAuthenticator(t, Config{Provider: blocking})
	identity, err := a.Admit(context.Background(), "placeholder")
	assertZero(t, identity, err, ErrUnavailable)
	if deadline <= 0 || deadline > 50*time.Millisecond {
		t.Fatalf("credential provider deadline = %v, want at most 50ms", deadline)
	}
	// A success reported after the deadline is still refused.
	late := &credentialProvider{authenticate: func(ctx context.Context, _ string) (model.PrincipalRef, Credential, error) {
		<-ctx.Done()
		return model.PrincipalRef{Kind: "user", ID: "user:late"}, userCredential(), nil
	}}
	a = newAuthenticator(t, Config{Provider: late})
	identity, err = a.Admit(context.Background(), "placeholder")
	assertZero(t, identity, err, ErrUnavailable)
	// Malformed bearers never reach the provider.
	counting := fixedCredentialProvider(model.PrincipalRef{Kind: "user", ID: "user:node-1"}, userCredential(), nil)
	a = newAuthenticator(t, Config{Provider: counting})
	for _, token := range []string{"", " ", "contains spaces", "contains\nnewline"} {
		identity, err := a.Admit(context.Background(), token)
		assertZero(t, identity, err, ErrUnauthenticated)
	}
	if counting.credentialCalls != 0 || counting.plainCalls != 0 {
		t.Fatal("malformed credentials reached the provider")
	}
}

func TestIdentityFromContextAndCredentialFor(t *testing.T) {
	agent := model.PrincipalRef{
		Kind: "agent", ID: "agent:node-2",
		Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:node-1"},
		Caveats: map[string]any{"limit": 2},
	}
	credential := Credential{Issuer: "agent_idp", Subject: "worker", Kind: "agent", ID: "key-2", Audience: "plug", Session: "session-1", ExpiresAt: testExpiry}
	a := newAuthenticator(t, Config{Provider: fixedCredentialProvider(agent, credential, nil), AuthorizationInstalled: func() bool { return true }})
	identity, err := a.Admit(context.Background(), "placeholder")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := IdentityFromContext(context.Background()); ok {
		t.Fatal("a bare context produced an identity")
	}
	if _, ok := CredentialFor(context.Background(), agent); ok {
		t.Fatal("a principal-only context fabricated a credential")
	}
	ctx := WithIdentity(context.Background(), identity)
	carried, ok := IdentityFromContext(ctx)
	if !ok || !reflect.DeepEqual(carried, identity) {
		t.Fatal("transported identity was lost")
	}
	got, ok := CredentialFor(ctx, identity.Principal())
	if !ok || got != credential {
		t.Fatalf("CredentialFor(admitted principal) = %+v, %v", got, ok)
	}
	// The admitted copy holds the caveat as float64; the provider's int
	// caveat is the same JSON value and still matches exactly.
	if _, ok := CredentialFor(ctx, agent); !ok {
		t.Fatal("an equal principal did not receive its credential")
	}
	for name, by := range map[string]model.PrincipalRef{
		"other id":       {Kind: "agent", ID: "agent:other", Sponsor: agent.Sponsor, Caveats: agent.Caveats},
		"other kind":     {Kind: "user", ID: "agent:node-2"},
		"no sponsor":     {Kind: "agent", ID: "agent:node-2", Caveats: agent.Caveats},
		"other sponsor":  {Kind: "agent", ID: "agent:node-2", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:other"}, Caveats: agent.Caveats},
		"no caveats":     {Kind: "agent", ID: "agent:node-2", Sponsor: agent.Sponsor},
		"other caveats":  {Kind: "agent", ID: "agent:node-2", Sponsor: agent.Sponsor, Caveats: map[string]any{"limit": 3}},
		"extra caveats":  {Kind: "agent", ID: "agent:node-2", Sponsor: agent.Sponsor, Caveats: map[string]any{"limit": 2, "more": true}},
		"sponsor caveat": {Kind: "agent", ID: "agent:node-2", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:node-1", Caveats: map[string]any{"x": 1}}, Caveats: agent.Caveats},
		"zero":           {},
	} {
		if _, ok := CredentialFor(ctx, by); ok {
			t.Fatalf("%s received another principal's credential", name)
		}
	}
	// An identity without a credential yields none even for its own principal.
	plain := newAuthenticator(t, Config{Provider: providerFunc(func(context.Context, string) (model.PrincipalRef, error) {
		return model.PrincipalRef{Kind: "user", ID: "user:plain"}, nil
	})})
	plainIdentity, err := plain.Admit(context.Background(), "placeholder")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := CredentialFor(WithIdentity(context.Background(), plainIdentity), plainIdentity.Principal()); ok {
		t.Fatal("a plain provider identity produced a credential")
	}
}

func TestGuardKeepsTheCredentialAndRunsTokenKeyedChecks(t *testing.T) {
	inner := guardProbe{principal: model.PrincipalRef{Kind: "user", ID: "user:a"}, credential: Credential{Issuer: "people_idp", Subject: "a", Kind: "user", ID: "k1"}}
	stopped := map[string]bool{}
	var seen *Credential
	var calls []string
	guarded := Guard(inner, Guards{
		Before: func(_ context.Context, token string) error {
			calls = append(calls, "before")
			if stopped[token] {
				return ErrUnauthenticated
			}
			return nil
		},
		After: func(_ context.Context, token string, p model.PrincipalRef, c *Credential) error {
			calls = append(calls, "after")
			seen = c
			if stopped[token] {
				return ErrUnauthenticated
			}
			return nil
		},
	})
	if _, ok := guarded.(CredentialProvider); !ok {
		t.Fatal("a guard dropped the CredentialProvider capability")
	}
	a, err := New(Config{Provider: guarded, AuthorizationInstalled: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := a.Admit(context.Background(), "token")
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := identity.Credential(); !ok || c.ID != "k1" || seen == nil || seen.ID != "k1" || !reflect.DeepEqual(calls, []string{"before", "after"}) {
		t.Fatalf("credential through guard: %+v %v seen=%+v calls=%v", c, ok, seen, calls)
	}
	stopped["token"] = true
	identity, err = a.Admit(context.Background(), "token")
	if !errors.Is(err, ErrUnauthenticated) || identity.Principal().Kind != "" {
		t.Fatalf("token-keyed stop: %+v %v", identity, err)
	}
	if _, ok := Guard(plainProbe{}, Guards{After: func(context.Context, string, model.PrincipalRef, *Credential) error { return nil }}).(CredentialProvider); ok {
		t.Fatal("a guard invented a credential capability")
	}
}

type guardProbe struct {
	principal  model.PrincipalRef
	credential Credential
}

func (g guardProbe) Authenticate(context.Context, string) (model.PrincipalRef, error) {
	return g.principal, nil
}
func (g guardProbe) AuthenticateCredential(context.Context, string) (model.PrincipalRef, Credential, error) {
	return g.principal, g.credential, nil
}

type plainProbe struct{}

func (plainProbe) Authenticate(context.Context, string) (model.PrincipalRef, error) {
	return model.PrincipalRef{Kind: "user", ID: "user:a"}, nil
}

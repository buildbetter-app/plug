package authnapikey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/server/authn"
)

func TestAuthenticateKeyReturnsPublicIDPrincipalAndExpiry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	p := New(Config{Now: func() time.Time { return now }})
	subject := model.PrincipalRef{Kind: "user", ID: "user:alice"}
	issued, err := p.Issue(subject, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	key, err := p.AuthenticateKey(context.Background(), issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	if key.ID != issued.ID || !reflect.DeepEqual(key.Principal, subject) || !key.ExpiresAt.Equal(issued.ExpiresAt) {
		t.Fatalf("authenticated key = %+v", key)
	}
	_, secret, _ := strings.Cut(strings.TrimPrefix(issued.Token, "plg_k_"), "_")
	data, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, rendered := range []string{string(data), fmt.Sprint(key), fmt.Sprintf("%+v", key), fmt.Sprintf("%#v", key)} {
		if strings.Contains(rendered, issued.Token) || strings.Contains(rendered, secret) {
			t.Fatal("an authenticated key exposed bearer material")
		}
	}
	principal, err := p.Authenticate(context.Background(), issued.Token)
	if err != nil || !reflect.DeepEqual(principal, key.Principal) {
		t.Fatal("Authenticate and AuthenticateKey disagree on the principal")
	}
}

func TestAuthenticateKeyDetachesPrincipal(t *testing.T) {
	p := New(Config{AuthorizationInstalled: func() bool { return true }})
	subject := model.PrincipalRef{
		Kind: "agent", ID: "agent:worker",
		Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:sponsor"},
		Caveats: map[string]any{"projects": []any{"project:one"}},
	}
	issued, err := p.Issue(subject, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	key, err := p.AuthenticateKey(context.Background(), issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	key.Principal.Sponsor.ID = "user:changed"
	key.Principal.Caveats["projects"].([]any)[0] = "project:changed"
	again, err := p.AuthenticateKey(context.Background(), issued.Token)
	if err != nil || again.Principal.Sponsor.ID != "user:sponsor" || again.Principal.Caveats["projects"].([]any)[0] != "project:one" {
		t.Fatal("a caller mutated the ring's stored principal")
	}
}

// Authenticate delegates to AuthenticateKey, so both report the same
// credential-free error and nothing else for every refused bearer.
func TestAuthenticateKeyMatchesAuthenticateErrors(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	installed := true
	p := New(Config{Now: func() time.Time { return now }, AuthorizationInstalled: func() bool { return installed }})
	live, err := p.Issue(model.PrincipalRef{Kind: "service", ID: "service:ci"}, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	expiring, err := p.Issue(model.PrincipalRef{Kind: "user", ID: "user:short"}, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := p.Issue(model.PrincipalRef{Kind: "user", ID: "user:revoked"}, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := p.Issue(model.PrincipalRef{Kind: "agent", ID: "agent:worker", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:sponsor"}}, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	p.Revoke(revoked.ID)
	_, liveSecret, _ := strings.Cut(strings.TrimPrefix(live.Token, "plg_k_"), "_")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	type check struct {
		name  string
		ctx   context.Context
		token string
		want  error
		setup func()
	}
	for _, c := range []check{
		{name: "malformed", ctx: context.Background(), token: "unsupported", want: authn.ErrUnauthenticated},
		{name: "empty", ctx: context.Background(), token: "", want: authn.ErrUnauthenticated},
		{name: "wrong secret", ctx: context.Background(), token: "plg_k_" + live.ID + "_" + strings.Repeat("A", 43), want: authn.ErrUnauthenticated},
		{name: "unknown id", ctx: context.Background(), token: "plg_k_" + strings.Repeat("0", 32) + "_" + liveSecret, want: authn.ErrUnauthenticated},
		{name: "revoked", ctx: context.Background(), token: revoked.Token, want: authn.ErrUnauthenticated},
		{name: "canceled", ctx: canceled, token: live.Token, want: authn.ErrUnavailable},
		{name: "scoped without authorization", ctx: context.Background(), token: scoped.Token, want: authn.ErrAuthzNotInstalled, setup: func() { installed = false }},
		{name: "expired", ctx: context.Background(), token: expiring.Token, want: authn.ErrTokenExpired, setup: func() { now = expiring.ExpiresAt }},
		{name: "expired wrong secret", ctx: context.Background(), token: "plg_k_" + expiring.ID + "_" + strings.Repeat("A", 43), want: authn.ErrUnauthenticated},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.setup != nil {
				c.setup()
			}
			key, keyErr := p.AuthenticateKey(c.ctx, c.token)
			principal, err := p.Authenticate(c.ctx, c.token)
			if !errors.Is(keyErr, c.want) || keyErr.Error() != c.want.Error() || !reflect.DeepEqual(key, Key{}) {
				t.Fatalf("AuthenticateKey = %+v, %v; want zero key and %v", key, keyErr, c.want)
			}
			if !errors.Is(err, c.want) || err.Error() != keyErr.Error() || !reflect.DeepEqual(principal, model.PrincipalRef{}) {
				t.Fatalf("Authenticate = %+v, %v; want %v", principal, err, keyErr)
			}
		})
	}
}

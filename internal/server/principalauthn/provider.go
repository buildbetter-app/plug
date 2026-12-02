package principalauthn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
)

// Resolver maps one issuer-verified credential to its protected Caller.
// *principal.Registry satisfies it. Zero-authority outcomes are a Caller with
// Active=false and a Reason and a nil error; storage failures are errors.
type Resolver interface {
	Resolve(context.Context, principal.Verified, time.Time) (principal.Caller, error)
}

// ProviderConfig is trusted composition-root state.
type ProviderConfig struct {
	// Issuers are tried in order. Names and rings must be distinct.
	Issuers []*Issuer
	// Resolver is the protected principal registry.
	Resolver Resolver
	// Now is the host clock passed to Resolve; nil uses time.Now.
	Now func() time.Time
}

// Provider is the binding-aware authn provider. The principal it returns is
// always the host-bound actor of the protected binding, never the ring's
// issuer-scoped subject and never a value from request params.
type Provider struct {
	issuers  []*Issuer
	resolver Resolver
	now      func() time.Time
}

var _ authn.CredentialProvider = (*Provider)(nil)

// NewProvider validates config and binds the provider to its issuers and
// protected resolver.
func NewProvider(config ProviderConfig) (*Provider, error) {
	if len(config.Issuers) == 0 {
		return nil, errors.New("principalauthn: at least one issuer is required")
	}
	if nilValue(config.Resolver) {
		return nil, errors.New("principalauthn: a protected resolver is required")
	}
	names := map[string]bool{}
	rings := map[*authnapikey.Provider]bool{}
	for _, issuer := range config.Issuers {
		if issuer == nil || issuer.ring == nil {
			return nil, errors.New("principalauthn: issuer is not configured")
		}
		if names[issuer.name] {
			return nil, errors.New("principalauthn: duplicate issuer name")
		}
		if rings[issuer.ring] {
			return nil, errors.New("principalauthn: issuers cannot share a ring")
		}
		names[issuer.name] = true
		rings[issuer.ring] = true
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	return &Provider{issuers: append([]*Issuer(nil), config.Issuers...), resolver: config.Resolver, now: now}, nil
}

// Authenticate implements authn.Provider by delegating to
// AuthenticateCredential.
func (p *Provider) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	actor, _, err := p.AuthenticateCredential(ctx, token)
	return actor, err
}

// AuthenticateCredential verifies token with the first issuer ring that
// recognizes it, resolves the issuer-verified credential through the
// protected registry and returns the binding's host-bound actor with the
// credential-free credential description. An unrecognized token, a
// zero-authority resolution or an inconsistent resolution is
// unauthenticated; an expired key or credential is token_expired; a ring or
// registry failure is unavailable. Every refusal returns the zero principal
// and credential, never a fallback principal.
func (p *Provider) AuthenticateCredential(ctx context.Context, token string) (model.PrincipalRef, authn.Credential, error) {
	if ctx.Err() != nil {
		return model.PrincipalRef{}, authn.Credential{}, authn.ErrUnavailable
	}
	issuer, key, err := p.verify(ctx, token)
	if err != nil {
		return model.PrincipalRef{}, authn.Credential{}, err
	}
	kind := principal.Kind(key.Principal.Kind)
	subject, prefixed := strings.CutPrefix(key.Principal.ID, string(kind)+":")
	if !kind.Valid() || !prefixed || subject == "" {
		return model.PrincipalRef{}, authn.Credential{}, authn.ErrUnauthenticated
	}
	verified := principal.Verified{Issuer: issuer.name, CredentialID: key.ID, Subject: subject, Kind: kind, ExpiresAt: key.ExpiresAt}
	caller, err := p.resolver.Resolve(ctx, verified, p.now())
	if err != nil || ctx.Err() != nil {
		return model.PrincipalRef{}, authn.Credential{}, authn.ErrUnavailable
	}
	if !caller.Active {
		if caller.Reason == principal.ReasonExpired {
			return model.PrincipalRef{}, authn.Credential{}, authn.ErrTokenExpired
		}
		return model.PrincipalRef{}, authn.Credential{}, authn.ErrUnauthenticated
	}
	// The resolution must describe exactly the verified credential, and an
	// agent's recorded sponsor must be the ring's exact sponsor.
	if caller.Issuer != verified.Issuer || caller.CredentialID != verified.CredentialID || caller.Subject != verified.Subject ||
		caller.Kind != verified.Kind || caller.Actor.Kind != string(kind) || !sameSponsor(caller.Sponsor, key.Principal.Sponsor) {
		return model.PrincipalRef{}, authn.Credential{}, authn.ErrUnauthenticated
	}
	actor, err := clonePrincipal(caller.Actor)
	if err != nil {
		return model.PrincipalRef{}, authn.Credential{}, authn.ErrUnauthenticated
	}
	return actor, authn.Credential{
		Issuer:    verified.Issuer,
		Subject:   verified.Subject,
		Kind:      string(verified.Kind),
		ID:        verified.CredentialID,
		Audience:  caller.Audience,
		ExpiresAt: caller.ExpiresAt,
	}, nil
}

// verify returns the first issuer whose ring recognizes token. A ring that
// does not know the token passes to the next issuer; any other ring outcome
// is final. Ring errors are credential-free.
func (p *Provider) verify(ctx context.Context, token string) (*Issuer, authnapikey.Key, error) {
	for _, issuer := range p.issuers {
		key, err := issuer.ring.AuthenticateKey(ctx, token)
		switch {
		case err == nil:
			return issuer, key, nil
		case errors.Is(err, authn.ErrUnauthenticated):
			continue
		case errors.Is(err, authn.ErrTokenExpired):
			return nil, authnapikey.Key{}, authn.ErrTokenExpired
		case errors.Is(err, authn.ErrAuthzNotInstalled):
			// A matching scoped key whose ring lacks installed authorization
			// is a definite, non-retryable refusal.
			return nil, authnapikey.Key{}, authn.ErrAuthzNotInstalled
		default:
			return nil, authnapikey.Key{}, authn.ErrUnavailable
		}
	}
	return nil, authnapikey.Key{}, authn.ErrUnauthenticated
}

func sameSponsor(a, b *model.PrincipalRef) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	left, err := json.Marshal(a)
	if err != nil {
		return false
	}
	right, err := json.Marshal(b)
	return err == nil && bytes.Equal(left, right)
}

func clonePrincipal(p model.PrincipalRef) (model.PrincipalRef, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return model.PrincipalRef{}, err
	}
	var out model.PrincipalRef
	err = json.Unmarshal(data, &out)
	return out, err
}

func nilValue(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

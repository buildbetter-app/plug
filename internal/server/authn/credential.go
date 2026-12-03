package authn

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Credential is the credential-free description of the issuer-verified
// credential that admitted a request. It names the issuer, the issuer-scoped
// subject, the admitted transport kind and the issuer's public credential
// identifier. It never carries a bearer, secret or credential digest, and it
// confers no authority by itself: the admitted principal remains the only
// executing actor.
type Credential struct {
	Issuer    string
	Subject   string
	Kind      string
	ID        string
	Audience  string
	Session   string
	ExpiresAt time.Time
}

// CredentialProvider is a Provider that also reports the issuer-verified
// credential behind the principal it returns. Admit prefers
// AuthenticateCredential when a provider implements it and applies exactly
// the same deadline, error sanitization and principal checks.
type CredentialProvider interface {
	Provider
	AuthenticateCredential(context.Context, string) (model.PrincipalRef, Credential, error)
}

// Credential returns a detached copy of the issuer-verified credential that
// admitted this identity. It reports false for the zero Identity, anonymous
// and core-session identities, and identities from a plain Provider.
func (i Identity) Credential() (Credential, bool) {
	if i.credential == nil {
		return Credential{}, false
	}
	return *i.credential, true
}

// IdentityFromContext returns the admitted identity a trusted transport
// installed with WithIdentity. JSON parameters cannot create one.
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	if ctx == nil {
		return Identity{}, false
	}
	identity, ok := ctx.Value(identityKey{}).(Identity)
	return identity, ok
}

// CredentialFor returns the admitted credential only when the context's
// admitted principal is exactly by: kind, ID, sponsor and caveats. A deputy,
// a different principal or a principal-only context never receives another
// caller's credential.
func CredentialFor(ctx context.Context, by model.PrincipalRef) (Credential, bool) {
	identity, ok := IdentityFromContext(ctx)
	if !ok || identity.credential == nil || !samePrincipal(identity.principal, by) {
		return Credential{}, false
	}
	return identity.Credential()
}

// samePrincipal compares canonical encodings, so caveat maps and sponsors are
// compared by value and a principal that cannot be encoded never matches.
func samePrincipal(a, b model.PrincipalRef) bool {
	if a.Kind == "" || a.Kind != b.Kind || a.ID != b.ID {
		return false
	}
	left, err := json.Marshal(a)
	if err != nil {
		return false
	}
	right, err := json.Marshal(b)
	return err == nil && bytes.Equal(left, right)
}

// validCredential checks the minimum a credential provider must report: the
// admitted kind, an issuer and the issuer's credential identifier.
func validCredential(credential Credential, principal model.PrincipalRef) bool {
	return credential.Kind == principal.Kind && credential.Issuer != "" && credential.ID != ""
}

// Guards are host-composed admission checks around an inner provider, for
// example a stop or fence check keyed by the presented bearer. The token is
// passed only so a check can derive its key; checks must never log, return or
// retain it. A non-nil error refuses the admission; Admit sanitizes it like
// any provider error.
type Guards struct {
	// Before runs before the inner provider; an error refuses without
	// calling it.
	Before func(ctx context.Context, token string) error
	// After runs after the inner provider admits. credential is nil for an
	// inner provider without credentials.
	After func(ctx context.Context, token string, principal model.PrincipalRef, credential *Credential) error
}

// Guard wraps inner with guards. The result implements CredentialProvider
// exactly when inner does, so a wrapping provider never drops the
// issuer-verified credential that protected routes resolve through
// CredentialFor.
func Guard(inner Provider, guards Guards) Provider {
	if inner == nil || (guards.Before == nil && guards.After == nil) {
		return inner
	}
	if credentialed, ok := inner.(CredentialProvider); ok {
		return guardedCredential{inner: credentialed, guards: guards}
	}
	return guardedProvider{inner: inner, guards: guards}
}

type guardedProvider struct {
	inner  Provider
	guards Guards
}

func (g guardedProvider) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	if g.guards.Before != nil {
		if err := g.guards.Before(ctx, token); err != nil {
			return model.PrincipalRef{}, err
		}
	}
	p, err := g.inner.Authenticate(ctx, token)
	if err != nil {
		return model.PrincipalRef{}, err
	}
	if g.guards.After != nil {
		if err := g.guards.After(ctx, token, p, nil); err != nil {
			return model.PrincipalRef{}, err
		}
	}
	return p, nil
}

type guardedCredential struct {
	inner  CredentialProvider
	guards Guards
}

func (g guardedCredential) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	p, _, err := g.AuthenticateCredential(ctx, token)
	return p, err
}

func (g guardedCredential) AuthenticateCredential(ctx context.Context, token string) (model.PrincipalRef, Credential, error) {
	if g.guards.Before != nil {
		if err := g.guards.Before(ctx, token); err != nil {
			return model.PrincipalRef{}, Credential{}, err
		}
	}
	p, credential, err := g.inner.AuthenticateCredential(ctx, token)
	if err != nil {
		return model.PrincipalRef{}, Credential{}, err
	}
	if g.guards.After != nil {
		copied := credential
		if err := g.guards.After(ctx, token, p, &copied); err != nil {
			return model.PrincipalRef{}, Credential{}, err
		}
	}
	return p, credential, nil
}

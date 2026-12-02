package owner

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/authn"
)

type plainProvider struct{ calls int }

func (p *plainProvider) Authenticate(context.Context, string) (model.PrincipalRef, error) {
	p.calls++
	return model.PrincipalRef{Kind: "user", ID: "user:plain"}, nil
}

type credentialProvider struct{ calls int }

func (p *credentialProvider) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	principal, _, err := p.AuthenticateCredential(ctx, token)
	return principal, err
}

func (p *credentialProvider) AuthenticateCredential(context.Context, string) (model.PrincipalRef, authn.Credential, error) {
	p.calls++
	return model.PrincipalRef{Kind: "user", ID: "user:credentialed"}, authn.Credential{Issuer: "issuer", Subject: "subject", Kind: "user", ID: "key-1"}, nil
}

// stopSet is a fixed deny set for provider tests.
type stopSet map[publication.Key]publication.StopRecord

func (s stopSet) Denied(key publication.Key) (publication.StopRecord, bool) {
	record, ok := s[key]
	return record, ok
}

func TestStopProviderKeepsCredentialProvider(t *testing.T) {
	stops := stopSet{}
	plain, err := NewStopProvider(&plainProvider{}, stops, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := plain.(authn.CredentialProvider); ok {
		t.Fatal("a plain inner provider must not gain AuthenticateCredential")
	}
	inner := &credentialProvider{}
	guarded, err := NewStopProvider(inner, stops, nil)
	if err != nil {
		t.Fatal(err)
	}
	credentialed, ok := guarded.(authn.CredentialProvider)
	if !ok {
		t.Fatal("the stop guard dropped authn.CredentialProvider")
	}
	principal, credential, err := credentialed.AuthenticateCredential(context.Background(), "token-live")
	if err != nil || principal.ID != "user:credentialed" || credential.ID != "key-1" {
		t.Fatalf("credentialed admission = %+v %+v %v", principal, credential, err)
	}
}

func TestStopProviderRefusesStoppedKeyBeforeAndAfter(t *testing.T) {
	stopped := publication.CredentialKey("token-stopped")
	stops := stopSet{stopped: {Key: stopped, StopID: "stop:1", Lifetime: LifetimeCredential, Term: 1, Sequence: 1}}
	recorder := &publication.Recorder{}
	inner := &credentialProvider{}
	provider, err := NewStopProvider(inner, stops, recorder)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Authenticate(context.Background(), "token-stopped"); !errors.Is(err, authn.ErrUnauthenticated) {
		t.Fatalf("stopped key: %v", err)
	}
	if inner.calls != 0 {
		t.Fatalf("the inner provider ran for a key stopped before admission (%d calls)", inner.calls)
	}
	if _, err := provider.Authenticate(context.Background(), "token-live"); err != nil {
		t.Fatalf("live key: %v", err)
	}
	// A stop that lands while the inner provider verifies is refused by the
	// After guard.
	racing := publication.CredentialKey("token-racing")
	late := &lateStop{credentialProvider: credentialProvider{}, stops: stops, key: racing}
	provider, err = NewStopProvider(late, stops, recorder)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Authenticate(context.Background(), "token-racing"); !errors.Is(err, authn.ErrUnauthenticated) {
		t.Fatalf("stop during verification: %v", err)
	}
	refusals := 0
	for _, event := range recorder.Events() {
		if event.Kind == EventAuthRefused && event.Error == "stopped" {
			refusals++
		}
	}
	if refusals != 2 {
		t.Fatalf("auth refusals traced = %d, want 2", refusals)
	}
}

// lateStop installs a deny for key while it verifies, like a stop that
// commits during authentication.
type lateStop struct {
	credentialProvider
	stops stopSet
	key   publication.Key
}

func (p *lateStop) AuthenticateCredential(ctx context.Context, token string) (model.PrincipalRef, authn.Credential, error) {
	p.stops[p.key] = publication.StopRecord{Key: p.key, StopID: "stop:2", Lifetime: LifetimeCredential, Term: 1, Sequence: 2}
	return p.credentialProvider.AuthenticateCredential(ctx, token)
}

func (p *lateStop) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	principal, _, err := p.AuthenticateCredential(ctx, token)
	return principal, err
}

func TestFloorFaultClassification(t *testing.T) {
	outage := fmt.Errorf("%w: connection refused", authorityfloor.ErrUnavailable)
	badSignature := fmt.Errorf("%w: %w", authorityfloor.ErrSignature, authorityfloor.ErrUnavailable)
	for _, tc := range []struct {
		err   error
		fault bool
	}{
		{outage, false},
		{badSignature, true},
		{authorityfloor.ErrSkipped, true},
		{authorityfloor.ErrRollback, true},
		{authorityfloor.ErrConflict, true},
		{authorityfloor.ErrForeign, true},
		{authorityfloor.ErrInvalid, true},
		{authorityfloor.ErrUnauthenticated, true},
	} {
		if got := floorFault(tc.err); got != tc.fault {
			t.Errorf("floorFault(%v) = %v, want %v", tc.err, got, tc.fault)
		}
	}
	if !errors.Is(ErrFloorContinuity, ErrContinuity) {
		t.Fatal("a floor continuity fault must be a continuity error")
	}
}

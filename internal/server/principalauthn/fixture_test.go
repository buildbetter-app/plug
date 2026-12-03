package principalauthn

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

const (
	installation = "production"
	peopleIssuer = "people_idp"
	buildIssuer  = "build_issuer"
	audience     = "plug-v1"
)

// testClock is the shared host clock of one fixture.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// fixture is one disposable file SQLite store with a protected principal
// registry and the two V1 issuers installed: people_idp (user -> human) and
// build_issuer (service -> ci_verifier).
type fixture struct {
	t        *testing.T
	ctx      context.Context
	clock    *testClock
	registry *principal.Registry
	people   *Issuer
	build    *Issuer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	store, err := sqlite.Driver{}.Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "principal.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "principalauthn-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(context.Background()) })
	clock := &testClock{now: time.Now().UTC().Truncate(time.Second)}
	registry, err := principal.NewRegistry(principal.RegistryConfig{Installation: installation, Store: store, Lease: lease, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, ctx: ctx, clock: clock, registry: registry}
	f.people = f.newIssuer(peopleIssuer, map[principal.Kind]string{principal.KindUser: "human"}, nil)
	f.build = f.newIssuer(buildIssuer, map[principal.Kind]string{principal.KindService: "ci_verifier"}, nil)
	for _, issuer := range []*Issuer{f.people, f.build} {
		if _, err := registry.PutIssuer(ctx, issuer.Entry()); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// newIssuer builds an issuer with its own ring and a fresh per-test signing
// key. The ring shares the fixture clock.
func (f *fixture) newIssuer(name string, kinds map[principal.Kind]string, ringAuthz func() bool) *Issuer {
	f.t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	issuer, err := NewIssuer(IssuerConfig{
		Name: name, Audience: audience, Kinds: kinds,
		MaxCeiling: principal.Ceiling{
			Actions:    []string{"attest", "read"},
			Resources:  []string{"release"},
			Scopes:     []string{"project:deploy"},
			Delegation: []string{},
		},
		Ring:       authnapikey.New(authnapikey.Config{Now: f.clock.Now, AuthorizationInstalled: ringAuthz}),
		SigningKey: key,
		Now:        f.clock.Now,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return issuer
}

// node registers an active protected principal node of the given type.
func (f *fixture) node(id, typ string) model.Ref {
	f.t.Helper()
	ref := model.RefByID(id, model.Natural64(0))
	if _, err := f.registry.PutNode(f.ctx, principal.Node{Ref: ref, Type: typ, Status: principal.StatusActive}); err != nil {
		f.t.Fatal(err)
	}
	return ref
}

// bind adds node as an active target of (issuer, subject, kind).
func (f *fixture) bind(issuer *Issuer, subject string, kind principal.Kind, node model.Ref) {
	f.t.Helper()
	if _, err := f.registry.Bind(f.ctx, issuer.Name(), subject, kind, node); err != nil {
		f.t.Fatal(err)
	}
}

// issue issues and records a credential valid for one hour.
func (f *fixture) issue(issuer *Issuer, subject string, kind principal.Kind, node model.Ref) Issued {
	f.t.Helper()
	issued, err := issuer.Issue(f.ctx, f.registry, IssueRequest{Subject: subject, Kind: kind, Principal: node, ExpiresAt: f.clock.Now().Add(time.Hour)})
	if err != nil {
		f.t.Fatal(err)
	}
	return issued
}

// enroll registers a node, binds the subject to it and issues a credential.
func (f *fixture) enroll(issuer *Issuer, subject string, kind principal.Kind, nodeID, typ string) (model.Ref, Issued) {
	f.t.Helper()
	node := f.node(nodeID, typ)
	f.bind(issuer, subject, kind, node)
	return node, f.issue(issuer, subject, kind, node)
}

func (f *fixture) provider(issuers ...*Issuer) *Provider {
	f.t.Helper()
	p, err := NewProvider(ProviderConfig{Issuers: issuers, Resolver: f.registry, Now: f.clock.Now})
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

// admit runs the real authn admission boundary the fixed host composes:
// authn.New with this provider and installed authorization.
func (f *fixture) admit(p authn.Provider, token string) (authn.Identity, error) {
	f.t.Helper()
	a, err := authn.New(authn.Config{Provider: p, AuthorizationInstalled: func() bool { return true }})
	if err != nil {
		f.t.Fatal(err)
	}
	return a.Admit(f.ctx, token)
}

// verified is the issuer-verified form of an issued credential, used for
// labelled registry readback.
func verified(issued Issued) principal.Verified {
	c := issued.Credential
	return principal.Verified{Issuer: c.Issuer, CredentialID: c.ID, Subject: c.Subject, Kind: c.Kind, ExpiresAt: c.ExpiresAt}
}

// reason is labelled readback: the registry's zero-authority diagnostic.
func (f *fixture) reason(v principal.Verified) principal.Reason {
	f.t.Helper()
	caller, err := f.registry.Resolve(f.ctx, v, f.clock.Now())
	if err != nil {
		f.t.Fatal(err)
	}
	if caller.Active {
		return ""
	}
	return caller.Reason
}

func nodeID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

// requireZeroAuthority asserts a typed refusal with the exact zero Identity.
func requireZeroAuthority(t *testing.T, identity authn.Identity, err error, want authn.Failure) {
	t.Helper()
	if !errors.Is(err, want) || err.Error() != string(want) {
		t.Fatalf("admission error = %v, want %v", err, want)
	}
	if !reflect.DeepEqual(identity, authn.Identity{}) {
		t.Fatal("refused admission returned a non-zero Identity")
	}
	if _, ok := identity.Credential(); ok {
		t.Fatal("refused admission exposed a credential")
	}
}

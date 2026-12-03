package v1attestcompose

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/principalauthn"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The V1 installation and issuers. Every deploy_review statement admits
// only installation production.
const (
	unitInstallation = "production"
	unitPeopleIssuer = "people_idp"
	unitBuildIssuer  = "build_issuer"
)

// unitClock is the one clock of a bench: the registry, the issuers and
// their key rings, the authentication provider, the presence service and
// the writer's instant all read it. It moves only when a test moves it.
type unitClock struct {
	mu  sync.Mutex
	now time.Time
}

func newUnitClock() *unitClock { return &unitClock{now: time.Now().UTC().Truncate(time.Second)} }

func (c *unitClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *unitClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// principalBench is one store with the presence leaf's real protected
// principal registry, the two V1 issuers (people_idp: user to human, agent
// to agent; build_issuer: service to ci_verifier), the binding-aware
// authentication provider and the real authentication boundary. Everything
// runs through a tripwireStore, so any store-level call made while a write
// transaction is open is caught. Provisioning is trusted host work done
// before any test transaction opens.
type principalBench struct {
	t        *testing.T
	ctx      context.Context
	raw      driver.Store
	store    *tripwireStore
	lease    driver.ActiveLease
	clock    *unitClock
	registry *principal.Registry
	people   *principalauthn.Issuer
	build    *principalauthn.Issuer
	admitter *authn.Authenticator
	nodes    map[string]model.Ref
	issued   map[string]principalauthn.Issued
}

func newPrincipalBench(t *testing.T, open storeOpener) *principalBench {
	t.Helper()
	raw := open(t)
	b := &principalBench{
		t: t, ctx: context.Background(), raw: raw, store: &tripwireStore{inner: raw}, lease: unitLease(t, raw),
		clock: newUnitClock(), nodes: map[string]model.Ref{}, issued: map[string]principalauthn.Issued{},
	}
	registry, err := principal.NewRegistry(principal.RegistryConfig{Installation: unitInstallation, Store: b.store, Lease: b.lease, Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	b.registry = registry
	b.people = b.newIssuer(unitPeopleIssuer, map[principal.Kind]string{principal.KindUser: "human", principal.KindAgent: "agent"})
	b.build = b.newIssuer(unitBuildIssuer, map[principal.Kind]string{principal.KindService: "ci_verifier"})
	for _, issuer := range []*principalauthn.Issuer{b.people, b.build} {
		if _, err := registry.PutIssuer(b.ctx, issuer.Entry()); err != nil {
			t.Fatal("install issuer:", err)
		}
	}
	provider, err := principalauthn.NewProvider(principalauthn.ProviderConfig{
		Issuers: []*principalauthn.Issuer{b.people, b.build}, Resolver: registry.AdmissionResolver(), Now: b.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if b.admitter, err = authn.New(authn.Config{Provider: provider, AuthorizationInstalled: func() bool { return true }}); err != nil {
		t.Fatal(err)
	}
	// The V1 principals. The owner is only the author's sponsor.
	b.node("v1-owner", "human", nil, nil)
	b.enroll("approver", b.people, principal.KindUser, "v1-approver", "human", nil,
		map[string]string{"employment": "staff"}, []model.Ref{unitRef("v1-team")})
	owner := model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}
	b.enroll("author", b.people, principal.KindAgent, "v1-author", "agent", &owner, nil, nil)
	b.enroll("ci", b.build, principal.KindService, "v1-ci", "ci_verifier", nil, nil, nil)
	if got := b.store.recorded(); len(got) != 0 {
		t.Fatalf("provisioning made store-level calls inside a transaction: %v", got)
	}
	return b
}

// newIssuer builds a genuine issuer with its own key ring and a fresh
// signing key, both on the bench clock.
func (b *principalBench) newIssuer(name string, kinds map[principal.Kind]string) *principalauthn.Issuer {
	b.t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.t.Fatal(err)
	}
	issuer, err := principalauthn.NewIssuer(principalauthn.IssuerConfig{
		Name: name, Audience: "plug:" + unitInstallation, Kinds: kinds,
		MaxCeiling: principal.Ceiling{Actions: []string{"attest", "read"}, Resources: []string{"review"}, Scopes: []string{"project:" + unitProject}, Delegation: []string{}},
		Ring:       authnapikey.New(authnapikey.Config{Now: b.clock.Now, AuthorizationInstalled: func() bool { return true }}),
		SigningKey: key, Now: b.clock.Now,
	})
	if err != nil {
		b.t.Fatal(err)
	}
	return issuer
}

// node registers an active protected principal node.
func (b *principalBench) node(id, typ string, fields map[string]string, memberOf []model.Ref) model.Ref {
	b.t.Helper()
	ref := unitRef(id)
	if _, err := b.registry.PutNode(b.ctx, principal.Node{Ref: ref, Type: typ, Status: principal.StatusActive, Fields: fields, MemberOf: memberOf}); err != nil {
		b.t.Fatal("put node:", err)
	}
	b.nodes[id] = ref
	return ref
}

// enroll registers a node, binds the issuer-scoped subject (the node ID) to
// it and issues one credential valid for an hour, kept under label. The
// bearer stays in memory and is never logged.
func (b *principalBench) enroll(label string, issuer *principalauthn.Issuer, kind principal.Kind, nodeID, typ string, sponsor *model.PrincipalRef, fields map[string]string, memberOf []model.Ref) {
	b.t.Helper()
	ref := b.node(nodeID, typ, fields, memberOf)
	if _, err := b.registry.Bind(b.ctx, issuer.Name(), nodeID, kind, ref); err != nil {
		b.t.Fatal("bind:", err)
	}
	b.issue(label, issuer, kind, nodeID, sponsor)
}

// issue issues one more credential for an enrolled subject.
func (b *principalBench) issue(label string, issuer *principalauthn.Issuer, kind principal.Kind, nodeID string, sponsor *model.PrincipalRef) {
	b.t.Helper()
	issued, err := issuer.Issue(b.ctx, b.registry, principalauthn.IssueRequest{
		Subject: nodeID, Kind: kind, Principal: b.nodes[nodeID], Sponsor: sponsor, ExpiresAt: b.clock.Now().Add(time.Hour),
	})
	if err != nil {
		b.t.Fatal("issue:", err)
	}
	b.issued[label] = issued
}

// admit admits label's bearer through the real authentication boundary
// (authn.New with the binding-aware provider), and returns a context that
// carries the admitted identity as the transport installs it, with the
// admitted principal. Admission has a fixed 50 ms budget; on this shared
// host the registry read behind it can overrun it, so an unavailable
// admission is retried and every retry is logged. Nothing else is retried.
func (b *principalBench) admit(label string) (context.Context, model.PrincipalRef) {
	b.t.Helper()
	issued, ok := b.issued[label]
	if !ok {
		b.t.Fatalf("no credential issued under %q", label)
	}
	var err error
	for attempt := 1; attempt <= 5; attempt++ {
		started := time.Now()
		var identity authn.Identity
		identity, err = b.admitter.Admit(b.ctx, issued.Token)
		if err == nil {
			return authn.WithIdentity(b.ctx, identity), identity.Principal()
		}
		if !errors.Is(err, authn.ErrUnavailable) {
			break
		}
		b.t.Logf("admission retry attempt %d for %s: code=%v elapsed=%s", attempt, label, err, time.Since(started))
	}
	b.t.Fatalf("admit %s: %v", label, err)
	return nil, model.PrincipalRef{}
}

// verified is the issuer-verified form of label's credential, for labelled
// registry readback.
func (b *principalBench) verified(label string) principal.Verified {
	c := b.issued[label].Credential
	return principal.Verified{Issuer: c.Issuer, CredentialID: c.ID, Subject: c.Subject, Kind: c.Kind, ExpiresAt: c.ExpiresAt}
}

// records is labelled readback of the registry records behind label.
func (b *principalBench) records(label string) principal.Records {
	b.t.Helper()
	records, _, err := b.registry.Load(b.ctx, b.verified(label))
	if err != nil {
		b.t.Fatal("registry readback:", err)
	}
	return records
}

// observed reads, on the raw store, the current checkpoint generation of
// every key: the independent readback of what a resolution must observe.
func (b *principalBench) observed(keys ...string) map[string]uint64 {
	b.t.Helper()
	out := map[string]uint64{}
	for _, key := range keys {
		checkpoint, err := b.raw.(driver.CheckpointStore).LoadCheckpoint(b.ctx, key)
		if err != nil {
			b.t.Fatal("checkpoint readback:", err)
		}
		out[key] = checkpoint.Generation
	}
	return out
}

// protectedInventory is labelled readback of every checkpoint in the
// host-owned principal and presence namespaces, with its generation. It
// shows exactly what a transaction published.
func (b *principalBench) protectedInventory() map[string]uint64 {
	b.t.Helper()
	observer, ok := b.raw.(driver.CheckpointGenerationObserver)
	if !ok {
		b.t.Fatal("the store cannot list its checkpoints")
	}
	_, generations, err := observer.CurrentCheckpointGenerations(b.ctx)
	if err != nil {
		b.t.Fatal("checkpoint inventory readback:", err)
	}
	out := map[string]uint64{}
	for key, generation := range generations {
		if principal.ProtectedNamespace(key) {
			out[key] = generation
		}
	}
	return out
}

// factKeys are the protected keys that decide label's credential: issuer,
// credential, binding and node, plus the sponsor's node for an agent.
func (b *principalBench) factKeys(label string, nodeID string, sponsorID string) []string {
	c := b.issued[label].Credential
	keys := []string{
		principal.IssuerKey(unitInstallation, c.Issuer),
		principal.CredentialKey(unitInstallation, c.Issuer, c.ID),
		principal.BindingKey(unitInstallation, c.Issuer, c.Subject, c.Kind),
		principal.NodeKey(unitInstallation, b.nodes[nodeID]),
	}
	if sponsorID != "" {
		keys = append(keys, principal.NodeKey(unitInstallation, b.nodes[sponsorID]))
	}
	return keys
}

// inTransaction opens one write transaction through the tripwire store,
// takes locks and Head, runs body inside it, then publishes the staged
// guards with a no-op commit. The header is built before the transaction
// opens, because it reads the store. It returns the transaction (for its
// recorded guards) and the first error.
func (b *principalBench) inTransaction(locks []driver.LockRequest, body func(tx driver.WriteTx) error) (*tripwireTx, error) {
	b.t.Helper()
	header := fixtureHeader(b.t, b.raw, locks)
	tx, err := b.store.Write(b.ctx, b.lease)
	if err != nil {
		b.t.Fatal(err)
	}
	defer tx.Close()
	defer tx.Rollback(context.Background())
	if _, err := tx.Lock(b.ctx, locks); err != nil {
		b.t.Fatal(err)
	}
	if _, err := tx.Head(b.ctx); err != nil {
		b.t.Fatal(err)
	}
	if err := body(tx); err != nil {
		return tx.(*tripwireTx), err
	}
	_, err = tx.(driver.NoopCommitter).CommitNoop(b.ctx, header)
	return tx.(*tripwireTx), err
}

func normalNode(ref model.Ref) model.Ref {
	if ref.IsID() && ref.Branch.IsZero() {
		return model.RefByID(ref.ID, model.Natural64(0))
	}
	return ref
}

func normalNodes(refs []model.Ref) []model.Ref {
	if refs == nil {
		return nil
	}
	out := make([]model.Ref, len(refs))
	for i, ref := range refs {
		out[i] = normalNode(ref)
	}
	return out
}

// callerDiff compares two attest callers field by field: node refs as
// branch-zero node IDs, the expiry with Equal and every other field
// exactly. It returns "" when they match.
func callerDiff(got, want gateattest.Caller) string {
	if !got.ExpiresAt.Equal(want.ExpiresAt) {
		return fmt.Sprintf("ExpiresAt %v, want %v", got.ExpiresAt, want.ExpiresAt)
	}
	got.ExpiresAt, want.ExpiresAt = time.Time{}, time.Time{}
	got.Principal, want.Principal = normalNode(got.Principal), normalNode(want.Principal)
	got.MemberOf, want.MemberOf = normalNodes(got.MemberOf), normalNodes(want.MemberOf)
	if !reflect.DeepEqual(got, want) {
		return fmt.Sprintf("got  %+v\nwant %+v", got, want)
	}
	return ""
}

// guardList is the recorded guard list of one transaction, sorted by key.
func guardList(observed map[string]uint64) []tripwireGuard {
	out := make([]tripwireGuard, 0, len(observed))
	for _, key := range slices.Sorted(maps.Keys(observed)) {
		out = append(out, tripwireGuard{Key: key, Generation: observed[key]})
	}
	return out
}

func sortedGuards(guards []tripwireGuard) []tripwireGuard {
	out := slices.Clone(guards)
	slices.SortFunc(out, func(a, b tripwireGuard) int {
		switch {
		case a.Key < b.Key:
			return -1
		case a.Key > b.Key:
			return 1
		}
		return 0
	})
	return out
}

// shareLocks is the expected lock set on keys: one share read-fact lock
// each, merged in driver order.
func shareLocks(t *testing.T, keys ...string) []driver.LockRequest {
	t.Helper()
	var locks []driver.LockRequest
	for _, key := range keys {
		lock, err := principal.FactLock(key, driver.LockShare)
		if err != nil {
			t.Fatal(err)
		}
		locks = append(locks, lock)
	}
	merged, err := principal.MergeLocks(locks)
	if err != nil {
		t.Fatal(err)
	}
	return merged
}

func TestNewPrincipalsRefusesAMissingLookup(t *testing.T) {
	if _, err := NewPrincipals(nil); err == nil {
		t.Fatal("a nil lookup was admitted")
	}
	var typed *principal.Registry
	if _, err := NewPrincipals(typed); err == nil {
		t.Fatal("a typed nil lookup was admitted")
	}
	var unbuilt *Principals
	if _, err := unbuilt.Resolve(context.Background(), unitApprover(), time.Now()); err == nil {
		t.Fatal("an unconstructed adapter resolved a caller")
	}
	if _, err := (&Principals{}).LockRequests(gateattest.Caller{}); err == nil {
		t.Fatal("an unconstructed adapter planned locks")
	}
	if _, err := (&Principals{}).Live(context.Background(), nil, gateattest.Contributor{}, time.Now()); err == nil {
		t.Fatal("an unconstructed adapter answered liveness")
	}
}

// TestToCallerMapping is the field table of toCaller on literal registry
// callers: every field maps to its attest counterpart, the session comes
// from the credential, an inactive caller takes the admitted principal as
// its actor, and an inactive caller without a reason is an internal error.
func TestToCallerMapping(t *testing.T) {
	owner := model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}
	author := model.PrincipalRef{Kind: "agent", ID: "agent:v1-author", Sponsor: &owner}
	expires := time.Date(2026, time.December, 3, 2, 0, 0, 0, time.UTC)
	resolved := principal.Caller{
		Installation: unitInstallation, Issuer: unitPeopleIssuer, Subject: "v1-author", Kind: principal.KindAgent,
		Principal: unitRef("v1-author"), PrincipalType: "agent", Actor: author, Sponsor: &owner, SponsorPresent: true,
		CredentialID: "cred-1", CredentialGeneration: 2, BindingGeneration: 3, IssuerGeneration: 4, NodeGeneration: 5,
		SponsorGeneration: 6, SessionGeneration: 7, Audience: "plug:production", ExpiresAt: expires,
		Ceiling: principal.Ceiling{Actions: []string{"attest"}}, Fields: map[string]string{"employment": "staff", "region": "eu"},
		MemberOf: []model.Ref{unitRef("v1-team")}, Active: true,
		Observed: principal.Generations{"principal/node/a": 8, "principal/node/b": 0},
	}
	got, err := toCaller(resolved, author, "session-9")
	if err != nil {
		t.Fatal(err)
	}
	want := gateattest.Caller{
		Installation: unitInstallation, Issuer: unitPeopleIssuer, Subject: "v1-author", Kind: "agent",
		Principal: unitRef("v1-author"), PrincipalType: "agent", Actor: author, Sponsor: &owner, SponsorPresent: true,
		CredentialID: "cred-1", CredentialGeneration: 2, BindingGeneration: 3, IssuerGeneration: 4, NodeGeneration: 5,
		SponsorGeneration: 6, SessionGeneration: 7, Session: "session-9", ExpiresAt: expires,
		Fields:   map[string]gateattest.Scalar{"employment": gateattest.StringScalar("staff"), "region": gateattest.StringScalar("eu")},
		MemberOf: []model.Ref{unitRef("v1-team")}, Active: true,
		Observed: map[string]uint64{"principal/node/a": 8, "principal/node/b": 0},
	}
	if diff := callerDiff(got, want); diff != "" {
		t.Fatalf("active caller:\n%s", diff)
	}
	if got.Sponsor == resolved.Sponsor || got.Actor.Sponsor == resolved.Actor.Sponsor {
		t.Fatal("the mapped caller shares a sponsor pointer with the registry's caller")
	}
	got.Observed["principal/node/a"] = 99
	got.MemberOf[0] = unitRef("changed")
	if resolved.Observed["principal/node/a"] != 8 || resolved.MemberOf[0].ID != "v1-team" {
		t.Fatal("the mapped caller shares its observed map or memberships with the registry's caller")
	}

	// Empty optional members stay empty.
	bare, err := toCaller(principal.Caller{Installation: unitInstallation, Kind: principal.KindUser, Actor: unitApprover(), Active: true}, unitApprover(), "")
	if err != nil || bare.Fields != nil || bare.MemberOf != nil || bare.Observed != nil || bare.Sponsor != nil {
		t.Fatalf("an empty caller mapped to %+v %v", bare, err)
	}

	// Inactive: the registry leaves the actor empty when it denies; the
	// admitted principal stands in, so the writer refuses the caller as
	// ineligible instead of unauthenticated.
	by := model.PrincipalRef{Kind: "user", ID: "user:v1-approver"}
	inactive, err := toCaller(principal.Caller{Installation: unitInstallation, Issuer: unitPeopleIssuer, Subject: "v1-approver",
		Kind: principal.KindUser, CredentialID: "cred-2", CredentialGeneration: 1, Reason: principal.ReasonRetired}, by, "")
	if err != nil || inactive.Active || inactive.Reason != "retired" || !reflect.DeepEqual(inactive.Actor, by) || inactive.Validate() != nil {
		t.Fatalf("inactive caller = %+v %v", inactive, err)
	}
	if _, err := toCaller(principal.Caller{Installation: unitInstallation, Kind: principal.KindUser}, by, ""); err == nil {
		t.Fatal("an inactive caller without a reason was mapped")
	}

	// registryCaller is the inverse for every field the attest caller has.
	back := registryCaller(got)
	if back.Installation != resolved.Installation || back.Issuer != resolved.Issuer || back.Subject != resolved.Subject ||
		back.Kind != resolved.Kind || back.CredentialID != resolved.CredentialID || back.PrincipalType != resolved.PrincipalType ||
		!reflect.DeepEqual(back.Actor, resolved.Actor) || !reflect.DeepEqual(back.Sponsor, resolved.Sponsor) ||
		back.SponsorPresent != resolved.SponsorPresent || back.CredentialGeneration != 2 || back.BindingGeneration != 3 ||
		back.IssuerGeneration != 4 || back.NodeGeneration != 5 || back.SponsorGeneration != 6 || back.SessionGeneration != 7 ||
		!back.ExpiresAt.Equal(expires) || !maps.Equal(back.Fields, resolved.Fields) || back.Active != resolved.Active ||
		back.Reason != resolved.Reason || !maps.Equal(back.Observed, principal.Generations{"principal/node/a": 99, "principal/node/b": 0}) {
		t.Fatalf("registryCaller = %+v", back)
	}
	if !slices.Equal(principal.CallerKeys(back), principal.CallerKeys(resolved)) {
		t.Fatal("registryCaller names other protected facts than the registry's caller")
	}
}

func TestPrincipalsOnBothEngines(t *testing.T) {
	onBothEngines(t, func(t *testing.T, open storeOpener) {
		b := newPrincipalBench(t, open)
		principals, err := NewPrincipals(b.registry)
		if err != nil {
			t.Fatal(err)
		}
		team := unitRef("v1-team")
		owner := model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}

		t.Run("resolve_maps_every_field", func(t *testing.T) {
			for _, c := range []struct {
				label, node, issuer, kind, typ, sponsor string
				fields                                  map[string]gateattest.Scalar
				memberOf                                []model.Ref
			}{
				{label: "approver", node: "v1-approver", issuer: unitPeopleIssuer, kind: "user", typ: "human",
					fields: map[string]gateattest.Scalar{"employment": gateattest.StringScalar("staff")}, memberOf: []model.Ref{team}},
				{label: "author", node: "v1-author", issuer: unitPeopleIssuer, kind: "agent", typ: "agent", sponsor: "v1-owner"},
				{label: "ci", node: "v1-ci", issuer: unitBuildIssuer, kind: "service", typ: "ci_verifier"},
			} {
				t.Run(c.label, func(t *testing.T) {
					ctx, by := b.admit(c.label)
					got, err := principals.Resolve(ctx, by, b.clock.Now())
					if err != nil {
						t.Fatal(err)
					}
					if err := got.Validate(); err != nil {
						t.Fatalf("resolved caller does not validate: %v", err)
					}
					if !reflect.DeepEqual(got.Actor, by) {
						t.Fatalf("actor %+v, want exactly the admitted principal %+v", got.Actor, by)
					}
					records := b.records(c.label)
					issued := b.issued[c.label].Credential
					want := gateattest.Caller{
						Installation: unitInstallation, Issuer: c.issuer, Subject: c.node, Kind: c.kind,
						Principal: b.nodes[c.node], PrincipalType: c.typ, Actor: by, CredentialID: issued.ID,
						CredentialGeneration: records.Credential.Generation, BindingGeneration: records.Binding.Generation,
						IssuerGeneration: records.Issuer.Generation, NodeGeneration: records.Node.Generation,
						Session: "", ExpiresAt: issued.ExpiresAt, Fields: c.fields, MemberOf: c.memberOf, Active: true,
						Observed: b.observed(b.factKeys(c.label, c.node, c.sponsor)...),
					}
					if c.sponsor != "" {
						sponsor := owner
						want.Sponsor, want.SponsorPresent = &sponsor, true
						want.SponsorGeneration = records.SponsorNode.Generation
					}
					if diff := callerDiff(got, want); diff != "" {
						t.Fatalf("resolved caller:\n%s", diff)
					}
					for key, generation := range got.Observed {
						if generation == 0 {
							t.Fatalf("observed fact %s is absent", key)
						}
					}
				})
			}
		})

		t.Run("resolve_without_the_credential", func(t *testing.T) {
			if _, err := principals.Resolve(context.Background(), unitApprover(), b.clock.Now()); !errors.Is(err, ErrNoCredential) {
				t.Fatalf("no identity in the context = %v, want ErrNoCredential", err)
			}
			ctx, by := b.admit("approver")
			if _, err := principals.Resolve(ctx, unitCI(), b.clock.Now()); !errors.Is(err, ErrNoCredential) {
				t.Fatalf("another principal's identity = %v, want ErrNoCredential", err)
			}
			caveated := by
			caveated.Caveats = map[string]any{"scope": "narrow"}
			if _, err := principals.Resolve(ctx, caveated, b.clock.Now()); !errors.Is(err, ErrNoCredential) {
				t.Fatalf("a principal with other caveats = %v, want ErrNoCredential", err)
			}
		})

		t.Run("resolve_a_retired_credential", func(t *testing.T) {
			b.issue("approver-retired", b.people, principal.KindUser, "v1-approver", nil)
			ctx, by := b.admit("approver-retired")
			if _, err := b.registry.RevokeCredential(b.ctx, unitPeopleIssuer, b.issued["approver-retired"].Credential.ID); err != nil {
				t.Fatal(err)
			}
			got, err := principals.Resolve(ctx, by, b.clock.Now())
			if err != nil {
				t.Fatalf("a zero-authority caller is not an error: %v", err)
			}
			if got.Active || got.Reason != "retired" || !reflect.DeepEqual(got.Actor, by) || got.Validate() != nil {
				t.Fatalf("retired caller = %+v (validate %v), want inactive, retired, actor %+v", got, got.Validate(), by)
			}
			direct, err := b.registry.Resolve(b.ctx, b.verified("approver-retired"), b.clock.Now())
			if err != nil || direct.Active || !maps.Equal(map[string]uint64(direct.Observed), got.Observed) {
				t.Fatalf("observed %v, want the registry's own %v (%v)", got.Observed, direct.Observed, err)
			}
		})

		t.Run("lock_requests", func(t *testing.T) {
			for _, c := range []struct{ label, node, sponsor string }{
				{"approver", "v1-approver", ""}, {"author", "v1-author", "v1-owner"}, {"ci", "v1-ci", ""},
			} {
				ctx, by := b.admit(c.label)
				caller, err := principals.Resolve(ctx, by, b.clock.Now())
				if err != nil {
					t.Fatal(err)
				}
				resolved, err := b.registry.Resolve(b.ctx, b.verified(c.label), b.clock.Now())
				if err != nil {
					t.Fatal(err)
				}
				leaf, err := principal.CallerLockRequests(resolved)
				if err != nil {
					t.Fatal(err)
				}
				want := shareLocks(t, b.factKeys(c.label, c.node, c.sponsor)...)
				if !reflect.DeepEqual(leaf, want) {
					t.Fatalf("%s: the leaf's own lock set %v is not the expected %v", c.label, leaf, want)
				}
				got, err := principals.LockRequests(caller)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("%s: LockRequests = %v %v, want %v", c.label, got, err, want)
				}
				got, err = principals.IdentityLockRequests(caller.Identity())
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("%s: IdentityLockRequests = %v %v, want %v", c.label, got, err, want)
				}
			}
			other := gateattest.Caller{Installation: "staging", Issuer: unitPeopleIssuer, Subject: "v1-approver", Kind: "user", Principal: unitRef("v1-approver"), CredentialID: "x"}
			if _, err := principals.LockRequests(other); err == nil {
				t.Fatal("locks were planned for another installation's caller")
			}
		})

		t.Run("recheck_guards_the_observed_facts_only", func(t *testing.T) {
			ctx, by := b.admit("author")
			caller, err := principals.Resolve(ctx, by, b.clock.Now())
			if err != nil {
				t.Fatal(err)
			}
			locks, err := principals.LockRequests(caller)
			if err != nil {
				t.Fatal(err)
			}
			var rechecked gateattest.Caller
			before := b.protectedInventory()
			tx, err := b.inTransaction(locks, func(tx driver.WriteTx) error {
				var err error
				rechecked, err = principals.Recheck(ctx, tx, caller, b.clock.Now())
				return err
			})
			if err != nil {
				t.Fatalf("recheck and commit: %v", err)
			}
			if after := b.protectedInventory(); !maps.Equal(after, before) {
				t.Fatal("a recheck published a protected write")
			}
			if !reflect.DeepEqual(rechecked, caller) {
				t.Fatalf("Recheck changed the caller:\n%+v\nwant %+v", rechecked, caller)
			}
			if got, want := sortedGuards(tx.guards), guardList(caller.Observed); !reflect.DeepEqual(got, want) || len(want) != 5 {
				t.Fatalf("staged guards %v, want exactly one per observed fact %v", got, want)
			}
			if got := b.store.recorded(); len(got) != 0 {
				t.Fatalf("Recheck made store-level calls inside the transaction: %v", got)
			}
		})

		t.Run("recheck_reports_inactive_without_staging", func(t *testing.T) {
			ctx, by := b.admit("approver")
			caller, err := principals.Resolve(ctx, by, b.clock.Now())
			if err != nil {
				t.Fatal(err)
			}
			retired := caller
			retired.Active, retired.Reason = false, "retired"
			other := caller
			other.Installation = "staging"
			for _, c := range []struct {
				name   string
				caller gateattest.Caller
				now    time.Time
				reason string
			}{
				{"expired_at_now", caller, caller.ExpiresAt, "expired"},
				{"resolved_inactive", retired, b.clock.Now(), "retired"},
				{"another_installation", other, b.clock.Now(), "mismatched"},
			} {
				t.Run(c.name, func(t *testing.T) {
					locks, err := principals.LockRequests(caller)
					if err != nil {
						t.Fatal(err)
					}
					var got gateattest.Caller
					tx, err := b.inTransaction(locks, func(tx driver.WriteTx) error {
						var err error
						got, err = principals.Recheck(ctx, tx, c.caller, c.now)
						return err
					})
					if err != nil {
						t.Fatalf("an inactive recheck is not an error: %v", err)
					}
					want := c.caller
					want.Active, want.Reason = false, c.reason
					if !reflect.DeepEqual(got, want) || got.Validate() != nil {
						t.Fatalf("Recheck = %+v (validate %v), want %+v", got, got.Validate(), want)
					}
					if len(tx.guards) != 0 {
						t.Fatalf("an inactive recheck staged guards %v", tx.guards)
					}
				})
			}
			unobserved := caller
			unobserved.Observed = nil
			locks, err := principals.LockRequests(caller)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := b.inTransaction(locks, func(tx driver.WriteTx) error {
				got, err := principals.Recheck(ctx, tx, unobserved, b.clock.Now())
				if err == nil {
					return fmt.Errorf("a caller without observed facts was rechecked: %+v", got)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})

		t.Run("recheck_refuses_a_changed_fact_at_commit", func(t *testing.T) {
			ctx, by := b.admit("approver")
			caller, err := principals.Resolve(ctx, by, b.clock.Now())
			if err != nil {
				t.Fatal(err)
			}
			// A node rewrite after planning bumps the node fact's
			// generation without changing its authority.
			if _, err := b.registry.SetNodeStatus(b.ctx, b.nodes["v1-approver"], principal.StatusActive); err != nil {
				t.Fatal(err)
			}
			locks, err := principals.LockRequests(caller)
			if err != nil {
				t.Fatal(err)
			}
			_, err = b.inTransaction(locks, func(tx driver.WriteTx) error {
				_, err := principals.Recheck(ctx, tx, caller, b.clock.Now())
				return err
			})
			if !errors.Is(err, driver.ErrCheckpointConflict) {
				t.Fatalf("commit after a planned fact changed = %v, want driver.ErrCheckpointConflict", err)
			}
		})

		t.Run("resolve_inside_a_transaction_is_caught", func(t *testing.T) {
			// Positive control: Resolve is a planning call. Made inside an
			// open transaction, its registry read is caught and refused.
			ctx, by := b.admit("ci")
			caller, err := principals.Resolve(ctx, by, b.clock.Now())
			if err != nil {
				t.Fatal(err)
			}
			locks, err := principals.LockRequests(caller)
			if err != nil {
				t.Fatal(err)
			}
			before := len(b.store.recorded())
			if _, err := b.inTransaction(locks, func(tx driver.WriteTx) error {
				if _, err := principals.Resolve(ctx, by, b.clock.Now()); !errors.Is(err, errTripwire) {
					return fmt.Errorf("a resolution inside the transaction = %v, want the tripwire", err)
				}
				if _, err := principals.Contributor(ctx, caller.Identity(), b.clock.Now()); !errors.Is(err, errTripwire) {
					return fmt.Errorf("a contributor resolution inside the transaction = %v, want the tripwire", err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if got := b.store.recorded()[before:]; !slices.Equal(got, []string{"LoadCheckpoint", "LoadCheckpoint"}) {
				t.Fatalf("violations %v, want exactly the two positive controls", got)
			}
			b.store.mu.Lock()
			b.store.violations = b.store.violations[:before]
			b.store.mu.Unlock()
		})

		t.Run("contributor_and_live", func(t *testing.T) {
			b.enroll("leaver", b.people, principal.KindUser, "v1-leaver", "human", nil, nil, nil)
			resolve := func(label string) gateattest.Caller {
				t.Helper()
				ctx, by := b.admit(label)
				caller, err := principals.Resolve(ctx, by, b.clock.Now())
				if err != nil || !caller.Active {
					t.Fatalf("resolve %s: %+v %v", label, caller, err)
				}
				return caller
			}
			approver, author, leaver := resolve("approver"), resolve("author"), resolve("leaver")

			for _, caller := range []gateattest.Caller{approver, author} {
				identity := caller.Identity()
				contributor, err := principals.Contributor(b.ctx, identity, b.clock.Now())
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(contributor.Identity, identity) || !contributor.Active || contributor.Reason != "" ||
					!contributor.ExpiresAt.Equal(caller.ExpiresAt) || !maps.Equal(contributor.Observed, caller.Observed) || contributor.Validate() != nil {
					t.Fatalf("live contributor %s = %+v (validate %v)", identity.Actor.ID, contributor, contributor.Validate())
				}
				locks, err := principals.IdentityLockRequests(identity)
				if err != nil {
					t.Fatal(err)
				}
				var live bool
				before := b.protectedInventory()
				tx, err := b.inTransaction(locks, func(tx driver.WriteTx) error {
					var err error
					live, err = principals.Live(b.ctx, tx, contributor, b.clock.Now())
					return err
				})
				if err != nil || !live {
					t.Fatalf("Live = %t %v, want true", live, err)
				}
				if after := b.protectedInventory(); !maps.Equal(after, before) {
					t.Fatal("a liveness check published a protected write")
				}
				if got, want := tx.guards, guardList(contributor.Observed); !reflect.DeepEqual(got, want) {
					t.Fatalf("Live staged %v, want exactly the observed facts in key order %v", got, want)
				}
				if _, err := b.inTransaction(locks, func(tx driver.WriteTx) error {
					live, err := principals.Live(b.ctx, tx, contributor, contributor.ExpiresAt)
					if err != nil || live {
						return fmt.Errorf("Live at the expiry = %t %v, want false", live, err)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}

			// Expired at now: the registry resolves the credential expired.
			expired, err := principals.Contributor(b.ctx, approver.Identity(), approver.ExpiresAt)
			if err != nil || expired.Active || expired.Reason != "expired" || expired.Validate() != nil {
				t.Fatalf("expired contributor = %+v %v", expired, err)
			}

			// A changed core identity with an active credential.
			tampered := approver.Identity()
			tampered.PrincipalType = "robot"
			changed, err := principals.Contributor(b.ctx, tampered, b.clock.Now())
			if err != nil || changed.Active || changed.Reason != identityChanged || !reflect.DeepEqual(changed.Identity, tampered) || changed.Validate() != nil {
				t.Fatalf("changed identity = %+v %v", changed, err)
			}
			unsponsored := author.Identity()
			unsponsored.Sponsor, unsponsored.SponsorPresent = nil, false
			if changed, err := principals.Contributor(b.ctx, unsponsored, b.clock.Now()); err != nil || changed.Active || changed.Reason != identityChanged {
				t.Fatalf("an identity without its sponsor = %+v %v", changed, err)
			}

			// The leaver's node is deactivated after its contribution.
			planned, err := principals.Contributor(b.ctx, leaver.Identity(), b.clock.Now())
			if err != nil || !planned.Active {
				t.Fatalf("leaver before deactivation = %+v %v", planned, err)
			}
			if _, err := b.registry.SetNodeStatus(b.ctx, b.nodes["v1-leaver"], principal.StatusInactive); err != nil {
				t.Fatal(err)
			}
			locks, err := principals.IdentityLockRequests(leaver.Identity())
			if err != nil {
				t.Fatal(err)
			}
			// The plan made before the change is refused at commit.
			if _, err := b.inTransaction(locks, func(tx driver.WriteTx) error {
				live, err := principals.Live(b.ctx, tx, planned, b.clock.Now())
				if err != nil || !live {
					return fmt.Errorf("the stale plan's liveness = %t %v", live, err)
				}
				return nil
			}); !errors.Is(err, driver.ErrCheckpointConflict) {
				t.Fatalf("commit on a stale contributor plan = %v, want driver.ErrCheckpointConflict", err)
			}
			inactive, err := principals.Contributor(b.ctx, leaver.Identity(), b.clock.Now())
			if err != nil || inactive.Active || inactive.Reason != "inactive" || inactive.Validate() != nil ||
				!reflect.DeepEqual(inactive.Identity, leaver.Identity()) {
				t.Fatalf("deactivated contributor = %+v %v", inactive, err)
			}
			nodeKey := principal.NodeKey(unitInstallation, b.nodes["v1-leaver"])
			if inactive.Observed[nodeKey] != planned.Observed[nodeKey]+1 {
				t.Fatalf("the replanned observation saw node generation %d, want %d", inactive.Observed[nodeKey], planned.Observed[nodeKey]+1)
			}
			var live bool
			tx, err := b.inTransaction(locks, func(tx driver.WriteTx) error {
				var err error
				live, err = principals.Live(b.ctx, tx, inactive, b.clock.Now())
				return err
			})
			if err != nil || live {
				t.Fatalf("an inactive contributor's liveness = %t %v, want false", live, err)
			}
			if got, want := tx.guards, guardList(inactive.Observed); !reflect.DeepEqual(got, want) {
				t.Fatalf("Live staged %v, want the observed facts %v", got, want)
			}
			if _, err := principals.Live(b.ctx, nil, inactive, b.clock.Now()); !errors.Is(err, driver.ErrUnsupported) {
				t.Fatalf("Live without a transaction = %v, want driver.ErrUnsupported", err)
			}
			if got := b.store.recorded(); len(got) != 0 {
				t.Fatalf("store-level calls inside the transactions: %v", got)
			}
		})
	})
}

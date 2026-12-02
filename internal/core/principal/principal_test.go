package principal_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

const installation = "production"

var now = time.Date(2026, 12, 2, 20, 0, 0, 0, time.UTC)

type fixture struct {
	key     ed25519.PrivateKey
	records principal.Records
	v       principal.Verified
}

// newFixture builds one consistent active human resolution.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	node := model.RefByID("hum-alice", model.Natural64(0))
	actor, err := principal.ActorFor(principal.KindUser, node, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{key: key}
	f.records = principal.Records{
		Issuer: &principal.Issuer{Installation: installation, Name: "people_idp", Audience: "plug", Kinds: map[principal.Kind]string{principal.KindUser: "human"},
			PublicKey: base64.StdEncoding.EncodeToString(pub), Status: principal.StatusActive, Generation: 1},
		Credential: &principal.Credential{Installation: installation, Issuer: "people_idp", ID: "key-1", Subject: "alice", Kind: principal.KindUser,
			Actor: actor, Principal: node, Generation: 1, Audience: "plug", IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
			Ceiling: principal.Ceiling{Actions: []string{"attest"}, Resources: []string{"*"}, Scopes: []string{"*"}, Delegation: []string{}}, Status: principal.StatusActive},
		Binding: &principal.Binding{Installation: installation, Issuer: "people_idp", Subject: "alice", Kind: principal.KindUser,
			Targets: []principal.Target{{Principal: node, Status: principal.StatusActive}}, Generation: 1},
		Node: &principal.Node{Installation: installation, Ref: node, Type: "human", Status: principal.StatusActive, Generation: 1},
	}
	f.sign(t)
	f.v = principal.Verified{Issuer: "people_idp", CredentialID: "key-1", Subject: "alice", Kind: principal.KindUser, ExpiresAt: now.Add(time.Hour)}
	return f
}

func (f *fixture) sign(t *testing.T) {
	t.Helper()
	statement, err := principal.StatementBytes(*f.records.Credential)
	if err != nil {
		t.Fatal(err)
	}
	f.records.Credential.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(f.key, principal.SigningInput(statement)))
}

func TestEvaluateReasons(t *testing.T) {
	f := newFixture(t)
	if c := principal.Evaluate(installation, f.v, f.records, now); !c.Active || c.Actor.ID != "user:hum-alice" || c.PrincipalType != "human" {
		t.Fatalf("active fixture = %+v", c)
	}
	cases := []struct {
		name   string
		mutate func(*fixture)
		at     time.Time
		reason principal.Reason
	}{
		{"absent issuer", func(f *fixture) { f.records.Issuer = nil }, now, principal.ReasonUnknown},
		{"retired issuer", func(f *fixture) { f.records.Issuer.Status = principal.StatusRetired }, now, principal.ReasonRetired},
		{"inactive issuer", func(f *fixture) { f.records.Issuer.Status = principal.StatusInactive }, now, principal.ReasonInactive},
		{"kind not admitted", func(f *fixture) {
			f.records.Issuer.Kinds = map[principal.Kind]string{principal.KindService: "ci_verifier"}
		}, now, principal.ReasonMismatched},
		{"absent credential", func(f *fixture) { f.records.Credential = nil }, now, principal.ReasonUnknown},
		{"revoked credential", func(f *fixture) { f.records.Credential.Status = principal.StatusRetired }, now, principal.ReasonRetired},
		{"forged ceiling", func(f *fixture) { f.records.Credential.Ceiling.Actions = []string{"attest", "admin"} }, now, principal.ReasonMismatched},
		{"deny-all ceiling", func(f *fixture) { f.records.Credential.Ceiling.Actions = []string{}; f.sign(t) }, now, principal.ReasonCeiling},
		{"empty scope ceiling", func(f *fixture) { f.records.Credential.Ceiling.Scopes = []string{}; f.sign(t) }, now, principal.ReasonCeiling},
		{"subject mismatch", func(f *fixture) { f.v.Subject = "mallory" }, now, principal.ReasonMismatched},
		{"verified expiry mismatch", func(f *fixture) { f.v.ExpiresAt = now.Add(2 * time.Hour) }, now, principal.ReasonMismatched},
		{"expired at the instant", func(f *fixture) {}, now.Add(time.Hour), principal.ReasonExpired},
		{"absent binding", func(f *fixture) { f.records.Binding = nil }, now, principal.ReasonUnknown},
		{"ambiguous binding", func(f *fixture) {
			f.records.Binding.Targets = append(f.records.Binding.Targets, principal.Target{Principal: model.RefByID("hum-other", model.Natural64(0)), Status: principal.StatusActive})
		}, now, principal.ReasonAmbiguous},
		{"retired target", func(f *fixture) { f.records.Binding.Targets[0].Status = principal.StatusRetired }, now, principal.ReasonRetired},
		{"target differs from credential", func(f *fixture) {
			f.records.Binding.Targets[0].Principal = model.RefByID("hum-other", model.Natural64(0))
		}, now, principal.ReasonMismatched},
		{"absent node", func(f *fixture) { f.records.Node = nil }, now, principal.ReasonUnknown},
		{"node type mismatch", func(f *fixture) { f.records.Node.Type = "ci_verifier" }, now, principal.ReasonMismatched},
		{"inactive node", func(f *fixture) { f.records.Node.Status = principal.StatusInactive }, now, principal.ReasonInactive},
		{"user with sponsor", func(f *fixture) {
			f.records.Credential.Sponsor = &model.PrincipalRef{Kind: "user", ID: "user:hum-bob"}
			f.records.Credential.SponsorPresent = true
			f.sign(t)
		}, now, principal.ReasonMismatched},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			c.mutate(f)
			got := principal.Evaluate(installation, f.v, f.records, c.at)
			if got.Active || got.Reason != c.reason {
				t.Fatalf("Evaluate = active %v reason %q, want %q", got.Active, got.Reason, c.reason)
			}
		})
	}
}

func TestMergeLocksSortsDedupesAndPrefersUpdate(t *testing.T) {
	share, err := principal.FactLock(principal.CredentialKey(installation, "people_idp", "key-1"), driver.LockShare)
	if err != nil {
		t.Fatal(err)
	}
	update, err := principal.FactLock(principal.CredentialKey(installation, "people_idp", "key-1"), driver.LockUpdate)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := principal.FactLock(principal.IssuerKey(installation, "people_idp"), driver.LockShare)
	ref := model.RefByKey("v1/record")
	record := driver.LockRequest{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, Mode: driver.LockUpdate}
	merged, err := principal.MergeLocks([]driver.LockRequest{share, other}, []driver.LockRequest{update, record, share})
	if err != nil {
		t.Fatal(err)
	}
	if len(merged) != 3 || merged[0].Key.Kind != driver.LockRecord {
		t.Fatalf("merged = %+v", merged)
	}
	for _, l := range merged {
		if l.Key.Kind == driver.LockReadFact && l.Key.Fact == share.Key.Fact && l.Mode != driver.LockUpdate {
			t.Fatalf("update did not win: %+v", l)
		}
	}
	if err := driver.ValidateLockSet(merged); err != nil {
		t.Fatal(err)
	}
}

func TestKeysAreFramedAndHostOwned(t *testing.T) {
	a := principal.BindingKey(installation, "people_idp", "a:b", principal.KindUser)
	b := principal.BindingKey(installation, "people_idp:a", "b", principal.KindUser)
	if a == b || !strings.HasPrefix(a, principal.KeyPrefix) || !principal.ProtectedNamespace(a) || principal.ProtectedNamespace("plug/lease/x") {
		t.Fatalf("keys %q %q", a, b)
	}
}

func TestProtectedWriteRefusesOrdinaryKeysAndPublishesNoChangeset(t *testing.T) {
	ctx := context.Background()
	store, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "p.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	lease, err := store.Lease(ctx, "principal-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return now }
	stage := func(key string) func(context.Context, map[string]driver.Checkpoint, time.Time) (map[string][]byte, error) {
		return func(context.Context, map[string]driver.Checkpoint, time.Time) (map[string][]byte, error) {
			return map[string][]byte{key: []byte(`{"kind":"principal.node","body":{}}`)}, nil
		}
	}
	if _, err := principal.RunProtectedWrite(ctx, store, lease, clock, principal.ProtectedWrite{
		Principal: principal.HostCapability, Update: []string{"plug/lease/ordinary"}, Stage: stage("plug/lease/ordinary"),
	}); err == nil {
		t.Fatal("protected write accepted an ordinary checkpoint key")
	}
	before, _ := store.Meta(ctx)
	key := principal.NodeKey(installation, model.RefByID("hum-alice", model.Natural64(0)))
	published, err := principal.RunProtectedWrite(ctx, store, lease, clock, principal.ProtectedWrite{
		Principal: principal.HostCapability, Update: []string{key}, Stage: stage(key),
	})
	if err != nil || published[key].Generation != 1 {
		t.Fatalf("protected write: %+v %v", published, err)
	}
	after, _ := store.Meta(ctx)
	if before.Head.String() != after.Head.String() {
		t.Fatalf("protected write advanced the graph head %s -> %s", before.Head, after.Head)
	}
	cp, err := store.(driver.CheckpointStore).LoadCheckpoint(ctx, key)
	if err != nil || cp.Generation != 1 {
		t.Fatalf("checkpoint readback %+v %v", cp, err)
	}
}

func TestEvaluateAgentSponsor(t *testing.T) {
	build := func(t *testing.T) *fixture {
		f := newFixture(t)
		f.records.Issuer.Kinds = map[principal.Kind]string{principal.KindUser: "human", principal.KindAgent: "agent"}
		agentNode := model.RefByID("agt-1", model.Natural64(0))
		sponsor := model.PrincipalRef{Kind: "user", ID: "user:hum-alice"}
		actor, err := principal.ActorFor(principal.KindAgent, agentNode, &sponsor)
		if err != nil {
			t.Fatal(err)
		}
		human := *f.records.Node
		f.records.SponsorNode = &human
		f.records.Node = &principal.Node{Installation: installation, Ref: agentNode, Type: "agent", Status: principal.StatusActive, Generation: 1}
		f.records.Binding = &principal.Binding{Installation: installation, Issuer: "people_idp", Subject: "bot", Kind: principal.KindAgent,
			Targets: []principal.Target{{Principal: agentNode, Status: principal.StatusActive}}, Generation: 1}
		c := f.records.Credential
		c.ID, c.Subject, c.Kind, c.Actor, c.Principal, c.Sponsor, c.SponsorPresent = "key-agent", "bot", principal.KindAgent, actor, agentNode, &sponsor, true
		f.sign(t)
		f.v = principal.Verified{Issuer: "people_idp", CredentialID: "key-agent", Subject: "bot", Kind: principal.KindAgent, ExpiresAt: c.ExpiresAt}
		return f
	}
	f := build(t)
	if c := principal.Evaluate(installation, f.v, f.records, now); !c.Active || c.Sponsor == nil || c.Sponsor.ID != "user:hum-alice" || c.SponsorGeneration != 1 {
		t.Fatalf("active agent = %+v", c)
	}
	for name, mutate := range map[string]func(*fixture){
		"unregistered sponsor": func(f *fixture) { f.records.SponsorNode = nil },
		"inactive sponsor":     func(f *fixture) { f.records.SponsorNode.Status = principal.StatusInactive },
		"retired sponsor":      func(f *fixture) { f.records.SponsorNode.Status = principal.StatusRetired },
		"agent-class sponsor":  func(f *fixture) { f.records.SponsorNode.Type = "agent" },
		"undeclared type":      func(f *fixture) { f.records.SponsorNode.Type = "ci_verifier" },
		"other sponsor node":   func(f *fixture) { f.records.SponsorNode.Ref = model.RefByID("hum-other", model.Natural64(0)) },
	} {
		t.Run(name, func(t *testing.T) {
			f := build(t)
			mutate(f)
			if c := principal.Evaluate(installation, f.v, f.records, now); c.Active || c.Reason != principal.ReasonSponsor {
				t.Fatalf("Evaluate = active %v reason %q, want sponsor", c.Active, c.Reason)
			}
		})
	}
	f = build(t)
	f.records.Credential.Sponsor, f.records.Credential.SponsorPresent = nil, false
	f.sign(t)
	if c := principal.Evaluate(installation, f.v, f.records, now); c.Active || c.Reason != principal.ReasonMismatched {
		t.Fatalf("agent without sponsor = active %v reason %q", c.Active, c.Reason)
	}
}

// registryFixture installs one active human on a real SQLite store.
func registryFixture(t *testing.T) (context.Context, driver.Store, driver.ActiveLease, *principal.Registry, principal.Verified) {
	t.Helper()
	ctx := context.Background()
	store, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "r.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	lease, err := store.Lease(ctx, "registry-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := principal.NewRegistry(principal.RegistryConfig{Installation: installation, Store: store, Lease: lease, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	issuer := *f.records.Issuer
	if _, err := registry.PutIssuer(ctx, issuer); err != nil {
		t.Fatal(err)
	}
	node := *f.records.Node
	if _, err := registry.PutNode(ctx, node); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Bind(ctx, "people_idp", "alice", principal.KindUser, node.Ref); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RecordCredential(ctx, *f.records.Credential); err != nil {
		t.Fatal(err)
	}
	return ctx, store, lease, registry, f.v
}

func TestRecheckRefusesChangedCallerAndGuardsTheCommit(t *testing.T) {
	ctx, store, lease, registry, v := registryFixture(t)
	caller, err := registry.Resolve(ctx, v, now)
	if err != nil || !caller.Active {
		t.Fatalf("resolve %+v %v", caller, err)
	}
	locks, err := registry.LockRequests(caller)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]driver.LockKey, 0, len(locks))
	for _, l := range locks {
		keys = append(keys, l.Key)
	}
	// A change before the writer's Lock: Recheck returns a typed refusal.
	if _, err := registry.SetNodeStatus(ctx, caller.Principal, principal.StatusActive); err != nil {
		t.Fatal(err)
	}
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Lock(ctx, locks); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = registry.Recheck(ctx, tx, caller, now)
	var inactive *principal.InactiveError
	if !errors.As(err, &inactive) || inactive.Reason != principal.ReasonMismatched {
		t.Fatalf("recheck after a generation change: %v", err)
	}
	_ = tx.Rollback(ctx)
	_ = tx.Close()

	// No change: Recheck stages guards; a change racing in before commit
	// fails the commit.
	caller, _ = registry.Resolve(ctx, v, now)
	tx, err = store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	if _, err := tx.Lock(ctx, locks); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Recheck(ctx, tx, caller, now); err != nil {
		t.Fatal(err)
	}
	// A write outside this transaction's locks (direct CAS) changes the node.
	key := principal.NodeKey(installation, caller.Principal)
	cp, err := store.(driver.CheckpointStore).LoadCheckpoint(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.(driver.CheckpointStore).SaveCheckpoint(ctx, lease, key, cp.Generation, cp.Payload); err != nil {
		t.Fatal(err)
	}
	meta, _ := store.Meta(ctx)
	_, err = tx.(driver.NoopCommitter).CommitNoop(ctx, driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Time: now,
		Principal: caller.Actor, LockKeys: keys})
	if !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("commit after a guarded fact changed: %v", err)
	}
}

func TestAdmissionResolverFollowsRegistryWrites(t *testing.T) {
	ctx, _, _, registry, v := registryFixture(t)
	admission := registry.AdmissionResolver()
	if c, err := admission.Resolve(ctx, v, now); err != nil || !c.Active {
		t.Fatalf("admission %+v %v", c, err)
	}
	if _, err := registry.RevokeCredential(ctx, "people_idp", v.CredentialID); err != nil {
		t.Fatal(err)
	}
	if c, err := admission.Resolve(ctx, v, now); err != nil || c.Active || c.Reason != principal.ReasonRetired {
		t.Fatalf("admission after revocation %+v %v", c, err)
	}
}

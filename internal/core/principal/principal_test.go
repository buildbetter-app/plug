package principal_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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
			Ceiling: principal.Ceiling{Actions: []string{"attest"}, Resources: []string{}, Scopes: []string{}, Delegation: []string{}}, Status: principal.StatusActive},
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

package principal_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"path/filepath"
	"reflect"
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

func TestRecheckGuardsRecordedGenerationsWithoutReading(t *testing.T) {
	ctx, store, lease, registry, v := registryFixture(t)
	caller, err := registry.Resolve(ctx, v, now)
	if err != nil || !caller.Active || len(caller.Observed) != 4 {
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
	commit := func(tx driver.WriteTx) error {
		meta, _ := store.Meta(ctx)
		_, err := tx.(driver.NoopCommitter).CommitNoop(ctx, driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Time: now,
			Principal: caller.Actor, LockKeys: keys})
		return err
	}
	open := func() driver.WriteTx {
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
		return tx
	}

	// Unchanged facts: the guards pass and the commit publishes.
	tx := open()
	if _, err := registry.Recheck(ctx, tx, caller, now); err != nil {
		t.Fatal(err)
	}
	if err := commit(tx); err != nil {
		t.Fatalf("commit with unchanged facts: %v", err)
	}
	_ = tx.Close()

	// A registry change after resolution is caught by the recorded-generation
	// guards at commit (Recheck itself reads nothing).
	if _, err := registry.SetNodeStatus(ctx, caller.Principal, principal.StatusActive); err != nil {
		t.Fatal(err)
	}
	tx = open()
	if _, err := registry.Recheck(ctx, tx, caller, now); err != nil {
		t.Fatalf("recheck stages guards without reading: %v", err)
	}
	if err := commit(tx); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("commit after a guarded fact changed: %v", err)
	}
	_ = tx.Rollback(ctx)
	_ = tx.Close()

	// Resolved-inactive, expired and unobserved callers refuse before staging.
	// (The revocation runs with no transaction open: a held share fact lock
	// would block its update lock.)
	if _, err := registry.RevokeCredential(ctx, "people_idp", v.CredentialID); err != nil {
		t.Fatal(err)
	}
	revoked, err := registry.Resolve(ctx, v, now)
	if err != nil {
		t.Fatal(err)
	}
	tx = open()
	defer tx.Close()
	var inactive *principal.InactiveError
	if _, err := registry.Recheck(ctx, tx, caller, caller.ExpiresAt); !errors.As(err, &inactive) || inactive.Reason != principal.ReasonExpired {
		t.Fatalf("recheck at the credential expiry: %v", err)
	}
	if _, err := registry.Recheck(ctx, tx, revoked, now); !errors.As(err, &inactive) || inactive.Reason != principal.ReasonRetired {
		t.Fatalf("recheck of a revoked caller: %v", err)
	}
	unobserved := caller
	unobserved.Observed = nil
	if _, err := registry.Recheck(ctx, tx, unobserved, now); err == nil {
		t.Fatal("recheck accepted a caller without observed generations")
	}
}

// faultStore wraps a real store so CommitNoop can publish and then report an
// uncertain outcome, and records the commit context's marker.
type faultStore struct {
	driver.Store
	indeterminate bool
	sawMarker     bool
}

type markerKey struct{}

func (s *faultStore) LoadCheckpoint(ctx context.Context, key string) (driver.Checkpoint, error) {
	return s.Store.(driver.CheckpointStore).LoadCheckpoint(ctx, key)
}

func (s *faultStore) SaveCheckpoint(ctx context.Context, lease driver.ActiveLease, key string, gen uint64, payload []byte) (driver.Checkpoint, error) {
	return s.Store.(driver.CheckpointStore).SaveCheckpoint(ctx, lease, key, gen, payload)
}

func (s *faultStore) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	tx, err := s.Store.Write(ctx, lease)
	if err != nil {
		return nil, err
	}
	return &faultTx{WriteTx: tx, store: s}, nil
}

type faultTx struct {
	driver.WriteTx
	store *faultStore
}

func (t *faultTx) StageCheckpoint(ctx context.Context, key string, gen uint64, payload []byte) error {
	return t.WriteTx.(driver.CheckpointWriteTx).StageCheckpoint(ctx, key, gen, payload)
}

func (t *faultTx) ExpectCheckpoint(ctx context.Context, key string, gen uint64) error {
	return t.WriteTx.(driver.CheckpointGuardTx).ExpectCheckpoint(ctx, key, gen)
}

func (t *faultTx) CommitNoop(ctx context.Context, h driver.ChangesetHeader) (model.Commit, error) {
	t.store.sawMarker = ctx.Value(markerKey{}) != nil
	commit, err := t.WriteTx.(driver.NoopCommitter).CommitNoop(ctx, h)
	if err == nil && t.store.indeterminate {
		// The publication happened; only the reply was lost.
		return model.Commit{}, driver.ErrIndeterminate{}
	}
	return commit, err
}

func TestCommitGateSeparatesIndeterminateFromConflict(t *testing.T) {
	ctx := context.Background()
	inner, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "gate.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	lease, err := inner.Lease(ctx, "gate-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	store := &faultStore{Store: inner}
	clock := func() time.Time { return now }
	key := principal.NodeKey(installation, model.RefByID("hum-gate", model.Natural64(0)))
	var outcomes []string
	gate := func(ctx context.Context) (context.Context, func(error), error) {
		return context.WithValue(ctx, markerKey{}, true), func(commitErr error) {
			_, unknown := driver.Indeterminate(commitErr)
			switch {
			case commitErr == nil:
				outcomes = append(outcomes, "committed")
			case unknown:
				outcomes = append(outcomes, "indeterminate")
			default:
				outcomes = append(outcomes, "aborted")
			}
		}, nil
	}
	write := func(stage func(map[string]driver.Checkpoint) (map[string][]byte, error)) error {
		_, err := principal.RunProtectedWrite(ctx, store, lease, clock, principal.ProtectedWrite{
			Principal: principal.HostCapability, Update: []string{key}, Gate: gate,
			Stage: func(_ context.Context, current map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
				return stage(current)
			},
		})
		return err
	}
	payload := []byte(`{"kind":"principal.node","body":{}}`)

	// Published, then the reply is lost: finish sees an indeterminate
	// outcome and the checkpoint really is published.
	store.indeterminate = true
	err = write(func(map[string]driver.Checkpoint) (map[string][]byte, error) {
		return map[string][]byte{key: payload}, nil
	})
	if _, unknown := driver.Indeterminate(err); !unknown {
		t.Fatalf("lost reply: %v", err)
	}
	if !store.sawMarker {
		t.Fatal("the commit did not run under the gate's context")
	}
	if cp, _ := store.LoadCheckpoint(ctx, key); cp.Generation != 1 {
		t.Fatalf("published-then-indeterminate left generation %d", cp.Generation)
	}
	store.indeterminate = false

	// A determinate conflict: a concurrent writer changes the key after the
	// plan; every attempt aborts with nothing published by this write.
	attempts := 0
	err = write(func(current map[string]driver.Checkpoint) (map[string][]byte, error) {
		attempts++
		if _, err := store.SaveCheckpoint(ctx, lease, key, current[key].Generation, payload); err != nil {
			return nil, err
		}
		return map[string][]byte{key: payload}, nil
	})
	if !errors.Is(err, driver.ErrCheckpointConflict) || attempts != 3 {
		t.Fatalf("determinate conflict: %v after %d attempts", err, attempts)
	}
	if cp, _ := store.LoadCheckpoint(ctx, key); cp.Generation != 4 {
		t.Fatalf("conflicting writer generation %d, want 4 (only the concurrent saves)", cp.Generation)
	}

	// A gate refusal publishes nothing and never calls finish.
	before := len(outcomes)
	refusing := func(ctx context.Context) (context.Context, func(error), error) {
		return nil, nil, errors.New("fence closed")
	}
	if _, err := principal.RunProtectedWrite(ctx, store, lease, clock, principal.ProtectedWrite{
		Principal: principal.HostCapability, Update: []string{key}, Gate: refusing,
		Stage: func(context.Context, map[string]driver.Checkpoint, time.Time) (map[string][]byte, error) {
			return map[string][]byte{key: payload}, nil
		},
	}); err == nil || len(outcomes) != before {
		t.Fatalf("gate refusal: %v outcomes %v", err, outcomes)
	}
	if want := []string{"indeterminate", "aborted", "aborted", "aborted"}; !reflect.DeepEqual(outcomes, want) {
		t.Fatalf("gate outcomes %v, want %v", outcomes, want)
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

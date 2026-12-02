package presence_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

const (
	installation = "production"
	rpID         = "plug.test"
	origin       = "https://confirm.plug.test"
)

type bench struct {
	t        *testing.T
	ctx      context.Context
	store    driver.Store
	lease    driver.ActiveLease
	registry *principal.Registry
	service  *presence.Service
	issuer   ed25519.PrivateKey
	operator ed25519.PrivateKey
	clock    time.Time
}

type signer struct {
	key     *ecdsa.PrivateKey
	id      string
	counter uint32
}

func newSigner(t *testing.T) *signer {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	return &signer{key: key, id: base64.RawURLEncoding.EncodeToString(raw)}
}

func (s *signer) assert(t *testing.T, opts presence.RequestOptions, flags byte) presence.AssertionResponse {
	s.counter++
	clientData, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": opts.Challenge, "origin": origin, "crossOrigin": false})
	rpHash := sha256.Sum256([]byte(opts.RPID))
	auth := append(append([]byte{}, rpHash[:]...), flags)
	auth = binary.BigEndian.AppendUint32(auth, s.counter)
	cdHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, auth...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return presence.AssertionResponse{ID: s.id, RawID: s.id, Type: "public-key", Response: presence.AssertionEnvelope{
		ClientDataJSON: enc(clientData), AuthenticatorData: enc(auth), Signature: enc(sig)}}
}

func newBench(t *testing.T) *bench {
	t.Helper()
	ctx := context.Background()
	store, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "presence.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	lease, err := store.Lease(ctx, "presence-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	r := &bench{t: t, ctx: ctx, store: store, lease: lease, clock: time.Date(2026, 12, 2, 20, 0, 0, 0, time.UTC)}
	now := func() time.Time { return r.clock }
	r.registry, err = principal.NewRegistry(principal.RegistryConfig{Installation: installation, Store: store, Lease: lease, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	_, r.issuer, _ = ed25519.GenerateKey(rand.Reader)
	operatorPub, operatorKey, _ := ed25519.GenerateKey(rand.Reader)
	r.operator = operatorKey
	r.service, err = presence.NewService(presence.ServiceConfig{
		Installation: installation, Store: store, Lease: lease,
		RelyingParty: presence.RelyingParty{ID: rpID, Origins: []string{origin}},
		Operators:    presence.OperatorTrust{Keys: []ed25519.PublicKey{operatorPub}},
		Registry:     r.registry, Methods: []string{"gate.attest"}, HumanTypes: []string{"human"}, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	pub := r.issuer.Public().(ed25519.PublicKey)
	if _, err := r.registry.PutIssuer(ctx, principal.Issuer{Name: "people_idp", Audience: "plug:production",
		Kinds: map[principal.Kind]string{principal.KindUser: "human"}, PublicKey: base64.StdEncoding.EncodeToString(pub), Status: principal.StatusActive}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *bench) human(id, subject, credential string) principal.Caller {
	t := r.t
	node := model.RefByID(id, model.Natural64(0))
	if _, err := r.registry.PutNode(r.ctx, principal.Node{Ref: node, Type: "human", Status: principal.StatusActive}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.registry.Bind(r.ctx, "people_idp", subject, principal.KindUser, node); err != nil {
		t.Fatal(err)
	}
	actor, _ := principal.ActorFor(principal.KindUser, node, nil)
	cred := principal.Credential{Issuer: "people_idp", ID: credential, Subject: subject, Kind: principal.KindUser, Actor: actor,
		Principal: node, Generation: 1, Audience: "plug:production", IssuedAt: r.clock, ExpiresAt: r.clock.Add(time.Hour),
		Ceiling: principal.Ceiling{Actions: []string{"attest"}, Resources: []string{"*"}, Scopes: []string{"*"}, Delegation: []string{}}, Status: principal.StatusActive}
	statement, err := principal.StatementBytes(cred)
	if err != nil {
		t.Fatal(err)
	}
	cred.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(r.issuer, principal.SigningInput(statement)))
	if _, err := r.registry.RecordCredential(r.ctx, cred); err != nil {
		t.Fatal(err)
	}
	caller, err := r.registry.Resolve(r.ctx, principal.Verified{Issuer: "people_idp", CredentialID: credential, Subject: subject, Kind: principal.KindUser, ExpiresAt: cred.ExpiresAt}, r.clock)
	if err != nil || !caller.Active {
		t.Fatalf("resolve %s: %+v %v", id, caller, err)
	}
	return caller
}

func (r *bench) enroll(s *signer, owner model.Ref) {
	der, _ := x509.MarshalPKIXPublicKey(&s.key.PublicKey)
	nonce := make([]byte, 24)
	rand.Read(nonce)
	statement := presence.EnrollmentStatement{Installation: installation, RPID: rpID, CredentialID: s.id, Algorithm: presence.AlgorithmES256,
		PublicKey: base64.StdEncoding.EncodeToString(der), Owner: owner, OwnerActor: model.PrincipalRef{Kind: "user", ID: "user:" + owner.ID},
		IssuedAt: r.clock, ExpiresAt: r.clock.Add(5 * time.Minute), Nonce: base64.RawURLEncoding.EncodeToString(nonce)}
	canonical, err := presence.CanonicalEnrollment(statement)
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.service.Enroll(r.ctx, canonical, ed25519.Sign(r.operator, presence.EnrollmentSigningInput(canonical))); err != nil {
		r.t.Fatal(err)
	}
}

func refused(t *testing.T, err error, class presence.Class, reason string) {
	t.Helper()
	gotClass, gotReason, ok := presence.RefusalOf(err)
	if !ok || gotClass != class || gotReason != reason {
		t.Fatalf("refusal = %v (%s/%s ok=%v), want %s/%s", err, gotClass, gotReason, ok, class, reason)
	}
}

// consume runs the seam inside one real write transaction and publishes the
// staged mark with the transaction's no-op commit.
func (r *bench) consume(id string, want presence.Binding, commit bool) (presence.Consumption, error) {
	tx, err := r.store.Write(r.ctx, r.lease)
	if err != nil {
		r.t.Fatal(err)
	}
	defer tx.Close()
	defer tx.Rollback(context.Background())
	locks, err := r.service.LockRequests(id, want)
	if err != nil {
		return presence.Consumption{}, err
	}
	if _, err := tx.Lock(r.ctx, locks); err != nil {
		r.t.Fatal(err)
	}
	if _, err := tx.Head(r.ctx); err != nil {
		r.t.Fatal(err)
	}
	out, err := r.service.Consume(r.ctx, tx, id, want)
	if err != nil || !commit {
		return out, err
	}
	keys := make([]driver.LockKey, 0, len(locks))
	for _, l := range locks {
		keys = append(keys, l.Key)
	}
	meta, _ := r.store.Meta(r.ctx)
	_, err = tx.(driver.NoopCommitter).CommitNoop(r.ctx, driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Time: r.clock, Principal: want.Actor, LockKeys: keys})
	return out, err
}

func TestBeginCompleteConsumeOnSQLite(t *testing.T) {
	r := newBench(t)
	alice := r.human("hum-alice", "alice", "key-alice")
	bob := r.human("hum-bob", "bob", "key-bob")
	aliceKey, bobKey := newSigner(t), newSigner(t)
	r.enroll(aliceKey, alice.Principal)
	r.enroll(bobKey, bob.Principal)
	metaBefore, _ := r.store.Meta(r.ctx)

	params := json.RawMessage(`{"ref":{"id":"rev-1"},"epoch":1,"statement":"approve","_meta":{"idempotencyKey":"0123456789abcdef0123456789abcdef"}}`)
	begun, err := r.service.Begin(r.ctx, alice, presence.BeginRequest{Method: "gate.attest", Params: params, IdempotencyKey: "0123456789abcdef0123456789abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	if !begun.ExpiresAt.Equal(r.clock.Add(presence.MaxLifetime)) || begun.Options.UserVerification != "required" || begun.Options.RPID != rpID {
		t.Fatalf("begun = %+v", begun)
	}
	want := begun.Binding

	// Unconfirmed challenges cannot be consumed.
	_, err = r.consume(begun.ChallengeID, want, true)
	refused(t, err, presence.ClassRequired, "challenge_unconfirmed")

	// Another principal's credential and a wrong-flag assertion are refused.
	_, err = r.service.Complete(r.ctx, alice, begun.ChallengeID, bobKey.assert(t, begun.Options, 0x05))
	refused(t, err, presence.ClassWrong, "credential_not_allowed")
	_, err = r.service.Complete(r.ctx, alice, begun.ChallengeID, aliceKey.assert(t, begun.Options, 0x01))
	refused(t, err, presence.ClassWrong, "user_verification")
	_, err = r.service.Complete(r.ctx, bob, begun.ChallengeID, aliceKey.assert(t, begun.Options, 0x05))
	refused(t, err, presence.ClassMissing, "challenge_unknown")

	good := aliceKey.assert(t, begun.Options, 0x05)
	assurance, err := r.service.Complete(r.ctx, alice, begun.ChallengeID, good)
	if err != nil {
		t.Fatal(err)
	}
	if !assurance.UserVerified || !assurance.UserPresent || assurance.SignCount != aliceKey.counter {
		t.Fatalf("assurance = %+v", assurance)
	}
	_, err = r.service.Complete(r.ctx, alice, begun.ChallengeID, good)
	refused(t, err, presence.ClassReplayed, "challenge_confirmed")

	// Mismatched request and generation refuse; a rollback keeps it usable.
	mismatch := want
	mismatch.IdempotencyKey = "fedcba9876543210fedcba9876543210"
	_, err = r.consume(begun.ChallengeID, mismatch, true)
	refused(t, err, presence.ClassStale, "request_mismatch")
	mismatch = want
	mismatch.CredentialGeneration++
	_, err = r.consume(begun.ChallengeID, mismatch, true)
	refused(t, err, presence.ClassStale, "generation_mismatch")
	if _, err := r.consume(begun.ChallengeID, want, false); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := r.service.Challenge(r.ctx, begun.ChallengeID); c.State != presence.StateConfirmed {
		t.Fatalf("rolled back consumption changed state: %s", c.State)
	}

	// A writer that builds its refs in Go (RefByID with an explicit zero
	// branch) binds the same request as the wire-decoded challenge.
	goRefs := want
	goRefs.Person = model.RefByID(want.Person.ID, model.Natural64(0))
	if !goRefs.Equal(want) {
		t.Fatal("equivalent branch-zero refs bind differently")
	}
	consumed, err := r.consume(begun.ChallengeID, goRefs, true)
	if err != nil {
		t.Fatal(err)
	}
	if consumed.Assurance.AssertionDigest != assurance.AssertionDigest {
		t.Fatalf("consumption = %+v", consumed)
	}
	_, err = r.consume(begun.ChallengeID, want, true)
	refused(t, err, presence.ClassReplayed, "challenge_consumed")

	metaAfter, _ := r.store.Meta(r.ctx)
	if metaAfter.Head.String() != metaBefore.Head.String() {
		t.Fatalf("protected writes moved the graph head: %s -> %s", metaBefore.Head, metaAfter.Head)
	}
}

func TestExpiryAndRevocationRefuse(t *testing.T) {
	r := newBench(t)
	alice := r.human("hum-alice", "alice", "key-alice")
	key := newSigner(t)
	r.enroll(key, alice.Principal)
	begin := func() presence.Begun {
		b, err := r.service.Begin(r.ctx, alice, presence.BeginRequest{Method: "gate.attest", Params: json.RawMessage(`{"a":1}`), IdempotencyKey: "0123456789abcdef0123456789abcdef"})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := begin()
	if _, err := r.service.Complete(r.ctx, alice, b.ChallengeID, key.assert(t, b.Options, 0x05)); err != nil {
		t.Fatal(err)
	}
	r.clock = r.clock.Add(presence.MaxLifetime)
	_, err := r.consume(b.ChallengeID, b.Binding, true)
	refused(t, err, presence.ClassStale, "challenge_expired")

	b = begin()
	if _, err := r.service.Complete(r.ctx, alice, b.ChallengeID, key.assert(t, b.Options, 0x05)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.registry.RevokeCredential(r.ctx, "people_idp", "key-alice"); err != nil {
		t.Fatal(err)
	}
	_, err = r.consume(b.ChallengeID, b.Binding, true)
	refused(t, err, presence.ClassStale, "credential_retired")
	_, err = r.consume("unknownchallengehandle", b.Binding, true)
	refused(t, err, presence.ClassMissing, "challenge_unknown")
}

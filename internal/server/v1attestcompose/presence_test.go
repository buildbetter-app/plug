package v1attestcompose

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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/server/stepup"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The relying party of the V1 step-up host.
const (
	unitRPID   = "plug.test"
	unitOrigin = "https://confirm.plug.test"
)

func sha256Hex(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

// unitIdempotencyKey is the idempotency key of one labelled request.
func unitIdempotencyKey(label string) string { return sha256Hex("v1adapt-unit/" + label) }

// unitSigner is an ES256 WebAuthn credential that signs real assertions.
// It is copied from the presence leaf's own test signer
// (internal/core/presence/service_test.go, signer and assert), because test
// files cannot be imported and the virtual authenticator library is visible
// only to integration packages.
type unitSigner struct {
	key     *ecdsa.PrivateKey
	id      string
	counter uint32
}

func newUnitSigner(t *testing.T) *unitSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return &unitSigner{key: key, id: base64.RawURLEncoding.EncodeToString(raw)}
}

// assert signs the assertion for opts with the given authenticator flags
// (0x05: user present and user verified).
func (s *unitSigner) assert(t *testing.T, opts presence.RequestOptions, flags byte) presence.AssertionResponse {
	t.Helper()
	s.counter++
	clientData, err := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": opts.Challenge, "origin": unitOrigin, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte(opts.RPID))
	auth := append(append([]byte{}, rpHash[:]...), flags)
	auth = binary.BigEndian.AppendUint32(auth, s.counter)
	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, auth...), clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return presence.AssertionResponse{ID: s.id, RawID: s.id, Type: "public-key", Response: presence.AssertionEnvelope{
		ClientDataJSON: enc(clientData), AuthenticatorData: enc(auth), Signature: enc(signature)}}
}

// presenceBench is a principal bench with the presence leaf's real
// presence service (on the same tripwire store, registry and clock) and the
// approver's enrolled authenticator.
type presenceBench struct {
	*principalBench
	service  *presence.Service
	operator ed25519.PrivateKey
	signer   *unitSigner
}

func newPresenceBench(t *testing.T, open storeOpener) *presenceBench {
	t.Helper()
	b := newPrincipalBench(t, open)
	operatorPublic, operatorKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := presence.NewService(presence.ServiceConfig{
		Installation: unitInstallation, Store: b.store, Lease: b.lease,
		RelyingParty: presence.RelyingParty{ID: unitRPID, Origins: []string{unitOrigin}},
		Operators:    presence.OperatorTrust{Keys: []ed25519.PublicKey{operatorPublic}},
		Registry:     b.registry, Methods: []string{gateattest.Method}, HumanTypes: []string{"human"}, Now: b.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	p := &presenceBench{principalBench: b, service: service, operator: operatorKey, signer: newUnitSigner(t)}
	p.enroll(p.signer, b.nodes["v1-approver"])
	if got := b.store.recorded(); len(got) != 0 {
		t.Fatalf("presence provisioning made store-level calls inside a transaction: %v", got)
	}
	return p
}

// enroll admits signer's public key for owner through the presence
// service's trusted offline enrollment route, with an operator-signed
// statement. Copied from the presence leaf's own test helper
// (internal/core/presence/service_test.go, bench.enroll).
func (p *presenceBench) enroll(signer *unitSigner, owner model.Ref) {
	p.t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&signer.key.PublicKey)
	if err != nil {
		p.t.Fatal(err)
	}
	nonce := make([]byte, 24)
	if _, err := rand.Read(nonce); err != nil {
		p.t.Fatal(err)
	}
	now := p.clock.Now()
	statement := presence.EnrollmentStatement{
		Installation: unitInstallation, RPID: unitRPID, CredentialID: signer.id, Algorithm: presence.AlgorithmES256,
		PublicKey: base64.StdEncoding.EncodeToString(der), Owner: owner, OwnerActor: model.PrincipalRef{Kind: "user", ID: "user:" + owner.ID},
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute), Nonce: base64.RawURLEncoding.EncodeToString(nonce),
	}
	canonical, err := presence.CanonicalEnrollment(statement)
	if err != nil {
		p.t.Fatal(err)
	}
	if _, err := p.service.Enroll(p.ctx, canonical, ed25519.Sign(p.operator, presence.EnrollmentSigningInput(canonical))); err != nil {
		p.t.Fatal("enroll:", err)
	}
}

// approval is one approver operation: the gate statement, the begin
// operation params (no humanPresence, no _meta) and the idempotency key.
type approval struct {
	gate   gateattest.PresenceGate
	params string
	key    string
}

func newApproval(label string) approval {
	return approval{
		gate: gateattest.PresenceGate{
			Ref: unitRef("review-gate-1"), Epoch: 1, Statement: "approve",
			PolicyDigest: V1DeployReviewDigest, WorkloadDigest: strings.Repeat("ab", 32),
		},
		params: `{"ref":{"id":"review-gate-1"},"epoch":1,"statement":"approve"}`,
		key:    unitIdempotencyKey(label),
	}
}

// attestParams are the gate.attest params of the approval as the writer
// sees them: the operation members plus the humanPresence carrier and _meta.
func (a approval) attestParams(challengeID string) json.RawMessage {
	return json.RawMessage(`{"ref":{"id":"review-gate-1"},"epoch":1,"statement":"approve",` +
		`"humanPresence":{"mode":"verified_operation","challengeId":"` + challengeID + `"},"_meta":{"idempotencyKey":"` + a.key + `"}}`)
}

// attestParamsWithDeadlineMs are attestParams with a _meta.deadlineMs
// member, which the begin call never binds.
func (a approval) attestParamsWithDeadlineMs(challengeID, deadline string) json.RawMessage {
	return json.RawMessage(`{"ref":{"id":"review-gate-1"},"epoch":1,"statement":"approve",` +
		`"humanPresence":{"mode":"verified_operation","challengeId":"` + challengeID + `"},"_meta":{"idempotencyKey":"` + a.key + `","deadlineMs":` + deadline + `}}`)
}

// begin issues a challenge for the approval exactly as auth.stepUp.begin
// does: the caller resolved by stepup.CallerFor from the admitted identity,
// and a gate binding equal to the attest request's.
func (p *presenceBench) begin(ctx context.Context, by model.PrincipalRef, a approval) presence.Begun {
	p.t.Helper()
	caller, err := stepup.CallerFor(ctx, p.registry, p.clock.Now(), by)
	if err != nil {
		p.t.Fatal("resolve the begin caller:", err)
	}
	begun, err := p.service.Begin(ctx, caller, presence.BeginRequest{
		Method: gateattest.Method, Params: json.RawMessage(a.params), IdempotencyKey: a.key,
		Gate: &presence.GateBinding{Ref: a.gate.Ref, Epoch: a.gate.Epoch, Statement: a.gate.Statement,
			PolicyDigest: a.gate.PolicyDigest, WorkloadDigest: a.gate.WorkloadDigest},
	})
	if err != nil {
		p.t.Fatal("begin:", err)
	}
	return begun
}

// complete confirms the challenge with a real assertion of the approver's
// enrolled authenticator.
func (p *presenceBench) complete(ctx context.Context, by model.PrincipalRef, begun presence.Begun) presence.Assurance {
	p.t.Helper()
	caller, err := stepup.CallerFor(ctx, p.registry, p.clock.Now(), by)
	if err != nil {
		p.t.Fatal(err)
	}
	assurance, err := p.service.Complete(ctx, caller, begun.ChallengeID, p.signer.assert(p.t, begun.Options, 0x05))
	if err != nil {
		p.t.Fatal("complete:", err)
	}
	return assurance
}

// challenge is labelled readback of a stored challenge and its generation.
func (p *presenceBench) challenge(id string) (presence.Challenge, uint64) {
	p.t.Helper()
	challenge, generation, err := p.service.Challenge(p.ctx, id)
	if err != nil {
		p.t.Fatal("challenge readback:", err)
	}
	return challenge, generation
}

// consumeThrough plans with adapter before the transaction, then consumes
// inside one transaction through the tripwire store and publishes with a
// no-op commit, as the writer does. A consumption error rolls back.
func (p *presenceBench) consumeThrough(adapter *Presence, challengeID string, want gateattest.PresenceRequest, now time.Time) (gateattest.PresenceReceipt, *tripwireTx, error) {
	p.t.Helper()
	plan, err := adapter.Plan(p.ctx, challengeID, want)
	if err != nil {
		return gateattest.PresenceReceipt{}, nil, err
	}
	var receipt gateattest.PresenceReceipt
	tx, err := p.inTransaction(plan.LockRequests(), func(tx driver.WriteTx) error {
		var err error
		receipt, err = adapter.Consume(p.ctx, tx, plan, now)
		return err
	})
	return receipt, tx, err
}

// refusedAs requires a typed presence refusal of exactly class and reason.
func refusedAs(t *testing.T, err error, class presence.Class, reason string) {
	t.Helper()
	gotClass, gotReason, ok := presence.RefusalOf(err)
	if !ok || gotClass != class || gotReason != reason {
		t.Fatalf("refusal = %v (%s/%s, typed %t), want %s/%s", err, gotClass, gotReason, ok, class, reason)
	}
}

// receiptDiff compares two presence receipts field by field, the instants
// with Equal. It returns "" when they match.
func receiptDiff(got, want gateattest.PresenceReceipt) string {
	if !got.ConfirmedAt.Equal(want.ConfirmedAt) || !got.ConsumedAt.Equal(want.ConsumedAt) {
		return fmt.Sprintf("instants confirmed %v consumed %v, want %v and %v", got.ConfirmedAt, got.ConsumedAt, want.ConfirmedAt, want.ConsumedAt)
	}
	got.ConfirmedAt, got.ConsumedAt, want.ConfirmedAt, want.ConsumedAt = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	if !reflect.DeepEqual(got, want) {
		return fmt.Sprintf("got  %+v\nwant %+v", got, want)
	}
	return ""
}

// countingSeam forwards to the real seam and counts its calls.
type countingSeam struct {
	presence.Seam
	mu       sync.Mutex
	plans    int
	consumes int
}

func (s *countingSeam) Plan(ctx context.Context, challengeID string, want presence.Binding) (presence.Plan, error) {
	s.mu.Lock()
	s.plans++
	s.mu.Unlock()
	return s.Seam.Plan(ctx, challengeID, want)
}

func (s *countingSeam) Consume(ctx context.Context, tx driver.WriteTx, plan presence.Plan) (presence.Consumption, error) {
	s.mu.Lock()
	s.consumes++
	s.mu.Unlock()
	return s.Seam.Consume(ctx, tx, plan)
}

func (s *countingSeam) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.plans, s.consumes
}

// foreignPlan is a presence plan no adapter made.
type foreignPlan struct{}

func (foreignPlan) LockRequests() []driver.LockRequest { return nil }

func TestNewPresenceRefusesMissingDependencies(t *testing.T) {
	store := openUnitSQLite(t)
	var typedSeam *presence.Service
	var typedStore *tripwireStore
	for name, c := range map[string]struct {
		store driver.Store
		seam  presence.Seam
	}{
		"nil store": {nil, &countingSeam{}}, "nil seam": {store, nil},
		"typed nil seam": {store, typedSeam}, "typed nil store": {typedStore, &countingSeam{}},
	} {
		if _, err := NewPresence(c.store, c.seam); err == nil {
			t.Errorf("%s was admitted", name)
		}
	}
	var unbuilt *Presence
	if _, err := unbuilt.Plan(context.Background(), "handle", gateattest.PresenceRequest{}); err == nil {
		t.Fatal("an unconstructed adapter planned")
	}
	if _, err := unbuilt.Consume(context.Background(), nil, foreignPlan{}, time.Now()); err == nil {
		t.Fatal("an unconstructed adapter consumed")
	}
}

// TestBindingForMapsEveryField is the golden field table of bindingFor. The
// digests are computed here from the canonical (RFC 8785) text of the
// members, independently of presence.RequestDigests.
func TestBindingForMapsEveryField(t *testing.T) {
	meta := driver.Meta{StoreID: driver.StoreID("store-1"), Incarnation: "incarnation-1"}
	caller := gateattest.Caller{
		Installation: unitInstallation, Issuer: unitPeopleIssuer, Subject: "v1-approver", Kind: "user",
		Principal: unitRef("v1-approver"), PrincipalType: "human", Actor: unitApprover(), CredentialID: "cred-1",
		CredentialGeneration: 2, BindingGeneration: 3, IssuerGeneration: 4, NodeGeneration: 5, SessionGeneration: 6,
		Session: "session-7", ExpiresAt: time.Date(2026, time.December, 3, 3, 0, 0, 0, time.UTC), Active: true,
	}
	gate := gateattest.PresenceGate{
		Ref: unitRef("0000000002"), Epoch: 1, Statement: "approve",
		PolicyDigest: V1DeployReviewDigest, WorkloadDigest: strings.Repeat("ab", 32),
	}
	want := gateattest.PresenceRequest{
		Method:         gateattest.Method,
		Params:         json.RawMessage(`{"statement":"approve","ref":{"id":"0000000002"},"epoch":1,"humanPresence":{"mode":"verified_operation","challengeId":"handle-1"},"_meta":{"idempotencyKey":"key-1"}}`),
		IdempotencyKey: "key-1", Gate: gate, Caller: caller,
	}
	got, err := bindingFor(meta, want)
	if err != nil {
		t.Fatal(err)
	}
	golden := presence.Binding{
		Store: "store-1", Incarnation: "incarnation-1", Installation: unitInstallation, Method: gateattest.Method,
		ParamsDigest: sha256Hex(`{"epoch":1,"ref":{"id":"0000000002"},"statement":"approve"}`), ExpectDigest: sha256Hex("null"),
		IdempotencyKey: "key-1", Scope: "",
		Gate: &presence.GateBinding{Ref: unitRef("0000000002"), Epoch: 1, Statement: "approve",
			PolicyDigest: V1DeployReviewDigest, WorkloadDigest: strings.Repeat("ab", 32)},
		Actor: unitApprover(), Person: unitRef("v1-approver"), Issuer: unitPeopleIssuer, Subject: "v1-approver",
		CredentialID: "cred-1", CredentialGeneration: 2, Session: "session-7", SessionGeneration: 6,
		BindingGeneration: 3, IssuerGeneration: 4,
	}
	if !reflect.DeepEqual(got, golden) {
		t.Fatalf("binding\n got  %+v\n want %+v", got, golden)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("the golden binding does not validate: %v", err)
	}

	// The carrier and _meta never reach the digests; every other member
	// does, and expect has its own digest.
	carrierless := want
	carrierless.Params = json.RawMessage(`{"ref":{"id":"0000000002"},"epoch":1,"statement":"approve"}`)
	if other, err := bindingFor(meta, carrierless); err != nil || !reflect.DeepEqual(other, golden) {
		t.Fatalf("params without the carrier and _meta bind %+v %v, want the same binding", other, err)
	}
	withExpect := want
	withExpect.Params = json.RawMessage(`{"ref":{"id":"0000000002"},"epoch":1,"statement":"approve","expect":{"revision":"5"}}`)
	expected, err := bindingFor(meta, withExpect)
	if err != nil {
		t.Fatal(err)
	}
	if expected.ParamsDigest != sha256Hex(`{"epoch":1,"expect":{"revision":"5"},"ref":{"id":"0000000002"},"statement":"approve"}`) ||
		expected.ExpectDigest != sha256Hex(`{"revision":"5"}`) {
		t.Fatalf("expect digests %s %s", expected.ParamsDigest, expected.ExpectDigest)
	}
	changed := want
	changed.Params = json.RawMessage(`{"ref":{"id":"0000000002"},"epoch":1,"statement":"ci_pass"}`)
	if other, err := bindingFor(meta, changed); err != nil || other.ParamsDigest == golden.ParamsDigest {
		t.Fatalf("a changed member kept the params digest: %v", err)
	}
	// _meta.deadlineMs may hold an integer a double cannot hold exactly
	// (2^53+1, MaxInt64): the catalog, the dispatcher and the writer accept
	// it, and the binding never covers _meta, so the request binds exactly
	// like the same request without the deadline.
	for _, deadline := range largeDeadlines {
		late := want
		late.Params = attestParamsWithDeadline("handle-1", "key-1", deadline)
		if other, err := bindingFor(meta, late); err != nil || !reflect.DeepEqual(other, golden) {
			t.Fatalf("deadlineMs %s: binding %+v %v, want the golden binding", deadline, other, err)
		}
	}
	// A bound member that spells zero as 0e<exponent beyond int64> passes
	// the writer's branch-zero checks but cannot be digested: a typed
	// invalid_params refusal, as presence.Service.Begin gives, never an
	// internal error.
	for name, params := range map[string]string{
		"ref.branch":          `{"ref":{"id":"0000000002","branch":0e99999999999999999999},"epoch":1,"statement":"approve","_meta":{"idempotencyKey":"key-1"}}`,
		"expect[].ref.branch": `{"ref":{"id":"0000000002"},"epoch":1,"statement":"approve","expect":[{"ref":{"id":"0000000002","branch":0e99999999999999999999},"revision":5}],"_meta":{"idempotencyKey":"key-1"}}`,
	} {
		undigestable := want
		undigestable.Params = json.RawMessage(params)
		_, err := bindingFor(meta, undigestable)
		requireInvalidParams(t, name, err)
	}
	notObject := want
	notObject.Params = json.RawMessage(`["ref"]`)
	_, err = bindingFor(meta, notObject)
	requireInvalidParams(t, "params that are not an object", err)
}

// largeDeadlines are _meta.deadlineMs values a double cannot hold exactly:
// 2^53+1 and MaxInt64.
var largeDeadlines = []string{"9007199254740993", "9223372036854775807"}

// attestParamsWithDeadline is the golden approval request with a
// _meta.deadlineMs member.
func attestParamsWithDeadline(challengeID, key, deadline string) json.RawMessage {
	return json.RawMessage(`{"statement":"approve","ref":{"id":"0000000002"},"epoch":1,` +
		`"humanPresence":{"mode":"verified_operation","challengeId":"` + challengeID + `"},` +
		`"_meta":{"idempotencyKey":"` + key + `","deadlineMs":` + deadline + `}}`)
}

// requireInvalidParams requires the attestation track's typed, not
// retryable invalid_params refusal with the adapter's safe hint, and no
// presence refusal.
func requireInvalidParams(t *testing.T, name string, err error) {
	t.Helper()
	refusal, typed := gateattest.RefusalOf(err)
	var failure *model.Error
	if !typed || refusal.Code != gateattest.CodeInvalidParams || refusal.Hint != unboundParamsHint ||
		!errors.As(err, &failure) || !failure.NotRetryable {
		t.Fatalf("%s: %v (typed %t, %+v), want a not retryable invalid_params with the safe hint", name, err, typed, refusal)
	}
	if _, _, isPresence := presence.RefusalOf(err); isPresence {
		t.Fatalf("%s: an undigestable request became a presence refusal", name)
	}
}

// TestReceiptOfMapsEveryField is the golden field table of receiptOf.
func TestReceiptOfMapsEveryField(t *testing.T) {
	confirmed := time.Date(2026, time.December, 3, 1, 0, 0, 0, time.UTC)
	consumedAt := confirmed.Add(3 * time.Second)
	consumed := presence.Consumption{
		ChallengeID: "opaque-handle-1", BindingDigest: strings.Repeat("d", 64),
		Assurance: presence.Assurance{Verifier: "webauthn", CredentialID: "authenticator-1", SignCount: 3, UserPresent: true,
			UserVerified: true, RPID: unitRPID, Origin: unitOrigin, ConfirmedAt: confirmed,
			AssertionDigest: strings.Repeat("e", 64), ClientDataDigest: strings.Repeat("f", 64)},
		IssuedAt: confirmed.Add(-time.Second), ExpiresAt: confirmed.Add(time.Minute), ConsumedAt: consumedAt,
	}
	got := receiptOf(consumed)
	want := gateattest.PresenceReceipt{
		ChallengeKey: presence.ChallengeKey("opaque-handle-1"), BindingDigest: strings.Repeat("d", 64), Verifier: "webauthn",
		ConfirmedAt: confirmed, ConsumedAt: consumedAt, UserPresent: true, UserVerified: true,
	}
	if diff := receiptDiff(got, want); diff != "" || got != want {
		t.Fatalf("receipt:\n%s", diff)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("receipt does not validate: %v", err)
	}
	if strings.Contains(got.ChallengeKey, "opaque-handle-1") {
		t.Fatal("the receipt reveals the challenge handle")
	}
	consumed.Assurance.UserVerified = false
	if got := receiptOf(consumed); got.UserVerified || !got.UserPresent {
		t.Fatalf("user verification is not mapped from the assurance: %+v", got)
	}
}

func TestPresenceOnBothEngines(t *testing.T) {
	onBothEngines(t, func(t *testing.T, open storeOpener) {
		p := newPresenceBench(t, open)
		principals, err := NewPrincipals(p.registry)
		if err != nil {
			t.Fatal(err)
		}
		adapter, err := NewPresence(p.store, p.service)
		if err != nil {
			t.Fatal(err)
		}
		ctx, by := p.admit("approver")
		resolve := func(label string) gateattest.Caller {
			t.Helper()
			ctx, by := p.admit(label)
			caller, err := principals.Resolve(ctx, by, p.clock.Now())
			if err != nil || !caller.Active {
				t.Fatalf("resolve %s: %+v %v", label, caller, err)
			}
			return caller
		}
		approver := resolve("approver")
		request := func(a approval, challengeID string, caller gateattest.Caller) gateattest.PresenceRequest {
			return gateattest.PresenceRequest{Method: gateattest.Method, Params: a.attestParams(challengeID),
				IdempotencyKey: a.key, Gate: a.gate, Caller: caller}
		}

		t.Run("plan_refusals", func(t *testing.T) {
			a := newApproval("plan-refusals")
			for _, handle := range []string{"", "not a handle!", strings.Repeat("h", 129)} {
				_, err := adapter.Plan(p.ctx, handle, request(a, "x", approver))
				refusedAs(t, err, presence.ClassMissing, "challenge_absent")
			}
			for _, label := range []string{"ci", "author"} {
				_, err := adapter.Plan(p.ctx, "neverIssuedChallengeHandle0123", request(a, "x", resolve(label)))
				refusedAs(t, err, presence.ClassWrong, "actor_not_human")
			}
			incomplete := request(a, "x", approver)
			incomplete.Gate.PolicyDigest = ""
			_, err := adapter.Plan(p.ctx, "neverIssuedChallengeHandle0123", incomplete)
			refusedAs(t, err, presence.ClassStale, "binding_incomplete")
			// A well-formed handle that was never issued plans (the plan
			// observes its absence) and is refused inside the transaction.
			_, _, err = p.consumeThrough(adapter, "neverIssuedChallengeHandle0123", request(a, "neverIssuedChallengeHandle0123", approver), p.clock.Now())
			refusedAs(t, err, presence.ClassMissing, "challenge_unknown")
			// A challenge that is still pending is refused as unconfirmed.
			begun := p.begin(ctx, by, a)
			_, _, err = p.consumeThrough(adapter, begun.ChallengeID, request(a, begun.ChallengeID, approver), p.clock.Now())
			refusedAs(t, err, presence.ClassRequired, "challenge_unconfirmed")
			if challenge, generation := p.challenge(begun.ChallengeID); challenge.State != presence.StatePending || generation != 1 {
				t.Fatalf("a refused consumption changed the challenge: %s at generation %d", challenge.State, generation)
			}
		})

		t.Run("consume_the_exact_request", func(t *testing.T) {
			a := newApproval("exact")
			begun := p.begin(ctx, by, a)
			want := request(a, begun.ChallengeID, approver)

			// The binding the writer's request builds is the binding the
			// begin call stored.
			meta, err := p.raw.Meta(p.ctx)
			if err != nil {
				t.Fatal(err)
			}
			binding, err := bindingFor(meta, want)
			if err != nil {
				t.Fatal(err)
			}
			stored, _ := p.challenge(begun.ChallengeID)
			digest, err := binding.Digest()
			if err != nil || digest != begun.BindingDigest || digest != stored.BindingDigest || !binding.Equal(stored.Binding) || !binding.Equal(begun.Binding) {
				t.Fatalf("binding digest %s %v, want the begin binding %s", digest, err, begun.BindingDigest)
			}

			assurance := p.complete(ctx, by, begun)
			confirmedAt := p.clock.Now()
			_, confirmedGeneration := p.challenge(begun.ChallengeID)
			confirmedInventory := p.protectedInventory()

			// Every field of the request reaches the binding: a request
			// that differs from the begun one in any field is refused by
			// the real seam inside the transaction, with nothing staged.
			mutate := func(change func(*gateattest.PresenceRequest)) gateattest.PresenceRequest {
				out := request(a, begun.ChallengeID, approver)
				change(&out)
				return out
			}
			for _, c := range []struct {
				name   string
				want   gateattest.PresenceRequest
				class  presence.Class
				reason string
			}{
				{"gate_ref", mutate(func(r *gateattest.PresenceRequest) { r.Gate.Ref = unitRef("review-gate-2") }), presence.ClassStale, "request_mismatch"},
				{"epoch", mutate(func(r *gateattest.PresenceRequest) { r.Gate.Epoch = 2 }), presence.ClassStale, "request_mismatch"},
				{"statement", mutate(func(r *gateattest.PresenceRequest) { r.Gate.Statement = "ci_pass" }), presence.ClassStale, "request_mismatch"},
				{"policy_digest", mutate(func(r *gateattest.PresenceRequest) { r.Gate.PolicyDigest = strings.Repeat("0", 64) }), presence.ClassStale, "request_mismatch"},
				{"workload_digest", mutate(func(r *gateattest.PresenceRequest) { r.Gate.WorkloadDigest = strings.Repeat("cd", 32) }), presence.ClassStale, "request_mismatch"},
				{"method", mutate(func(r *gateattest.PresenceRequest) { r.Method = "gate.other" }), presence.ClassStale, "request_mismatch"},
				{"params", mutate(func(r *gateattest.PresenceRequest) {
					r.Params = json.RawMessage(strings.Replace(string(r.Params), `"statement":"approve"`, `"statement":"ci_pass"`, 1))
				}), presence.ClassStale, "request_mismatch"},
				{"expect", mutate(func(r *gateattest.PresenceRequest) {
					r.Params = json.RawMessage(strings.Replace(string(r.Params), `"epoch":1,`, `"epoch":1,"expect":{"revision":"1"},`, 1))
				}), presence.ClassStale, "request_mismatch"},
				{"idempotency_key", mutate(func(r *gateattest.PresenceRequest) { r.IdempotencyKey = unitIdempotencyKey("other") }), presence.ClassStale, "request_mismatch"},
				{"installation", mutate(func(r *gateattest.PresenceRequest) { r.Caller.Installation = "staging" }), presence.ClassStale, "incarnation_mismatch"},
				{"credential_generation", mutate(func(r *gateattest.PresenceRequest) { r.Caller.CredentialGeneration++ }), presence.ClassStale, "generation_mismatch"},
				{"binding_generation", mutate(func(r *gateattest.PresenceRequest) { r.Caller.BindingGeneration++ }), presence.ClassStale, "generation_mismatch"},
				{"issuer_generation", mutate(func(r *gateattest.PresenceRequest) { r.Caller.IssuerGeneration++ }), presence.ClassStale, "generation_mismatch"},
				{"session_generation", mutate(func(r *gateattest.PresenceRequest) { r.Caller.SessionGeneration = 1 }), presence.ClassStale, "generation_mismatch"},
				{"session", mutate(func(r *gateattest.PresenceRequest) { r.Caller.Session = "session-1" }), presence.ClassMissing, "challenge_unknown"},
				{"actor_and_person", mutate(func(r *gateattest.PresenceRequest) {
					r.Caller.Actor, r.Caller.Principal = model.PrincipalRef{Kind: "user", ID: "user:v1-someone"}, unitRef("v1-someone")
				}), presence.ClassMissing, "challenge_unknown"},
				{"issuer", mutate(func(r *gateattest.PresenceRequest) { r.Caller.Issuer = "other_idp" }), presence.ClassMissing, "challenge_unknown"},
				{"subject", mutate(func(r *gateattest.PresenceRequest) { r.Caller.Subject = "v1-someone" }), presence.ClassMissing, "challenge_unknown"},
				{"credential", mutate(func(r *gateattest.PresenceRequest) { r.Caller.CredentialID = "other-credential" }), presence.ClassMissing, "challenge_unknown"},
			} {
				t.Run(c.name, func(t *testing.T) {
					_, tx, err := p.consumeThrough(adapter, begun.ChallengeID, c.want, p.clock.Now())
					refusedAs(t, err, c.class, c.reason)
					if tx == nil || len(tx.guards) != 0 {
						t.Fatalf("a refused consumption staged guards or did not reach the seam")
					}
				})
			}
			if challenge, generation := p.challenge(begun.ChallengeID); challenge.State != presence.StateConfirmed || generation != confirmedGeneration {
				t.Fatalf("refused consumptions changed the challenge: %s at generation %d, want confirmed at %d", challenge.State, generation, confirmedGeneration)
			}
			if got := p.protectedInventory(); !maps.Equal(got, confirmedInventory) {
				t.Fatal("refused consumptions published a protected write")
			}

			// The exact request consumes. The writer's instant comes from
			// the same clock as the seam's, so the receipt's consumption
			// instant is the writer's now.
			p.clock.Advance(2 * time.Second)
			now := p.clock.Now()
			before := p.protectedInventory()
			head, err := p.raw.Meta(p.ctx)
			if err != nil {
				t.Fatal(err)
			}
			receipt, tx, err := p.consumeThrough(adapter, begun.ChallengeID, want, now)
			if err != nil {
				t.Fatalf("consume the exact request: %v", err)
			}
			wantReceipt := gateattest.PresenceReceipt{
				ChallengeKey: presence.ChallengeKey(begun.ChallengeID), BindingDigest: begun.BindingDigest, Verifier: "webauthn",
				ConfirmedAt: assurance.ConfirmedAt, ConsumedAt: now, UserPresent: true, UserVerified: true,
			}
			if diff := receiptDiff(receipt, wantReceipt); diff != "" || receipt.Validate() != nil {
				t.Fatalf("receipt (validate %v):\n%s", receipt.Validate(), diff)
			}
			if !receipt.ConfirmedAt.Equal(confirmedAt) || !receipt.ConsumedAt.After(receipt.ConfirmedAt) {
				t.Fatalf("confirmed %v consumed %v, want the bench clock's instants %v and %v", receipt.ConfirmedAt, receipt.ConsumedAt, confirmedAt, now)
			}
			if strings.Contains(receipt.ChallengeKey, begun.ChallengeID) {
				t.Fatal("the receipt reveals the challenge handle")
			}
			// Inside the transaction the seam only guarded the planned
			// principal facts; the consumed mark is its compare-and-set.
			factKeys := p.factKeys("approver", "v1-approver", "")
			if got, want := sortedGuards(tx.guards), guardList(p.observed(factKeys...)); !reflect.DeepEqual(got, want) {
				t.Fatalf("staged guards %v, want the planned principal facts %v", got, want)
			}
			consumed, generation := p.challenge(begun.ChallengeID)
			if consumed.State != presence.StateConsumed || generation != confirmedGeneration+1 || consumed.Consumption == nil ||
				consumed.Consumption.BindingDigest != receipt.BindingDigest || !consumed.Consumption.ConsumedAt.Equal(receipt.ConsumedAt) ||
				consumed.Consumption.Method != gateattest.Method {
				t.Fatalf("stored challenge %+v at generation %d", consumed, generation)
			}
			after, err := p.raw.Meta(p.ctx)
			if err != nil || after.Head.String() != head.Head.String() {
				t.Fatalf("the consumption moved the graph head: %s -> %s (%v)", head.Head, after.Head, err)
			}
			// The consumed mark is the only protected write.
			wantInventory := maps.Clone(before)
			wantInventory[presence.ChallengeKey(begun.ChallengeID)]++
			if got := p.protectedInventory(); !maps.Equal(got, wantInventory) {
				t.Fatalf("protected checkpoints after the consumption %v, want only the challenge advanced from %v", got, before)
			}
			if got := p.store.recorded(); len(got) != 0 {
				t.Fatalf("store-level calls inside the transactions: %v", got)
			}

			// Single use: the consumed challenge is refused.
			_, _, err = p.consumeThrough(adapter, begun.ChallengeID, want, p.clock.Now())
			refusedAs(t, err, presence.ClassReplayed, "challenge_consumed")
		})

		t.Run("a_large_deadline_plans_and_consumes", func(t *testing.T) {
			// The begin call binds the operation params without _meta; the
			// attest request carries _meta.deadlineMs values a double cannot
			// hold exactly. Each plans and consumes its own confirmed
			// challenge, with the binding digest begin stored.
			for _, deadline := range largeDeadlines {
				a := newApproval("deadline-" + deadline)
				begun := p.begin(ctx, by, a)
				p.complete(ctx, by, begun)
				want := request(a, begun.ChallengeID, approver)
				want.Params = a.attestParamsWithDeadlineMs(begun.ChallengeID, deadline)
				receipt, tx, err := p.consumeThrough(adapter, begun.ChallengeID, want, p.clock.Now())
				if err != nil {
					t.Fatalf("deadlineMs %s: %v", deadline, err)
				}
				if receipt.BindingDigest != begun.BindingDigest || receipt.Validate() != nil || tx == nil || len(tx.guards) == 0 {
					t.Fatalf("deadlineMs %s: receipt %+v, want the begin binding digest %s and the planned guards", deadline, receipt, begun.BindingDigest)
				}
				if consumed, _ := p.challenge(begun.ChallengeID); consumed.State != presence.StateConsumed {
					t.Fatalf("deadlineMs %s: the challenge is %s, want consumed", deadline, consumed.State)
				}
			}
			if got := p.store.recorded(); len(got) != 0 {
				t.Fatalf("store-level calls inside the transactions: %v", got)
			}
		})

		t.Run("an_undigestable_bound_member_is_invalid_params", func(t *testing.T) {
			// ref.branch spelled 0e99999999999999999999 is branch zero to the
			// writer but cannot be digested: Plan refuses invalid_params
			// before the seam is asked, and the confirmed challenge stays
			// confirmed.
			counted := &countingSeam{Seam: p.service}
			plain, err := NewPresence(p.store, counted)
			if err != nil {
				t.Fatal(err)
			}
			a := newApproval("branch-0e")
			begun := p.begin(ctx, by, a)
			p.complete(ctx, by, begun)
			_, before := p.challenge(begun.ChallengeID)
			want := request(a, begun.ChallengeID, approver)
			want.Params = json.RawMessage(strings.Replace(string(want.Params), `"ref":{"id":"review-gate-1"}`, `"ref":{"id":"review-gate-1","branch":0e99999999999999999999}`, 1))
			_, err = plain.Plan(p.ctx, begun.ChallengeID, want)
			requireInvalidParams(t, "ref.branch 0e99999999999999999999", err)
			if plans, consumes := counted.counts(); plans != 0 || consumes != 0 {
				t.Fatalf("the seam saw %d plans and %d consumptions, want none", plans, consumes)
			}
			if challenge, generation := p.challenge(begun.ChallengeID); challenge.State != presence.StateConfirmed || generation != before {
				t.Fatalf("the refused plan changed the challenge: %s at generation %d", challenge.State, generation)
			}
		})

		t.Run("the_receipt_instant_is_the_seam_clock", func(t *testing.T) {
			// The seam samples its own clock inside the transaction and
			// the port's now is not used, which is why the host composes
			// the presence service and the writer with one clock.
			a := newApproval("seam-clock")
			begun := p.begin(ctx, by, a)
			p.complete(ctx, by, begun)
			p.clock.Advance(time.Second)
			seamNow := p.clock.Now()
			receipt, _, err := p.consumeThrough(adapter, begun.ChallengeID, request(a, begun.ChallengeID, approver), seamNow.Add(-time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if !receipt.ConsumedAt.Equal(seamNow) {
				t.Fatalf("consumed at %v, want the seam clock's %v", receipt.ConsumedAt, seamNow)
			}
		})

		t.Run("a_foreign_plan_stages_nothing", func(t *testing.T) {
			counted := &countingSeam{Seam: p.service}
			mine, err := NewPresence(p.store, counted)
			if err != nil {
				t.Fatal(err)
			}
			other, err := NewPresence(p.store, counted)
			if err != nil {
				t.Fatal(err)
			}
			a := newApproval("foreign")
			begun := p.begin(ctx, by, a)
			p.complete(ctx, by, begun)
			theirs, err := other.Plan(p.ctx, begun.ChallengeID, request(a, begun.ChallengeID, approver))
			if err != nil {
				t.Fatal(err)
			}
			var typedNil *plannedPresence
			for name, plan := range map[string]gateattest.PresencePlan{
				"another adapter's plan": theirs, "a foreign plan type": foreignPlan{}, "no plan": nil, "a typed nil plan": typedNil,
			} {
				tx, err := p.inTransaction(theirs.LockRequests(), func(tx driver.WriteTx) error {
					_, err := mine.Consume(p.ctx, tx, plan, p.clock.Now())
					if err == nil {
						return errors.New("consumed")
					}
					if _, _, typed := presence.RefusalOf(err); typed {
						return fmt.Errorf("a misuse became a presence refusal: %w", err)
					}
					return nil
				})
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if len(tx.guards) != 0 {
					t.Fatalf("%s staged guards %v", name, tx.guards)
				}
			}
			if plans, consumes := counted.counts(); plans != 1 || consumes != 0 {
				t.Fatalf("the seam saw %d plans and %d consumptions, want 1 and 0", plans, consumes)
			}
			if challenge, _ := p.challenge(begun.ChallengeID); challenge.State != presence.StateConfirmed {
				t.Fatalf("a foreign plan changed the challenge: %s", challenge.State)
			}
		})

		t.Run("plan_inside_a_transaction_is_caught", func(t *testing.T) {
			// Positive control: Plan reads the store, so it belongs before
			// the transaction. Made inside one, its read is caught.
			a := newApproval("control")
			locks, err := principals.LockRequests(approver)
			if err != nil {
				t.Fatal(err)
			}
			before := len(p.store.recorded())
			if _, err := p.inTransaction(locks, func(tx driver.WriteTx) error {
				if _, err := adapter.Plan(p.ctx, "neverIssuedChallengeHandle0123", request(a, "x", approver)); !errors.Is(err, errTripwire) {
					return fmt.Errorf("a plan inside the transaction = %v, want the tripwire", err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if got := p.store.recorded()[before:]; len(got) != 1 || got[0] != "Meta" {
				t.Fatalf("violations %v, want exactly the Meta positive control", got)
			}
			p.store.mu.Lock()
			p.store.violations = p.store.violations[:before]
			p.store.mu.Unlock()
		})
	})
}

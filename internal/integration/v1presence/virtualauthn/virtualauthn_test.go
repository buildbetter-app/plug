package virtualauthn_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/integration/v1presence/virtualauthn"
)

const (
	testRPID         = "plug.test"
	testOrigin       = "https://confirm.plug.test"
	testInstallation = "production"
)

// fixture is one production relying-party configuration, one fixture-only
// operator trust root and a fixed clock sample.
type fixture struct {
	rp       presence.RelyingParty
	operator *virtualauthn.Operator
	now      time.Time
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	operator, err := virtualauthn.NewOperator()
	if err != nil {
		t.Fatal(err)
	}
	return fixture{
		rp:       presence.RelyingParty{ID: testRPID, Origins: []string{testOrigin}},
		operator: operator,
		now:      time.Date(2026, 12, 2, 20, 0, 0, 0, time.UTC),
	}
}

func (f fixture) authenticator(t *testing.T) *virtualauthn.Authenticator {
	t.Helper()
	a, err := virtualauthn.New(testRPID, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// enroll admits a's credential for owner through the production operator
// enrollment verifier, the check the trusted offline host route runs.
func (f fixture) enroll(t *testing.T, a *virtualauthn.Authenticator, owner model.Ref) presence.Authenticator {
	t.Helper()
	canonical, signature, err := f.operator.Enroll(a, testInstallation, testRPID, owner, f.now)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := f.operator.Trust().VerifyEnrollment(canonical, signature, f.rp, testInstallation, f.now)
	if err != nil {
		t.Fatalf("VerifyEnrollment: %v", err)
	}
	return enrolled
}

func person(id string) model.Ref { return model.RefByID(id, "") }

func nonce(t *testing.T) []byte {
	t.Helper()
	n := make([]byte, 32)
	if _, err := rand.Read(n); err != nil {
		t.Fatal(err)
	}
	return n
}

func decode(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		t.Fatalf("%q is not unpadded base64url: %v", value, err)
	}
	return raw
}

func mustAssert(t *testing.T, a *virtualauthn.Authenticator, opts presence.RequestOptions, mutations ...virtualauthn.Mutation) presence.AssertionResponse {
	t.Helper()
	response, err := a.Assert(opts, mutations...)
	if err != nil {
		t.Fatalf("Assert: %v", err)
	}
	return response
}

func publicKeyOf(t *testing.T, a *virtualauthn.Authenticator) *ecdsa.PublicKey {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(a.PublicKeyPKIX())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		t.Fatalf("credential key is not P-256: %T", parsed)
	}
	return key
}

// signedBy checks, independently of the production verifier, that response
// carries an ES256 signature by a's key over its own
// authenticatorData || SHA-256(clientDataJSON).
func signedBy(t *testing.T, a *virtualauthn.Authenticator, response presence.AssertionResponse) bool {
	t.Helper()
	clientDataHash := sha256.Sum256(decode(t, response.Response.ClientDataJSON))
	digest := sha256.Sum256(append(decode(t, response.Response.AuthenticatorData), clientDataHash[:]...))
	return ecdsa.VerifyASN1(publicKeyOf(t, a), digest[:], decode(t, response.Response.Signature))
}

func counterOf(t *testing.T, response presence.AssertionResponse) uint32 {
	t.Helper()
	authData := decode(t, response.Response.AuthenticatorData)
	if len(authData) != 37 {
		t.Fatalf("authenticatorData has %d bytes, want 37", len(authData))
	}
	return binary.BigEndian.Uint32(authData[33:])
}

func declinedReason(err error) string {
	var declined *virtualauthn.CeremonyError
	if !errors.As(err, &declined) {
		return ""
	}
	return declined.Reason
}

func TestNewAuthenticatorCredential(t *testing.T) {
	f := newFixture(t)
	a := f.authenticator(t)
	raw := decode(t, a.CredentialID())
	if len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != a.CredentialID() {
		t.Fatalf("credential ID %q is not 32 bytes of canonical unpadded base64url", a.CredentialID())
	}
	publicKeyOf(t, a)
	if a.Counter() != 0 {
		t.Fatalf("a new authenticator counter is %d, want 0", a.Counter())
	}
	b := f.authenticator(t)
	if a.CredentialID() == b.CredentialID() || a.PublicKeyPKIX() == b.PublicKeyPKIX() {
		t.Fatal("two authenticators share a credential ID or key")
	}
	for _, args := range [][2]string{{"", testOrigin}, {testRPID, ""}} {
		if _, err := virtualauthn.New(args[0], args[1]); err == nil {
			t.Fatalf("New(%q, %q) succeeded", args[0], args[1])
		}
	}
}

// TestOrdinaryAssertionWireBytes checks the ordinary ceremony byte for byte
// without the production verifier.
func TestOrdinaryAssertionWireBytes(t *testing.T) {
	f := newFixture(t)
	a := f.authenticator(t)
	n := nonce(t)
	opts := f.rp.Options(n, []string{a.CredentialID()})

	for counter := uint32(1); counter <= 2; counter++ {
		var ordinary virtualauthn.Ceremony
		response := mustAssert(t, a, opts, func(c *virtualauthn.Ceremony) { ordinary = *c })
		want := virtualauthn.Ceremony{
			RPID: testRPID, Type: "webauthn.get", Challenge: opts.Challenge, Origin: testOrigin,
			UserPresent: true, UserVerified: true, Counter: counter, CredentialID: a.CredentialID(), Signer: a,
		}
		if ordinary != want {
			t.Fatalf("ordinary ceremony = %+v, want %+v", ordinary, want)
		}
		if response.ID != a.CredentialID() || response.RawID != response.ID || response.Type != "public-key" || response.Response.UserHandle != "" {
			t.Fatalf("assertion %d descriptor = %+v", counter, response)
		}
		clientDataJSON := decode(t, response.Response.ClientDataJSON)
		wantClientData := `{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(n) +
			`","origin":"https://confirm.plug.test","crossOrigin":false}`
		if string(clientDataJSON) != wantClientData {
			t.Fatalf("clientDataJSON = %s, want %s", clientDataJSON, wantClientData)
		}
		authData := decode(t, response.Response.AuthenticatorData)
		rpIDHash := sha256.Sum256([]byte(testRPID))
		if len(authData) != 37 || !bytes.Equal(authData[:32], rpIDHash[:]) || authData[32] != 0x05 || counterOf(t, response) != counter {
			t.Fatalf("authenticatorData = %x, want rpIdHash || 05 || %08x", authData, counter)
		}
		if !signedBy(t, a, response) {
			t.Fatalf("assertion %d signature does not verify under the credential key", counter)
		}
		if a.Counter() != counter {
			t.Fatalf("stored counter = %d, want %d", a.Counter(), counter)
		}
	}
}

func TestCeremonyPreconditions(t *testing.T) {
	f := newFixture(t)
	a := f.authenticator(t)
	other := f.authenticator(t)
	n := nonce(t)
	offered := f.rp.Options(n, []string{a.CredentialID()})
	foreignRP := offered
	foreignRP.RPID = "other.test"
	notOffered := f.rp.Options(n, []string{other.CredentialID()})
	wrongDescriptor := offered
	wrongDescriptor.AllowCredentials = []presence.AllowedCredential{{Type: "password", ID: a.CredentialID()}}
	emptyAllowList := f.rp.Options(n, nil)
	preferred := offered
	preferred.UserVerification = "preferred"

	cases := []struct {
		name      string
		opts      presence.RequestOptions
		mutations []virtualauthn.Mutation
		reason    string
	}{
		{"options for another relying party", foreignRP, nil, virtualauthn.DeclinedRelyingParty},
		{"credential not offered", notOffered, nil, virtualauthn.DeclinedNotOffered},
		{"descriptor of another type", wrongDescriptor, nil, virtualauthn.DeclinedNotOffered},
		{"empty allow list", emptyAllowList, nil, virtualauthn.DeclinedNotOffered},
		{"presented credential not offered", offered, []virtualauthn.Mutation{virtualauthn.WithCredentialID(other.CredentialID())}, virtualauthn.DeclinedNotOffered},
		{"user verification not required", preferred, nil, virtualauthn.DeclinedUserVerification},
		{"allow list ignored, user verification still required", preferred, []virtualauthn.Mutation{virtualauthn.IgnoreAllowList()}, virtualauthn.DeclinedUserVerification},
		{"no signer", offered, []virtualauthn.Mutation{virtualauthn.SignWith(nil)}, virtualauthn.DeclinedNoSigner},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			response, err := a.Assert(tc.opts, tc.mutations...)
			if got := declinedReason(err); got != tc.reason {
				t.Fatalf("Assert error = %v, want a declined ceremony %q", err, tc.reason)
			}
			if !reflect.DeepEqual(response, presence.AssertionResponse{}) {
				t.Fatalf("a declined ceremony returned %+v", response)
			}
			if a.Counter() != 0 {
				t.Fatalf("a declined ceremony advanced the counter to %d", a.Counter())
			}
		})
	}

	rpIDHash := sha256.Sum256([]byte(testRPID))
	for i, opts := range []presence.RequestOptions{foreignRP, notOffered, emptyAllowList} {
		response := mustAssert(t, a, opts, virtualauthn.IgnoreAllowList())
		authData := decode(t, response.Response.AuthenticatorData)
		if response.ID != a.CredentialID() || !bytes.Equal(authData[:32], rpIDHash[:]) || !signedBy(t, a, response) {
			t.Fatalf("IgnoreAllowList assertion %d = %+v", i, response)
		}
	}
	if a.Counter() != 3 {
		t.Fatalf("stored counter = %d, want 3", a.Counter())
	}
}

func TestSignatureCounter(t *testing.T) {
	f := newFixture(t)
	a := f.authenticator(t)
	opts := f.rp.Options(nonce(t), []string{a.CredentialID()})
	steps := []struct {
		mutations      []virtualauthn.Mutation
		signed, stored uint32
	}{
		{nil, 1, 1},
		{[]virtualauthn.Mutation{virtualauthn.WithCounter(10)}, 10, 10},
		{nil, 11, 11},
		{[]virtualauthn.Mutation{virtualauthn.WithCounter(3)}, 3, 11},
		{[]virtualauthn.Mutation{virtualauthn.WithCounter(11)}, 11, 11},
		{nil, 12, 12},
		{[]virtualauthn.Mutation{virtualauthn.WithCounter(0)}, 0, 12},
		{[]virtualauthn.Mutation{virtualauthn.WithCounter(math.MaxUint32)}, math.MaxUint32, math.MaxUint32},
	}
	for i, step := range steps {
		response := mustAssert(t, a, opts, step.mutations...)
		if got := counterOf(t, response); got != step.signed {
			t.Fatalf("step %d signed counter %d, want %d", i, got, step.signed)
		}
		if got := a.Counter(); got != step.stored {
			t.Fatalf("step %d stored counter %d, want %d", i, got, step.stored)
		}
	}
	if _, err := a.Assert(opts); declinedReason(err) != virtualauthn.DeclinedCounterExhausted {
		t.Fatalf("Assert with an exhausted counter = %v", err)
	}
	if a.Counter() != math.MaxUint32 {
		t.Fatalf("an exhausted counter moved to %d", a.Counter())
	}
}

func TestConcurrentAssertionsUseDistinctCounters(t *testing.T) {
	f := newFixture(t)
	owner := person("person-alice")
	a := f.authenticator(t)
	enrolled := f.enroll(t, a, owner)
	n := nonce(t)
	expect := presence.Expectation{Challenge: n, AllowCredentials: []string{a.CredentialID()}, Owner: owner}
	opts := f.rp.Options(n, expect.AllowCredentials)

	const workers = 16
	counters := make(chan uint32, workers)
	failures := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			response, err := a.Assert(opts)
			if err != nil {
				failures <- err
				return
			}
			verified, err := f.rp.VerifyAssertion(expect, enrolled, response)
			if err != nil {
				failures <- err
				return
			}
			counters <- verified.SignCount
		})
	}
	wg.Wait()
	close(counters)
	close(failures)
	for err := range failures {
		t.Fatal(err)
	}
	seen := map[uint32]bool{}
	for counter := range counters {
		seen[counter] = true
	}
	for counter := uint32(1); counter <= workers; counter++ {
		if !seen[counter] {
			t.Fatalf("counters %v miss %d", seen, counter)
		}
	}
	if len(seen) != workers || a.Counter() != workers {
		t.Fatalf("counters %v, stored %d, want 1..%d", seen, a.Counter(), workers)
	}
}

func TestCorruptSignatureFlipsOneBit(t *testing.T) {
	f := newFixture(t)
	a := f.authenticator(t)
	response := mustAssert(t, a, f.rp.Options(nonce(t), []string{a.CredentialID()}), virtualauthn.CorruptSignature())
	if signedBy(t, a, response) {
		t.Fatal("a corrupted signature verifies")
	}
	signature := decode(t, response.Response.Signature)
	signature[len(signature)-1] ^= 0x01
	response.Response.Signature = base64.RawURLEncoding.EncodeToString(signature)
	if !signedBy(t, a, response) {
		t.Fatal("restoring the flipped bit does not yield the genuine signature")
	}
}

func TestOperatorEnrollmentAdmitsCredential(t *testing.T) {
	f := newFixture(t)
	a := f.authenticator(t)
	owner := person("person-alice")
	canonical, signature, err := f.operator.Enroll(a, testInstallation, testRPID, owner, f.now)
	if err != nil {
		t.Fatal(err)
	}

	var statement presence.EnrollmentStatement
	if err := json.Unmarshal(canonical, &statement); err != nil {
		t.Fatal(err)
	}
	if again, err := presence.CanonicalEnrollment(statement); err != nil || !bytes.Equal(again, canonical) {
		t.Fatalf("Enroll did not return the canonical statement: %s", canonical)
	}
	statementNonce, nonceErr := base64.RawURLEncoding.DecodeString(statement.Nonce)
	switch {
	case statement.Installation != testInstallation || statement.RPID != testRPID:
		t.Fatalf("statement scope = %q/%q", statement.Installation, statement.RPID)
	case statement.CredentialID != a.CredentialID() || statement.PublicKey != a.PublicKeyPKIX() || statement.Algorithm != presence.AlgorithmES256:
		t.Fatalf("statement credential = %+v", statement)
	case !reflect.DeepEqual(statement.Owner, owner):
		t.Fatalf("statement owner = %+v", statement.Owner)
	case !reflect.DeepEqual(statement.OwnerActor, model.PrincipalRef{Kind: "user", ID: "user:person-alice"}):
		t.Fatalf("statement owner actor = %+v", statement.OwnerActor)
	case !statement.IssuedAt.Equal(f.now) || statement.ExpiresAt.Sub(statement.IssuedAt) != virtualauthn.EnrollmentValidity:
		t.Fatalf("statement validity = %s..%s", statement.IssuedAt, statement.ExpiresAt)
	case nonceErr != nil || len(statementNonce) != 32:
		t.Fatalf("statement nonce %q is not 32 bytes of unpadded base64url", statement.Nonce)
	}
	if !ed25519.Verify(f.operator.PublicKey(), presence.EnrollmentSigningInput(canonical), signature) {
		t.Fatal("the statement signature does not verify under the operator key")
	}

	enrolled, err := f.operator.Trust().VerifyEnrollment(canonical, signature, f.rp, testInstallation, f.now)
	if err != nil {
		t.Fatalf("VerifyEnrollment: %v", err)
	}
	digest := sha256.Sum256(canonical)
	want := presence.Authenticator{
		Installation: testInstallation, RPID: testRPID, CredentialID: a.CredentialID(),
		Owner: owner, OwnerActor: model.PrincipalRef{Kind: "user", ID: "user:person-alice"},
		Algorithm: presence.AlgorithmES256, PublicKey: a.PublicKeyPKIX(), SignCount: 0, Status: "active",
		EnrolledAt: f.now,
		Enrollment: presence.Enrollment{
			Route:             presence.EnrollmentRoute,
			OperatorKey:       presence.KeyFingerprint(f.operator.PublicKey()),
			StatementDigest:   hex.EncodeToString(digest[:]),
			AttestationFormat: "none",
		},
	}
	gotJSON, err := json.Marshal(enrolled)
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Fatalf("enrolled record = %s, want %s", gotJSON, wantJSON)
	}

	again, _, err := f.operator.Enroll(a, testInstallation, testRPID, owner, f.now)
	if err != nil || bytes.Equal(again, canonical) {
		t.Fatalf("a second statement repeats the first: %v", err)
	}

	trust := f.operator.Trust()
	trust.Keys[0][0] ^= 0xff
	key := f.operator.PublicKey()
	key[0] ^= 0xff
	if _, err := f.operator.Trust().VerifyEnrollment(canonical, signature, f.rp, testInstallation, f.now); err != nil {
		t.Fatalf("altering handed-out key copies changed the operator: %v", err)
	}
}

func TestEnrollmentRefusals(t *testing.T) {
	f := newFixture(t)
	alice := f.authenticator(t)
	aliceNode := person("person-alice")
	stranger, err := virtualauthn.NewOperator()
	if err != nil {
		t.Fatal(err)
	}

	// signed returns the fixture-signed ordinary statement of alice's
	// credential after mutate, canonicalized by the production encoder.
	signed := func(t *testing.T, mutate func(*presence.EnrollmentStatement)) ([]byte, []byte) {
		t.Helper()
		statement, err := alice.EnrollmentStatement(testInstallation, testRPID, aliceNode, f.now)
		if err != nil {
			t.Fatal(err)
		}
		mutate(&statement)
		canonical, signature, err := f.operator.Sign(statement)
		if err != nil {
			t.Fatal(err)
		}
		return canonical, signature
	}
	unchanged := func(*presence.EnrollmentStatement) {}
	// rewritten signs bytes rewritten from the ordinary canonical statement,
	// so the operator signature itself is valid.
	rewritten := func(t *testing.T, rewrite func([]byte) []byte) ([]byte, []byte) {
		t.Helper()
		canonical, _ := signed(t, unchanged)
		raw := rewrite(canonical)
		if bytes.Equal(raw, canonical) {
			t.Fatal("the rewrite changed nothing")
		}
		return raw, f.operator.SignRaw(raw)
	}

	type submission struct {
		canonical, signature []byte
		trust                presence.OperatorTrust
		installation         string
		now                  time.Time
	}
	submit := func(canonical, signature []byte) submission {
		return submission{canonical: canonical, signature: signature, trust: f.operator.Trust(), installation: testInstallation, now: f.now}
	}
	statementWith := func(mutate func(*presence.EnrollmentStatement)) func(*testing.T) submission {
		return func(t *testing.T) submission { return submit(signed(t, mutate)) }
	}
	enrolledFor := func(installation, rpID string) func(*testing.T) submission {
		return func(t *testing.T) submission {
			canonical, signature, err := f.operator.Enroll(alice, installation, rpID, aliceNode, f.now)
			if err != nil {
				t.Fatal(err)
			}
			return submit(canonical, signature)
		}
	}
	rewrite := func(change func([]byte) []byte) func(*testing.T) submission {
		return func(t *testing.T) submission { return submit(rewritten(t, change)) }
	}

	cases := []struct {
		name  string
		build func(t *testing.T) submission
		want  string
	}{
		{"untrusted operator key", func(t *testing.T) submission {
			canonical, signature, err := stranger.Enroll(alice, testInstallation, testRPID, aliceNode, f.now)
			if err != nil {
				t.Fatal(err)
			}
			return submit(canonical, signature)
		}, "not from a trusted operator"},
		{"no trusted operator key", func(t *testing.T) submission {
			s := submit(signed(t, unchanged))
			s.trust = presence.OperatorTrust{}
			return s
		}, "not from a trusted operator"},
		{"statement altered after signing", func(t *testing.T) submission {
			canonical, signature := signed(t, unchanged)
			var statement presence.EnrollmentStatement
			if err := json.Unmarshal(canonical, &statement); err != nil {
				t.Fatal(err)
			}
			statement.Owner = person("person-mallory")
			statement.OwnerActor = model.PrincipalRef{Kind: "user", ID: "user:person-mallory"}
			altered, err := presence.CanonicalEnrollment(statement)
			if err != nil {
				t.Fatal(err)
			}
			return submit(altered, signature)
		}, "not from a trusted operator"},
		{"statement for another installation", enrolledFor("staging", testRPID), "another installation or relying party"},
		{"statement presented to another installation", func(t *testing.T) submission {
			s := submit(signed(t, unchanged))
			s.installation = "staging"
			return s
		}, "another installation or relying party"},
		{"statement for another relying party", enrolledFor(testInstallation, "other.test"), "another installation or relying party"},
		{"expired statement", func(t *testing.T) submission {
			s := submit(signed(t, unchanged))
			s.now = f.now.Add(virtualauthn.EnrollmentValidity)
			return s
		}, "not current"},
		{"statement issued in the future", func(t *testing.T) submission {
			s := submit(signed(t, unchanged))
			s.now = f.now.Add(-time.Second)
			return s
		}, "not current"},
		{"statement valid for too long", statementWith(func(s *presence.EnrollmentStatement) {
			s.ExpiresAt = s.IssuedAt.Add(presence.MaxEnrollmentValidity + time.Second)
		}), "not current"},
		{"owner actor names another user", statementWith(func(s *presence.EnrollmentStatement) {
			s.OwnerActor.ID = "user:person-bob"
		}), "owner's direct user actor"},
		{"owner actor is not a user", statementWith(func(s *presence.EnrollmentStatement) {
			s.OwnerActor = model.PrincipalRef{Kind: "agent", ID: "agent:person-alice", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:person-alice"}}
		}), "owner's direct user actor"},
		{"owner actor carries a sponsor", statementWith(func(s *presence.EnrollmentStatement) {
			s.OwnerActor.Sponsor = &model.PrincipalRef{Kind: "service", ID: "service:ci"}
		}), "owner's direct user actor"},
		{"owner actor carries caveats", statementWith(func(s *presence.EnrollmentStatement) {
			s.OwnerActor.Caveats = map[string]any{"scope": "release"}
		}), "owner's direct user actor"},
		{"owner on another branch", statementWith(func(s *presence.EnrollmentStatement) {
			s.Owner = model.RefByID("person-alice", "1")
		}), "branch-zero node"},
		{"non-canonical: indented", rewrite(func(canonical []byte) []byte {
			var out bytes.Buffer
			if err := json.Indent(&out, canonical, "", "  "); err != nil {
				return nil
			}
			return out.Bytes()
		}), "not canonical"},
		{"non-canonical: members out of order", rewrite(reverseMembers), "not canonical"},
		{"non-canonical: unknown member", rewrite(func(canonical []byte) []byte {
			return append([]byte(`{"extra":true,`), canonical[1:]...)
		}), "not canonical"},
		{"non-canonical: duplicate member", rewrite(func(canonical []byte) []byte {
			return append([]byte(`{"installation":"staging",`), canonical[1:]...)
		}), "not canonical"},
		{"non-canonical: escaped member name", rewrite(func(canonical []byte) []byte {
			// 0x5c is a backslash: the member name spelled with a JSON
			// unicode escape for its first letter.
			escaped := append([]byte{'"', 0x5c}, `u0069nstallation":`...)
			return bytes.Replace(canonical, []byte(`"installation":`), escaped, 1)
		}), "not canonical"},
		{"malformed statement", rewrite(func([]byte) []byte { return []byte("not a statement") }), "malformed"},
		{"unsupported algorithm", statementWith(func(s *presence.EnrollmentStatement) { s.Algorithm = -8 }), "algorithm is unsupported"},
		{"short credential ID", statementWith(func(s *presence.EnrollmentStatement) {
			s.CredentialID = base64.RawURLEncoding.EncodeToString(make([]byte, 8))
		}), "credential ID is invalid"},
		{"credential key is not P-256", func(t *testing.T) submission {
			key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			return submit(signed(t, func(s *presence.EnrollmentStatement) { s.PublicKey = base64.StdEncoding.EncodeToString(der) }))
		}, "public key is invalid"},
		{"short nonce", statementWith(func(s *presence.EnrollmentStatement) { s.Nonce = "short" }), "nonce is invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.build(t)
			enrolled, err := s.trust.VerifyEnrollment(s.canonical, s.signature, f.rp, s.installation, s.now)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("VerifyEnrollment error = %v, want one containing %q", err, tc.want)
			}
			if !reflect.DeepEqual(enrolled, presence.Authenticator{}) {
				t.Fatalf("a refused enrollment returned a record: %+v", enrolled)
			}
		})
	}
}

// reverseMembers re-emits a JSON object with its members in reverse
// lexical order: the same statement, not in RFC 8785 member order.
func reverseMembers(canonical []byte) []byte {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &members); err != nil {
		return nil
	}
	names := make([]string, 0, len(members))
	for name := range members {
		names = append(names, name)
	}
	slices.Sort(names)
	slices.Reverse(names)
	var out bytes.Buffer
	out.WriteByte('{')
	for i, name := range names {
		if i > 0 {
			out.WriteByte(',')
		}
		encoded, err := json.Marshal(name)
		if err != nil {
			return nil
		}
		out.Write(encoded)
		out.WriteByte(':')
		out.Write(members[name])
	}
	out.WriteByte('}')
	return out.Bytes()
}

func TestVerifierAcceptsOrdinaryAssertion(t *testing.T) {
	f := newFixture(t)
	owner := person("person-alice")
	a := f.authenticator(t)
	enrolled := f.enroll(t, a, owner)
	for round := uint32(1); round <= 2; round++ {
		n := nonce(t)
		opts := f.rp.Options(n, []string{a.CredentialID()})
		if opts.RPID != testRPID || opts.UserVerification != "required" || len(opts.AllowCredentials) != 1 {
			t.Fatalf("request options = %+v", opts)
		}
		// Carry the assertion through its JSON wire form, as the trusted
		// confirmation surface posts it.
		wire, err := json.Marshal(mustAssert(t, a, opts))
		if err != nil {
			t.Fatal(err)
		}
		var posted presence.AssertionResponse
		decoder := json.NewDecoder(bytes.NewReader(wire))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&posted); err != nil {
			t.Fatal(err)
		}
		verified, err := f.rp.VerifyAssertion(presence.Expectation{Challenge: n, AllowCredentials: []string{a.CredentialID()}, Owner: owner}, enrolled, posted)
		if err != nil {
			t.Fatalf("round %d: VerifyAssertion: %v", round, err)
		}
		clientDataHash := sha256.Sum256(decode(t, posted.Response.ClientDataJSON))
		want := presence.VerifiedAssertion{
			CredentialID: a.CredentialID(), SignCount: round, UserPresent: true, UserVerified: true,
			RPID: testRPID, Origin: testOrigin, ClientDataDigest: hex.EncodeToString(clientDataHash[:]),
			AssertionDigest: verified.AssertionDigest,
		}
		if verified != want {
			t.Fatalf("round %d: verified = %+v, want %+v", round, verified, want)
		}
		if digest, err := hex.DecodeString(verified.AssertionDigest); err != nil || len(digest) != sha256.Size {
			t.Fatalf("round %d: assertion digest %q", round, verified.AssertionDigest)
		}
		// Seal the accepted counter as the host does on confirmation.
		enrolled.SignCount = verified.SignCount
	}
}

func TestVerifierRefusals(t *testing.T) {
	f := newFixture(t)
	aliceNode, bobNode := person("person-alice"), person("person-bob")
	alice, bob := f.authenticator(t), f.authenticator(t)
	aliceEnrolled := f.enroll(t, alice, aliceNode)
	bobEnrolled := f.enroll(t, bob, bobNode)

	type attempt struct {
		expect   presence.Expectation
		enrolled presence.Authenticator
		response presence.AssertionResponse
	}
	// offer issues a fresh challenge for alice that offers her credential,
	// as auth.stepUp.begin does.
	offer := func(t *testing.T) (presence.RequestOptions, presence.Expectation) {
		t.Helper()
		n := nonce(t)
		allow := []string{alice.CredentialID()}
		return f.rp.Options(n, allow), presence.Expectation{Challenge: n, AllowCredentials: allow, Owner: aliceNode}
	}
	// answered answers a fresh challenge for alice with by's authenticator,
	// verified against the enrolled record the host would load.
	answered := func(by *virtualauthn.Authenticator, enrolled presence.Authenticator, mutations ...virtualauthn.Mutation) func(*testing.T) attempt {
		return func(t *testing.T) attempt {
			opts, expect := offer(t)
			return attempt{expect: expect, enrolled: enrolled, response: mustAssert(t, by, opts, mutations...)}
		}
	}
	// sealed verifies one ordinary assertion and returns it with alice's
	// record carrying its accepted counter, as the host seals it.
	sealed := func(t *testing.T) (presence.AssertionResponse, presence.Expectation, presence.Authenticator) {
		t.Helper()
		opts, expect := offer(t)
		response := mustAssert(t, alice, opts)
		verified, err := f.rp.VerifyAssertion(expect, aliceEnrolled, response)
		if err != nil {
			t.Fatalf("VerifyAssertion before sealing: %v", err)
		}
		record := aliceEnrolled
		record.SignCount = verified.SignCount
		return response, expect, record
	}
	counted := func(counter func(sealed uint32) uint32) func(*testing.T) attempt {
		return func(t *testing.T) attempt {
			_, _, record := sealed(t)
			opts, expect := offer(t)
			return attempt{expect: expect, enrolled: record, response: mustAssert(t, alice, opts, virtualauthn.WithCounter(counter(record.SignCount)))}
		}
	}

	cases := []struct {
		name  string
		build func(t *testing.T) attempt
		// signer, when set, genuinely signed the response over its own
		// bytes, so the refusal is caused by the named input alone.
		signer *virtualauthn.Authenticator
		class  presence.Class
		reason string
	}{
		{"wrong signature: corrupted", answered(alice, aliceEnrolled, virtualauthn.CorruptSignature()), nil, presence.ClassWrong, "signature"},
		{"wrong signature: another key", answered(alice, aliceEnrolled, virtualauthn.SignWith(bob)), bob, presence.ClassWrong, "signature"},
		{"wrong origin", answered(alice, aliceEnrolled, virtualauthn.WithOrigin("https://evil.plug.test")), alice, presence.ClassWrong, "origin"},
		{"wrong origin: trailing slash", answered(alice, aliceEnrolled, virtualauthn.WithOrigin(testOrigin+"/")), alice, presence.ClassWrong, "origin"},
		{"wrong origin: plain http", answered(alice, aliceEnrolled, virtualauthn.WithOrigin("http://confirm.plug.test")), alice, presence.ClassWrong, "origin"},
		{"wrong rpId", answered(alice, aliceEnrolled, virtualauthn.WithRPID("evil.test")), alice, presence.ClassWrong, "rp_id"},
		{"wrong rpId: origin host", answered(alice, aliceEnrolled, virtualauthn.WithRPID("confirm.plug.test")), alice, presence.ClassWrong, "rp_id"},
		{"wrong type", answered(alice, aliceEnrolled, virtualauthn.WithType("webauthn.create")), alice, presence.ClassWrong, "client_data_type"},
		{"missing user verification", answered(alice, aliceEnrolled, virtualauthn.WithoutUserVerification()), alice, presence.ClassWrong, "user_verification"},
		{"missing user presence", answered(alice, aliceEnrolled, virtualauthn.WithoutUserPresence()), alice, presence.ClassWrong, "user_presence"},
		{"wrong challenge: assertion for another challenge", func(t *testing.T) attempt {
			_, expect := offer(t)
			other, _ := offer(t)
			return attempt{expect: expect, enrolled: aliceEnrolled, response: mustAssert(t, alice, other)}
		}, alice, presence.ClassWrong, "challenge"},
		{"wrong challenge: substituted", func(t *testing.T) attempt {
			return answered(alice, aliceEnrolled, virtualauthn.WithChallenge(base64.RawURLEncoding.EncodeToString(nonce(t))))(t)
		}, alice, presence.ClassWrong, "challenge"},
		{"wrong challenge: padded encoding", func(t *testing.T) attempt {
			opts, expect := offer(t)
			padded := base64.URLEncoding.EncodeToString(expect.Challenge)
			return attempt{expect: expect, enrolled: aliceEnrolled, response: mustAssert(t, alice, opts, virtualauthn.WithChallenge(padded))}
		}, alice, presence.ClassWrong, "challenge"},
		{"other principal's credential: enrolled to another owner", func(t *testing.T) attempt {
			n := nonce(t)
			allow := []string{bob.CredentialID()}
			return attempt{
				expect:   presence.Expectation{Challenge: n, AllowCredentials: allow, Owner: aliceNode},
				enrolled: bobEnrolled,
				response: mustAssert(t, bob, f.rp.Options(n, allow)),
			}
		}, bob, presence.ClassWrong, "credential_owner"},
		{"other principal's credential: not offered", answered(bob, bobEnrolled, virtualauthn.IgnoreAllowList()), bob, presence.ClassWrong, "credential_not_allowed"},
		{"other principal's key under this credential ID", answered(bob, aliceEnrolled, virtualauthn.WithCredentialID(alice.CredentialID())), bob, presence.ClassWrong, "signature"},
		{"cross origin", answered(alice, aliceEnrolled, virtualauthn.WithCrossOrigin()), alice, presence.ClassWrong, "cross_origin"},
		{"missing assertion", func(t *testing.T) attempt {
			_, expect := offer(t)
			return attempt{expect: expect, enrolled: aliceEnrolled}
		}, nil, presence.ClassMissing, "assertion_absent"},
		{"replayed assertion after its counter was sealed", func(t *testing.T) attempt {
			response, expect, record := sealed(t)
			return attempt{expect: expect, enrolled: record, response: response}
		}, alice, presence.ClassReplayed, "sign_count"},
		{"non-increasing sign count: repeated", counted(func(sealed uint32) uint32 { return sealed }), alice, presence.ClassReplayed, "sign_count"},
		{"non-increasing sign count: lower", counted(func(sealed uint32) uint32 { return sealed - 1 }), alice, presence.ClassReplayed, "sign_count"},
		{"non-increasing sign count: zero after counting", counted(func(uint32) uint32 { return 0 }), alice, presence.ClassReplayed, "sign_count"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			at := tc.build(t)
			if tc.signer != nil && !signedBy(t, tc.signer, at.response) {
				t.Fatal("the response is not genuinely signed by the expected key")
			}
			verified, err := f.rp.VerifyAssertion(at.expect, at.enrolled, at.response)
			if err == nil {
				t.Fatalf("VerifyAssertion accepted: %+v", verified)
			}
			class, reason, ok := presence.RefusalOf(err)
			if !ok || class != tc.class || reason != tc.reason {
				t.Fatalf("refusal = (%q, %q, %t) from %v, want (%q, %q)", class, reason, ok, err, tc.class, tc.reason)
			}
			var failure *model.Error
			if !errors.As(err, &failure) || failure.Data.Code != presence.CodeHumanPresenceRequired || !failure.NotRetryable {
				t.Fatalf("refusal is not a non-retryable human_presence_required error: %#v", err)
			}
			if verified != (presence.VerifiedAssertion{}) {
				t.Fatalf("a refusal returned authority: %+v", verified)
			}
		})
	}
}

// TestMalleatedSignatureIsRefusedByTheSealedCounter documents that an ES256
// signature (r, s) has a second valid form (r, n-s). The production verifier
// accepts it with a different AssertionDigest, so an assertion digest is not
// a replay key; the sealed sign count (with the single-use challenge) is what
// refuses the resubmission.
func TestMalleatedSignatureIsRefusedByTheSealedCounter(t *testing.T) {
	f := newFixture(t)
	owner := person("person-alice")
	a := f.authenticator(t)
	enrolled := f.enroll(t, a, owner)
	n := nonce(t)
	expect := presence.Expectation{Challenge: n, AllowCredentials: []string{a.CredentialID()}, Owner: owner}
	response := mustAssert(t, a, f.rp.Options(n, expect.AllowCredentials))
	first, err := f.rp.VerifyAssertion(expect, enrolled, response)
	if err != nil {
		t.Fatal(err)
	}

	var signature struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(decode(t, response.Response.Signature), &signature); err != nil || len(rest) != 0 {
		t.Fatalf("signature is not one ASN.1 sequence: %v", err)
	}
	signature.S = new(big.Int).Sub(elliptic.P256().Params().N, signature.S)
	der, err := asn1.Marshal(signature)
	if err != nil {
		t.Fatal(err)
	}
	malleated := response
	malleated.Response.Signature = base64.RawURLEncoding.EncodeToString(der)
	if malleated.Response.Signature == response.Response.Signature || !signedBy(t, a, malleated) {
		t.Fatal("the (r, n-s) form is not a distinct valid signature")
	}

	second, err := f.rp.VerifyAssertion(expect, enrolled, malleated)
	if err != nil {
		t.Fatalf("VerifyAssertion refused the (r, n-s) form before sealing: %v", err)
	}
	if second.AssertionDigest == first.AssertionDigest {
		t.Fatal("the (r, n-s) form has the same assertion digest")
	}
	enrolled.SignCount = first.SignCount
	_, err = f.rp.VerifyAssertion(expect, enrolled, malleated)
	if class, reason, ok := presence.RefusalOf(err); !ok || class != presence.ClassReplayed || reason != "sign_count" {
		t.Fatalf("after sealing, refusal = (%q, %q, %t) from %v", class, reason, ok, err)
	}
}

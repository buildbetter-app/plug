package v1presence_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/gowebpki/jcs"
)

// independentDigests recomputes the request binding digests in the test from
// the exact params bytes, without the production helper.
func independentDigests(t *testing.T, params map[string]any) (string, string) {
	t.Helper()
	members := map[string]any{}
	for k, v := range params {
		if k != "humanPresence" && k != "_meta" {
			members[k] = v
		}
	}
	raw, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	expect, ok := params["expect"]
	if !ok {
		expect = nil
	}
	rawExpect, err := json.Marshal(expect)
	if err != nil {
		t.Fatal(err)
	}
	canonicalExpect, err := jcs.Transform(rawExpect)
	if err != nil {
		t.Fatal(err)
	}
	p := sha256.Sum256(canonical)
	e := sha256.Sum256(canonicalExpect)
	return hex.EncodeToString(p[:]), hex.EncodeToString(e[:])
}

// P3-stepup-positive: begin -> isolated virtual authenticator -> complete
// confirms through loopback HTTP; the challenge readback shows the exact
// bound request and an expiry of at most five minutes.
func TestP3StepUpPositive(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		h := newHost(t, e, "P3-stepup-positive")
		alice := h.ids["alice"]
		op := attestOperation("p3")
		gate := gateBinding("p3")

		before := h.digest()
		begun, r := h.begin("begin", "alice", op, gate)
		h.ok("begin", r)
		afterBegin := h.graphUnchanged("begin", before)
		if afterBegin.Protected == before.Protected {
			t.Fatal("begin did not persist a protected challenge record")
		}

		// The wire result echoes the exact bound request.
		wantParams, wantExpect := independentDigests(t, op.Params)
		if begun.Binding.Method != op.Method || begun.Binding.ParamsDigest != wantParams || begun.Binding.ExpectDigest != wantExpect ||
			begun.Binding.IdempotencyKey != op.Key {
			t.Fatalf("begin binding = %+v, want method %s params %s expect %s key %s", begun.Binding, op.Method, wantParams, wantExpect, op.Key)
		}
		// The echo carries the canonical branch-zero ref form; every field is
		// compared exactly, the ref by ID and canonical branch.
		var echoedGate, sentGate presence.GateBinding
		wantGate, _ := json.Marshal(gate)
		if err := json.Unmarshal(begun.Binding.Gate, &echoedGate); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(wantGate, &sentGate); err != nil {
			t.Fatal(err)
		}
		if echoedGate.Ref.ID != sentGate.Ref.ID || echoedGate.Ref.Branch.String() != sentGate.Ref.Branch.String() || !echoedGate.Ref.IsID() ||
			echoedGate.Epoch != sentGate.Epoch || echoedGate.Statement != sentGate.Statement ||
			echoedGate.PolicyDigest != sentGate.PolicyDigest || echoedGate.WorkloadDigest != sentGate.WorkloadDigest {
			t.Fatalf("gate binding echo = %s, want %s", begun.Binding.Gate, wantGate)
		}
		options := begun.PublicKey
		nonce, err := base64.RawURLEncoding.DecodeString(options.Challenge)
		if err != nil || len(nonce) != 32 {
			t.Fatalf("challenge nonce = %q", options.Challenge)
		}
		if options.RPID != rpID || options.UserVerification != "required" || options.Timeout <= 0 || options.Timeout > presence.MaxLifetime.Milliseconds() ||
			len(options.AllowCredentials) != 1 || options.AllowCredentials[0].Type != "public-key" || options.AllowCredentials[0].ID != alice.authenticator.CredentialID() {
			t.Fatalf("request options = %+v", options)
		}
		lifetime := begun.ExpiresAt.Sub(begun.IssuedAt)
		if lifetime <= 0 || lifetime > 5*time.Minute {
			t.Fatalf("challenge lifetime = %s", lifetime)
		}

		// Labelled store readback of the pending challenge record.
		pending, generation := h.challenge("readback-pending", begun.ChallengeID)
		meta := h.meta()
		b := pending.Binding
		if generation != 1 || pending.State != presence.StatePending || pending.Assurance != nil || pending.Consumption != nil ||
			b.Store != string(meta.StoreID) || b.Incarnation != meta.Incarnation || b.Installation != installation ||
			b.Method != op.Method || b.ParamsDigest != wantParams || b.ExpectDigest != wantExpect || b.IdempotencyKey != op.Key ||
			b.Actor.Kind != "user" || b.Actor.ID != "user:hum-alice" || b.Actor.Sponsor != nil || b.Person.ID != "hum-alice" ||
			b.Issuer != peopleIssuer || b.Subject != alice.subject || b.CredentialID != alice.credential.ID ||
			b.CredentialGeneration != alice.credential.Generation || b.BindingGeneration == 0 || b.IssuerGeneration == 0 ||
			b.Gate == nil || b.Gate.Ref.ID != "rev-p3" || b.Gate.Epoch != 1 || b.Gate.Statement != "approve" ||
			b.Gate.PolicyDigest != gate["policyDigest"] || b.Gate.WorkloadDigest != gate["workloadDigest"] ||
			pending.Nonce != options.Challenge || pending.RPID != rpID || pending.Origin != confirmOrigin ||
			!pending.IssuedAt.Equal(begun.IssuedAt) || !pending.ExpiresAt.Equal(begun.ExpiresAt) ||
			pending.ExpiresAt.Sub(pending.IssuedAt) > presence.MaxLifetime || pending.ExpiresAt.After(alice.credential.ExpiresAt) {
			t.Fatalf("pending challenge readback = %+v", pending)
		}
		if digest, err := b.Digest(); err != nil || digest != begun.BindingDigest || digest != pending.BindingDigest {
			t.Fatalf("binding digest %s / %s / %s (%v)", digest, begun.BindingDigest, pending.BindingDigest, err)
		}

		// The isolated virtual authenticator answers through the verifier's
		// ordinary protocol; the verifier callback seals the assurance.
		assertion := h.assert("alice", options)
		done := h.complete("complete", "alice", begun.ChallengeID, assertion)
		var result struct {
			ChallengeID string    `json:"challengeId"`
			State       string    `json:"state"`
			ConfirmedAt time.Time `json:"confirmedAt"`
			Assurance   struct {
				Verifier     string `json:"verifier"`
				CredentialID string `json:"credentialId"`
				SignCount    uint32 `json:"signCount"`
				UserPresent  bool   `json:"userPresent"`
				UserVerified bool   `json:"userVerified"`
				RPID         string `json:"rpId"`
				Origin       string `json:"origin"`
			} `json:"assurance"`
		}
		if err := json.Unmarshal(h.ok("complete", done), &result); err != nil {
			t.Fatal(err)
		}
		a := result.Assurance
		if result.ChallengeID != begun.ChallengeID || result.State != "confirmed" || a.Verifier != "webauthn" ||
			a.CredentialID != alice.authenticator.CredentialID() || a.SignCount != alice.authenticator.Counter() ||
			!a.UserPresent || !a.UserVerified || a.RPID != rpID || a.Origin != confirmOrigin {
			t.Fatalf("complete result = %+v", result)
		}
		h.graphUnchanged("complete", afterBegin)

		confirmed, generation := h.challenge("readback-confirmed", begun.ChallengeID)
		if generation != 2 || confirmed.State != presence.StateConfirmed || confirmed.Assurance == nil || confirmed.Consumption != nil ||
			confirmed.Assurance.SignCount != a.SignCount || !confirmed.Assurance.UserVerified || !confirmed.Assurance.UserPresent ||
			confirmed.BindingDigest != begun.BindingDigest || !confirmed.Binding.Equal(pending.Binding) {
			t.Fatalf("confirmed challenge readback = %+v", confirmed)
		}
		enrolled, _, err := h.service.EnrolledAuthenticator(h.ctx, alice.authenticator.CredentialID())
		if err != nil || enrolled.SignCount != a.SignCount || enrolled.Owner.ID != "hum-alice" || enrolled.Enrollment.Route != presence.EnrollmentRoute {
			t.Fatalf("enrolled authenticator readback = %+v (%v)", enrolled, err)
		}
		h.ev.readback("readback-authenticator", "enrolled authenticator", map[string]any{"signCount": enrolled.SignCount, "owner": enrolled.Owner, "enrollment": enrolled.Enrollment})

		// The challenge expiry is capped by the credential deadline.
		hank := &identity{label: "hank", issuer: h.people, subject: "hank@people", kind: principal.KindUser, node: nodeRef("hum-hank"), nodeType: "human"}
		if _, err := h.registry.PutNode(h.ctx, principal.Node{Ref: hank.node, Type: "human", Status: principal.StatusActive}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.registry.Bind(h.ctx, peopleIssuer, hank.subject, principal.KindUser, hank.node); err != nil {
			t.Fatal(err)
		}
		h.issueUntil(hank, h.clock.now().Add(90*time.Second))
		h.ids["hank"] = hank
		h.enroll(hank)
		short, r := h.begin("begin-short-credential", "hank", attestOperation("p3-short"), nil)
		h.ok("begin-short-credential", r)
		remaining := hank.credential.ExpiresAt.Sub(short.IssuedAt)
		if !short.ExpiresAt.Equal(hank.credential.ExpiresAt) || remaining <= 0 || remaining >= presence.MaxLifetime ||
			short.PublicKey.Timeout <= 0 || short.PublicKey.Timeout > remaining.Milliseconds() {
			t.Fatalf("short credential challenge: expires %s (credential %s) timeout %dms remaining %s", short.ExpiresAt, hank.credential.ExpiresAt, short.PublicKey.Timeout, remaining)
		}
		capped, _ := h.challenge("readback-capped", short.ChallengeID)
		if !capped.ExpiresAt.Equal(hank.credential.ExpiresAt) {
			t.Fatalf("capped challenge readback expires %s, want %s", capped.ExpiresAt, hank.credential.ExpiresAt)
		}
		// At the deadline the credential itself is refused at admission.
		h.clock.advance(hank.credential.ExpiresAt.Sub(h.clock.now()))
		before = h.digest()
		r = h.call("begin-at-credential-deadline", "hank", "auth.stepUp.begin", beginParams(attestOperation("p3-late"), nil))
		if r.Status != 401 || r.Error == nil || r.Error.Data.Code != "token_expired" {
			t.Fatalf("begin at the credential deadline: HTTP %d %s", r.Status, r.Response)
		}
		h.conserve("begin-at-credential-deadline", before)
	})
}

func canonicalJSON(t *testing.T, raw []byte) []byte {
	t.Helper()
	out, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

package v1presence_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/integration/v1presence/virtualauthn"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// P4-stepup-refusals: wrong, missing and replayed inputs are refused through
// loopback HTTP with typed errors and zero authority change. Every refusal
// leaves the complete durable state (graph plane and protected checkpoints)
// byte-for-byte unchanged, and the same challenge stays usable.
func TestP4StepUpRefusals(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		h := newHost(t, e, "P4-stepup-refusals")
		bob := h.ids["bob"]
		begun, r := h.begin("begin", "alice", attestOperation("p4"), gateBinding("p4"))
		h.ok("begin", r)
		options := begun.PublicKey

		otherNonce := make([]byte, 32)
		if _, err := rand.Read(otherNonce); err != nil {
			t.Fatal(err)
		}
		wrong := []struct {
			step      string
			who       string
			assertion func() *presence.AssertionResponse
			class     presence.Class
			reason    string
		}{
			{"wrong-signature-corrupted", "alice", func() *presence.AssertionResponse {
				return h.assert("alice", options, virtualauthn.CorruptSignature())
			}, presence.ClassWrong, "signature"},
			{"wrong-signature-other-key", "alice", func() *presence.AssertionResponse {
				return h.assert("alice", options, virtualauthn.SignWith(bob.authenticator))
			}, presence.ClassWrong, "signature"},
			{"wrong-origin", "alice", func() *presence.AssertionResponse {
				return h.assert("alice", options, virtualauthn.WithOrigin("https://phish.plug.test"))
			}, presence.ClassWrong, "origin"},
			{"wrong-rp-id", "alice", func() *presence.AssertionResponse {
				return h.assert("alice", options, virtualauthn.WithRPID("evil.test"))
			}, presence.ClassWrong, "rp_id"},
			{"missing-uv", "alice", func() *presence.AssertionResponse {
				return h.assert("alice", options, virtualauthn.WithoutUserVerification())
			}, presence.ClassWrong, "user_verification"},
			{"missing-up", "alice", func() *presence.AssertionResponse {
				return h.assert("alice", options, virtualauthn.WithoutUserPresence())
			}, presence.ClassWrong, "user_presence"},
			{"wrong-challenge", "alice", func() *presence.AssertionResponse {
				return h.assert("alice", options, virtualauthn.WithChallenge(base64.RawURLEncoding.EncodeToString(otherNonce)))
			}, presence.ClassWrong, "challenge"},
			{"wrong-client-data-type", "alice", func() *presence.AssertionResponse {
				return h.assert("alice", options, virtualauthn.WithType("webauthn.create"))
			}, presence.ClassWrong, "client_data_type"},
			{"wrong-cross-origin", "alice", func() *presence.AssertionResponse {
				return h.assert("alice", options, virtualauthn.WithCrossOrigin())
			}, presence.ClassWrong, "cross_origin"},
			{"other-principals-credential", "alice", func() *presence.AssertionResponse {
				return h.assert("bob", options, virtualauthn.IgnoreAllowList())
			}, presence.ClassWrong, "credential_not_allowed"},
			{"other-principal-completes", "bob", func() *presence.AssertionResponse {
				return h.assert("alice", options)
			}, presence.ClassMissing, "challenge_unknown"},
		}
		for _, c := range wrong {
			before := h.digest()
			r := h.complete(c.step, c.who, begun.ChallengeID, c.assertion())
			h.refusedPresence(c.step, r, c.class, c.reason)
			h.conserve(c.step, before)
		}

		// A non-owner learns nothing from a malformed or empty credential id:
		// for a live handle the refusal equals the unknown-handle refusal.
		h.nonOwnerProbes("live", begun.ChallengeID)

		// Neither step-up method has a dry run; a dry-run request is refused
		// rather than performing a real protected write.
		before := h.digest()
		dry := beginParams(attestOperation("p4-dry"), nil)
		dry["_meta"] = map[string]any{"dryRun": true}
		h.refusedCode("begin-dry-run", h.call("begin-dry-run", "alice", "auth.stepUp.begin", dry), "invalid_params")
		h.conserve("begin-dry-run", before)
		r = h.call("complete-dry-run", "alice", "auth.stepUp.complete", map[string]any{"challengeId": begun.ChallengeID,
			"credential": h.assert("alice", options), "_meta": map[string]any{"dryRun": true}})
		h.refusedCode("complete-dry-run", r, "invalid_params")
		h.conserve("complete-dry-run", before)

		// Missing inputs.
		r = h.complete("missing-assertion", "alice", begun.ChallengeID, nil)
		h.refusedPresence("missing-assertion", r, presence.ClassMissing, "assertion_absent")
		h.conserve("missing-assertion", before)
		r = h.complete("missing-challenge-id", "alice", "", h.assert("alice", options))
		h.refusedPresence("missing-challenge-id", r, presence.ClassMissing, "challenge_absent")
		h.conserve("missing-challenge-id", before)
		r = h.complete("unknown-challenge", "alice", "unknownChallengeHandle0123456789", h.assert("alice", options))
		h.refusedPresence("unknown-challenge", r, presence.ClassMissing, "challenge_unknown")
		h.conserve("unknown-challenge", before)

		// Zero authority change: the challenge is still pending and the
		// enrolled counter is unchanged after every refusal.
		pending, generation := h.challenge("readback-after-refusals", begun.ChallengeID)
		if pending.State != presence.StatePending || generation != 1 || pending.Assurance != nil {
			t.Fatalf("refusals changed the challenge: %+v gen %d", pending, generation)
		}
		enrolled, _, err := h.service.EnrolledAuthenticator(h.ctx, h.ids["alice"].authenticator.CredentialID())
		if err != nil || enrolled.SignCount != 0 {
			t.Fatalf("refusals changed the enrolled counter: %+v %v", enrolled, err)
		}

		// Extension outputs are refused: none are requested.
		withExtensions := h.assert("alice", options)
		before = h.digest()
		r = h.call("extension-outputs", "alice", "auth.stepUp.complete", map[string]any{"challengeId": begun.ChallengeID,
			"credential": standardJSON(t, withExtensions, map[string]any{"credProps": map[string]any{"rk": true}})})
		h.refusedPresence("extension-outputs", r, presence.ClassWrong, "extensions")
		h.conserve("extension-outputs", before)

		// The same challenge remains usable, and the standard WebAuthn Level 3
		// AuthenticationResponseJSON shape (authenticatorAttachment and an
		// empty clientExtensionResults) is accepted.
		good := h.assert("alice", options)
		h.ok("confirm-after-refusals", h.call("confirm-after-refusals", "alice", "auth.stepUp.complete", map[string]any{
			"challengeId": begun.ChallengeID, "credential": standardJSON(t, good, map[string]any{})}))

		// The same holds for a confirmed handle.
		h.nonOwnerProbes("confirmed", begun.ChallengeID)

		// Replayed inputs.
		before = h.digest()
		r = h.complete("replayed-assertion", "alice", begun.ChallengeID, good)
		h.refusedPresence("replayed-assertion", r, presence.ClassReplayed, "challenge_confirmed")
		h.conserve("replayed-assertion", before)

		second, r := h.begin("begin-second", "alice", attestOperation("p4-second"), gateBinding("p4-second"))
		h.ok("begin-second", r)
		before = h.digest()
		r = h.complete("reused-assertion", "alice", second.ChallengeID, good)
		h.refusedPresence("reused-assertion", r, presence.ClassReplayed, "assertion_reused")
		h.conserve("reused-assertion", before)

		stored, _, err := h.service.EnrolledAuthenticator(h.ctx, h.ids["alice"].authenticator.CredentialID())
		if err != nil || stored.SignCount == 0 {
			t.Fatalf("enrolled counter after confirmation: %+v %v", stored, err)
		}
		r = h.complete("non-increasing-sign-count", "alice", second.ChallengeID, h.assert("alice", second.PublicKey, virtualauthn.WithCounter(stored.SignCount)))
		h.refusedPresence("non-increasing-sign-count", r, presence.ClassReplayed, "sign_count")
		h.conserve("non-increasing-sign-count", before)

		// The second challenge is still usable with a fresh assertion.
		h.ok("confirm-second", h.complete("confirm-second", "alice", second.ChallengeID, h.assert("alice", second.PublicKey)))
		h.ev.readback("refusal-summary", "challenges", map[string]any{"first": begun.ChallengeID, "second": second.ChallengeID})

		// Infrastructure failures are typed and retryable, never internal
		// errors: a held protected fact lock hits the request deadline (busy),
		// and the identical retry succeeds once the lock is released.
		held := h.holdFact(presence.OwnerIndexKey(installation, rpID, nodeRef("hum-alice")))
		blocked := beginParams(attestOperation("p4-blocked"), nil)
		blocked["_meta"] = map[string]any{"deadlineMs": 2000}
		before = h.digest()
		r = h.call("begin-blocked-by-held-lock", "alice", "auth.stepUp.begin", blocked)
		if r.Error == nil || r.Error.Data.Code != "busy" || !r.Error.Data.Retryable {
			t.Fatalf("held lock: want retryable busy, got HTTP %d %s", r.Status, r.Response)
		}
		h.conserve("begin-blocked-by-held-lock", before)
		held()
		h.ok("begin-retry-after-release", h.call("begin-retry-after-release", "alice", "auth.stepUp.begin", blocked))

		// A lost store lease is lease_not_held or busy, never internal_error.
		if err := h.lease.Release(h.ctx); err != nil {
			t.Fatal(err)
		}
		h.lease = nil
		r = h.call("begin-after-lease-loss", "alice", "auth.stepUp.begin", beginParams(attestOperation("p4-lease"), nil))
		if r.Error == nil || (r.Error.Data.Code != "lease_not_held" && r.Error.Data.Code != "busy") || !r.Error.Data.Retryable {
			t.Fatalf("lost lease: want retryable lease_not_held or busy, got HTTP %d %s", r.Status, r.Response)
		}
	})
}

// nonOwnerProbes sends malformed and empty credential ids as two
// non-owners (another human and the CI service) and requires exactly the
// unknown-handle refusal with no durable change.
func (h *host) nonOwnerProbes(label, challengeID string) {
	h.t.Helper()
	for _, who := range []string{"bob", "ci"} {
		for name, id := range map[string]string{"malformed": "!!x!!", "empty": ""} {
			step := "non-owner-" + label + "-" + who + "-" + name
			before := h.digest()
			r := h.call(step, who, "auth.stepUp.complete", map[string]any{"challengeId": challengeID, "credential": map[string]any{"id": id, "type": "public-key"}})
			h.refusedPresence(step, r, presence.ClassMissing, "challenge_unknown")
			h.conserve(step, before)
			unknown := h.call(step+"-never-issued", who, "auth.stepUp.complete", map[string]any{"challengeId": "neverIssuedChallengeHandle0123456", "credential": map[string]any{"id": id, "type": "public-key"}})
			if string(normalizeTrace(r.Response)) != string(normalizeTrace(unknown.Response)) {
				h.t.Fatalf("%s: live and never-issued handles answer differently:\n%s\n%s", step, r.Response, unknown.Response)
			}
		}
	}
}

// holdFact holds an update read-fact lock on one protected key in a
// separate write transaction until the returned release is called.
func (h *host) holdFact(key string) (release func()) {
	h.t.Helper()
	lock, err := principal.FactLock(key, driver.LockUpdate)
	if err != nil {
		h.t.Fatal(err)
	}
	tx, err := h.store.Write(h.ctx, h.lease)
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := tx.Lock(h.ctx, []driver.LockRequest{lock}); err != nil {
		h.t.Fatal(err)
	}
	return func() {
		_ = tx.Rollback(context.Background())
		_ = tx.Close()
	}
}

// normalizeTrace removes the per-response trace ID and JSON-RPC id so two
// refusals can be compared byte for byte.
func normalizeTrace(raw []byte) []byte {
	var envelope map[string]any
	if json.Unmarshal(raw, &envelope) != nil {
		return raw
	}
	delete(envelope, "id")
	if e, ok := envelope["error"].(map[string]any); ok {
		if d, ok := e["data"].(map[string]any); ok {
			delete(d, "traceId")
		}
	}
	out, _ := json.Marshal(envelope)
	return out
}

// standardJSON renders an assertion the way a browser's
// PublicKeyCredential.toJSON() does, with authenticatorAttachment and an
// explicit clientExtensionResults object.
func standardJSON(t *testing.T, a *presence.AssertionResponse, extensions map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	out["authenticatorAttachment"] = "cross-platform"
	out["clientExtensionResults"] = extensions
	return out
}

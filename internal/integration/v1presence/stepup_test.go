package v1presence_test

import (
	"encoding/json"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/integration/v1presence/virtualauthn"
)

// operation is the exact protected request a challenge binds. V1 binds the
// worked-example gate.attest request; wave 1 never sends it to a writer.
type operation struct {
	Method string
	Params map[string]any
	Key    string
}

// attestOperation is the worked example's human approval request shape.
func attestOperation(label string) operation {
	return operation{
		Method: "gate.attest",
		Params: map[string]any{
			"ref":       map[string]any{"id": "rev-" + label},
			"epoch":     1,
			"statement": "approve",
			"expect":    []any{map[string]any{"ref": map[string]any{"id": "rev-" + label}, "revision": "7"}},
		},
		Key: idemKey("attest-" + label),
	}
}

// gateBinding is the worked example's gate context for a challenge.
func gateBinding(label string) map[string]any {
	return map[string]any{
		"ref":            map[string]any{"id": "rev-" + label},
		"epoch":          1,
		"statement":      "approve",
		"policyDigest":   "policy-deploy_review-" + label,
		"workloadDigest": "workload-" + label,
	}
}

// beginResult is the decoded auth.stepUp.begin result.
type beginResult struct {
	ChallengeID string                  `json:"challengeId"`
	IssuedAt    time.Time               `json:"issuedAt"`
	ExpiresAt   time.Time               `json:"expiresAt"`
	PublicKey   presence.RequestOptions `json:"publicKey"`
	Binding     struct {
		Method         string          `json:"method"`
		ParamsDigest   string          `json:"paramsDigest"`
		ExpectDigest   string          `json:"expectDigest"`
		IdempotencyKey string          `json:"idempotencyKey"`
		Scope          string          `json:"scope"`
		Gate           json.RawMessage `json:"gate"`
	} `json:"binding"`
	BindingDigest string `json:"bindingDigest"`
}

// beginParams builds auth.stepUp.begin params for an operation.
func beginParams(op operation, gate map[string]any) map[string]any {
	params := map[string]any{"operation": map[string]any{"method": op.Method, "params": op.Params, "idempotencyKey": op.Key}}
	if gate != nil {
		params["gate"] = gate
	}
	return params
}

// begin calls auth.stepUp.begin as who and decodes a successful result.
func (h *host) begin(step, who string, op operation, gate map[string]any) (beginResult, reply) {
	h.t.Helper()
	r := h.call(step, who, "auth.stepUp.begin", beginParams(op, gate))
	var out beginResult
	if r.Error == nil && len(r.Result) != 0 {
		if err := json.Unmarshal(r.Result, &out); err != nil {
			h.t.Fatalf("%s: decode begin result: %v", step, err)
		}
	}
	return out, r
}

// complete calls auth.stepUp.complete as who with an assertion.
func (h *host) complete(step, who, challengeID string, assertion *presence.AssertionResponse) reply {
	h.t.Helper()
	params := map[string]any{}
	if challengeID != "" {
		params["challengeId"] = challengeID
	}
	if assertion != nil {
		params["credential"] = assertion
	}
	return h.call(step, who, "auth.stepUp.complete", params)
}

// assert runs the named human's virtual authenticator through the ordinary
// WebAuthn get ceremony for the begin options.
func (h *host) assert(who string, options presence.RequestOptions, mutations ...virtualauthn.Mutation) *presence.AssertionResponse {
	h.t.Helper()
	id := h.ids[who]
	if id == nil || id.authenticator == nil {
		h.t.Fatalf("%s has no enrolled virtual authenticator", who)
	}
	assertion, err := id.authenticator.Assert(options, mutations...)
	if err != nil {
		h.t.Fatalf("virtual authenticator %s: %v", who, err)
	}
	return &assertion
}

// challenge reads a challenge record back from the store (labelled readback).
func (h *host) challenge(step, id string) (presence.Challenge, uint64) {
	h.t.Helper()
	c, generation, err := h.service.Challenge(h.ctx, id)
	if err != nil {
		h.t.Fatalf("%s: challenge readback: %v", step, err)
	}
	h.ev.readback(step, "challenge record", map[string]any{"generation": generation, "challenge": c})
	return c, generation
}

// confirmed runs begin, the virtual authenticator and complete for who and
// returns the confirmed challenge.
func (h *host) confirmed(step, who string, op operation, gate map[string]any) beginResult {
	h.t.Helper()
	begun, r := h.begin(step+"/begin", who, op, gate)
	h.ok(step+"/begin", r)
	done := h.complete(step+"/complete", who, begun.ChallengeID, h.assert(who, begun.PublicKey))
	h.ok(step+"/complete", done)
	return begun
}

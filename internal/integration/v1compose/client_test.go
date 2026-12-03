package v1compose_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/integration/v1presence/virtualauthn"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

// rpcError is the JSON-RPC error envelope.
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		Code      string         `json:"code"`
		Retryable bool           `json:"retryable"`
		Hint      string         `json:"hint"`
		Details   map[string]any `json:"details"`
	} `json:"data"`
}

// reply is one recorded public wire exchange.
type reply struct {
	Status   int
	Request  []byte
	Response []byte
	Result   json.RawMessage
	Error    *rpcError
	// Replayed is the envelope's top-level _meta.replayed marker.
	Replayed bool
}

// endpoint is the served base URL: the httptest listener of the compose
// cells, or the builder's own loopback listener of the full-host cells.
func (h *host) endpoint() string {
	if h.api != nil {
		return h.api.URL
	}
	return h.base
}

// httpClient is the client for the served listener.
func (h *host) httpClient() *http.Client {
	if h.api != nil {
		return h.api.Client()
	}
	return fullHostClient
}

// fullHostClient bounds every full-host request; watch streams use their own
// client.
var fullHostClient = &http.Client{Timeout: 90 * time.Second}

// call sends one JSON-RPC request as the named identity over loopback HTTP.
func (h *host) call(step, who, method string, params map[string]any) reply {
	h.t.Helper()
	id, ok := h.ids[who]
	if !ok {
		h.t.Fatalf("unknown identity %q", who)
	}
	return h.callToken(step, who, id.token, method, params)
}

// callToken sends one JSON-RPC request with an explicit bearer. A retryable
// authn_unavailable (HTTP 503) from transport admission never reaches a
// handler; it is recorded, counted (admissionRetries), required to change no
// durable state, and retried a bounded number of times. The owner's
// re-admission of the bearer before release can also answer
// authn_unavailable after a dispatch (it then traces credential_refused for
// the request); the same no-change requirement applies.
//
// On the full-host cells a retryable authz_unavailable (HTTP 200) is handled
// the same way. The authorization chain runs every evaluation under its
// budget (internal/core/authz Chain.budget: 50 ms by default, 100 ms
// ceiling), and a loaded host can exceed it (diagnostic: "authz_unavailable:
// context deadline exceeded"). The refusal is recorded, must change nothing
// durable, and is retried with backoff up to five times. Every other outcome
// is returned unchanged for exact assertion.
func (h *host) callToken(step, who, token, method string, params map[string]any) reply {
	h.t.Helper()
	for attempt := 1; ; attempt++ {
		before := h.digest()
		r := h.callOnce(step, who, token, method, params, before)
		switch {
		case r.Error == nil || !r.Error.Data.Retryable:
			return r
		case r.Status == http.StatusServiceUnavailable && r.Error.Data.Code == "authn_unavailable" && attempt < 4:
			h.conserve(step+"/transient-admission", before)
			h.admissionRetries++
			h.ev.readback(step, "transient admission unavailable (retryable 503, no handler reached); retried", map[string]any{"attempt": attempt})
			time.Sleep(25 * time.Millisecond)
		case h.opts.profile != "" && r.Status == http.StatusOK && r.Error.Data.Code == "authz_unavailable" && attempt < 6:
			h.conserve(step+"/transient-authorization", before)
			h.ev.readback(step, "transient authorization unavailable (retryable; the authorization budget elapsed on a loaded host); retried", map[string]any{"attempt": attempt, "method": method})
			time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
		default:
			return r
		}
	}
}

// callOnce sends one JSON-RPC request. The bearer is sent only in the
// Authorization header; evidence records the request body, the response
// body, the HTTP status and the state digests around it.
func (h *host) callOnce(step, who, token, method string, params map[string]any, before digest) reply {
	h.t.Helper()
	if params == nil {
		params = map[string]any{}
	}
	h.seq++
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": h.seq, "method": method, "params": params})
	if err != nil {
		h.t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(h.ctx, http.MethodPost, h.endpoint()+httpjson.Path, bytes.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := h.httpClient().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	raw, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		h.t.Fatal(err)
	}
	after := h.digest()
	r := reply{Status: res.StatusCode, Request: body, Response: raw}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
		Meta   struct {
			Replayed bool `json:"replayed"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		h.t.Fatalf("%s: non-JSON response (HTTP %d): %s", step, res.StatusCode, raw)
	}
	r.Result, r.Error, r.Replayed = envelope.Result, envelope.Error, envelope.Meta.Replayed
	if r.Status == http.StatusOK && len(raw) > 0 {
		h.released++
	}
	h.credentialFree(step, raw)
	h.ev.wire(step, who, method, r, before, after)
	return r
}

// credentialFree fails if any issued bearer appears in recorded bytes.
func (h *host) credentialFree(step string, data []byte) {
	h.t.Helper()
	for _, token := range h.tokens {
		if token != "" && bytes.Contains(data, []byte(token)) {
			h.t.Fatalf("%s: response discloses a bearer credential", step)
		}
	}
}

// ok requires a JSON-RPC result.
func (h *host) ok(step string, r reply) json.RawMessage {
	h.t.Helper()
	if r.Status != http.StatusOK || r.Error != nil || len(r.Result) == 0 {
		h.t.Fatalf("%s: want success, got HTTP %d %s", step, r.Status, r.Response)
	}
	return r.Result
}

// refused requires a typed JSON-RPC error with the exact HTTP status, code
// and retryable flag, and no result. internal_error is never acceptable.
func (h *host) refused(step string, r reply, status int, code string, retryable bool) {
	h.t.Helper()
	if r.Error == nil || len(r.Result) != 0 || r.Status != status || r.Error.Data.Code != code || r.Error.Data.Retryable != retryable || r.Error.Data.Code == "internal_error" {
		h.t.Fatalf("%s: want HTTP %d %s retryable=%v, got HTTP %d %s", step, status, code, retryable, r.Status, r.Response)
	}
}

// idemKey derives a stable 32-hex idempotency key from a step label.
func idemKey(label string) string {
	sum := sha256.Sum256([]byte("v1compose-idempotency:" + label))
	return hex.EncodeToString(sum[:16])
}

// statusSecret derives a fixture stop-status secret (at least 32 characters).
func statusSecret(label string) string {
	sum := sha256.Sum256([]byte("v1compose-status-secret:" + label))
	return hex.EncodeToString(sum[:])
}

// operation is the exact protected request a challenge binds. V1 binds the
// worked-example gate.attest request.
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
	ChallengeID   string                  `json:"challengeId"`
	IssuedAt      time.Time               `json:"issuedAt"`
	ExpiresAt     time.Time               `json:"expiresAt"`
	PublicKey     presence.RequestOptions `json:"publicKey"`
	BindingDigest string                  `json:"bindingDigest"`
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
	return h.call(step, who, "auth.stepUp.complete", map[string]any{"challengeId": challengeID, "credential": assertion})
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

// challenge reads a challenge record back (labelled readback through the
// presence service on the instrumented store).
func (h *host) challenge(step, id string) (presence.Challenge, uint64) {
	h.t.Helper()
	c, generation, err := h.app.Presence().Challenge(h.ctx, id)
	if err != nil {
		h.t.Fatalf("%s: challenge readback: %v", step, err)
	}
	h.ev.readback(step, "challenge record", map[string]any{"generation": generation, "challenge": c})
	return c, generation
}

// stop sends identity.stop with the named identity's own bearer: a keyed
// self-stop of that credential through the public route.
func (h *host) stop(step, who string) (owner.StopStatus, reply) {
	h.t.Helper()
	id, ok := h.ids[who]
	if !ok {
		h.t.Fatalf("unknown identity %q", who)
	}
	return h.stopToken(step, who, id.token)
}

func (h *host) stopToken(step, who, token string) (owner.StopStatus, reply) {
	h.t.Helper()
	r := h.callToken(step, who, token, owner.StopMethod, map[string]any{
		"statusSecret": statusSecret(step), "_meta": map[string]any{"idempotencyKey": idemKey("stop-" + step)},
	})
	var status owner.StopStatus
	if r.Error == nil && len(r.Result) != 0 {
		if err := json.Unmarshal(r.Result, &status); err != nil {
			h.t.Fatalf("%s: decode stop status: %v", step, err)
		}
	}
	return status, r
}

// rawCall sends one JSON-RPC request with an explicit bearer and returns the
// HTTP status and body. It never calls t.Fatal, so an admission hook running
// on a server goroutine can use it; the exchange is still recorded (without
// digests, which need the test goroutine).
func (h *host) rawCall(step, who, token, method string, params map[string]any) (int, []byte, error) {
	if params == nil {
		params = map[string]any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": step, "method": method, "params": params})
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(h.ctx, http.MethodPost, h.endpoint()+httpjson.Path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := h.httpClient().Do(req)
	if err != nil {
		return 0, nil, err
	}
	raw, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		return res.StatusCode, nil, err
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	_ = json.Unmarshal(raw, &envelope)
	h.ev.wire(step, who, method, reply{Status: res.StatusCode, Request: body, Response: raw, Result: envelope.Result, Error: envelope.Error}, digest{}, digest{})
	return res.StatusCode, raw, nil
}

// rawStop sends identity.stop with token from any goroutine (see rawCall).
func (h *host) rawStop(step, who, token string) (int, []byte, error) {
	return h.rawCall(step, who, token, owner.StopMethod, map[string]any{
		"statusSecret": statusSecret(step), "_meta": map[string]any{"idempotencyKey": idemKey("stop-" + step)},
	})
}

// keyOf is the stop key of the named identity's current bearer.
func (h *host) keyOf(who string) publication.Key {
	h.t.Helper()
	id, ok := h.ids[who]
	if !ok {
		h.t.Fatalf("unknown identity %q", who)
	}
	return publication.CredentialKey(id.token)
}

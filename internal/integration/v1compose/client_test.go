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

// Retry bounds of callToken, per call and per kind of transient refusal.
const (
	// maxAdmissionRetries bounds the retries of a transport-admission
	// authn_unavailable (before dispatch).
	maxAdmissionRetries = 3
	// maxAuthorizationRetries bounds the retries of a full-host
	// authz_unavailable.
	maxAuthorizationRetries = 5
)

// callToken sends one JSON-RPC request with an explicit bearer and handles
// two kinds of transient refusal that a loaded host produces. Every retry
// and every handed-back transient is written to the readback, counted in the
// cell's summary.json (evidence.transient) and logged with t.Logf, so a pass
// that needed a retry never looks like a clean one in the test log.
//
// A retryable authn_unavailable (HTTP 503) is classified from the fence
// trace, never assumed:
//   - before dispatch: the attempt's request traced no owner dispatch and no
//     release refusal for this bearer's stop key. It is the transport's own
//     admission, which never reaches a handler: it must change nothing
//     durable, is counted (admissionRetries, which C6 relies on) and is sent
//     again, at most maxAdmissionRetries times per call;
//   - after dispatch: the owner's re-admission of the bearer before release
//     (owner.releaseFrame) found the provider unavailable after the handler
//     ran. It is returned to the caller unchanged and never retried, so a
//     cell sees the changed scenario (a one-shot fault already consumed, or
//     a commit that may have published) instead of a silent second attempt.
//     A changed digest is logged as what it is: a retryable refusal after a
//     publication, which Storage K2 does not allow (fence defect P-1, see
//     fence_defect_p1_test.go).
//
// On the full-host cells a retryable authz_unavailable (HTTP 200) is retried
// as well. The authorization chain runs every evaluation under its budget
// (internal/core/authz Chain.budget: 50 ms by default, 100 ms ceiling), and a
// loaded host can exceed it (diagnostic: "authz_unavailable: context deadline
// exceeded"); the refusal comes from the authorizer before any handler. It
// must change nothing durable and is retried with backoff, at most
// maxAuthorizationRetries times per call. Each kind has its own bound: two
// authorization retries no longer use up the admission retries (the cause of
// fenceadapt-cells-09's FH1/postgres RED at q5-claim). Every other outcome is
// returned unchanged for exact assertion.
func (h *host) callToken(step, who, token, method string, params map[string]any) reply {
	h.t.Helper()
	admission, authorization := 0, 0
	for attempt := 1; ; attempt++ {
		before := h.digest()
		mark := h.record.Mark()
		r := h.callOnce(step, who, token, method, params, before)
		switch {
		case r.Error == nil || !r.Error.Data.Retryable:
			return r
		case r.Status == http.StatusServiceUnavailable && r.Error.Data.Code == "authn_unavailable":
			if traced := h.attemptEvents(mark, token, method); len(traced) != 0 {
				changed := h.digest() != before
				detail := map[string]any{"attempt": attempt, "method": method, "events": traced, "durableStateChanged": changed}
				h.ev.readback(step, "authn_unavailable after dispatch (the owner's re-admission of the bearer before release); returned to the caller, not retried", detail)
				h.ev.transient("authn-after-dispatch", step, detail)
				note := ""
				if changed {
					note = "; durable state changed: a retryable refusal after a publication (fence defect P-1)"
				}
				h.t.Logf("%s: attempt %d: HTTP 503 authn_unavailable after dispatch (owner release re-admission, %d traced events); returned to the cell, not retried%s", step, attempt, len(traced), note)
				return r
			}
			if admission == maxAdmissionRetries {
				h.t.Logf("%s: attempt %d: HTTP 503 authn_unavailable before dispatch; the %d admission retries are used up", step, attempt, maxAdmissionRetries)
				return r
			}
			h.conserve(step+"/transient-admission", before)
			admission++
			h.admissionRetries++
			detail := map[string]any{"attempt": attempt, "method": method}
			h.ev.readback(step, "transient admission unavailable before dispatch (retryable 503; no owner dispatch or release refusal traced for the attempt; nothing durable changed); retried", detail)
			h.ev.transient("authn-before-dispatch", step, detail)
			h.t.Logf("%s: attempt %d: HTTP 503 authn_unavailable before dispatch (transport admission); nothing durable changed; retry %d of %d", step, attempt, admission, maxAdmissionRetries)
			time.Sleep(25 * time.Millisecond)
		case h.opts.profile != "" && r.Status == http.StatusOK && r.Error.Data.Code == "authz_unavailable":
			if authorization == maxAuthorizationRetries {
				h.t.Logf("%s: attempt %d: authz_unavailable; the %d authorization retries are used up", step, attempt, maxAuthorizationRetries)
				return r
			}
			h.conserve(step+"/transient-authorization", before)
			authorization++
			detail := map[string]any{"attempt": attempt, "method": method}
			h.ev.readback(step, "transient authorization unavailable (retryable; the authorization budget elapsed on a loaded host); retried", detail)
			h.ev.transient("authz", step, detail)
			h.t.Logf("%s: attempt %d: authz_unavailable (authorization budget); nothing durable changed; retry %d of %d", step, attempt, authorization, maxAuthorizationRetries)
			time.Sleep(time.Duration(authorization) * 50 * time.Millisecond)
		default:
			return r
		}
	}
}

// attemptEvents returns the owner events, recorded after mark, that show a
// request for method with token's stop key reached dispatch: its rpc
// dispatch event and the release refusal (credential_refused) of that same
// request stream, if any. Empty means the attempt never reached dispatch.
// The owner records both events before it writes the response, so they are
// complete when the reply arrives.
func (h *host) attemptEvents(mark uint64, token, method string) []publication.Event {
	h.t.Helper()
	if token == "" {
		return nil
	}
	key := publication.CredentialKey(token)
	dispatched := map[string]bool{}
	var out []publication.Event
	for _, event := range h.record.Since(mark) {
		if event.Source != owner.SourceOwner || event.Route != owner.RouteRPC || !onlyKey(event.Keys, key) {
			continue
		}
		switch {
		case event.Kind == owner.EventDispatch && event.Method == method:
			dispatched[event.Stream] = true
			out = append(out, event)
		case event.Kind == owner.EventCredentialRefused && dispatched[event.Stream]:
			out = append(out, event)
		}
	}
	return out
}

// controlID returns the raw JSON-RPC id of an owner control response (a
// typed refusal the owner wrote instead of a dispatch result). It is recorded
// in the evidence, not pinned to one value: the owner answers id null today
// even after dispatch, when the request's id is known, which JSON-RPC 2.0
// does not allow (noted by the fence review's round-2 f6 lens). The id must be
// either null or exactly the request's own id; anything else is refused.
func (h *host) controlID(step string, r reply) string {
	h.t.Helper()
	var request, response struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(r.Request, &request); err != nil || len(request.ID) == 0 {
		h.t.Fatalf("%s: request id: %v (%s)", step, err, r.Request)
	}
	if err := json.Unmarshal(r.Response, &response); err != nil {
		h.t.Fatalf("%s: response envelope: %v (%s)", step, err, r.Response)
	}
	id := string(bytes.TrimSpace(response.ID))
	if id != "null" && id != string(bytes.TrimSpace(request.ID)) {
		h.t.Fatalf("%s: control response id %q is neither null nor the request's id %s: %s", step, id, request.ID, r.Response)
	}
	return id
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

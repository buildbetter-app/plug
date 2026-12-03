package v1host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

// Meta is the request "_meta" member. It is the production type: client
// assertions only, the effective identity comes from the credential.
type Meta = wire.Meta

// maxResponseBytes bounds one response body.
const maxResponseBytes = 64 << 20

// clientTimeout bounds one exchange of the default loopback client.
const clientTimeout = 2 * time.Minute

var rolePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// Exchange is one public JSON-RPC request and its response over loopback
// HTTP. Request and Response are the exact bytes on the wire; assertions
// use them, evidence stores redacted copies. Never log them: they may hold
// credential material. Result, Error, ErrorCode and Replayed are parsed
// from Response; Replayed is the top-level "_meta":{"replayed":true}
// member, never a field inside result. ID is the raw JSON of the request
// id. Principal and Role describe the credential the request carried (the
// issuer's binding; the server derives identity from the credential).
// TransportError is set when no complete HTTP response arrived, and
// DecodeError when the response is not a single JSON-RPC envelope.
//
// A host client resends the exact bytes after a transient time-limit
// refusal (see ClassifyTransient). Attempt numbers the sends of one call
// from 1; Refused holds the transient refusals that preceded this exchange
// in its call, oldest first, each a recorded exchange of its own that the
// client proved changed nothing. Retry explains why the client returned a
// time-limit refusal without resending it (again): the attempt limit, a
// store change, a lost lease, the context, or a refusal outside the
// transient shape. TraceID is error.data.traceId.
type Exchange struct {
	Cell, Step, Method, ID, Role string
	Principal                    model.PrincipalRef
	CredentialSHA256             string
	Seq                          int
	HTTPStatus                   int
	Request, Response            []byte
	Result                       json.RawMessage
	Error                        *wire.Error
	ErrorCode                    string
	TraceID                      string
	Replayed                     bool
	TransportError, DecodeError  string
	Started                      time.Time
	Elapsed                      time.Duration
	Attempt                      int
	Refused                      []Exchange
	Retry                        string
}

// Format prints a summary without the request and response bytes, for
// every verb.
func (x Exchange) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "v1host.Exchange{seq:%d cell:%q step:%q method:%q role:%q http:%d error:%q replayed:%t transport:%q decode:%q elapsed:%s attempt:%d refused:%d retry:%q request:%dB response:%dB}",
		x.Seq, x.Cell, x.Step, x.Method, x.Role, x.HTTPStatus, x.ErrorCode, x.Replayed, x.TransportError, x.DecodeError, x.Elapsed,
		x.Attempt, len(x.Refused), x.Retry, len(x.Request), len(x.Response))
}

// errorFacts describes the error of x for a failure message: its code,
// message, retryable flag, trace ID, elapsed time and attempt, and why a
// time-limit refusal was not resent. It never includes request or response
// bytes.
func errorFacts(x Exchange) string {
	if x.Error == nil {
		return ""
	}
	s := fmt.Sprintf("%s (message %q, retryable %t", x.ErrorCode, x.Error.Message, x.Error.Data.Retryable)
	if x.TraceID != "" {
		s += ", traceId " + x.TraceID
	}
	s += fmt.Sprintf(", %s", x.Elapsed.Round(time.Microsecond))
	if x.Attempt > 1 {
		s += fmt.Sprintf(", attempt %d after %d transient refusals", x.Attempt, len(x.Refused))
	}
	s += ")"
	if x.Retry != "" {
		s += "; transient retry " + x.Retry
	}
	return s
}

// DecodeResult decodes the result member into v.
func (x Exchange) DecodeResult(v any) error {
	if len(x.Result) == 0 {
		return errors.New("v1host: the response has no result member")
	}
	return json.Unmarshal(x.Result, v)
}

// replayMarker is the member the dispatcher appends to a replayed response
// envelope, just before its closing brace (internal/server/rpc response).
const replayMarker = `,"_meta":{"replayed":true}`

// envelope is the top level of a JSON-RPC response. Error stays raw so an
// unexpected error shape never hides the envelope itself.
type envelope struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
	Meta   *struct {
		Replayed bool `json:"replayed"`
	} `json:"_meta"`
}

func (e envelope) replayed() bool { return e.Meta != nil && e.Meta.Replayed }

// envelopeErrorFacts describes the error member of env, the decoded
// response of x, for a failure message: its error.data.code, retryable flag
// and trace ID, and why a time-limit refusal was not resent. It never
// includes request or response bytes.
func envelopeErrorFacts(env envelope, x Exchange) string {
	var e wire.Error
	if err := json.Unmarshal(env.Error, &e); err != nil {
		return "an undecodable error member: " + err.Error()
	}
	s := fmt.Sprintf("error %s (retryable %t", e.Data.Code, e.Data.Retryable)
	if e.Data.TraceID != "" {
		s += ", traceId " + e.Data.TraceID
	}
	s += fmt.Sprintf(", HTTP %d, %s", x.HTTPStatus, x.Elapsed.Round(time.Microsecond))
	if x.Attempt > 1 {
		s += fmt.Sprintf(", attempt %d", x.Attempt)
	}
	s += ")"
	if x.Retry != "" {
		s += "; transient retry " + x.Retry
	}
	return s
}

func decodeEnvelope(response []byte) (envelope, error) {
	var e envelope
	if err := json.Unmarshal(response, &e); err != nil {
		return envelope{}, err
	}
	if string(e.Error) == "null" {
		e.Error = nil
	}
	return e, nil
}

// withReplayMarker returns original with the replay marker inserted before
// its final closing brace, keeping any trailing whitespace.
func withReplayMarker(original []byte) ([]byte, bool) {
	body := bytes.TrimRight(original, " \t\r\n")
	if len(body) == 0 || body[len(body)-1] != '}' {
		return nil, false
	}
	out := make([]byte, 0, len(original)+len(replayMarker))
	out = append(out, body[:len(body)-1]...)
	out = append(out, replayMarker...)
	out = append(out, '}')
	return append(out, original[len(body):]...), true
}

// decode fills Result, Error, ErrorCode and Replayed from Response.
func (x *Exchange) decode() {
	env, err := decodeEnvelope(x.Response)
	if err != nil {
		x.DecodeError = "the response is not a single JSON-RPC envelope: " + err.Error()
		return
	}
	x.Result, x.Replayed = env.Result, env.replayed()
	if env.Error != nil {
		var e wire.Error
		if err := json.Unmarshal(env.Error, &e); err != nil {
			x.DecodeError = "undecodable error member: " + err.Error()
			return
		}
		x.Error, x.ErrorCode, x.TraceID = &e, e.Data.Code, e.Data.TraceID
	}
	if len(x.Result) == 0 && x.Error == nil {
		x.DecodeError = "the envelope has neither result nor error"
	}
}

// secretToken holds a bearer token behind a pointer: formatting a value
// that reaches a Credential through fields prints the pointer, never the
// token.
type secretToken struct{ value string }

func (secretToken) Format(f fmt.State, _ rune) { fmt.Fprint(f, Redacted) }

// Credential is one issued bearer credential: the role a cell gives it, the
// principal its issuer bound it to and the SHA-256 of the token. The token
// itself is unexported and never formatted, marshalled or recorded.
type Credential struct {
	Role      string
	Principal model.PrincipalRef
	SHA256    string
	token     *secretToken
}

// NewCredential wraps a bearer token. role is a lower-case name; principal
// is the issuer's binding, or the zero value for a token nobody issued (a
// negative control). Callers register the credential with a recorder
// (Recorder.AddCredential) before the token can reach evidence; clients do
// so on every use.
func NewCredential(role string, principal model.PrincipalRef, token string) (*Credential, error) {
	if !rolePattern.MatchString(role) {
		return nil, fmt.Errorf("v1host: invalid credential role %q", role)
	}
	if token == "" || len(token) > 4096 || strings.ContainsAny(token, " \t\r\n,") {
		return nil, errors.New("v1host: a bearer token is non-empty, at most 4096 bytes and has no spaces or commas")
	}
	if principal.Kind != "" {
		if _, err := json.Marshal(principal); err != nil {
			return nil, fmt.Errorf("v1host: credential principal: %w", err)
		}
	}
	return &Credential{Role: role, Principal: principal, SHA256: sha256Hex([]byte(token)), token: &secretToken{token}}, nil
}

// Format prints the credential without its token, for every verb.
func (c Credential) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "v1host.Credential{role:%s principal:%s:%s sha256:%s}", c.Role, c.Principal.Kind, c.Principal.ID, c.SHA256)
}

// MarshalJSON encodes role, principal and token SHA-256 only.
func (c Credential) MarshalJSON() ([]byte, error) {
	out := struct {
		Role      string              `json:"role"`
		Principal *model.PrincipalRef `json:"principal,omitempty"`
		SHA256    string              `json:"credential_sha256"`
	}{Role: c.Role, SHA256: c.SHA256}
	if c.Principal.Kind != "" {
		p := c.Principal
		out.Principal = &p
	}
	return json.Marshal(out)
}

// TokenParam returns a request parameter value that encodes as the
// credential's bearer token, a JSON string. It exists for redaction
// controls that put a credential inside a request body (cell H4):
// Request marshals it into the exact request bytes, and the recorder,
// which registers every token at issuance and on every send, redacts each
// copy in evidence. Formatting the value prints the placeholder, never the
// token; marshalling a nil or token-less credential fails.
func (c *Credential) TokenParam() any {
	if c == nil {
		return tokenParam{}
	}
	return tokenParam{token: c.token}
}

// tokenParam is the JSON value of a credential's bearer token.
type tokenParam struct{ token *secretToken }

func (p tokenParam) MarshalJSON() ([]byte, error) {
	if p.token == nil || p.token.value == "" {
		return nil, errors.New("v1host: the credential has no token to encode")
	}
	return json.Marshal(p.token.value)
}

func (tokenParam) Format(f fmt.State, _ rune) { fmt.Fprint(f, Redacted) }

// Authorize sets "Authorization: Bearer <token>" on an outgoing request. It
// is for trusted transport code outside the Client, such as a watch
// transport opening its stream on the host route; the token is never
// formatted or returned. Register the credential with the recorder first
// (Recorder.AddCredential; the host does so at issuance). A nil request, or
// a nil or token-less credential, is refused.
func (c *Credential) Authorize(req *http.Request) error {
	if req == nil {
		return errors.New("v1host: no request to authorize")
	}
	if c == nil || c.token == nil || c.token.value == "" {
		return errors.New("v1host: the credential has no token")
	}
	if req.Header == nil {
		req.Header = http.Header{}
	}
	req.Header.Set("Authorization", "Bearer "+c.token.value)
	return nil
}

// Key returns the idempotency key of a label: the hex SHA-256 of the label
// (64 hex digits, 256 bits), deterministic so evidence is reproducible.
func Key(label string) string { return sha256Hex([]byte(label)) }

// Request returns the exact bytes of one JSON-RPC call:
// {"jsonrpc":"2.0","id":<id>,"method":<method>,"params":{...}}, with meta as
// params._meta when it is not empty. Params keys are sorted; strings are not
// HTML-escaped.
func Request(id, method string, params map[string]any, meta Meta) ([]byte, error) {
	if method == "" {
		return nil, errors.New("v1host: a request needs a method")
	}
	p := make(map[string]any, len(params)+1)
	for k, v := range params {
		p[k] = v
	}
	if meta != (Meta{}) {
		if _, ok := p["_meta"]; ok {
			return nil, errors.New("v1host: params already carry _meta; pass it as meta")
		}
		p["_meta"] = meta
	}
	return encodeJSON(struct {
		JSONRPC string         `json:"jsonrpc"`
		ID      string         `json:"id"`
		Method  string         `json:"method"`
		Params  map[string]any `json:"params"`
	}{"2.0", id, method, p}, false)
}

// requestFacts reads the method and raw id of request bytes, for evidence.
func requestFacts(raw []byte) (method, id string) {
	var r struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return "", ""
	}
	return r.Method, string(r.ID)
}

// Client sends exact JSON-RPC bytes to one public loopback HTTP route
// (POST <base>/rpc/v1 with Plug-RPC: 1 and Content-Type: application/json,
// plus Authorization: Bearer <token> when a credential is given) and records
// every exchange with its recorder. Headers are never recorded; every token
// it sends is registered with the recorder's redactor first.
//
// A client from NewClient sends every call once. The host's client
// (Host.Client) also resends a transient time-limit refusal under the
// host's HostConfig.TransientAttempts; see ClassifyTransient.
type Client struct {
	rec   *Recorder
	base  string
	hc    *http.Client
	retry *retryPolicy
}

// NewClient returns a client of the route at baseURL, which must be
// http://<loopback IP>:<port> without a path, recording into rec. A nil hc
// uses a dedicated client without proxy, redirects or compression.
func NewClient(rec *Recorder, baseURL string, hc *http.Client) (*Client, error) {
	if rec == nil {
		return nil, errors.New("v1host: a client needs a recorder; every public exchange is evidence")
	}
	base, err := loopbackBase(baseURL)
	if err != nil {
		return nil, err
	}
	if hc == nil {
		hc = &http.Client{
			Timeout:       clientTimeout,
			Transport:     &http.Transport{Proxy: nil, DisableCompression: true, MaxIdleConnsPerHost: 4, IdleConnTimeout: time.Minute},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &Client{rec: rec, base: base, hc: hc}, nil
}

func loopbackBase(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("v1host: the client base URL must be http://<loopback IP>:<port> without a path, not %q", raw)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || port == "" {
		return "", fmt.Errorf("v1host: the client base URL %q has no port", raw)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("v1host: the client base URL %q is not a loopback IP address", raw)
	}
	return "http://" + net.JoinHostPort(ip.String(), port), nil
}

// URL is the full public route.
func (c *Client) URL() string { return c.base + httpjson.Path }

// Close closes idle connections.
func (c *Client) Close() { c.hc.CloseIdleConnections() }

// Call builds the request with Request (id "<cell>/<step>", or step without
// a cell) and sends it.
func (c *Client) Call(ctx context.Context, cell *Cell, step string, cred *Credential, method string, params map[string]any, meta Meta) Exchange {
	id := step
	if cell != nil {
		id = cell.ID() + "/" + step
	}
	raw, err := Request(id, method, params, meta)
	if err != nil {
		x := Exchange{Cell: cell.ID(), Step: step, Method: method, Attempt: 1, TransportError: "encode request: " + err.Error()}
		c.rec.recordExchange(cell, &x)
		return x
	}
	return c.Send(ctx, cell, step, cred, raw)
}

// Resend sends the exact request bytes of original again, with cred (which
// may be a re-issued credential of the same principal, or nil).
func (c *Client) Resend(ctx context.Context, cell *Cell, step string, cred *Credential, original Exchange) Exchange {
	return c.Send(ctx, cell, step, cred, original.Request)
}

// Send posts raw unchanged and records the exchange. Only an exchange with
// a complete HTTP response counts as a public exchange of the cell. On a
// host client, a transient time-limit refusal that provably changed nothing
// is followed by a resend of the same bytes, at most the host's attempt
// limit in all, unless ctx carries WithoutTransientRetry; every send is
// recorded, and the last is returned with the earlier refusals in Refused.
func (c *Client) Send(ctx context.Context, cell *Cell, step string, cred *Credential, raw []byte) Exchange {
	if p := c.retry; p != nil && p.attempts > 1 && !transientRetryDisabled(ctx) {
		return c.sendWithRetry(ctx, p, cell, step, cred, raw)
	}
	return c.sendOnce(ctx, cell, step, cred, raw, 1)
}

// sendOnce posts raw unchanged as the given attempt of its call and records
// the exchange.
func (c *Client) sendOnce(ctx context.Context, cell *Cell, step string, cred *Credential, raw []byte, attempt int) Exchange {
	x := Exchange{Cell: cell.ID(), Step: step, Request: bytes.Clone(raw), Attempt: attempt}
	x.Method, x.ID = requestFacts(raw)
	if cred != nil {
		x.Role, x.Principal, x.CredentialSHA256 = cred.Role, cred.Principal, cred.SHA256
		c.rec.AddCredential(cred)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL(), bytes.NewReader(x.Request))
	if err != nil {
		x.TransportError = "build request: " + err.Error()
		c.rec.recordExchange(cell, &x)
		return x
	}
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	if cred != nil && cred.token != nil {
		req.Header.Set("Authorization", "Bearer "+cred.token.value)
	}
	x.Started = time.Now().UTC()
	res, err := c.hc.Do(req)
	if err != nil {
		x.Elapsed = time.Since(x.Started)
		x.TransportError = err.Error()
		c.rec.recordExchange(cell, &x)
		return x
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	closeErr := res.Body.Close()
	x.Elapsed = time.Since(x.Started)
	x.HTTPStatus = res.StatusCode
	x.Response = body
	switch {
	case err != nil || closeErr != nil:
		x.TransportError = "read response: " + errors.Join(err, closeErr).Error()
	case len(body) > maxResponseBytes:
		x.Response = body[:maxResponseBytes]
		x.TransportError = fmt.Sprintf("the response exceeds %d bytes", maxResponseBytes)
	default:
		x.decode()
	}
	c.rec.recordExchange(cell, &x)
	return x
}

// OutcomeProblems explains why x is not the expected outcome: a complete
// exchange with HTTP status, and either a result (code "") or an error with
// error.data.code equal to code. An unexpected error is named with its
// code, message, retryable flag, trace ID, elapsed time and attempt, and
// with the reason a time-limit refusal was not resent. An expected
// authz_unavailable or authn_unavailable on an exchange the client resent is
// refused: send such a call with WithoutTransientRetry.
func OutcomeProblems(x Exchange, status int, code string) []string {
	var p []string
	if x.TransportError != "" {
		p = append(p, "transport: "+x.TransportError)
	}
	if x.DecodeError != "" {
		p = append(p, "decode: "+x.DecodeError)
	}
	if x.HTTPStatus != status {
		p = append(p, fmt.Sprintf("HTTP status %d, want %d", x.HTTPStatus, status))
	}
	switch {
	case code == "" && x.Error != nil:
		p = append(p, fmt.Sprintf("error %s (%s), want a result; the error: %s", x.ErrorCode, x.Error.Message, errorFacts(x)))
	case code == "" && len(x.Result) == 0:
		p = append(p, "no result member")
	case code != "" && x.Error == nil:
		p = append(p, "a result, want error "+code)
	case code != "" && x.ErrorCode != code:
		p = append(p, fmt.Sprintf("error %s, want %s; the error: %s", x.ErrorCode, code, errorFacts(x)))
	}
	if IsTransientCode(code) && (x.Attempt > 1 || len(x.Refused) != 0) {
		p = append(p, fmt.Sprintf("the call expects %s but the client resent it (attempt %d); send it with WithoutTransientRetry", code, x.Attempt))
	}
	return p
}

// RequireOK fails t (fatally) unless x is HTTP 200 with a result, and
// returns the result bytes.
func RequireOK(t testing.TB, x Exchange) json.RawMessage {
	t.Helper()
	if p := OutcomeProblems(x, http.StatusOK, ""); len(p) != 0 {
		t.Fatalf("%s %s (seq %d): %s", x.Method, x.Step, x.Seq, strings.Join(p, "; "))
	}
	return x.Result
}

// RequireErrorCode fails t (fatally) unless x has HTTP status and the typed
// error code, and returns the error.
func RequireErrorCode(t testing.TB, x Exchange, status int, code string) *wire.Error {
	t.Helper()
	if code == "" {
		t.Fatalf("RequireErrorCode needs an error code")
	}
	if p := OutcomeProblems(x, status, code); len(p) != 0 {
		t.Fatalf("%s %s (seq %d): %s", x.Method, x.Step, x.Seq, strings.Join(p, "; "))
	}
	return x.Error
}

package v1host

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

// Unit tests of the wire client against an httptest JSON-RPC stub. They
// are not acceptance cells: the stub is not the Plug server. The stub
// frames responses exactly like internal/server/rpc response().

type stubCall struct {
	Body                                []byte
	Authorization, PlugRPC, ContentType string
}

type stubServer struct {
	*httptest.Server
	mu    sync.Mutex
	calls []stubCall
}

func newStub(t testing.TB) *stubServer {
	t.Helper()
	s := &stubServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

func (s *stubServer) last() stubCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.calls) == 0 {
		return stubCall{}
	}
	return s.calls[len(s.calls)-1]
}

func (s *stubServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

// stubResponse frames a response like internal/server/rpc response().
func stubResponse(id []byte, member string, payload []byte, replayed bool) []byte {
	if len(id) == 0 {
		id = []byte("null")
	}
	out := append([]byte(`{"jsonrpc":"2.0","id":`), id...)
	out = append(out, `,"`+member+`":`...)
	out = append(out, payload...)
	if replayed {
		out = append(out, `,"_meta":{"replayed":true}`...)
	}
	return append(out, '}')
}

func stubError(code, message string) []byte {
	return []byte(`{"code":-32003,"message":"` + message + `","data":{"code":"` + code + `","retryable":false,"hint":"unit refusal"}}`)
}

func (s *stubServer) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.calls = append(s.calls, stubCall{Body: body, Authorization: r.Header.Get("Authorization"), PlugRPC: r.Header.Get("Plug-RPC"), ContentType: r.Header.Get("Content-Type")})
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	fail := func(status int, code string) {
		w.WriteHeader(status)
		_, _ = w.Write(stubResponse(nil, "error", stubError(code, code), false))
	}
	if r.Method != http.MethodPost || r.URL.Path != httpjson.Path || r.Header.Get("Plug-RPC") != "1" {
		fail(http.StatusNotFound, "not_found")
		return
	}
	if r.Header.Get("Authorization") == "" {
		fail(http.StatusUnauthorized, "unauthenticated")
		return
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if json.Unmarshal(body, &req) != nil {
		fail(http.StatusBadRequest, "invalid_request")
		return
	}
	member, payload, replayed := "result", []byte(`{"ok":true}`), false
	switch req.Method {
	case "stub.ok":
	case "stub.replay":
		replayed = true
	case "stub.nestedMeta":
		payload = []byte(`{"ok":true,"_meta":{"replayed":true}}`)
	case "stub.null":
		payload = []byte(`null`)
	case "stub.error":
		member, payload = "error", stubError("forbidden", "forbidden")
	case "stub.echo":
		// Like the production encoder, json.Marshal escapes HTML characters,
		// so "&" in an echoed DSN arrives as \u0026.
		payload, _ = json.Marshal(map[string]any{"seen": r.Header.Get("Authorization"), "params": req.Params})
	default:
		member, payload = "error", stubError("method_not_found", "method not found")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(stubResponse(req.ID, member, payload, replayed))
}

// fakeToken is a well-formed Plug API key that no provider issued.
func fakeToken(n int) string {
	id := sha256.Sum256(fmt.Appendf(nil, "v1host-unit-key-%d", n))
	secret := sha256.Sum256(fmt.Appendf(nil, "v1host-unit-secret-%d", n))
	return "plg_k_" + hex.EncodeToString(id[:16]) + "_" + base64.RawURLEncoding.EncodeToString(secret[:])
}

func user(id string) model.PrincipalRef { return model.PrincipalRef{Kind: "user", ID: id} }

func mustCredential(t testing.TB, role string, p model.PrincipalRef, token string) *Credential {
	t.Helper()
	c, err := NewCredential(role, p, token)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustClient(t testing.TB, rec *Recorder, base string) *Client {
	t.Helper()
	c, err := NewClient(rec, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

// newTestRecorder points TEST_UNDECLARED_OUTPUTS_DIR at a fresh temporary
// directory and returns a recorder of suite "unit" on an unopened SQLite
// engine.
func newTestRecorder(t *testing.T, cells ...string) *Recorder {
	t.Helper()
	t.Setenv(OutputsEnv, t.TempDir())
	return NewRecorder(t, "unit", newSQLiteEngine(t), cells...)
}

func readJSONLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	s := bufio.NewScanner(f)
	s.Buffer(nil, 16<<20)
	for s.Scan() {
		var m map[string]any
		if err := json.Unmarshal(s.Bytes(), &m); err != nil {
			t.Fatalf("%s: invalid JSON line: %v", path, err)
		}
		out = append(out, m)
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func decodeB64(t *testing.T, v any) []byte {
	t.Helper()
	s, ok := v.(string)
	if !ok {
		t.Fatalf("not a base64 string: %T", v)
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRequestBytesAreExact(t *testing.T) {
	key := Key("H3/create")
	raw, err := Request("H3/create", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "a&b<c>"}},
		Meta{Project: "v1-project", IdempotencyKey: key, Return: "full"})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"jsonrpc":"2.0","id":"H3/create","method":"bead.create","params":{"_meta":{"project":"v1-project","idempotencyKey":"` + key +
		`","return":"full"},"fields":{"title":"a&b<c>"},"type":"issue"}}`
	if string(raw) != want {
		t.Fatalf("request bytes:\n got %s\nwant %s", raw, want)
	}
	raw, err = Request("x", "rpc.methods", nil, Meta{})
	if err != nil || string(raw) != `{"jsonrpc":"2.0","id":"x","method":"rpc.methods","params":{}}` {
		t.Fatalf("empty params: %s %v", raw, err)
	}
	scoped, err := Request("x", "bead.ready", map[string]any{"countOnly": true}, Meta{Scope: &model.ScopeSelector{Type: "collection", ID: "v1-scope"}, DryRun: true})
	if err != nil || string(scoped) != `{"jsonrpc":"2.0","id":"x","method":"bead.ready","params":{"_meta":{"scope":{"type":"collection","id":"v1-scope"},"dryRun":true},"countOnly":true}}` {
		t.Fatalf("scoped request: %s %v", scoped, err)
	}
	if _, err := Request("x", "bead.ready", map[string]any{"_meta": map[string]any{}}, Meta{Project: "p"}); err == nil {
		t.Fatal("a second _meta was accepted")
	}
	if _, err := Request("x", "", nil, Meta{}); err == nil {
		t.Fatal("a request without a method was accepted")
	}
	method, id := requestFacts(raw)
	if method != "rpc.methods" || id != `"x"` {
		t.Fatalf("request facts: %q %q", method, id)
	}
	if method, id := requestFacts([]byte("not json")); method != "" || id != "" {
		t.Fatal("facts from undecodable bytes")
	}
}

func TestKey(t *testing.T) {
	k := Key("H3/create")
	if len(k) != 64 || k != sha256Hex([]byte("H3/create")) || strings.ToLower(k) != k {
		t.Fatalf("Key: %s", k)
	}
	if err := wire.ValidateIdempotencyKey(k); err != nil {
		t.Fatalf("the production validator refuses Key: %v", err)
	}
	if Key("H3/create") != k || Key("H3/other") == k {
		t.Fatal("Key is not a deterministic function of its label")
	}
}

func TestNewClientRequiresLoopback(t *testing.T) {
	rec := newTestRecorder(t, "C0-unused")
	for _, bad := range []string{
		"", "127.0.0.1:80", "http://example.com:80", "http://10.0.0.1:80", "http://0.0.0.0:80", "http://localhost:80",
		"https://127.0.0.1:80", "http://127.0.0.1", "http://127.0.0.1:80/rpc/v1", "http://user@127.0.0.1:80",
		"http://127.0.0.1:80?x=1", "http://127.0.0.1:80#f",
	} {
		if _, err := NewClient(rec, bad, nil); err == nil {
			t.Fatalf("base URL %q accepted", bad)
		}
	}
	for good, want := range map[string]string{
		"http://127.0.0.1:8080":  "http://127.0.0.1:8080/rpc/v1",
		"http://127.0.0.1:8080/": "http://127.0.0.1:8080/rpc/v1",
		"http://127.0.0.2:9":     "http://127.0.0.2:9/rpc/v1",
		"http://[::1]:8080":      "http://[::1]:8080/rpc/v1",
	} {
		c, err := NewClient(rec, good, nil)
		if err != nil || c.URL() != want {
			t.Fatalf("base URL %q: %v %v", good, c, err)
		}
	}
	if _, err := NewClient(nil, "http://127.0.0.1:1", nil); err == nil {
		t.Fatal("a client without a recorder was accepted")
	}
}

func TestCredentialNeverShowsItsToken(t *testing.T) {
	token := fakeToken(3)
	c := mustCredential(t, "owner", user("v1-owner"), token)
	if c.SHA256 != sha256Hex([]byte(token)) || c.Role != "owner" || c.Principal.ID != "v1-owner" {
		t.Fatalf("credential: %v", c)
	}
	asJSON, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	valueJSON, err := json.Marshal(*c)
	if err != nil {
		t.Fatal(err)
	}
	type holder struct {
		C Credential
		P *Credential
		L []Credential
		c Credential
	}
	h := holder{*c, c, []Credential{*c}, *c}
	for _, text := range []string{
		fmt.Sprint(c), fmt.Sprintf("%v %+v %#v %s %d %x %q", c, c, c, c, c, c, c),
		fmt.Sprintf("%v %+v %#v %s %d %x %q", *c, *c, *c, *c, *c, *c, *c),
		fmt.Sprintf("%v %+v %#v", h, h, h), string(asJSON), string(valueJSON),
	} {
		if strings.Contains(text, token) || strings.Contains(text, token[6:38]) || strings.Contains(text, token[39:]) {
			t.Fatalf("formatted credential shows its token: %s", text)
		}
	}
	if !strings.Contains(string(asJSON), `"credential_sha256":"`+c.SHA256+`"`) || !strings.Contains(string(asJSON), `"principal":{"kind":"user","id":"v1-owner"}`) {
		t.Fatalf("credential JSON: %s", asJSON)
	}
	fake := mustCredential(t, "fake-bearer", model.PrincipalRef{}, fakeToken(4))
	if data, err := json.Marshal(fake); err != nil || strings.Contains(string(data), "principal") {
		t.Fatalf("an unissued credential claims a principal: %s %v", data, err)
	}
	// TokenParam encodes the exact token into request bytes only; every
	// formatting verb prints the placeholder.
	param := c.TokenParam()
	raw, err := Request("H4/token", "bead.ready", map[string]any{"limit": 1, "token": param}, Meta{Project: "v1-project"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"jsonrpc":"2.0","id":"H4/token","method":"bead.ready","params":{"_meta":{"project":"v1-project"},"limit":1,"token":"` + token + `"}}`; string(raw) != want {
		t.Fatalf("TokenParam request bytes: %d bytes, want %d", len(raw), len(want))
	}
	for _, text := range []string{fmt.Sprint(param), fmt.Sprintf("%v %+v %#v %s %q %x", param, param, param, param, param, param)} {
		if strings.Contains(text, token) || strings.Contains(text, token[39:]) || !strings.Contains(text, Redacted) {
			t.Fatalf("formatted token parameter shows its token or lacks the placeholder: %d bytes", len(text))
		}
	}
	var none *Credential
	for _, p := range []any{none.TokenParam(), (&Credential{Role: "owner"}).TokenParam()} {
		if _, err := json.Marshal(p); err == nil {
			t.Fatal("a token parameter without a token encoded")
		}
	}
	// Authorize sets the bearer header of an outgoing request (a watch
	// stream) and nothing else; a request or credential without a token is
	// refused and left unchanged.
	stream, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:1/watch", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Authorize(stream); err != nil || stream.Header.Get("Authorization") != "Bearer "+token || len(stream.Header) != 1 {
		t.Fatalf("Authorize: %v, %d headers", err, len(stream.Header))
	}
	for _, cred := range []*Credential{none, {Role: "owner"}} {
		empty := &http.Request{}
		if err := cred.Authorize(empty); err == nil || empty.Header.Get("Authorization") != "" {
			t.Fatal("a credential without a token authorized a request")
		}
	}
	if err := c.Authorize(nil); err == nil {
		t.Fatal("Authorize accepted a nil request")
	}
	for _, bad := range []struct {
		role  string
		p     model.PrincipalRef
		token string
	}{
		{"Owner", user("x"), token}, {"", user("x"), token}, {"owner", user("x"), ""},
		{"owner", user("x"), "two words"}, {"owner", user("x"), "a,b"},
		{"owner", model.PrincipalRef{Kind: "nobody", ID: "x"}, token},
	} {
		if _, err := NewCredential(bad.role, bad.p, bad.token); err == nil {
			t.Fatalf("credential %q/%v accepted", bad.role, bad.p)
		}
	}
}

func TestClientAgainstStub(t *testing.T) {
	stub := newStub(t)
	rec := newTestRecorder(t, "W1-client")
	client := mustClient(t, rec, stub.URL)
	ownerToken, reissuedToken := fakeToken(1), fakeToken(2)
	owner := mustCredential(t, "owner", user("v1-owner"), ownerToken)
	reissued := mustCredential(t, "owner-reissued", user("v1-owner"), reissuedToken)
	dsn := "postgres://unit@127.0.0.1:9/unit?sslmode=disable&application_name=unit-client"
	ctx := context.Background()

	var exchanges []Exchange
	keep := func(x Exchange) Exchange { exchanges = append(exchanges, x); return x }
	passed := rec.Cell("W1-client", "unit stub: POST /rpc/v1", func(t *testing.T, c *Cell) {
		c.Declare("ok", "replayed", "nested-meta", "typed-error", "anonymous", "null-result", "echo-secrets", "resend")
		c.Step("ok", func(t *testing.T) {
			x := keep(client.Call(ctx, c, "ok", owner, "stub.ok", map[string]any{"limit": 2}, Meta{Project: "unit", IdempotencyKey: Key("W1/ok")}))
			if string(RequireOK(t, x)) != `{"ok":true}` || x.Replayed || x.Error != nil || x.ErrorCode != "" {
				t.Fatalf("ok exchange: %v", x)
			}
			got := stub.last()
			if !bytes.Equal(got.Body, x.Request) {
				t.Fatalf("the stub received other bytes:\n%s\n%s", got.Body, x.Request)
			}
			if got.Authorization != "Bearer "+ownerToken || got.PlugRPC != "1" || got.ContentType != "application/json" {
				t.Fatalf("request headers: plug-rpc %q content-type %q, authorization matches %t", got.PlugRPC, got.ContentType, got.Authorization == "Bearer "+ownerToken)
			}
			if x.Seq != 1 || x.HTTPStatus != http.StatusOK || x.Elapsed <= 0 || x.Started.IsZero() || x.ID != `"W1-client/ok"` ||
				x.Method != "stub.ok" || x.Role != "owner" || x.Principal.ID != "v1-owner" || x.CredentialSHA256 != owner.SHA256 || x.Cell != "W1-client" {
				t.Fatalf("exchange facts: %v id=%s principal=%v", x, x.ID, x.Principal)
			}
		})
		c.Step("replayed", func(t *testing.T) {
			raw := []byte(`{"jsonrpc":"2.0","id":7,"method":"stub.replay","params":{}}`)
			x := keep(client.Send(ctx, c, "replayed", owner, raw))
			RequireOK(t, x)
			if !x.Replayed || x.ID != "7" || !bytes.Equal(stub.last().Body, raw) || !bytes.Equal(x.Request, raw) {
				t.Fatalf("replayed exchange: %v", x)
			}
		})
		c.Step("nested-meta", func(t *testing.T) {
			// The skeleton recorder parsed _meta from inside result; only the
			// top-level member marks a replay.
			x := keep(client.Call(ctx, c, "nested-meta", owner, "stub.nestedMeta", nil, Meta{}))
			RequireOK(t, x)
			if x.Replayed {
				t.Fatal("a _meta member inside result was taken for the replay marker")
			}
		})
		c.Step("typed-error", func(t *testing.T) {
			x := keep(client.Call(ctx, c, "typed-error", owner, "stub.error", nil, Meta{}))
			e := RequireErrorCode(t, x, http.StatusOK, "forbidden")
			if e.Code != -32003 || e.Data.Hint != "unit refusal" || x.Result != nil || x.Replayed {
				t.Fatalf("typed error: %v %+v", x, e)
			}
		})
		c.Step("anonymous", func(t *testing.T) {
			x := keep(client.Call(ctx, c, "anonymous", nil, "stub.ok", nil, Meta{}))
			RequireErrorCode(t, x, http.StatusUnauthorized, "unauthenticated")
			if stub.last().Authorization != "" || x.Role != "" || x.CredentialSHA256 != "" || x.ID != `"W1-client/anonymous"` {
				t.Fatalf("anonymous exchange: %v", x)
			}
		})
		c.Step("null-result", func(t *testing.T) {
			x := keep(client.Call(ctx, c, "null-result", owner, "stub.null", nil, Meta{}))
			if string(RequireOK(t, x)) != "null" {
				t.Fatalf("null result: %s", x.Result)
			}
		})
		c.Step("echo-secrets", func(t *testing.T) {
			// The stub echoes the Authorization header and the params: the
			// response carries the token and a JSON-escaped DSN.
			x := keep(client.Call(ctx, c, "echo-secrets", owner, "stub.echo", map[string]any{"token": ownerToken, "description": dsn}, Meta{}))
			RequireOK(t, x)
			if !bytes.Contains(x.Response, []byte(ownerToken)) || !bytes.Contains(x.Response, []byte(`\u0026application_name=unit-client`)) {
				t.Fatal("the in-memory response is not the exact original")
			}
		})
		c.Step("resend", func(t *testing.T) {
			x := keep(client.Resend(ctx, c, "resend", reissued, exchanges[0]))
			RequireOK(t, x)
			got := stub.last()
			if !bytes.Equal(got.Body, exchanges[0].Request) || !bytes.Equal(x.Request, exchanges[0].Request) || got.Authorization != "Bearer "+reissuedToken || x.Role != "owner-reissued" {
				t.Fatalf("resend: %v", x)
			}
		})
	})
	if !passed {
		t.Fatal("the client cell did not pass")
	}
	if stub.count() != len(exchanges) || len(exchanges) != 8 {
		t.Fatalf("stub saw %d requests for %d exchanges", stub.count(), len(exchanges))
	}

	// wire.jsonl: one line per exchange, redacted bytes, original hashes.
	lines := readJSONLines(t, filepath.Join(rec.Dir(), WireFile))
	if len(lines) != len(exchanges) {
		t.Fatalf("wire.jsonl has %d lines for %d exchanges", len(lines), len(exchanges))
	}
	for i, line := range lines {
		x := exchanges[i]
		request, response := decodeB64(t, line["request_bytes"]), decodeB64(t, line["response_bytes"])
		if line["seq"] != float64(i+1) || line["cell"] != "W1-client" || line["step"] != x.Step || line["method"] != x.Method || line["rpc_id"] != x.ID ||
			line["http_status"] != float64(x.HTTPStatus) || line["request_sha256"] != sha256Hex(x.Request) || line["response_sha256"] != sha256Hex(x.Response) ||
			line["replayed"] != x.Replayed || line["error_code"] != nilIfEmpty(x.ErrorCode) {
			t.Fatalf("wire line %d does not describe exchange %v: %v", i+1, x, line)
		}
		if want := rec.Redactor().Redact(x.Request); !bytes.Equal(request, want.Redacted) || line["request_redacted"] != want.Changed() {
			t.Fatalf("wire line %d request bytes are not the redacted original", i+1)
		}
		if want := rec.Redactor().Redact(x.Response); !bytes.Equal(response, want.Redacted) || line["response_redacted"] != want.Changed() {
			t.Fatalf("wire line %d response bytes are not the redacted original", i+1)
		}
		if ns, _ := line["elapsed_ns"].(float64); ns <= 0 || line["utc"] == "" {
			t.Fatalf("wire line %d has no time or elapsed time", i+1)
		}
	}
	echo := lines[6]
	echoRequest, echoResponse := decodeB64(t, echo["request_bytes"]), decodeB64(t, echo["response_bytes"])
	if !bytes.Contains(echoRequest, []byte(`"token":"<redacted>"`)) || !bytes.Contains(echoResponse, []byte(`"seen":"Bearer <redacted>"`)) {
		t.Fatalf("echo evidence is not redacted in place:\n%s\n%s", echoRequest, echoResponse)
	}
	if !json.Valid(echoRequest) || !json.Valid(echoResponse) {
		t.Fatal("redacted echo evidence is not valid JSON")
	}

	// redactions.jsonl: the echo request and response, with the original's
	// SHA-256 and the redacted bytes' SHA-256.
	redactions := readJSONLines(t, filepath.Join(rec.Dir(), RedactionsFile))
	if len(redactions) != 2 {
		t.Fatalf("want two redactions (echo request and response), got %v", redactions)
	}
	for _, r := range redactions {
		x := exchanges[6]
		original := x.Request
		if r["field"] == "response" {
			original = x.Response
		}
		want := rec.Redactor().Redact(original)
		if r["original_sha256"] != sha256Hex(original) || r["redacted_sha256"] != want.RedactedSHA256 || r["seq"] != float64(x.Seq) || r["step"] != "echo-secrets" {
			t.Fatalf("redaction entry: %v", r)
		}
	}
	requestRules := fmt.Sprint(redactions[0]["rules"])
	if !strings.Contains(requestRules, "field:token") || !strings.Contains(requestRules, "url") {
		t.Fatalf("request redaction rules: %s", requestRules)
	}
	responseRules := fmt.Sprint(redactions[1]["rules"])
	if !strings.Contains(responseRules, "literal:credential:owner") || !strings.Contains(responseRules, "field:token") || !strings.Contains(responseRules, "url") {
		t.Fatalf("response redaction rules: %s", responseRules)
	}

	// No header is ever recorded, and no evidence file holds a secret.
	for _, name := range evidenceFiles() {
		data, err := os.ReadFile(filepath.Join(rec.Dir(), name))
		if err != nil {
			t.Fatal(err)
		}
		lower := bytes.ToLower(data)
		if bytes.Contains(lower, []byte("authorization")) || bytes.Contains(lower, []byte("plug-rpc")) {
			t.Fatalf("%s records a header", name)
		}
	}
	summary := rec.ScanSecrets(t)
	if summary.Literals < 4 || len(summary.Hits) != 0 || !slices.Contains(summary.Files, filepath.Join("unit", "sqlite", WireFile)) {
		t.Fatalf("scan summary: %+v", summary)
	}

	status, reason, _ := rec.Status("W1-client")
	if status != StatusPass || reason != "" {
		t.Fatalf("cell status %s %q", status, reason)
	}
}

// TestStatusSecretStaysOutOfEvidence sends an identity.stop request with a
// statusSecret (the fence owner's stop-status capability) through the
// Client, and the stub echoes it back. The recorded request and response
// carry the placeholder with a field:statusSecret redaction, the recorder's
// own scan of the evidence is clean, and a statusSecret value planted in
// evidence unredacted is a scan hit. A status secret registered as a
// literal, as COMPOSITION.md section 4 asks, is also caught in plain text.
func TestStatusSecretStaysOutOfEvidence(t *testing.T) {
	stub := newStub(t)
	rec := newTestRecorder(t, "W2-status-secret")
	client := mustClient(t, rec, stub.URL)
	stopper := mustCredential(t, "stopper", user("v1-owner"), fakeToken(3))
	sum := sha256.Sum256([]byte("v1host-unit-status-secret"))
	statusSecret := hex.EncodeToString(sum[:]) // 64 hex digits, the fence's status secret shape
	ctx := context.Background()

	var stop, echo Exchange
	passed := rec.Cell("W2-status-secret", "unit stub: POST /rpc/v1", func(t *testing.T, c *Cell) {
		c.Declare("stop", "echo")
		c.Step("stop", func(t *testing.T) {
			stop = client.Call(ctx, c, "stop", stopper, "identity.stop", map[string]any{"statusSecret": statusSecret}, Meta{IdempotencyKey: Key("W2/stop")})
			RequireErrorCode(t, stop, http.StatusOK, "method_not_found")
			if !bytes.Contains(stop.Request, []byte(`"statusSecret":"`+statusSecret+`"`)) || !bytes.Equal(stub.last().Body, stop.Request) {
				t.Fatal("the stub did not receive the exact request with its statusSecret")
			}
		})
		c.Step("echo", func(t *testing.T) {
			echo = client.Call(ctx, c, "echo", stopper, "stub.echo", map[string]any{"statusSecret": statusSecret}, Meta{})
			RequireOK(t, echo)
			if !bytes.Contains(echo.Response, []byte(statusSecret)) {
				t.Fatal("the in-memory echo response lacks the status secret")
			}
		})
	})
	if !passed {
		t.Fatal("the status secret cell did not pass")
	}

	lines := readJSONLines(t, filepath.Join(rec.Dir(), WireFile))
	if len(lines) != 2 || lines[0]["method"] != "identity.stop" {
		t.Fatalf("wire.jsonl: %d lines", len(lines))
	}
	for i, x := range []Exchange{stop, echo} {
		line := lines[i]
		request, response := decodeB64(t, line["request_bytes"]), decodeB64(t, line["response_bytes"])
		if line["request_redacted"] != true || line["request_sha256"] != sha256Hex(x.Request) {
			t.Fatalf("wire line %d: the request is not recorded redacted: %v", i+1, line)
		}
		for name, b := range map[string][]byte{"request": request, "response": response} {
			if bytes.Contains(b, []byte(statusSecret)) {
				t.Fatalf("wire line %d records the status secret in its %s", i+1, name)
			}
		}
		if !bytes.Contains(request, []byte(`"statusSecret":"<redacted>"`)) || !json.Valid(request) {
			t.Fatalf("wire line %d request is not redacted in place: %s", i+1, request)
		}
	}
	if echoed := decodeB64(t, lines[1]["response_bytes"]); lines[1]["response_redacted"] != true || !bytes.Contains(echoed, []byte(`"statusSecret":"<redacted>"`)) {
		t.Fatalf("the echoed response is not redacted in place: %s", echoed)
	}
	var stopRedaction map[string]any
	for _, r := range readJSONLines(t, filepath.Join(rec.Dir(), RedactionsFile)) {
		if r["step"] == "stop" && r["field"] == "request" {
			stopRedaction = r
		}
	}
	if stopRedaction == nil || !strings.Contains(fmt.Sprint(stopRedaction["rules"]), "field:statusSecret") || stopRedaction["original_sha256"] != sha256Hex(stop.Request) {
		t.Fatalf("redactions.jsonl has no field:statusSecret entry for the stop request: %v", stopRedaction)
	}
	matches, _ := stopRedaction["matches"].([]any)
	if len(matches) != 1 || fmt.Sprint(matches[0].(map[string]any)["original_sha256"]) != sha256Hex([]byte(statusSecret)) {
		t.Fatalf("the stop request's redaction match does not hash the status secret: %v", matches)
	}
	if s := rec.ScanSecrets(t); len(s.Hits) != 0 {
		t.Fatalf("the redacted evidence holds secrets: %+v", s.Hits)
	}

	// A status secret that reaches evidence unredacted is a scan hit, in JSON
	// and inside base64 wire bytes; registered as a literal, it is a hit in
	// plain text too.
	encoded := base64.StdEncoding.EncodeToString([]byte(`{"jsonrpc":"2.0","id":"x","method":"identity.stop","params":{"statusSecret":"` + statusSecret + `"}}`))
	plain := "stop status secret " + statusSecret + "\n"
	for _, c := range []struct {
		file, content, rule, view string
		register                  bool
	}{
		{"planted-status.jsonl", `{"statusSecret":"` + statusSecret + `"}` + "\n", "field:statusSecret", "raw", false},
		{"planted-status-wire.jsonl", `{"request_bytes":"` + encoded + `"}` + "\n", "field:statusSecret", "json>base64", false},
		{"planted-status.txt", plain, "literal:stop-status:unit", "raw", true},
	} {
		if c.register {
			if err := rec.Redactor().AddSecret("stop-status:unit", []byte(statusSecret)); err != nil {
				t.Fatal(err)
			}
		}
		path := filepath.Join(rec.Dir(), c.file)
		if err := os.WriteFile(path, []byte(c.content), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := rec.Scan()
		if rmErr := os.Remove(path); rmErr != nil {
			t.Fatal(rmErr)
		}
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(s.Hits, func(h ScanHit) bool {
			return h.File == filepath.Join("unit", EngineSQLite, c.file) && h.Rule == c.rule && h.Line == 1 && strings.HasPrefix(h.View, c.view)
		}) {
			t.Fatalf("%s: no %s hit in the %s view: %+v", c.file, c.rule, c.view, s.Hits)
		}
		summary, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(summary, []byte(statusSecret)) {
			t.Fatalf("%s: the scan summary repeats the status secret", c.file)
		}
	}
	if x := rec.Redactor().Redact([]byte(plain)); string(x.Redacted) != "stop status secret <redacted>\n" || !slices.Equal(x.Rules, []string{"literal:stop-status:unit"}) {
		t.Fatalf("a registered status secret in plain text: %q %v", x.Redacted, x.Rules)
	}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func TestClientTransportFailure(t *testing.T) {
	stub := newStub(t)
	base := stub.URL
	stub.Close()
	rec := newTestRecorder(t, "W2-unused")
	client := mustClient(t, rec, base)
	owner := mustCredential(t, "owner", user("v1-owner"), fakeToken(5))
	x := client.Call(context.Background(), nil, "closed", owner, "stub.ok", nil, Meta{})
	if x.TransportError == "" || x.HTTPStatus != 0 || x.Response != nil || x.Seq != 1 {
		t.Fatalf("closed route: %v", x)
	}
	p := OutcomeProblems(x, http.StatusOK, "")
	if len(p) == 0 || !strings.HasPrefix(p[0], "transport: ") {
		t.Fatalf("outcome problems: %v", p)
	}
	lines := readJSONLines(t, filepath.Join(rec.Dir(), WireFile))
	if len(lines) != 1 || lines[0]["transport_error"] == nil || lines[0]["http_status"] != float64(0) || lines[0]["cell"] != "" {
		t.Fatalf("transport failure evidence: %v", lines)
	}
	encode := client.Call(context.Background(), nil, "bad-params", owner, "stub.ok", map[string]any{"bad": func() {}}, Meta{})
	if !strings.HasPrefix(encode.TransportError, "encode request: ") || encode.Seq != 2 || encode.Request != nil {
		t.Fatalf("unencodable params: %v", encode)
	}
}

func TestOutcomeAssertions(t *testing.T) {
	ok := Exchange{Method: "m", HTTPStatus: 200, Result: json.RawMessage(`{"a":1}`)}
	refused := Exchange{Method: "m", HTTPStatus: 200, Error: &wire.Error{Code: -32003, Message: "forbidden", Data: wire.ErrorData{Code: "forbidden"}}, ErrorCode: "forbidden"}
	requireNoFatal(t, "ok", capture(t, func(tb testing.TB) { RequireOK(tb, ok) }))
	requireNoFatal(t, "refused", capture(t, func(tb testing.TB) { RequireErrorCode(tb, refused, 200, "forbidden") }))
	for _, c := range []struct {
		name string
		run  func(testing.TB)
		want string
	}{
		{"error for result", func(tb testing.TB) { RequireOK(tb, refused) }, "error forbidden (forbidden), want a result"},
		{"result for error", func(tb testing.TB) { RequireErrorCode(tb, ok, 200, "forbidden") }, "a result, want error forbidden"},
		{"other code", func(tb testing.TB) { RequireErrorCode(tb, refused, 200, "not_found") }, "error forbidden, want not_found"},
		{"other status", func(tb testing.TB) { RequireErrorCode(tb, refused, 401, "forbidden") }, "HTTP status 200, want 401"},
		{"no result", func(tb testing.TB) { RequireOK(tb, Exchange{HTTPStatus: 200}) }, "no result member"},
		{"decode", func(tb testing.TB) { RequireOK(tb, Exchange{HTTPStatus: 200, DecodeError: "bad"}) }, "decode: bad"},
		{"empty code", func(tb testing.TB) { RequireErrorCode(tb, refused, 200, "") }, "needs an error code"},
	} {
		requireOneFatal(t, c.name, capture(t, c.run), c.want)
	}
	var v struct{ A int }
	if err := ok.DecodeResult(&v); err != nil || v.A != 1 {
		t.Fatalf("DecodeResult: %v %v", v, err)
	}
	if err := refused.DecodeResult(&v); err == nil {
		t.Fatal("DecodeResult of an error response succeeded")
	}
}

func TestExchangeDecode(t *testing.T) {
	for _, c := range []struct {
		name, response string
		result, code   string
		replayed       bool
		decodeError    bool
	}{
		{name: "result", response: `{"jsonrpc":"2.0","id":1,"result":{"a":[1,2]}}`, result: `{"a":[1,2]}`},
		{name: "replayed", response: `{"jsonrpc":"2.0","id":1,"result":{"a":1},"_meta":{"replayed":true}}`, result: `{"a":1}`, replayed: true},
		{name: "marker false", response: `{"jsonrpc":"2.0","id":1,"result":1,"_meta":{"replayed":false}}`, result: `1`},
		{name: "nested marker", response: `{"jsonrpc":"2.0","id":1,"result":{"_meta":{"replayed":true}}}`, result: `{"_meta":{"replayed":true}}`},
		{name: "null result", response: `{"jsonrpc":"2.0","id":1,"result":null}`, result: `null`},
		{name: "error", response: `{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"m","data":{"code":"unauthenticated","retryable":false}}}`, code: "unauthenticated"},
		{name: "null error", response: `{"jsonrpc":"2.0","id":1,"result":true,"error":null}`, result: `true`},
		{name: "batch", response: `[{"jsonrpc":"2.0","id":1,"result":1}]`, decodeError: true},
		{name: "not json", response: `busy`, decodeError: true},
		{name: "bad error", response: `{"jsonrpc":"2.0","id":1,"error":"x"}`, decodeError: true},
		{name: "empty envelope", response: `{"jsonrpc":"2.0","id":1}`, decodeError: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := Exchange{Response: []byte(c.response)}
			x.decode()
			if (x.DecodeError != "") != c.decodeError || string(x.Result) != c.result || x.ErrorCode != c.code || x.Replayed != c.replayed {
				t.Fatalf("decode %s: result %s code %q replayed %t decode error %q", c.response, x.Result, x.ErrorCode, x.Replayed, x.DecodeError)
			}
		})
	}
	token := fakeToken(6)
	x := Exchange{Request: []byte(`{"token":"` + token + `"}`), Response: []byte(token)}
	if text := fmt.Sprintf("%v %+v %#v %s %d", x, x, x, x, x); strings.Contains(text, token) {
		t.Fatalf("a formatted exchange shows its bytes: %s", text)
	}
}
